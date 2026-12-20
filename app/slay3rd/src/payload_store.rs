//! Durable, digest-keyed store for block payloads.
//!
//! Consensus only certifies 32-byte digests; the payload bytes behind a
//! digest must outlive process restarts, otherwise a payload that was
//! notarized (or finalized) but not yet executed is unrecoverable and the
//! chain wedges.
//!
//! ## Segment-packed layout (rc22)
//!
//! Payloads are appended to fixed-size segment files (`seg-{seq:010}.log`,
//! ~4 MiB each) instead of one file per payload. The previous layout wrote
//! `{hex(digest)}.{height}` per payload — every tiny payload paid the
//! filesystem's minimum allocation unit (4 KiB on ext4) plus inode overhead,
//! a 16x+ storage tax measured at 9-11% slack on mainnet and far worse under
//! load (Fern's 3 GB/hr devnet discovery). Empty-block payloads are ~200
//! bytes; packing them into append-only segments makes storage cost
//! proportional to actual payload bytes.
//!
//! Record framing: `[magic u32][len u32][crc32 u32][height u64][digest 32B]
//! [payload bytes]`, crc over height+digest+payload. On open, segments are
//! scanned in sequence order and the first invalid record truncates the
//! segment — a crash mid-append never corrupts earlier records.
//!
//! Legacy loose files are migrated into segments on first open and deleted.
//!
//! Pruning is logical-first: index entries below the horizon are dropped
//! immediately; segment files are deleted once every record they hold is
//! below the horizon. Because heights are roughly append-ordered, at most
//! one boundary segment per prune epoch carries dead weight.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use crate::block::BlockPayload;

/// Default number of executed heights retained on disk.
///
/// Backfill beyond this window is served from the app's `_payload/`
/// sidecar, which the node's pruning tier retains (validator: 540,000
/// heights); past that, a node needs state sync. With segment packing,
/// 64k empty-block payloads cost ~16 MiB of actual data instead of
/// ~270 MiB of filesystem allocation slack.
pub const DEFAULT_RETAIN_HEIGHTS: u64 = 65_536;

/// Roll to a fresh segment when appending would exceed this size.
/// 4 MiB ≈ 16k empty-block payloads: fine-grained enough that pruning
/// rarely carries more than one partial segment of dead weight, coarse
/// enough that file counts stay trivial under heavy load.
const SEGMENT_TARGET_SIZE: u64 = 4 * 1024 * 1024;

const RECORD_MAGIC: u32 = 0x314C_5350; // "PSL1" little-endian-ish tag
const RECORD_HEADER_LEN: u64 = 4 + 4 + 4 + 8 + 32;

struct Entry {
    height: u64,
    seq: u64,
    offset: u64,
}

pub struct PayloadStore {
    /// `None` = in-memory mode (tests): nothing is persisted.
    dir: Option<PathBuf>,
    /// digest -> record location, for every payload present on disk.
    index: BTreeMap<[u8; 32], Entry>,
    /// height -> digest reverse index, enabling peers to serve payload
    /// backfill requests by height without knowing digests.
    by_height: BTreeMap<u64, [u8; 32]>,
    /// seq -> highest payload height recorded in that segment. A segment
    /// whose max height is below the prune horizon is deleted wholesale.
    seg_max_height: BTreeMap<u64, u64>,
    /// Current append segment and its length.
    cur_seq: u64,
    cur_len: u64,
    /// Prune watermark: records below this height are logically deleted.
    /// Persisted to `PRUNE_WATERMARK` so a reopen doesn't resurrect
    /// pruned records whose bytes still sit in a live boundary segment.
    pruned_below: u64,
    /// The watermark value last written to disk (it trails `pruned_below`
    /// by up to `WATERMARK_STRIDE` heights between writes).
    persisted_watermark: u64,
    /// height -> every indexed digest at that height, so pruning removes
    /// stale records without walking the whole index.
    digests_at_height: BTreeMap<u64, Vec<[u8; 32]>>,
}

/// How far the in-memory prune watermark may run ahead of the one on disk.
const WATERMARK_STRIDE: u64 = 256;

impl Drop for PayloadStore {
    fn drop(&mut self) {
        self.persist_watermark();
    }
}

impl PayloadStore {
    /// A store that persists nothing (unit tests / ephemeral nodes).
    pub fn in_memory() -> Self {
        PayloadStore {
            dir: None,
            index: BTreeMap::new(),
            by_height: BTreeMap::new(),
            seg_max_height: BTreeMap::new(),
            cur_seq: 0,
            cur_len: 0,
            pruned_below: 0,
            persisted_watermark: 0,
            digests_at_height: BTreeMap::new(),
        }
    }

    /// Open (or create) a store rooted at `dir`: scans segments, truncates
    /// any torn tail, then migrates legacy one-file-per-payload records
    /// into the segment log.
    pub fn open(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let mut store = PayloadStore {
            dir: Some(dir),
            index: BTreeMap::new(),
            by_height: BTreeMap::new(),
            seg_max_height: BTreeMap::new(),
            cur_seq: 0,
            cur_len: 0,
            pruned_below: 0,
            persisted_watermark: 0,
            digests_at_height: BTreeMap::new(),
        };
        if let Some(wm) = store.watermark_path() {
            if wm.exists() {
                let bytes = std::fs::read(&wm)?;
                if bytes.len() == 8 {
                    store.pruned_below = u64::from_le_bytes(bytes.try_into().unwrap());
                    store.persisted_watermark = store.pruned_below;
                }
            }
        }
        store.scan_segments()?;
        store.migrate_legacy()?;
        Ok(store)
    }

    fn watermark_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("PRUNE_WATERMARK"))
    }

    fn dir(&self) -> Option<&PathBuf> {
        self.dir.as_ref()
    }

    fn seg_path(&self, seq: u64) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(format!("seg-{seq:010}.log")))
    }

    /// Scan all `seg-*.log` files in sequence order, validating record
    /// framing and checksums. The first invalid or incomplete record in a
    /// segment truncates it there — torn tails from a crash mid-append
    /// are dropped, all earlier valid records survive.
    fn scan_segments(&mut self) -> std::io::Result<()> {
        let Some(dir) = self.dir() else { return Ok(()) };
        let mut seqs: Vec<u64> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(seq) = parse_seg_name(name) {
                seqs.push(seq);
            }
        }
        seqs.sort_unstable();
        for seq in seqs {
            let Some(path) = self.seg_path(seq) else { continue };
            let bytes = std::fs::read(&path)?;
            let mut pos = 0u64;
            let mut valid_upto = 0u64;
            while pos + RECORD_HEADER_LEN <= bytes.len() as u64 {
                let off = pos as usize;
                let magic = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
                let len = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
                let crc = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
                let height = u64::from_le_bytes(bytes[off + 12..off + 20].try_into().unwrap());
                let digest: [u8; 32] = bytes[off + 20..off + 52].try_into().unwrap();
                let end = pos + RECORD_HEADER_LEN + len as u64;
                if magic != RECORD_MAGIC || end > bytes.len() as u64 {
                    break;
                }
                let payload = &bytes[off + 52..end as usize];
                let mut crc_input = Vec::with_capacity(8 + 32 + payload.len());
                crc_input.extend_from_slice(&height.to_le_bytes());
                crc_input.extend_from_slice(&digest);
                crc_input.extend_from_slice(payload);
                if crc32(&crc_input) != crc {
                    break;
                }
                // seg_max_height tracks physical content regardless of the
                // prune watermark; indexing skips logically-pruned records.
                let max = self.seg_max_height.entry(seq).or_insert(0);
                if height > *max {
                    *max = height;
                }
                if height >= self.pruned_below {
                    if let std::collections::btree_map::Entry::Vacant(slot) = self.index.entry(digest) {
                        slot.insert(Entry { height, seq, offset: pos });
                        self.digests_at_height.entry(height).or_default().push(digest);
                        self.by_height.entry(height).or_insert(digest);
                    }
                }
                valid_upto = end;
                pos = end;
            }
            if valid_upto < bytes.len() as u64 {
                // Torn or corrupt tail: truncate so future appends don't
                // build on garbage.
                let f = std::fs::OpenOptions::new().write(true).open(&path)?;
                f.set_len(valid_upto)?;
            }
            self.cur_seq = seq;
            self.cur_len = valid_upto;
        }
        Ok(())
    }

    /// Migrate legacy `{hex(digest)}.{height}` loose files into the segment
    /// log. Idempotent under crash: if the digest is already indexed the
    /// record was appended in a previous pass, so only the loose file
    /// needs deleting.
    fn migrate_legacy(&mut self) -> std::io::Result<()> {
        let Some(dir) = self.dir() else { return Ok(()) };
        let dir = dir.clone();
        let mut legacy: Vec<(u64, [u8; 32], PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some((digest, height)) = parse_legacy_file_name(name) {
                legacy.push((height, digest, entry.path()));
            }
        }
        // Append in height order so migrated segments stay height-aligned
        // for clean pruning.
        legacy.sort_unstable();
        for (height, digest, path) in legacy {
            if height < self.pruned_below || self.index.contains_key(&digest) {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let bytes = std::fs::read(&path)?;
            if let Ok(payload) = BlockPayload::from_bytes(&bytes) {
                let (encoded, encoded_digest) = payload.to_bytes_and_digest();
                if encoded_digest == digest {
                    self.append_record(&payload, &encoded, digest)?;
                    self.by_height.entry(height).or_insert(digest);
                }
            }
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }

    /// Append one framed record, rolling the segment if needed.
    fn append_record(
        &mut self,
        payload: &BlockPayload,
        bytes: &[u8],
        digest: [u8; 32],
    ) -> std::io::Result<()> {
        let record_len = RECORD_HEADER_LEN + bytes.len() as u64;
        if self.cur_len > 0 && self.cur_len + record_len > SEGMENT_TARGET_SIZE {
            self.cur_seq += 1;
            self.cur_len = 0;
        }
        let Some(path) = self.seg_path(self.cur_seq) else { return Ok(()) };
        let mut crc_input = Vec::with_capacity(8 + 32 + bytes.len());
        crc_input.extend_from_slice(&payload.height.to_le_bytes());
        crc_input.extend_from_slice(&digest);
        crc_input.extend_from_slice(&bytes);
        let crc = crc32(&crc_input);

        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
        let offset = self.cur_len;
        let mut header = Vec::with_capacity(RECORD_HEADER_LEN as usize);
        header.extend_from_slice(&RECORD_MAGIC.to_le_bytes());
        header.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        header.extend_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(&payload.height.to_le_bytes());
        header.extend_from_slice(&digest);
        f.write_all(&header)?;
        f.write_all(bytes)?;
        drop(f);

        self.index.insert(digest, Entry { height: payload.height, seq: self.cur_seq, offset });
        self.digests_at_height.entry(payload.height).or_default().push(digest);
        self.cur_len += record_len;
        let max = self.seg_max_height.entry(self.cur_seq).or_insert(0);
        if payload.height > *max {
            *max = payload.height;
        }
        Ok(())
    }

    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.index.contains_key(digest)
    }

    pub fn get(&self, digest: &[u8; 32]) -> Option<BlockPayload> {
        let entry = self.index.get(digest)?;
        let path = self.seg_path(entry.seq)?;
        let mut f = std::fs::File::open(&path).ok()?;
        f.seek(SeekFrom::Start(entry.offset)).ok()?;
        let mut header = [0u8; RECORD_HEADER_LEN as usize];
        f.read_exact(&mut header).ok()?;
        let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
        let len = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let crc = u32::from_le_bytes(header[8..12].try_into().unwrap());
        let height = u64::from_le_bytes(header[12..20].try_into().unwrap());
        let rec_digest: [u8; 32] = header[20..52].try_into().unwrap();
        if magic != RECORD_MAGIC || rec_digest != *digest {
            return None;
        }
        // Guard against absurd lengths from corruption: a payload record
        // larger than a full segment cannot be legitimate.
        if len as u64 > SEGMENT_TARGET_SIZE * 4 {
            return None;
        }
        let mut body = vec![0u8; len as usize];
        f.read_exact(&mut body).ok()?;
        let mut crc_input = Vec::with_capacity(8 + 32 + body.len());
        crc_input.extend_from_slice(&height.to_le_bytes());
        crc_input.extend_from_slice(&rec_digest);
        crc_input.extend_from_slice(&body);
        if crc32(&crc_input) != crc {
            return None;
        }
        let payload = BlockPayload::from_bytes(&body).ok()?;
        (payload.digest() == *digest).then_some(payload)
    }

    /// Fetch a stored payload by block height (peer backfill path).
    pub fn get_by_height(&self, height: u64) -> Option<BlockPayload> {
        let digest = *self.by_height.get(&height)?;
        self.get(&digest)
    }

    pub fn contains_height(&self, height: u64) -> bool {
        self.by_height.contains_key(&height)
    }

    /// Persist a payload.
    ///
    /// Certify-time semantics: `by_height` is first-writer-wins, so a late
    /// certified-but-never-executed fork payload at an already-executed
    /// height cannot redirect the backfill index away from the canonical
    /// payload (serve-side clobber, 2026-10-11). The fork payload's record
    /// is still written — digest-keyed fetches are unaffected.
    pub fn put(&mut self, payload: &BlockPayload) -> std::io::Result<()> {
        self.put_with(payload, false)
    }

    /// Persist the executed (canonical) payload. Unlike [Self::put], the
    /// height→digest index entry is claimed unconditionally — execution is
    /// the canonical source of truth for a height and overrides whatever
    /// a certify-time fork payload left there.
    pub fn put_executed(&mut self, payload: &BlockPayload) -> std::io::Result<()> {
        self.put_with(payload, true)
    }

    /// [Self::put_executed] for a caller that already holds the payload's
    /// serialization and digest (`BlockPayload::to_bytes_and_digest`), so
    /// the payload is not serialized and hashed again here.
    pub fn put_executed_encoded(
        &mut self,
        payload: &BlockPayload,
        encoded: &[u8],
        digest: [u8; 32],
    ) -> std::io::Result<()> {
        if !self.index.contains_key(&digest) && self.dir.is_some() {
            self.append_record(payload, encoded, digest)?;
        }
        self.by_height.insert(payload.height, digest);
        Ok(())
    }

    fn put_with(&mut self, payload: &BlockPayload, canonical: bool) -> std::io::Result<()> {
        let (encoded, digest) = payload.to_bytes_and_digest();
        if !self.index.contains_key(&digest) {
            if self.dir.is_some() {
                self.append_record(payload, &encoded, digest)?;
            }
        }
        if canonical {
            self.by_height.insert(payload.height, digest);
        } else {
            self.by_height.entry(payload.height).or_insert(digest);
        }
        Ok(())
    }

    /// Logically drop every payload whose height is below `height`, then
    /// physically delete every segment whose records are all below the
    /// horizon. Records in a boundary segment that straddles the horizon
    /// are dropped from the index but their bytes are reclaimed only when
    /// the whole segment ages out — bounded dead weight of one segment.
    ///
    /// This runs after every executed block, so it only touches what it
    /// removes: the stale digests come from a height index instead of a walk
    /// over every stored record, and the watermark file is rewritten every
    /// `WATERMARK_STRIDE` heights (and before any segment is deleted) rather
    /// than every block. A watermark that lags only means a restart indexes
    /// up to that many already-executed records again; the next prune drops
    /// them.
    pub fn prune_below(&mut self, height: u64) {
        if height > self.pruned_below {
            self.pruned_below = height;
        }
        let kept_digests = self.digests_at_height.split_off(&height);
        let stale = std::mem::replace(&mut self.digests_at_height, kept_digests);
        for digests in stale.into_values() {
            for digest in digests {
                self.index.remove(&digest);
            }
        }
        let kept_heights = self.by_height.split_off(&height);
        self.by_height = kept_heights;

        let dead: Vec<u64> = self
            .seg_max_height
            .iter()
            .filter(|(seq, max)| **max < height && **seq != self.cur_seq)
            .map(|(seq, _)| *seq)
            .collect();
        if !dead.is_empty()
            || self.pruned_below >= self.persisted_watermark.saturating_add(WATERMARK_STRIDE)
        {
            self.persist_watermark();
        }
        for seq in dead {
            // Never delete the segment we're still appending to.
            if seq == self.cur_seq {
                continue;
            }
            if let Some(path) = self.seg_path(seq) {
                let _ = std::fs::remove_file(path);
            }
            self.seg_max_height.remove(&seq);
        }
    }

    /// Write the prune watermark to disk (temp file, then rename).
    fn persist_watermark(&mut self) {
        if self.persisted_watermark == self.pruned_below {
            return;
        }
        if let Some(watermark_path) = self.watermark_path() {
            let temporary_path = watermark_path.with_extension("tmp");
            if std::fs::write(&temporary_path, self.pruned_below.to_le_bytes()).is_ok()
                && std::fs::rename(&temporary_path, &watermark_path).is_ok()
            {
                self.persisted_watermark = self.pruned_below;
            }
        } else {
            self.persisted_watermark = self.pruned_below;
        }
    }

    /// All stored payloads with height strictly above `height`
    /// (i.e. certified but not yet executed at startup).
    pub fn payloads_above(&self, height: u64) -> Vec<BlockPayload> {
        self.index
            .iter()
            .filter(|(_, e)| e.height > height)
            .filter_map(|(d, _)| self.get(d))
            .collect()
    }
}

fn parse_seg_name(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("seg-")?;
    let seq = rest.strip_suffix(".log")?;
    (seq.len() == 10).then(|| seq.parse().ok())?
}

fn parse_legacy_file_name(name: &str) -> Option<([u8; 32], u64)> {
    if name.starts_with("seg-") {
        return None;
    }
    let (hex_digest, height) = name.split_once('.')?;
    let height: u64 = height.parse().ok()?;
    let digest: [u8; 32] = hex::decode(hex_digest).ok()?.try_into().ok()?;
    Some((digest, height))
}

/// CRC32 (IEEE polynomial), table-driven. Used for torn-write detection on
/// segment records — not a checksum of record content (the payload digest
/// already does that cryptographically).
fn crc32(bytes: &[u8]) -> u32 {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *slot = c;
        }
        t
    });
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(height: u64) -> BlockPayload {
        BlockPayload {
            height,
            timestamp_nanos: height,
            proposer: vec![1; 32],
            txs: vec![],
            parent_digest: [0; 32],
            state_root: [0; 32],
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("slay3rd-payload-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn put_get_survives_reopen() {
        let dir = temp_dir("reopen");
        let p = payload(7);
        {
            let mut s = PayloadStore::open(&dir).unwrap();
            s.put(&p).unwrap();
        }
        let s = PayloadStore::open(&dir).unwrap();
        assert_eq!(s.get(&p.digest()), Some(p.clone()));
        assert_eq!(s.payloads_above(6), vec![p.clone()]);
        assert!(s.payloads_above(7).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_by_height_roundtrip() {
        let dir = temp_dir("by-height");
        let (a, b) = (payload(3), payload(4));
        {
            let mut s = PayloadStore::open(&dir).unwrap();
            s.put(&a).unwrap();
            s.put(&b).unwrap();
        }
        let s = PayloadStore::open(&dir).unwrap();
        assert_eq!(s.get_by_height(3), Some(a.clone()));
        assert_eq!(s.get_by_height(4), Some(b.clone()));
        assert!(s.get_by_height(5).is_none());
        assert!(s.contains_height(3));
        assert!(!s.contains_height(9));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_below_removes_old_heights() {
        let dir = temp_dir("prune");
        let mut s = PayloadStore::open(&dir).unwrap();
        let (a, b) = (payload(1), payload(5));
        s.put(&a).unwrap();
        s.put(&b).unwrap();
        s.prune_below(5);
        assert!(!s.contains(&a.digest()));
        assert!(s.contains(&b.digest()));
        // A clean close writes the watermark, so a reopen does not index
        // the pruned record again.
        drop(s);
        let s2 = PayloadStore::open(&dir).unwrap();
        assert!(!s2.contains(&a.digest()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The watermark on disk may trail the in-memory one by up to
    /// `WATERMARK_STRIDE` heights. After a crash inside that window the
    /// records between the two are indexed again on reopen (they are valid,
    /// already-executed payloads) and the next prune drops them; once the
    /// stride is crossed the watermark is on disk without a clean close.
    #[test]
    fn lagging_watermark_only_reindexes_what_the_next_prune_drops() {
        let dir = temp_dir("prune-lag");
        let mut s = PayloadStore::open(&dir).unwrap();
        let (a, b) = (payload(1), payload(5));
        s.put(&a).unwrap();
        s.put(&b).unwrap();
        s.prune_below(5);
        assert!(!s.contains(&a.digest()));
        // Crash: the store is never closed, so nothing more is written.
        std::mem::forget(s);
        let mut reopened = PayloadStore::open(&dir).unwrap();
        assert!(reopened.contains(&a.digest()));
        reopened.prune_below(5);
        assert!(!reopened.contains(&a.digest()));
        assert!(reopened.contains(&b.digest()));
        assert!(!reopened.contains_height(1));
        // Crossing the stride persists the watermark immediately.
        reopened.prune_below(5 + WATERMARK_STRIDE);
        std::mem::forget(reopened);
        let after_stride = PayloadStore::open(&dir).unwrap();
        assert!(!after_stride.contains(&a.digest()));
        assert!(!after_stride.contains(&b.digest()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn in_memory_persists_nothing() {
        let mut s = PayloadStore::in_memory();
        let p = payload(1);
        s.put(&p).unwrap();
        assert!(s.get(&p.digest()).is_none());
    }

    /// A late certify-time fork payload must not redirect the height→digest
    /// backfill index away from the canonical (executed) payload — the
    /// serve-side clobber fixed 2026-10-12. Digest-keyed fetches are
    /// unaffected: the fork payload is still served by digest.
    #[test]
    fn certify_time_put_does_not_clobber_canonical_by_height() {
        let dir = temp_dir("clobber-late-fork");
        let canonical = payload(5);
        let mut fork = payload(5);
        fork.state_root = [9; 32];
        let mut s = PayloadStore::open(&dir).unwrap();
        s.put_executed(&canonical).unwrap();
        s.put(&fork).unwrap();
        assert_eq!(s.get_by_height(5), Some(canonical.clone()));
        assert_eq!(s.get(&fork.digest()), Some(fork.clone()));
        assert_eq!(s.get(&canonical.digest()), Some(canonical.clone()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// put_executed overrides even when the canonical payload was already
    /// persisted at certify time while a fork held the height→digest entry.
    #[test]
    fn executed_put_overrides_certify_time_fork() {
        let dir = temp_dir("clobber-executed-override");
        let canonical = payload(6);
        let mut fork = payload(6);
        fork.state_root = [7; 32];
        let mut s = PayloadStore::open(&dir).unwrap();
        s.put(&fork).unwrap();
        assert_eq!(s.get_by_height(6), Some(fork.clone()));
        s.put_executed(&canonical).unwrap();
        assert_eq!(s.get_by_height(6), Some(canonical.clone()));
        assert_eq!(s.get(&fork.digest()), Some(fork.clone()));
        assert_eq!(s.get(&canonical.digest()), Some(canonical.clone()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Many payloads pack into few segments — the rc22 storage win.
    /// 100 empty-block payloads must fit in ONE segment file instead of
    /// 100 loose files.
    #[test]
    fn payloads_pack_into_segments() {
        let dir = temp_dir("packing");
        let mut s = PayloadStore::open(&dir).unwrap();
        for h in 1..=100u64 {
            s.put_executed(&payload(h)).unwrap();
        }
        drop(s);
        let files: Vec<_> = std::fs::read_dir(&dir).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("seg-")))
            .collect();
        assert_eq!(files.len(), 1, "100 small payloads should share one segment");
        let s = PayloadStore::open(&dir).unwrap();
        for h in 1..=100u64 {
            assert!(s.get_by_height(h).is_some(), "height {h} must survive reopen");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A torn tail (crash mid-append) truncates cleanly and never costs
    /// the valid records before it.
    #[test]
    fn torn_tail_truncates_on_open() {
        let dir = temp_dir("torn");
        let (a, b) = (payload(1), payload(2));
        {
            let mut s = PayloadStore::open(&dir).unwrap();
            s.put(&a).unwrap();
            s.put(&b).unwrap();
        }
        // Corrupt the tail: append garbage bytes to the only segment.
        let seg = dir.join("seg-0000000000.log");
        let mut f = std::fs::OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(&[0xAB; 64]).unwrap();
        drop(f);
        let s = PayloadStore::open(&dir).unwrap();
        assert_eq!(s.get(&a.digest()), Some(a.clone()));
        assert_eq!(s.get(&b.digest()), Some(b.clone()));
        // Garbage must be gone after truncation.
        let meta_len = std::fs::metadata(&seg).unwrap().len();
        let mut s = s;
        let c = payload(3);
        s.put(&c).unwrap();
        drop(s);
        assert!(std::fs::metadata(&seg).unwrap().len() > meta_len - 64);
        let s = PayloadStore::open(&dir).unwrap();
        assert_eq!(s.get(&c.digest()), Some(c.clone()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Legacy one-file-per-payload records migrate into segments on open
    /// and the loose files disappear.
    #[test]
    fn legacy_files_migrate_on_open() {
        let dir = temp_dir("legacy-migrate");
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (payload(3), payload(4));
        for p in [&a, &b] {
            let name = format!("{}.{}", hex::encode(p.digest()), p.height);
            std::fs::write(dir.join(name), p.to_bytes()).unwrap();
        }
        let s = PayloadStore::open(&dir).unwrap();
        assert_eq!(s.get(&a.digest()), Some(a.clone()));
        assert_eq!(s.get(&b.digest()), Some(b.clone()));
        assert_eq!(s.get_by_height(3), Some(a.clone()));
        // Loose files must be gone; a segment must exist.
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .collect();
        assert!(names.iter().all(|n| n.starts_with("seg-")), "loose files remain: {names:?}");
        assert!(!names.is_empty());
        // Migration must be durable across reopen.
        drop(s);
        let s = PayloadStore::open(&dir).unwrap();
        assert_eq!(s.get(&a.digest()), Some(a.clone()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Segments roll when they outgrow the target size, and pruning
    /// physically deletes fully-dead segments while preserving live ones.
    #[test]
    fn segment_roll_and_prune_deletes_dead_segments() {
        let dir = temp_dir("roll-prune");
        let mut s = PayloadStore::open(&dir).unwrap();
        // Big txs force multi-KB payloads so segments roll quickly.
        let big_tx = vec![0u8; 64 * 1024];
        for h in 1..=200u64 {
            let mut p = payload(h);
            p.txs = vec![big_tx.clone().into()];
            s.put_executed(&p).unwrap();
        }
        let seg_count = std::fs::read_dir(&dir).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("seg-")))
            .count();
        assert!(seg_count >= 3, "200×64KiB payloads must roll segments, got {seg_count}");
        // Prune below 150: segments holding only heights <150 die.
        s.prune_below(150);
        let remaining = std::fs::read_dir(&dir).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("seg-")))
            .count();
        assert!(remaining < seg_count, "pruning must delete dead segments ({remaining} !< {seg_count})");
        for h in 150..=200u64 {
            assert!(s.contains_height(h), "live height {h} lost");
            assert!(s.get_by_height(h).is_some(), "live payload {h} unreadable");
        }
        for h in 1..150u64 {
            assert!(!s.contains_height(h), "pruned height {h} still indexed");
        }
        // Reopen: state must be consistent.
        drop(s);
        let s = PayloadStore::open(&dir).unwrap();
        for h in 150..=200u64 {
            assert!(s.get_by_height(h).is_some(), "height {h} lost after reopen");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Heights are append-ordered in practice, but certify-time fork
    /// payloads can arrive out of order — pruning must never delete a
    /// segment that still holds a live record.
    #[test]
    fn prune_never_kills_live_boundary_records() {
        let dir = temp_dir("boundary");
        let mut s = PayloadStore::open(&dir).unwrap();
        // Interleave heights so early segments also carry high heights.
        for h in [1u64, 1000, 2, 1001, 3, 1002] {
            s.put_executed(&payload(h)).unwrap();
        }
        s.prune_below(1000);
        assert!(s.get_by_height(1000).is_some());
        assert!(s.get_by_height(1002).is_some());
        assert!(!s.contains_height(1));
        drop(s);
        let s = PayloadStore::open(&dir).unwrap();
        assert!(s.get_by_height(1000).is_some());
        assert!(s.get_by_height(1001).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
