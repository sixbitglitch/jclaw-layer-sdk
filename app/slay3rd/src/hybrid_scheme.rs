//! Hybrid (classical + post-quantum) consensus signing scheme.
//!
//! Implements `commonware_cryptography::certificate::Scheme` by wrapping the
//! existing BLS12-381 threshold scheme and attaching a MAYO2 signature to
//! every attestation. Both halves sign the same subject under the same
//! derived namespace, though the hashed inputs differ slightly: the BLS path
//! applies `union_unique` (varint namespace-length prefix) inside
//! `ops::sign_message`, while MAYO signs the raw `namespace || message`
//! concatenation — so a valid classical vote is meaningless without its
//! MAYO counterpart and classical and PQ security are AND'd together
//! (docs/PQ_PROTOCOL_AUTH.md §3-§4).
//!
//! Wire formats:
//!
//! ```text
//! Attestation signature (fixed-size):
//!   hybrid_sig = [bls_partial_sig: ClassicalSignature::SIZE][mayo2_sig: 186]
//!
//! Certificate (variable-size, version-tagged per §5 envelope versioning):
//!   HybridCertificate = [tag: 0x01][classical_cert][signer_bitmap][mayo_sig * k]
//!   sigs are ordered by ascending signer index (same as the bitmap).
//! ```
//!
//! Platform note: MAYO *signing* requires `sriracha-mayo` (wraps the MAYO-C
//! reference implementation, Unix-only). On non-Unix hosts `sign()` returns
//! `None` — the node still verifies hybrid attestations and certificates via
//! the pure-Rust `junoclaw-mayo-verify` crate. Devnet validators run in
//! Linux containers, so this is a build-host limitation only.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::{Buf, BufMut};
use commonware_codec::{
    types::lazy::Lazy, EncodeSize, Error as CodecError, FixedSize, Read, Write,
};
use commonware_consensus::simplex::scheme::bls12381_threshold::standard::Scheme as BlsScheme;
use commonware_consensus::simplex::scheme::Namespace as SchemeNamespace;
use commonware_consensus::simplex::types::Subject as SimplexSubject;
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_cryptography::certificate::{
    Attestation, Scheme as CertificateScheme, Signers, Subject, Verification,
};
use commonware_cryptography::{ed25519, Digest};
use commonware_parallel::Strategy;
use commonware_utils::{ordered::Set, Faults, Participant};
use junoclaw_mayo_verify::{ExpandedPublicKey, Mayo2, ParameterSet};
use sha2::{Digest as _, Sha256};
use rand_core::CryptoRngCore;

/// The concrete classical scheme the hybrid scheme wraps.
pub type InnerScheme = BlsScheme<ed25519::PublicKey, MinSig>;

/// Certificate tag: hybrid certificates are prefixed `0x01` on the wire
/// (legacy BLS-only certificates would use `0x00`; see PQ_PROTOCOL_AUTH.md §5).
pub const CERT_TAG_HYBRID: u8 = 0x01;

/// MAYO2 signature size — fixed, which is what makes `HybridSignature`
/// satisfy the `CodecFixed` bound required by `certificate::Scheme`.
const MAYO_SIG_BYTES: usize = Mayo2::SIG_BYTES;

/// Classical (BLS12-381 threshold partial) signature type.
type ClassicalSignature = <InnerScheme as CertificateScheme>::Signature;

/// Classical certificate type (threshold-recovered group signature).
type ClassicalCertificate = <InnerScheme as CertificateScheme>::Certificate;

/// Builds the bytes the MAYO half signs: `subject.namespace(derived) || subject.message()`.
///
/// The inner BLS scheme is invoked with the same `(namespace, message)` pair
/// but `ops::sign_message`/`verify_message` additionally apply
/// `union_unique` (varint namespace-length prefix) before hashing — the two
/// halves are bound to the same subject but sign slightly different byte
/// strings.
fn namespaced_message<D: Digest>(namespace: &SchemeNamespace, subject: &SimplexSubject<'_, D>) -> Vec<u8> {
    let ns: &[u8] = subject.namespace(namespace);
    let msg = subject.message();
    let mut out = Vec::with_capacity(ns.len() + msg.len());
    out.extend_from_slice(ns);
    out.extend_from_slice(&msg);
    out
}

/// Signs `msg` with MAYO2 using `sriracha-mayo` (Unix-only C-backed signing).
///
/// A MAYO compact secret key IS its seed, so the key is wrapped directly.
/// `SecretKey::from_seed` would also derive the whole public key (a full key
/// generation) and throw it away on every vote; the signature produced is
/// the same either way.
#[cfg(unix)]
fn sign_mayo(seed: &[u8], msg: &[u8]) -> Option<[u8; MAYO_SIG_BYTES]> {
    let sk = sriracha_mayo::SecretKey::<sriracha_mayo::Mayo2>::try_from(seed).ok()?;
    let sig = sk.sign(msg).ok()?;
    let bytes: &[u8] = sig.as_ref();
    bytes.try_into().ok()
}

/// MAYO signing is unavailable on non-Unix hosts (see module docs).
/// Verifier-only nodes still function; a validator on such a host simply
/// cannot produce votes (sign returns None up front).
#[cfg(not(unix))]
fn sign_mayo(_seed: &[u8], _msg: &[u8]) -> Option<[u8; MAYO_SIG_BYTES]> {
    None
}

/// Cap on remembered successful MAYO verifications. A view produces at most
/// three subjects times the participant count, so this spans many views.
const VERIFIED_SIGNATURE_CACHE_CAP: usize = 4096;

/// Fewest signatures in one batch worth spreading across threads.
const PARALLEL_VERIFY_MINIMUM: usize = 2;

/// Upper bound on threads used to verify one batch of MAYO signatures.
const MAXIMUM_VERIFY_THREADS: usize = 8;

/// Identifies one (signer, message, signature) triple.
type VerifiedSignatureId = [u8; 32];

fn verified_signature_id(
    signer_index: usize,
    message: &[u8],
    signature: &[u8; MAYO_SIG_BYTES],
) -> VerifiedSignatureId {
    let mut hasher = Sha256::new();
    hasher.update((signer_index as u64).to_le_bytes());
    hasher.update(signature);
    hasher.update(message);
    hasher.finalize().into()
}

/// FIFO-bounded set of MAYO signatures that already verified.
///
/// Every MAYO signature in a certificate was normally verified moments
/// earlier as a vote, and the same certificate reaches a node from several
/// peers. Verification is a pure function of (key, message, signature), so
/// a triple that verified once verifies always: remembering it skips work
/// without changing any accept/reject decision. Failures are never
/// remembered, and the set is cleared of nothing on a miss — a miss just
/// verifies in full.
struct VerifiedSignatures {
    cap: usize,
    known: std::collections::HashSet<VerifiedSignatureId>,
    order: VecDeque<VerifiedSignatureId>,
}

impl VerifiedSignatures {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            known: std::collections::HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, id: &VerifiedSignatureId) -> bool {
        self.known.contains(id)
    }

    fn remember(&mut self, id: VerifiedSignatureId) {
        if self.known.insert(id) {
            self.order.push_back(id);
        }
        while self.order.len() > self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.known.remove(&oldest);
            }
        }
    }
}

/// The participant set's MAYO2 verification keys, expanded once.
///
/// A compact MAYO2 public key is a seed plus P3; verifying against it means
/// regenerating about 100 KB of P1/P2 with AES-128-CTR every time. The keys
/// of a participant set never change for the life of a scheme, so the
/// expansion is done at construction and shared by every clone.
struct MayoVerifier {
    expanded_keys: Vec<ExpandedPublicKey<Mayo2>>,
    verified: Mutex<VerifiedSignatures>,
    verify_threads: usize,
}

impl MayoVerifier {
    fn new(compact_keys: &[Vec<u8>]) -> Option<Self> {
        let expanded_keys = compact_keys
            .iter()
            .map(|compact_key| ExpandedPublicKey::<Mayo2>::expand(compact_key).ok())
            .collect::<Option<Vec<_>>>()?;
        let verify_threads = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(MAXIMUM_VERIFY_THREADS);
        Some(Self {
            expanded_keys,
            verified: Mutex::new(VerifiedSignatures::new(VERIFIED_SIGNATURE_CACHE_CAP)),
            verify_threads,
        })
    }

    fn participant_count(&self) -> usize {
        self.expanded_keys.len()
    }

    /// Full verification, no memo.
    fn verify_uncached(
        &self,
        signer_index: usize,
        message: &[u8],
        signature: &[u8; MAYO_SIG_BYTES],
    ) -> bool {
        self.expanded_keys
            .get(signer_index)
            .is_some_and(|key| key.verify(message, signature).unwrap_or(false))
    }

    /// Verifies one signature. Same result as the plain MAYO2 verify.
    fn verify(&self, signer_index: usize, message: &[u8], signature: &[u8; MAYO_SIG_BYTES]) -> bool {
        self.verify_many(message, &[(signer_index, signature)])[0]
    }

    /// Verifies several signatures over one message; `result[i]` is the
    /// verdict for `signatures[i]`. Each verdict equals what `verify` would
    /// return for that entry alone — the batch only shares the memo lookup
    /// and spreads the remaining work across threads.
    fn verify_many(
        &self,
        message: &[u8],
        signatures: &[(usize, &[u8; MAYO_SIG_BYTES])],
    ) -> Vec<bool> {
        let ids: Vec<VerifiedSignatureId> = signatures
            .iter()
            .map(|(signer_index, signature)| {
                verified_signature_id(*signer_index, message, signature)
            })
            .collect();
        let mut verdicts: Vec<bool> = {
            let verified = self.verified.lock().expect("verified cache mutex poisoned");
            ids.iter().map(|id| verified.contains(id)).collect()
        };
        let outstanding: Vec<usize> = (0..signatures.len())
            .filter(|position| !verdicts[*position])
            .collect();
        if outstanding.is_empty() {
            return verdicts;
        }

        let check = |position: usize| {
            let (signer_index, signature) = signatures[position];
            self.verify_uncached(signer_index, message, signature)
        };
        let thread_count = self.verify_threads.min(outstanding.len());
        let outcomes: Vec<bool> =
            if outstanding.len() < PARALLEL_VERIFY_MINIMUM || thread_count <= 1 {
                outstanding.iter().map(|position| check(*position)).collect()
            } else {
                let positions_per_thread = outstanding.len().div_ceil(thread_count);
                let mut outcomes = vec![false; outstanding.len()];
                let check = &check;
                std::thread::scope(|scope| {
                    for (positions, slots) in outstanding
                        .chunks(positions_per_thread)
                        .zip(outcomes.chunks_mut(positions_per_thread))
                    {
                        scope.spawn(move || {
                            for (position, slot) in positions.iter().zip(slots.iter_mut()) {
                                *slot = check(*position);
                            }
                        });
                    }
                });
                outcomes
            };

        let mut verified = self.verified.lock().expect("verified cache mutex poisoned");
        for (position, outcome) in outstanding.into_iter().zip(outcomes) {
            if outcome {
                verified.remember(ids[position]);
                verdicts[position] = true;
            }
        }
        verdicts
    }
}

/// Per-vote hybrid signature: classical BLS partial + MAYO2 signature,
/// both over the same `namespace || message` bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HybridSignature {
    /// BLS12-381 partial signature from the signer's threshold share.
    pub classical: ClassicalSignature,
    /// MAYO2 signature over the identical message bytes.
    pub pq: [u8; MAYO_SIG_BYTES],
}

impl FixedSize for HybridSignature {
    const SIZE: usize = ClassicalSignature::SIZE + MAYO_SIG_BYTES;
}

impl Write for HybridSignature {
    fn write(&self, buf: &mut impl BufMut) {
        self.classical.write(buf);
        buf.put_slice(&self.pq);
    }
}

impl Read for HybridSignature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            classical: ClassicalSignature::read_cfg(buf, &())?,
            pq: <[u8; MAYO_SIG_BYTES]>::read_cfg(buf, &())?,
        })
    }
}

/// Hybrid certificate: the recovered classical threshold certificate plus a
/// bitmap-addressed set of MAYO2 signatures, one per set bit (PqCert in
/// PQ_PROTOCOL_AUTH.md §4).
///
/// Encoding is `[0x01][classical][signers][sig_0 .. sig_k)` where `k` is the
/// bitmap's population count and sigs are ordered by ascending signer index.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HybridCertificate {
    /// Classical threshold certificate, unchanged.
    pub classical: ClassicalCertificate,
    /// Which participants' MAYO keys signed.
    pub signers: Signers,
    /// MAYO2 signatures, one per set bit of `signers`, in ascending signer order.
    pub pq_sigs: Vec<[u8; MAYO_SIG_BYTES]>,
}

impl Write for HybridCertificate {
    fn write(&self, buf: &mut impl BufMut) {
        CERT_TAG_HYBRID.write(buf);
        self.classical.write(buf);
        self.signers.write(buf);
        for sig in &self.pq_sigs {
            buf.put_slice(sig);
        }
    }
}

impl EncodeSize for HybridCertificate {
    fn encode_size(&self) -> usize {
        1 + self.classical.encode_size()
            + self.signers.encode_size()
            + self.pq_sigs.len() * MAYO_SIG_BYTES
    }
}

impl Read for HybridCertificate {
    /// `usize` = maximum participant count (bounds the signer bitmap decode).
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let tag = u8::read_cfg(buf, &())?;
        if tag != CERT_TAG_HYBRID {
            return Err(CodecError::Invalid(
                "HybridCertificate",
                "expected 0x01 hybrid tag",
            ));
        }
        let classical = ClassicalCertificate::read_cfg(buf, &())?;
        let signers = Signers::read_cfg(buf, max_participants)?;
        let mut pq_sigs = Vec::with_capacity(signers.count());
        for _ in 0..signers.count() {
            pq_sigs.push(<[u8; MAYO_SIG_BYTES]>::read_cfg(buf, &())?);
        }
        Ok(Self {
            classical,
            signers,
            pq_sigs,
        })
    }
}

/// Cap on cached signatures — bounds memory (a handful of subjects per view).
/// On overflow the oldest entry is evicted.
const SIG_CACHE_CAP: usize = 8192;

/// Longest message accepted when reloading the signature log; votes sign
/// `namespace || proposal`, far below this.
const MAX_LOGGED_MSG: usize = 4096;

/// FIFO-bounded memo from namespaced message to its MAYO signature,
/// optionally backed by an append-only log so it survives restarts.
struct SigCache {
    cap: usize,
    sigs: HashMap<Vec<u8>, [u8; MAYO_SIG_BYTES]>,
    order: VecDeque<Vec<u8>>,
    log: Option<SigLog>,
}

/// Append-only record file: `[msg_len: u32 LE][msg][sig]`.
struct SigLog {
    path: PathBuf,
    file: File,
    records: usize,
    failed: bool,
}

impl SigCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            sigs: HashMap::new(),
            order: VecDeque::new(),
            log: None,
        }
    }

    /// Loads `path` (missing = empty), drops a torn tail, and rewrites the
    /// file to the retained entries.
    fn open(path: &Path, cap: usize) -> io::Result<Self> {
        let mut cache = Self::new(cap);
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let mut rest = &data[..];
        while rest.len() >= 4 {
            let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if len > MAX_LOGGED_MSG || rest.len() < 4 + len + MAYO_SIG_BYTES {
                break;
            }
            let mut sig = [0u8; MAYO_SIG_BYTES];
            sig.copy_from_slice(&rest[4 + len..4 + len + MAYO_SIG_BYTES]);
            cache.remember(rest[4..4 + len].to_vec(), sig);
            rest = &rest[4 + len + MAYO_SIG_BYTES..];
        }
        cache.log = Some(SigLog::rewrite(path, &cache.order, &cache.sigs)?);
        Ok(cache)
    }

    fn get(&self, msg: &[u8]) -> Option<[u8; MAYO_SIG_BYTES]> {
        self.sigs.get(msg).copied()
    }

    /// Records `sig` for `msg`. With a log attached the record is durable
    /// before this returns, and a failed write poisons the log, so no
    /// signature is ever released unrecorded.
    fn insert(&mut self, msg: Vec<u8>, sig: [u8; MAYO_SIG_BYTES]) -> io::Result<()> {
        if let Some(log) = self.log.as_mut() {
            log.append(&msg, &sig)?;
        }
        self.remember(msg, sig);
        if let Some(log) = self.log.as_mut() {
            if log.records > 2 * self.cap {
                *log = SigLog::rewrite(&log.path, &self.order, &self.sigs)?;
            }
        }
        Ok(())
    }

    fn remember(&mut self, msg: Vec<u8>, sig: [u8; MAYO_SIG_BYTES]) {
        if self.sigs.insert(msg.clone(), sig).is_none() {
            self.order.push_back(msg);
        }
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.sigs.remove(&old);
            }
        }
    }
}

impl SigLog {
    fn rewrite(
        path: &Path,
        order: &VecDeque<Vec<u8>>,
        sigs: &HashMap<Vec<u8>, [u8; MAYO_SIG_BYTES]>,
    ) -> io::Result<Self> {
        let mut buf = Vec::new();
        for msg in order {
            encode_record(&mut buf, msg, &sigs[msg]);
        }
        let tmp = path.with_extension("tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&buf)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            File::open(dir)?.sync_all()?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            file: OpenOptions::new().append(true).open(path)?,
            records: order.len(),
            failed: false,
        })
    }

    fn append(&mut self, msg: &[u8], sig: &[u8; MAYO_SIG_BYTES]) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("signature log failed earlier"));
        }
        let mut buf = Vec::with_capacity(4 + msg.len() + MAYO_SIG_BYTES);
        encode_record(&mut buf, msg, sig);
        let res = self.file.write_all(&buf).and_then(|()| self.file.sync_data());
        if res.is_err() {
            self.failed = true;
        }
        res?;
        self.records += 1;
        Ok(())
    }
}

fn encode_record(buf: &mut Vec<u8>, msg: &[u8], sig: &[u8; MAYO_SIG_BYTES]) {
    buf.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    buf.extend_from_slice(msg);
    buf.extend_from_slice(sig);
}

/// PQ half of the certificate rule: every carried MAYO signature must
/// verify and at least `pq_quorum` must be carried. An invalid carried
/// signature rejects the certificate rather than being skipped, so a valid
/// certificate cannot be re-encoded with junk signatures attached.
fn pq_quorum_met<'s>(
    carried: impl Iterator<Item = (Participant, &'s [u8; MAYO_SIG_BYTES])>,
    pq_quorum: usize,
    mut verify: impl FnMut(Participant, &[u8; MAYO_SIG_BYTES]) -> bool,
) -> bool {
    let mut valid = 0usize;
    for (signer, sig) in carried {
        if !verify(signer, sig) {
            return false;
        }
        valid += 1;
    }
    valid >= pq_quorum
}

/// Hybrid consensus scheme: wraps the BLS12-381 threshold scheme and binds a
/// MAYO2 signature to every attestation. Certificates carry the classical
/// threshold signature plus a bitmap of per-signer MAYO signatures.
///
/// Validity rule (PQ_PROTOCOL_AUTH.md §4):
///   valid(cert) ≡ bls_threshold_verify(classical) AND
///                 all carried mayo_sigs valid AND count(mayo_sigs) ≥ pq_quorum
/// with `pq_quorum` set equal to the BLS `threshold_required` in Phase 2.
pub struct HybridScheme {
    /// Classical threshold scheme — owns the participant set and BLS shares.
    inner: InnerScheme,
    /// Derived simplex namespaces (notarize/nullify/finalize) — must equal
    /// the inner scheme's derived namespaces so both halves sign the same bytes.
    namespace: SchemeNamespace,
    /// MAYO2 verification keys indexed by participant index (same order as the
    /// ordered Ed25519 participant set), expanded once and shared by clones
    /// together with the memo of signatures that already verified.
    mayo_verifier: Arc<MayoVerifier>,
    /// This validator's MAYO seed (from_seed input), absent for verifier-only
    /// instances or non-Unix builds that cannot sign.
    mayo_seed: Option<Vec<u8>>,
    /// Required number of valid MAYO signatures in a certificate.
    pq_quorum: usize,
    /// Memoized MAYO signatures keyed by namespaced message bytes.
    ///
    /// MAYO-C draws a fresh random salt per `sign` call, so signing the same
    /// vote twice yields different bytes. Simplex compares votes byte-for-byte
    /// to detect equivocation — two byte-different artifacts for one subject
    /// read as `conflicting` and the sender gets blocked, which partitions the
    /// validator set. Re-signing identical subjects happens legitimately
    /// (journal replay, retransmit). The cache makes the wrapper deterministic
    /// per message: identical bytes get the identical signature back, while
    /// distinct messages still receive fresh random salts. Salt reuse across
    /// *different* messages is the security hazard; reuse over the *same*
    /// bytes is equivalent to emitting the same signature twice — safe.
    ///
    /// Shared across clones via `Arc` — all clones must hit one cache.
    sig_cache: Arc<Mutex<SigCache>>,
}

impl HybridScheme {
    /// Wraps a constructed classical scheme.
    ///
    /// `mayo_pks[i]` must be the MAYO2 public key of the validator at
    /// participant index `i` (i.e. in the same order as
    /// `participants()` — the binary-sorted Ed25519 key order).
    ///
    /// Returns `None` if `mayo_pks` does not have exactly one entry per
    /// participant or any key has the wrong size.
    pub fn new(
        inner: InnerScheme,
        base_namespace: &[u8],
        mayo_pks: Vec<Vec<u8>>,
        mayo_seed: Option<Vec<u8>>,
        pq_quorum: usize,
    ) -> Option<Self> {
        let n = inner.participants().iter().count();
        if mayo_pks.len() != n {
            return None;
        }
        if mayo_pks.iter().any(|pk| pk.len() != Mayo2::PK_BYTES) {
            return None;
        }
        if pq_quorum == 0 || pq_quorum > n {
            return None;
        }
        let mayo_verifier = Arc::new(MayoVerifier::new(&mayo_pks)?);
        Some(Self {
            inner,
            namespace: SchemeNamespace::new(base_namespace),
            mayo_verifier,
            mayo_seed,
            pq_quorum,
            sig_cache: Arc::new(Mutex::new(SigCache::new(SIG_CACHE_CAP))),
        })
    }

    /// Backs the signature memo with an append-only log at `path`, so a
    /// restarted validator re-emits the exact bytes it already sent for a
    /// subject (simplex re-signs nullify votes on every timeout retry).
    pub fn with_sig_log(self, path: impl AsRef<Path>) -> io::Result<Self> {
        let cache = SigCache::open(path.as_ref(), SIG_CACHE_CAP)?;
        *self.sig_cache.lock().expect("sig cache mutex poisoned") = cache;
        Ok(self)
    }
}

impl Clone for HybridScheme {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            namespace: self.namespace.clone(),
            mayo_verifier: Arc::clone(&self.mayo_verifier),
            mayo_seed: self.mayo_seed.clone(),
            pq_quorum: self.pq_quorum,
            sig_cache: Arc::clone(&self.sig_cache),
        }
    }
}

impl fmt::Debug for HybridScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridScheme")
            .field("participants", &self.mayo_verifier.participant_count())
            .field("pq_quorum", &self.pq_quorum)
            .field("has_mayo_seed", &self.mayo_seed.is_some())
            .finish()
    }
}

impl CertificateScheme for HybridScheme {
    type Subject<'a, D: Digest> = SimplexSubject<'a, D>;
    type PublicKey = ed25519::PublicKey;
    type Signature = HybridSignature;
    type Certificate = HybridCertificate;

    fn me(&self) -> Option<Participant> {
        // Verifier-only if we have no MAYO material to sign with.
        if self.mayo_seed.is_none() {
            return None;
        }
        self.inner.me()
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        self.inner.participants()
    }

    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let seed = self.mayo_seed.as_ref()?;
        // MAYO signs the identical namespaced bytes the BLS half signs.
        let msg = namespaced_message(&self.namespace, &subject);
        let pq = {
            let mut cache = self
                .sig_cache
                .lock()
                .expect("sig cache mutex poisoned");
            match cache.get(&msg) {
                Some(sig) => sig,
                None => {
                    let sig = sign_mayo(seed, &msg)?;
                    if let Err(e) = cache.insert(msg, sig) {
                        tracing::error!(error = %e, "MAYO signature log write failed; withholding vote");
                        return None;
                    }
                    sig
                }
            }
        };
        let attestation = self.inner.sign(subject)?;
        let classical = attestation.signature.get()?.clone();
        Some(Attestation {
            signer: attestation.signer,
            signature: Lazy::new(HybridSignature { classical, pq }),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRngCore,
        D: Digest,
    {
        let Some(sig) = attestation.signature.get() else {
            return false;
        };

        // Classical half first (cheap batchable verify upstream).
        let classical_att = Attestation::<InnerScheme> {
            signer: attestation.signer,
            signature: Lazy::new(sig.classical.clone()),
        };
        if !self
            .inner
            .verify_attestation::<R, D>(rng, subject.clone(), &classical_att, strategy)
        {
            return false;
        }

        // PQ half: MAYO2 sig against this signer's registered key.
        let msg = namespaced_message(&self.namespace, &subject);
        self.mayo_verifier
            .verify(usize::from(attestation.signer), &msg, &sig.pq)
    }

    fn verify_attestations<R, D, I>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRngCore,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: Send,
    {
        // Split hybrid attestations into classical ones so the inner scheme's
        // batch verification applies to the BLS halves.
        let mut inner_atts = Vec::new();
        let mut orig: BTreeMap<Participant, Attestation<Self>> = BTreeMap::new();
        let mut invalid: Vec<Participant> = Vec::new();
        for att in attestations {
            match att.signature.get() {
                Some(sig) => {
                    inner_atts.push(Attestation::<InnerScheme> {
                        signer: att.signer,
                        signature: Lazy::new(sig.classical.clone()),
                    });
                    orig.insert(att.signer, att);
                }
                None => invalid.push(att.signer),
            }
        }

        let inner_res = self.inner.verify_attestations::<R, D, _>(
            rng,
            subject.clone(),
            inner_atts,
            strategy,
        );
        invalid.extend(inner_res.invalid.iter().copied());

        // MAYO-verify each classically-valid attestation.
        let msg = namespaced_message(&self.namespace, &subject);
        let mut candidates: Vec<(Attestation<Self>, [u8; MAYO_SIG_BYTES])> = Vec::new();
        for inner_att in inner_res.verified {
            let Some(hybrid) = orig.remove(&inner_att.signer) else {
                continue;
            };
            let pq = match hybrid.signature.get() {
                Some(s) => s.pq,
                None => {
                    invalid.push(inner_att.signer);
                    continue;
                }
            };
            candidates.push((hybrid, pq));
        }
        let to_check: Vec<(usize, &[u8; MAYO_SIG_BYTES])> = candidates
            .iter()
            .map(|(hybrid, pq)| (usize::from(hybrid.signer), pq))
            .collect();
        let verdicts = self.mayo_verifier.verify_many(&msg, &to_check);
        drop(to_check);
        let mut verified = Vec::new();
        for ((hybrid, _), valid) in candidates.into_iter().zip(verdicts) {
            if valid {
                verified.push(hybrid);
            } else {
                invalid.push(hybrid.signer);
            }
        }
        // Any leftovers not returned by the inner batch are invalid.
        invalid.extend(orig.keys().copied());

        Verification::new(verified, invalid)
    }

    fn assemble<I, M>(
        &self,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Option<Self::Certificate>
    where
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: Send,
        M: Faults,
    {
        let n = self.mayo_verifier.participant_count();
        let mut inner_atts = Vec::new();
        let mut pq: BTreeMap<Participant, [u8; MAYO_SIG_BYTES]> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for att in attestations {
            let signer = att.signer;
            // Guard Signers::from (panics on duplicates/out-of-range).
            if usize::from(signer) >= n || !seen.insert(signer) {
                continue;
            }
            let sig = att.signature.get()?.clone();
            inner_atts.push(Attestation::<InnerScheme> {
                signer,
                signature: Lazy::new(sig.classical),
            });
            pq.insert(signer, sig.pq);
        }

        // The classical assemble enforces its own quorum; attestations were
        // already verify_attestation'd by the voter, so every collected MAYO
        // sig is valid and rides along in signer-sorted order.
        let classical = self.inner.assemble::<_, M>(inner_atts, strategy)?;
        Some(HybridCertificate {
            classical,
            signers: Signers::from(n, pq.keys().copied()),
            pq_sigs: pq.values().copied().collect(),
        })
    }

    fn verify_certificate<R, D, M>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRngCore,
        D: Digest,
        M: Faults,
    {
        // Classical half.
        if !self.inner.verify_certificate::<_, _, M>(
            rng,
            subject.clone(),
            &certificate.classical,
            strategy,
        ) {
            return false;
        }

        // Bitmap must cover exactly the participant set and be consistent
        // with the sig list.
        if certificate.signers.len() != self.mayo_verifier.participant_count() {
            return false;
        }
        if certificate.pq_sigs.len() != certificate.signers.count() {
            return false;
        }

        // PQ half: independent quorum of valid MAYO signatures over the same
        // namespaced message.
        let msg = namespaced_message(&self.namespace, &subject);
        // All carried signatures are checked as one batch (memo first, the
        // rest across threads). The rule itself is unchanged: every carried
        // signature must be valid and there must be at least `pq_quorum`.
        let carried: Vec<(Participant, &[u8; MAYO_SIG_BYTES])> = certificate
            .signers
            .iter()
            .zip(&certificate.pq_sigs)
            .collect();
        let to_check: Vec<(usize, &[u8; MAYO_SIG_BYTES])> = carried
            .iter()
            .map(|(signer, sig)| (usize::from(*signer), *sig))
            .collect();
        let verdicts = self.mayo_verifier.verify_many(&msg, &to_check);
        let mut verdicts = verdicts.into_iter();
        pq_quorum_met(carried.into_iter(), self.pq_quorum, |_, _| {
            verdicts.next().unwrap_or(false)
        })
    }

    fn is_attributable() -> bool {
        InnerScheme::is_attributable()
    }

    fn is_batchable() -> bool {
        InnerScheme::is_batchable()
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.mayo_verifier.participant_count()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        usize::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(b: u8) -> [u8; MAYO_SIG_BYTES] {
        [b; MAYO_SIG_BYTES]
    }

    fn carried(n: u32) -> Vec<(Participant, [u8; MAYO_SIG_BYTES])> {
        (0..n).map(|i| (Participant::new(i), sig(i as u8))).collect()
    }

    fn temp_log(name: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("slay3rd-siglog-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("mayo_sigs.log")
    }

    /// The expanded-key verifier, its memo and its threaded batch path must
    /// give exactly the verdicts of the plain MAYO2 verify, for valid
    /// signatures, tampered ones, wrong signers and wrong messages.
    #[cfg(unix)]
    #[test]
    fn mayo_verifier_matches_plain_verification() {
        let seeds: Vec<Vec<u8>> = (0u8..5)
            .map(|signer| vec![signer + 1; Mayo2::SK_BYTES])
            .collect();
        let compact_keys: Vec<Vec<u8>> = seeds
            .iter()
            .map(|seed| {
                let (public_key, _) =
                    sriracha_mayo::SecretKey::<sriracha_mayo::Mayo2>::from_seed(seed).unwrap();
                AsRef::<[u8]>::as_ref(&public_key).to_vec()
            })
            .collect();
        let verifier = MayoVerifier::new(&compact_keys).unwrap();
        let message = b"namespace || proposal".to_vec();
        let other_message = b"namespace || another proposal".to_vec();
        let signatures: Vec<[u8; MAYO_SIG_BYTES]> = seeds
            .iter()
            .map(|seed| sign_mayo(seed, &message).unwrap())
            .collect();
        let mut tampered = signatures[2];
        tampered[7] ^= 0x40;

        let plain = |signer_index: usize, checked_message: &[u8], signature: &[u8; MAYO_SIG_BYTES]| {
            junoclaw_mayo_verify::verify::<Mayo2>(
                checked_message,
                signature,
                &compact_keys[signer_index],
            )
            .unwrap_or(false)
        };

        // A batch mixing valid, tampered, wrong-signer and out-of-range entries.
        let batch: Vec<(usize, &[u8; MAYO_SIG_BYTES])> = vec![
            (0, &signatures[0]),
            (1, &signatures[1]),
            (2, &tampered),
            (3, &signatures[4]),
            (4, &signatures[4]),
            (9, &signatures[0]),
        ];
        let expected: Vec<bool> = batch
            .iter()
            .map(|(signer_index, signature)| {
                *signer_index < compact_keys.len() && plain(*signer_index, &message, signature)
            })
            .collect();
        assert_eq!(expected, vec![true, true, false, false, true, false]);
        // First pass verifies in full; second pass answers the valid ones
        // from the memo. Verdicts must not move.
        assert_eq!(verifier.verify_many(&message, &batch), expected);
        assert_eq!(verifier.verify_many(&message, &batch), expected);
        for ((signer_index, signature), verdict) in batch.iter().zip(&expected) {
            assert_eq!(verifier.verify(*signer_index, &message, signature), *verdict);
        }

        // A remembered signature says nothing about another message or signer.
        assert!(!verifier.verify(0, &other_message, &signatures[0]));
        assert!(!plain(0, &other_message, &signatures[0]));
        assert!(!verifier.verify(1, &message, &signatures[0]));
    }

    #[test]
    fn verified_signatures_forget_oldest_first() {
        let mut verified = VerifiedSignatures::new(2);
        verified.remember([1u8; 32]);
        verified.remember([2u8; 32]);
        verified.remember([1u8; 32]);
        verified.remember([3u8; 32]);
        assert!(!verified.contains(&[1u8; 32]));
        assert!(verified.contains(&[2u8; 32]));
        assert!(verified.contains(&[3u8; 32]));
    }

    #[test]
    fn pq_quorum_needs_enough_valid_signatures() {
        let c = carried(3);
        assert!(pq_quorum_met(c.iter().map(|(p, s)| (*p, s)), 3, |_, _| true));
        assert!(!pq_quorum_met(c.iter().map(|(p, s)| (*p, s)), 4, |_, _| true));
    }

    #[test]
    fn pq_quorum_rejects_an_invalid_carried_signature() {
        let c = carried(4);
        assert!(!pq_quorum_met(c.iter().map(|(p, s)| (*p, s)), 3, |_, s| s[0] != 3));
    }

    #[test]
    fn sig_log_survives_reopen() {
        let path = temp_log("reopen");
        let mut cache = SigCache::open(&path, 8).unwrap();
        cache.insert(b"vote-a".to_vec(), sig(1)).unwrap();
        cache.insert(b"vote-b".to_vec(), sig(2)).unwrap();
        drop(cache);
        let cache = SigCache::open(&path, 8).unwrap();
        assert_eq!(cache.get(b"vote-a"), Some(sig(1)));
        assert_eq!(cache.get(b"vote-b"), Some(sig(2)));
        drop(cache);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn sig_log_drops_a_torn_tail() {
        let path = temp_log("torn");
        let mut cache = SigCache::open(&path, 8).unwrap();
        cache.insert(b"vote-a".to_vec(), sig(1)).unwrap();
        drop(cache);
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&[6, 0, 0, 0, b'v', b'o']).unwrap();
        drop(f);
        let mut cache = SigCache::open(&path, 8).unwrap();
        assert_eq!(cache.get(b"vote-a"), Some(sig(1)));
        cache.insert(b"vote-b".to_vec(), sig(2)).unwrap();
        drop(cache);
        let cache = SigCache::open(&path, 8).unwrap();
        assert_eq!(cache.get(b"vote-a"), Some(sig(1)));
        assert_eq!(cache.get(b"vote-b"), Some(sig(2)));
        drop(cache);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn sig_cache_evicts_oldest_first_and_compacts_the_log() {
        let path = temp_log("evict");
        let mut cache = SigCache::open(&path, 4).unwrap();
        for i in 0..9u8 {
            cache.insert(vec![i], sig(i)).unwrap();
        }
        assert_eq!(cache.get(&[0]), None);
        assert_eq!(cache.get(&[8]), Some(sig(8)));
        drop(cache);
        let len = std::fs::metadata(&path).unwrap().len() as usize;
        assert_eq!(len, 4 * (4 + 1 + MAYO_SIG_BYTES), "log not compacted");
        let cache = SigCache::open(&path, 4).unwrap();
        for i in 5..9u8 {
            assert_eq!(cache.get(&[i]), Some(sig(i)));
        }
        drop(cache);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
