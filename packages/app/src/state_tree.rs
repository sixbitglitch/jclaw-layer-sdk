//! Stored, incrementally updated state Merkle tree.
//!
//! The network contract fixes the tree's shape: a binary tree over the leaf
//! hashes of all consensus keys in ascending key order,
//!
//!   leaf = sha256(0x00 || key || value)
//!   node = sha256(0x01 || left || right)   (an odd last node promotes unchanged)
//!
//! and the empty tree hashes to sha256 of the empty input. `BlockPayload`
//! carries that root and `contracts/light-client/src/merkle.rs` verifies
//! paths against it, so every root and path produced here MUST stay
//! byte-identical to [`merkle_root`] / [`merkle_path`], the reference
//! definitions kept in this file.
//!
//! What this module changes is only how the root is obtained. The reference
//! functions rebuild every level from the full leaf list: N-1 node hashes per
//! block for N keys, however small the block. [`StateTree`] keeps every level
//! in memory and rehashes only what a block actually changed:
//!
//! * A block that only rewrites existing keys costs one path per changed
//!   key: about log2(N) node hashes each.
//! * A block that adds or removes keys shifts every leaf to the right of the
//!   first such key (that is a property of the fixed shape and cannot be
//!   avoided). Everything left of that point is still reused, and the part
//!   that must be rehashed is spread across worker threads.
//!
//! Membership proofs become a lookup (log2(N) reads) instead of a scan and
//! rehash of all state.
//!
//! Updates are two-phase so the tree can never run ahead of storage:
//! [`StateTree::prepare`] computes the post-block root without touching the
//! tree (the block's storage commit needs that root, and a simulated block
//! needs it without committing anything); [`StateTree::install`] applies the
//! prepared update once the storage commit has succeeded.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

/// A SHA-256 digest: a leaf hash, an inner node, or a root.
pub(crate) type Hash = [u8; 32];

/// Below this many nodes a level is hashed on the calling thread: spawning
/// workers costs more than it saves.
const PARALLEL_HASHING_THRESHOLD: usize = 4096;

/// Upper bound on hashing workers, so a many-core host does not spawn a
/// thread per core for a few milliseconds of work.
const MAXIMUM_HASHING_WORKERS: usize = 8;

/// Environment override for the number of hashing workers (1 = hash on the
/// calling thread only). Node-local; it cannot change any hash.
const HASHING_WORKERS_ENVIRONMENT_VARIABLE: &str = "JC_STATE_TREE_THREADS";

/// Leaf hash of one consensus key/value entry: `sha256(0x00 || key || value)`.
pub(crate) fn leaf_hash(key: &[u8], value: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x00u8]);
    hasher.update(key);
    hasher.update(value);
    hasher.finalize().into()
}

/// Inner node hash: `sha256(0x01 || left || right)`.
fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x01u8]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Root of the tree with no leaves: sha256 of the empty input.
fn empty_root() -> Hash {
    Sha256::digest([]).into()
}

/// Reference root: the root of a domain-separated binary Merkle tree over
/// sorted leaf hashes. Odd nodes promote unchanged; a single leaf is its own
/// root; the empty tree hashes to sha256 of the empty input.
///
/// This is the definition the network agrees on. The contract verifier in
/// `contracts/light-client/src/merkle.rs` mirrors it exactly, and
/// [`StateTree`] is tested against it.
pub(crate) fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return empty_root();
    }
    let mut level: Vec<Hash> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut h = Sha256::new();
                h.update([0x01u8]);
                h.update(level[i]);
                h.update(level[i + 1]);
                next.push(h.finalize().into());
                i += 2;
            } else {
                next.push(level[i]);
                i += 1;
            }
        }
        level = next;
    }
    level[0]
}

/// Reference sibling path for the leaf at `index` in the tree
/// [`merkle_root`] constructs. Returns one entry per level, bottom-up:
/// `Some(sibling)` means hash `sha256(0x01 || cur || sibling)` (or the
/// mirrored order when the index bit is odd); `None` means the node
/// promotes unchanged to the next level (odd node count — no sibling).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn merkle_path(leaves: &[Hash], index: usize) -> Vec<Option<Hash>> {
    let mut siblings = Vec::new();
    let mut level: Vec<Hash> = leaves.to_vec();
    let mut idx = index;
    while level.len() > 1 {
        let sibling = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
        if sibling < level.len() {
            siblings.push(Some(level[sibling]));
        } else {
            // Odd node count — this node promotes unchanged (no sibling).
            siblings.push(None);
        }
        // build next level
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut h = Sha256::new();
                h.update([0x01u8]);
                h.update(level[i]);
                h.update(level[i + 1]);
                next.push(h.finalize().into());
                i += 2;
            } else {
                next.push(level[i]);
                i += 1;
            }
        }
        level = next;
        idx /= 2;
    }
    siblings
}

/// Same root as [`merkle_root`], with each large level hashed across worker
/// threads. For one-off whole-state roots (snapshot export and import).
pub(crate) fn merkle_root_parallel(leaves: Vec<Hash>) -> Hash {
    if leaves.is_empty() {
        return empty_root();
    }
    let mut level = leaves;
    while level.len() > 1 {
        level = hash_level(&level);
    }
    level[0]
}

/// Number of worker threads used for a large level.
fn hashing_worker_count() -> usize {
    static WORKER_COUNT: OnceLock<usize> = OnceLock::new();
    *WORKER_COUNT.get_or_init(|| {
        let configured = std::env::var(HASHING_WORKERS_ENVIRONMENT_VARIABLE)
            .ok()
            .and_then(|text| text.trim().parse::<usize>().ok())
            .filter(|count| *count > 0);
        let detected = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        configured
            .unwrap_or(detected)
            .min(MAXIMUM_HASHING_WORKERS)
    })
}

/// Fill `output[offset]` with `compute(first_index + offset)` for every
/// offset. Large outputs are split across worker threads; the result does
/// not depend on how the work is split.
fn fill_nodes<Compute>(output: &mut [Hash], first_index: usize, compute: Compute)
where
    Compute: Fn(usize) -> Hash + Sync,
{
    let worker_count = hashing_worker_count();
    if output.len() < PARALLEL_HASHING_THRESHOLD || worker_count <= 1 {
        for (offset, slot) in output.iter_mut().enumerate() {
            *slot = compute(first_index + offset);
        }
        return;
    }
    let nodes_per_worker = output.len().div_ceil(worker_count);
    let compute = &compute;
    std::thread::scope(|scope| {
        for (worker_number, worker_output) in output.chunks_mut(nodes_per_worker).enumerate() {
            let worker_first_index = first_index + worker_number * nodes_per_worker;
            scope.spawn(move || {
                for (offset, slot) in worker_output.iter_mut().enumerate() {
                    *slot = compute(worker_first_index + offset);
                }
            });
        }
    });
}

/// The level above `children`: pairs hashed, an odd last node promoted.
fn hash_level(children: &[Hash]) -> Vec<Hash> {
    let mut parents = vec![[0u8; 32]; children.len().div_ceil(2)];
    fill_nodes(&mut parents, 0, |parent_index| {
        let left = &children[2 * parent_index];
        match children.get(2 * parent_index + 1) {
            Some(right) => node_hash(left, right),
            None => *left,
        }
    });
    parents
}

/// Keys handed to [`StateTree::from_sorted_entries`] were not strictly
/// ascending. The tree's shape depends on key order, so this is refused
/// rather than repaired.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnsortedEntries;

/// A prepared update no longer matches the tree it was prepared against.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StaleUpdate;

/// Membership proof for one key, in the layout the light-client contract
/// verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeProof {
    /// Position of the key among all consensus keys in ascending order.
    pub leaf_index: usize,
    /// The key's leaf hash as the tree holds it.
    pub leaf: Hash,
    /// One entry per level, bottom-up — identical to [`merkle_path`].
    pub siblings: Vec<Option<Hash>>,
}

/// The state Merkle tree with every level kept in memory.
///
/// Invariants (checked by `assert_consistent` in tests):
/// * `keys` is strictly ascending and `levels[0][i]` is the leaf hash of
///   `keys[i]`.
/// * `levels[n + 1]` is the level above `levels[n]`.
/// * There is always a level 0; the last level holds at most one node.
#[derive(Debug, Clone)]
pub(crate) struct StateTree {
    keys: Vec<Box<[u8]>>,
    levels: Vec<Vec<Hash>>,
    /// Bumped on every install, so an update prepared against an earlier
    /// state of the tree cannot be installed.
    generation: u64,
}

/// One level of a prepared update, described as a difference from the same
/// level of the tree it was prepared against.
#[derive(Debug)]
struct LevelUpdate {
    /// Number of nodes in this level once the update is installed.
    new_length: usize,
    /// Changed nodes below `suffix_start`, ascending by index.
    changed_nodes: Vec<(usize, Hash)>,
    /// Every node from this index to the end is replaced by `suffix`.
    suffix_start: usize,
    /// The replacement nodes for `suffix_start..new_length`.
    suffix: Vec<Hash>,
}

impl LevelUpdate {
    /// The node at `index` as it will be after the update. `current_nodes`
    /// is the same level of the tree the update was prepared against.
    fn node(&self, current_nodes: &[Hash], index: usize) -> Hash {
        if index >= self.suffix_start {
            return self.suffix[index - self.suffix_start];
        }
        match self
            .changed_nodes
            .binary_search_by_key(&index, |(changed_index, _)| *changed_index)
        {
            Ok(found) => self.changed_nodes[found].1,
            Err(_) => current_nodes[index],
        }
    }
}

/// A key added to or removed from the tree, located by its position in the
/// tree the update was prepared against.
#[derive(Debug)]
enum KeyChange {
    /// Insert `key` immediately before the key currently at `position`.
    Insert { position: usize, key: Box<[u8]> },
    /// Remove the key currently at `position`.
    Delete { position: usize },
}

/// The result of [`StateTree::prepare`]: the post-update root plus exactly
/// what has to change in the tree to reach it.
#[derive(Debug)]
pub(crate) struct PendingUpdate {
    root: Hash,
    base_generation: u64,
    base_key_count: usize,
    levels: Vec<LevelUpdate>,
    key_changes: Vec<KeyChange>,
}

impl PendingUpdate {
    /// The state root after this update.
    pub(crate) fn root(&self) -> Hash {
        self.root
    }
}

/// What one pending write does to the leaf level.
enum LeafChange {
    Update { position: usize, leaf: Hash },
    Insert { position: usize, leaf: Hash },
    Delete { position: usize },
}

impl StateTree {
    /// Build the tree from `(key, leaf hash)` entries in strictly ascending
    /// key order — the order storage iterates consensus keys in.
    pub(crate) fn from_sorted_entries(
        entries: impl IntoIterator<Item = (Vec<u8>, Hash)>,
    ) -> Result<Self, UnsortedEntries> {
        let mut keys: Vec<Box<[u8]>> = Vec::new();
        let mut leaves: Vec<Hash> = Vec::new();
        for (key, leaf) in entries {
            if let Some(previous_key) = keys.last() {
                if previous_key.as_ref() >= key.as_slice() {
                    return Err(UnsortedEntries);
                }
            }
            keys.push(key.into_boxed_slice());
            leaves.push(leaf);
        }
        let mut levels = vec![leaves];
        while levels.last().map_or(0, Vec::len) > 1 {
            let next_level = hash_level(levels.last().expect("level 0 always exists"));
            levels.push(next_level);
        }
        Ok(StateTree {
            keys,
            levels,
            generation: 0,
        })
    }

    /// Number of keys in the tree.
    pub(crate) fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Every `(key, leaf hash)` in ascending key order — what
    /// [`StateTree::from_sorted_entries`] takes to build an identical tree.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&[u8], &Hash)> {
        self.keys
            .iter()
            .map(|key| key.as_ref())
            .zip(self.levels[0].iter())
    }

    /// The current state root.
    pub(crate) fn root(&self) -> Hash {
        match self.levels.last().and_then(|top_level| top_level.first()) {
            Some(root) if !self.keys.is_empty() => *root,
            _ => empty_root(),
        }
    }

    /// Nodes of one level, or an empty slice for a level the tree does not
    /// have (a prepared update can add levels).
    fn level_nodes(&self, level_index: usize) -> &[Hash] {
        self.levels.get(level_index).map_or(&[], Vec::as_slice)
    }

    /// Position of `key`, or where it would be inserted.
    fn locate(&self, key: &[u8], search_from: usize) -> Result<usize, usize> {
        self.keys[search_from..]
            .binary_search_by(|stored_key| stored_key.as_ref().cmp(key))
            .map(|found| found + search_from)
            .map_err(|insert_at| insert_at + search_from)
    }

    /// Membership proof for `key`, or `None` if the key is not in the tree.
    pub(crate) fn proof(&self, key: &[u8]) -> Option<TreeProof> {
        let leaf_index = self.locate(key, 0).ok()?;
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        let mut node_index = leaf_index;
        for level in &self.levels {
            if level.len() <= 1 {
                break;
            }
            siblings.push(level.get(node_index ^ 1).copied());
            node_index /= 2;
        }
        Some(TreeProof {
            leaf_index,
            leaf: self.levels[0][leaf_index],
            siblings,
        })
    }

    /// Compute the root the tree will have after `pending` is applied,
    /// without changing the tree. `pending` holds a block's final operation
    /// per key: `Some(value)` writes the key, `None` deletes it. Deleting a
    /// key the tree does not hold is a no-op, as is writing a value whose
    /// leaf hash is unchanged.
    pub(crate) fn prepare(&self, pending: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> PendingUpdate {
        // Classify every pending write against the current keys. `pending`
        // is ascending, so the changes come out ascending by position, with
        // inserts at a position ahead of a change to the key at it.
        let mut leaf_changes: Vec<LeafChange> = Vec::with_capacity(pending.len());
        let mut key_changes: Vec<KeyChange> = Vec::new();
        let mut search_from = 0;
        for (key, operation) in pending {
            match (self.locate(key, search_from), operation) {
                (Ok(position), Some(value)) => {
                    search_from = position + 1;
                    let leaf = leaf_hash(key, value);
                    let unchanged = key_changes.is_empty() && self.levels[0][position] == leaf;
                    if !unchanged {
                        leaf_changes.push(LeafChange::Update { position, leaf });
                    }
                }
                (Ok(position), None) => {
                    search_from = position + 1;
                    leaf_changes.push(LeafChange::Delete { position });
                    key_changes.push(KeyChange::Delete { position });
                }
                (Err(position), Some(value)) => {
                    search_from = position;
                    leaf_changes.push(LeafChange::Insert {
                        position,
                        leaf: leaf_hash(key, value),
                    });
                    key_changes.push(KeyChange::Insert {
                        position,
                        key: key.clone().into_boxed_slice(),
                    });
                }
                (Err(position), None) => {
                    search_from = position;
                }
            }
        }

        let leaf_level = self.prepare_leaf_level(&leaf_changes);
        let shape_changed = !key_changes.is_empty();

        // Derive each level above from the one below, recomputing only the
        // parents of nodes that changed.
        let mut levels = vec![leaf_level];
        loop {
            let child_level_index = levels.len() - 1;
            let child = &levels[child_level_index];
            if child.new_length <= 1 {
                break;
            }
            let current_child_nodes = self.level_nodes(child_level_index);
            let parent_length = child.new_length.div_ceil(2);
            let compute_parent = |parent_index: usize| -> Hash {
                let left = child.node(current_child_nodes, 2 * parent_index);
                if 2 * parent_index + 1 < child.new_length {
                    node_hash(&left, &child.node(current_child_nodes, 2 * parent_index + 1))
                } else {
                    left
                }
            };

            // When keys were added or removed, every node at or beyond the
            // first shifted child is new. Otherwise the level keeps its
            // length and only the parents of changed nodes change.
            let suffix_start = if shape_changed {
                (child.suffix_start / 2).min(parent_length)
            } else {
                parent_length
            };

            let mut changed_nodes: Vec<(usize, Hash)> = Vec::new();
            for (child_index, _) in &child.changed_nodes {
                let parent_index = child_index / 2;
                if parent_index >= suffix_start {
                    break;
                }
                if changed_nodes.last().map(|(last_index, _)| *last_index) == Some(parent_index) {
                    continue;
                }
                changed_nodes.push((parent_index, compute_parent(parent_index)));
            }

            let mut suffix = vec![[0u8; 32]; parent_length - suffix_start];
            fill_nodes(&mut suffix, suffix_start, compute_parent);

            levels.push(LevelUpdate {
                new_length: parent_length,
                changed_nodes,
                suffix_start,
                suffix,
            });
        }

        let top_level_index = levels.len() - 1;
        let top_level = &levels[top_level_index];
        let root = if top_level.new_length == 0 {
            empty_root()
        } else {
            top_level.node(self.level_nodes(top_level_index), 0)
        };

        PendingUpdate {
            root,
            base_generation: self.generation,
            base_key_count: self.keys.len(),
            levels,
            key_changes,
        }
    }

    /// The leaf level after `leaf_changes` (ascending by position).
    fn prepare_leaf_level(&self, leaf_changes: &[LeafChange]) -> LevelUpdate {
        let current_leaves = &self.levels[0];
        let first_shape_change = leaf_changes
            .iter()
            .position(|change| !matches!(change, LeafChange::Update { .. }));

        let Some(first_shape_change) = first_shape_change else {
            // Only existing keys rewritten: the level keeps its length.
            return LevelUpdate {
                new_length: current_leaves.len(),
                changed_nodes: leaf_changes
                    .iter()
                    .map(|change| match change {
                        LeafChange::Update { position, leaf } => (*position, *leaf),
                        _ => unreachable!("no shape change in this list"),
                    })
                    .collect(),
                suffix_start: current_leaves.len(),
                suffix: Vec::new(),
            };
        };

        // Rewrites left of the first added/removed key stay in place.
        let changed_nodes: Vec<(usize, Hash)> = leaf_changes[..first_shape_change]
            .iter()
            .map(|change| match change {
                LeafChange::Update { position, leaf } => (*position, *leaf),
                _ => unreachable!("only updates precede the first shape change"),
            })
            .collect();

        // From the first added/removed key on, every leaf may move: merge
        // the remaining changes with the current leaves into a new suffix.
        let suffix_start = match &leaf_changes[first_shape_change] {
            LeafChange::Insert { position, .. } | LeafChange::Delete { position } => *position,
            LeafChange::Update { .. } => unreachable!("first shape change is not an update"),
        };
        let mut suffix: Vec<Hash> =
            Vec::with_capacity(current_leaves.len() - suffix_start + leaf_changes.len());
        let mut next_current_position = suffix_start;
        for change in &leaf_changes[first_shape_change..] {
            match change {
                LeafChange::Insert { position, leaf } => {
                    suffix.extend_from_slice(&current_leaves[next_current_position..*position]);
                    suffix.push(*leaf);
                    next_current_position = *position;
                }
                LeafChange::Update { position, leaf } => {
                    suffix.extend_from_slice(&current_leaves[next_current_position..*position]);
                    suffix.push(*leaf);
                    next_current_position = *position + 1;
                }
                LeafChange::Delete { position } => {
                    suffix.extend_from_slice(&current_leaves[next_current_position..*position]);
                    next_current_position = *position + 1;
                }
            }
        }
        suffix.extend_from_slice(&current_leaves[next_current_position..]);

        LevelUpdate {
            new_length: suffix_start + suffix.len(),
            changed_nodes,
            suffix_start,
            suffix,
        }
    }

    /// Apply a prepared update. Refused, leaving the tree untouched, if the
    /// tree changed since the update was prepared.
    pub(crate) fn install(&mut self, update: PendingUpdate) -> Result<(), StaleUpdate> {
        if update.base_generation != self.generation || update.base_key_count != self.keys.len() {
            return Err(StaleUpdate);
        }

        if let Some(first_key_change) = update.key_changes.first() {
            let suffix_start = match first_key_change {
                KeyChange::Insert { position, .. } | KeyChange::Delete { position } => *position,
            };
            let displaced_keys = self.keys.split_off(suffix_start);
            let mut displaced_keys = displaced_keys.into_iter();
            let mut next_current_position = suffix_start;
            for key_change in update.key_changes {
                match key_change {
                    KeyChange::Insert { position, key } => {
                        let kept = position - next_current_position;
                        self.keys.extend(displaced_keys.by_ref().take(kept));
                        self.keys.push(key);
                        next_current_position = position;
                    }
                    KeyChange::Delete { position } => {
                        let kept = position - next_current_position;
                        self.keys.extend(displaced_keys.by_ref().take(kept));
                        displaced_keys.next();
                        next_current_position = position + 1;
                    }
                }
            }
            self.keys.extend(displaced_keys);
        }

        let level_count = update.levels.len();
        for (level_index, level_update) in update.levels.into_iter().enumerate() {
            if level_index == self.levels.len() {
                self.levels.push(Vec::new());
            }
            let nodes = &mut self.levels[level_index];
            for (node_index, node) in level_update.changed_nodes {
                nodes[node_index] = node;
            }
            nodes.truncate(level_update.suffix_start);
            nodes.extend(level_update.suffix);
        }
        self.levels.truncate(level_count);
        self.generation += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small deterministic generator, so failures reproduce exactly.
    struct TestRandom(u64);

    impl TestRandom {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut mixed = self.0;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            mixed ^ (mixed >> 31)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    fn test_key(number: u64) -> Vec<u8> {
        format!("module/bucket/{number:012}").into_bytes()
    }

    fn test_value(random: &mut TestRandom) -> Vec<u8> {
        random.next().to_le_bytes().to_vec()
    }

    fn tree_from_model(model: &BTreeMap<Vec<u8>, Vec<u8>>) -> StateTree {
        StateTree::from_sorted_entries(
            model
                .iter()
                .map(|(key, value)| (key.clone(), leaf_hash(key, value))),
        )
        .expect("a BTreeMap iterates in ascending order")
    }

    fn model_leaves(model: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<Hash> {
        model
            .iter()
            .map(|(key, value)| leaf_hash(key, value))
            .collect()
    }

    /// Every stored level must equal a from-scratch build of the same keys.
    fn assert_consistent(tree: &StateTree, model: &BTreeMap<Vec<u8>, Vec<u8>>) {
        let expected_keys: Vec<&[u8]> = model.keys().map(Vec::as_slice).collect();
        let stored_keys: Vec<&[u8]> = tree.keys.iter().map(|key| key.as_ref()).collect();
        assert_eq!(stored_keys, expected_keys, "keys diverged from the model");
        let rebuilt = tree_from_model(model);
        assert_eq!(tree.levels, rebuilt.levels, "stored levels are stale");
        assert_eq!(tree.root(), merkle_root(&model_leaves(model)));
    }

    #[test]
    fn build_matches_reference_root_for_every_small_size() {
        let mut random = TestRandom(1);
        let mut model = BTreeMap::new();
        for size in 0..=70u64 {
            let tree = tree_from_model(&model);
            assert_eq!(tree.key_count() as u64, size);
            assert_eq!(tree.root(), merkle_root(&model_leaves(&model)), "size {size}");
            assert_eq!(merkle_root_parallel(model_leaves(&model)), tree.root());
            model.insert(test_key(size), test_value(&mut random));
        }
    }

    #[test]
    fn build_matches_reference_root_on_the_parallel_path() {
        let mut random = TestRandom(2);
        for size in [4_095u64, 4_096, 4_097, 8_193, 20_001] {
            let model: BTreeMap<_, _> = (0..size)
                .map(|number| (test_key(number), test_value(&mut random)))
                .collect();
            let leaves = model_leaves(&model);
            assert_eq!(tree_from_model(&model).root(), merkle_root(&leaves), "size {size}");
            assert_eq!(merkle_root_parallel(leaves.clone()), merkle_root(&leaves));
        }
    }

    #[test]
    fn unsorted_or_duplicate_keys_are_refused() {
        let leaf = [0u8; 32];
        let descending = vec![(b"b".to_vec(), leaf), (b"a".to_vec(), leaf)];
        assert_eq!(
            StateTree::from_sorted_entries(descending).unwrap_err(),
            UnsortedEntries
        );
        let duplicate = vec![(b"a".to_vec(), leaf), (b"a".to_vec(), leaf)];
        assert_eq!(
            StateTree::from_sorted_entries(duplicate).unwrap_err(),
            UnsortedEntries
        );
    }

    #[test]
    fn proofs_match_reference_paths_and_fold_to_the_root() {
        let mut random = TestRandom(3);
        for size in [1u64, 2, 3, 4, 5, 7, 8, 9, 31, 32, 33, 100, 257] {
            let model: BTreeMap<_, _> = (0..size)
                .map(|number| (test_key(number), test_value(&mut random)))
                .collect();
            let tree = tree_from_model(&model);
            let leaves = model_leaves(&model);
            for (leaf_index, key) in model.keys().enumerate() {
                let proof = tree.proof(key).expect("key is in the tree");
                assert_eq!(proof.leaf_index, leaf_index);
                assert_eq!(proof.leaf, leaves[leaf_index]);
                assert_eq!(proof.siblings, merkle_path(&leaves, leaf_index));

                // Fold the path the way the light-client contract does.
                let mut current = proof.leaf;
                let mut node_index = leaf_index;
                for sibling in &proof.siblings {
                    if let Some(sibling) = sibling {
                        current = if node_index % 2 == 0 {
                            node_hash(&current, sibling)
                        } else {
                            node_hash(sibling, &current)
                        };
                    }
                    node_index /= 2;
                }
                assert_eq!(current, tree.root());
            }
            assert!(tree.proof(b"module/bucket/absent").is_none());
        }
    }

    /// Random blocks of rewrites, inserts, deletes, deletes of absent keys
    /// and rewrites with an unchanged value. After every block the prepared
    /// root must equal the reference root of the model, a block that is
    /// prepared but not installed must leave the tree untouched, and an
    /// installed block must leave every stored level equal to a fresh build.
    fn run_random_blocks(seed: u64, initial_size: u64, key_space: u64, block_count: usize) {
        let mut random = TestRandom(seed);
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        while (model.len() as u64) < initial_size {
            model.insert(test_key(random.below(key_space)), test_value(&mut random));
        }
        let mut tree = tree_from_model(&model);

        for block_number in 0..block_count {
            let write_count = match random.below(8) {
                0 => 0,
                1 => 1,
                2 => 1 + random.below(3),
                _ => 1 + random.below(40),
            };
            let rewrites_only = random.below(3) == 0;
            let mut pending: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
            for _ in 0..write_count {
                let existing_key = if model.is_empty() {
                    None
                } else {
                    let skip = random.below(model.len() as u64) as usize;
                    model.keys().nth(skip).cloned()
                };
                match (random.below(10), existing_key) {
                    // rewrite an existing key with a new value
                    (0..=3, Some(key)) => {
                        pending.insert(key, Some(test_value(&mut random)));
                    }
                    // rewrite an existing key with the value it already has
                    (4, Some(key)) => {
                        let value = model[&key].clone();
                        pending.insert(key, Some(value));
                    }
                    // delete an existing key
                    (5..=6, Some(key)) if !rewrites_only => {
                        pending.insert(key, None);
                    }
                    // delete a key that may not exist
                    (7, _) if !rewrites_only => {
                        pending.insert(test_key(random.below(key_space)), None);
                    }
                    // write a key that may or may not exist
                    _ if !rewrites_only => {
                        pending.insert(
                            test_key(random.below(key_space)),
                            Some(test_value(&mut random)),
                        );
                    }
                    _ => {}
                }
            }

            let mut next_model = model.clone();
            for (key, operation) in &pending {
                match operation {
                    Some(value) => {
                        next_model.insert(key.clone(), value.clone());
                    }
                    None => {
                        next_model.remove(key);
                    }
                }
            }

            let update = tree.prepare(&pending);
            assert_eq!(
                update.root(),
                merkle_root(&model_leaves(&next_model)),
                "seed {seed} block {block_number}: prepared root differs from the reference"
            );

            if random.below(5) == 0 {
                // A simulated block: prepared, never installed.
                drop(update);
                assert_consistent(&tree, &model);
                continue;
            }
            tree.install(update).expect("update was prepared on this tree");
            model = next_model;
            assert_consistent(&tree, &model);
        }
    }

    #[test]
    fn random_blocks_on_small_trees() {
        for seed in 0..40 {
            run_random_blocks(100 + seed, seed % 9, 24, 120);
        }
    }

    #[test]
    fn random_blocks_on_medium_trees() {
        for seed in 0..8 {
            run_random_blocks(500 + seed, 300 + 37 * seed, 2_000, 150);
        }
    }

    #[test]
    fn random_blocks_cross_the_parallel_threshold() {
        run_random_blocks(900, 12_000, 40_000, 25);
    }

    #[test]
    fn tree_can_empty_out_and_refill() {
        let mut random = TestRandom(7);
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = (0..5)
            .map(|number| (test_key(number), test_value(&mut random)))
            .collect();
        let mut tree = tree_from_model(&model);

        let delete_everything: BTreeMap<_, _> =
            model.keys().map(|key| (key.clone(), None)).collect();
        let update = tree.prepare(&delete_everything);
        assert_eq!(update.root(), empty_root());
        tree.install(update).unwrap();
        model.clear();
        assert_consistent(&tree, &model);

        let refill: BTreeMap<_, _> = (0..3)
            .map(|number| (test_key(number), Some(test_value(&mut random))))
            .collect();
        let update = tree.prepare(&refill);
        tree.install(update).unwrap();
        for (key, value) in refill {
            model.insert(key, value.unwrap());
        }
        assert_consistent(&tree, &model);
    }

    #[test]
    fn update_prepared_on_an_earlier_tree_is_refused() {
        let mut random = TestRandom(8);
        let model: BTreeMap<_, _> = (0..10)
            .map(|number| (test_key(number), test_value(&mut random)))
            .collect();
        let mut tree = tree_from_model(&model);

        let first_block: BTreeMap<_, _> =
            [(test_key(3), Some(b"first".to_vec()))].into_iter().collect();
        let second_block: BTreeMap<_, _> =
            [(test_key(4), Some(b"second".to_vec()))].into_iter().collect();
        let stale_update = tree.prepare(&second_block);
        let fresh_update = tree.prepare(&first_block);
        tree.install(fresh_update).unwrap();
        let levels_before = tree.levels.clone();
        assert_eq!(tree.install(stale_update).unwrap_err(), StaleUpdate);
        assert_eq!(tree.levels, levels_before, "a refused update must not change the tree");
    }

    // ---------------------------------------------------------------
    // Measurements (ignored by default). Not pass/fail tests: they print
    // the numbers quoted in reviews, so those numbers can be re-run.
    //
    //   cargo test --release -p layer-app --lib -- --ignored --nocapture measure_state_root
    // ---------------------------------------------------------------

    /// Bytes currently allocated by the test binary, for sizing structures.
    struct CountingAllocator;

    static ALLOCATED_BYTES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static PEAK_ALLOCATED_BYTES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    unsafe impl std::alloc::GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            use std::sync::atomic::Ordering;
            let now = ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_ALLOCATED_BYTES.fetch_max(now, Ordering::Relaxed);
            unsafe { std::alloc::System.alloc(layout) }
        }

        unsafe fn dealloc(&self, pointer: *mut u8, layout: std::alloc::Layout) {
            ALLOCATED_BYTES.fetch_sub(layout.size(), std::sync::atomic::Ordering::Relaxed);
            unsafe { std::alloc::System.dealloc(pointer, layout) }
        }
    }

    #[global_allocator]
    static COUNTING_ALLOCATOR: CountingAllocator = CountingAllocator;

    fn allocated_bytes() -> usize {
        ALLOCATED_BYTES.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn reset_peak() {
        PEAK_ALLOCATED_BYTES.store(allocated_bytes(), std::sync::atomic::Ordering::Relaxed);
    }

    fn peak_bytes() -> usize {
        PEAK_ALLOCATED_BYTES.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `root_with_pending` exactly as `packages/app/src/app.rs` had it at
    /// commit 8fa2b92 (lines 1401-1434): the r22 per-block root.
    fn r22_root_with_pending(
        index: &BTreeMap<Vec<u8>, Hash>,
        pending: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ) -> Hash {
        let mut leaves: Vec<Hash> = Vec::with_capacity(index.len() + pending.len());
        let mut pending_iter = pending.iter().peekable();
        for (key, leaf) in index {
            while let Some((pk, op)) = pending_iter.peek() {
                if **pk < *key {
                    if let Some(v) = op {
                        leaves.push(leaf_hash(pk, v));
                    }
                    pending_iter.next();
                } else {
                    break;
                }
            }
            match pending_iter.peek() {
                Some((pk, op)) if **pk == *key => {
                    if let Some(v) = op {
                        leaves.push(leaf_hash(pk, v));
                    }
                    pending_iter.next();
                }
                _ => leaves.push(*leaf),
            }
        }
        for (pk, op) in pending_iter {
            if let Some(v) = op {
                leaves.push(leaf_hash(pk, v));
            }
        }
        merkle_root(&leaves)
    }

    /// A 40-byte key, the size of a typical bank balance key.
    fn measured_key(number: u64) -> Vec<u8> {
        format!("bank/balances/account/{number:018}").into_bytes()
    }

    fn median(mut samples: Vec<std::time::Duration>) -> std::time::Duration {
        samples.sort();
        samples[samples.len() / 2]
    }

    fn megabytes(bytes: usize) -> f64 {
        bytes as f64 / (1024.0 * 1024.0)
    }

    fn measure_state_root_at(key_count: u64) {
        const SAMPLES: usize = 5;
        const UPDATED_KEYS_PER_BLOCK: u64 = 20;
        let value = [7u8; 16];

        // --- r22 structure: key -> leaf hash map ---
        let before = allocated_bytes();
        let index: BTreeMap<Vec<u8>, Hash> = (0..key_count)
            .map(|number| {
                let key = measured_key(number * 2);
                let leaf = leaf_hash(&key, &value);
                (key, leaf)
            })
            .collect();
        let index_bytes = allocated_bytes() - before;

        // A block that rewrites 20 existing keys spread over the key space.
        let update_block: BTreeMap<Vec<u8>, Option<Vec<u8>>> = (0..UPDATED_KEYS_PER_BLOCK)
            .map(|step| {
                let number = (step * (key_count / UPDATED_KEYS_PER_BLOCK)) * 2;
                (measured_key(number), Some(vec![9u8; 16]))
            })
            .collect();
        // The same block plus one new key at the very front of the key order
        // (the worst place: every leaf shifts).
        let mut insert_block = update_block.clone();
        insert_block.insert(b"aaa/first".to_vec(), Some(vec![1u8; 16]));

        reset_peak();
        let baseline = allocated_bytes();
        let mut r22_root = [0u8; 32];
        let r22_update = median(
            (0..SAMPLES)
                .map(|_| {
                    let started = std::time::Instant::now();
                    r22_root = r22_root_with_pending(&index, &update_block);
                    started.elapsed()
                })
                .collect(),
        );
        let r22_transient_bytes = peak_bytes() - baseline;
        let mut r22_insert_root = [0u8; 32];
        let r22_insert = median(
            (0..SAMPLES)
                .map(|_| {
                    let started = std::time::Instant::now();
                    r22_insert_root = r22_root_with_pending(&index, &insert_block);
                    started.elapsed()
                })
                .collect(),
        );

        // r22 proof: path extraction over the full leaf list. (r22 also
        // re-reads and re-hashes every value from storage first; that part
        // is not included here, so this understates the r22 cost.)
        let leaves: Vec<Hash> = index.values().copied().collect();
        let proof_position = (key_count / 2) as usize;
        let started = std::time::Instant::now();
        let r22_path = merkle_path(&leaves, proof_position);
        let r22_proof = started.elapsed();
        drop(leaves);

        // --- stored tree ---
        let entries: Vec<(Vec<u8>, Hash)> =
            index.iter().map(|(key, leaf)| (key.clone(), *leaf)).collect();
        drop(index);
        let before = allocated_bytes();
        let started = std::time::Instant::now();
        let tree = StateTree::from_sorted_entries(entries).unwrap();
        let tree_build = started.elapsed();
        // `entries` was moved in: its key bytes are now owned by the tree, so
        // add them back to what the tree holds.
        let tree_bytes = allocated_bytes() + key_count as usize * (40 + 32 + 24) - before;

        reset_peak();
        let baseline = allocated_bytes();
        let mut tree_root = [0u8; 32];
        let tree_update = median(
            (0..SAMPLES)
                .map(|_| {
                    let started = std::time::Instant::now();
                    tree_root = tree.prepare(&update_block).root();
                    started.elapsed()
                })
                .collect(),
        );
        let mut tree_insert_root = [0u8; 32];
        let tree_insert = median(
            (0..SAMPLES)
                .map(|_| {
                    let started = std::time::Instant::now();
                    tree_insert_root = tree.prepare(&insert_block).root();
                    started.elapsed()
                })
                .collect(),
        );
        let tree_transient_bytes = peak_bytes() - baseline;

        let proof_key = measured_key(proof_position as u64 * 2);
        let started = std::time::Instant::now();
        let tree_proof = tree.proof(&proof_key).unwrap();
        let tree_proof_time = started.elapsed();

        assert_eq!(tree_root, r22_root);
        assert_eq!(tree_insert_root, r22_insert_root);
        assert_eq!(tree_proof.siblings, r22_path);

        println!("MEASURE keys={key_count}");
        println!("MEASURE   root, block rewriting 20 keys:      r22 {r22_update:?}   tree {tree_update:?}");
        println!("MEASURE   root, same block + 1 key at front:  r22 {r22_insert:?}   tree {tree_insert:?}");
        println!("MEASURE   proof for one key (path only):      r22 {r22_proof:?}   tree {tree_proof_time:?}");
        println!(
            "MEASURE   held in memory:                     r22 {:.1} MiB ({} B/key)   tree {:.1} MiB ({} B/key)",
            megabytes(index_bytes),
            index_bytes / key_count as usize,
            megabytes(tree_bytes),
            tree_bytes / key_count as usize,
        );
        println!(
            "MEASURE   extra memory while computing:       r22 {:.1} MiB   tree {:.1} MiB (front insert)",
            megabytes(r22_transient_bytes),
            megabytes(tree_transient_bytes),
        );
        println!("MEASURE   tree build from sorted leaves:      {tree_build:?}");
    }

    #[test]
    #[ignore]
    fn measure_state_root_r22_versus_tree() {
        println!(
            "MEASURE hashing threads: {}",
            hashing_worker_count()
        );
        for key_count in [10_000u64, 100_000, 1_000_000, 4_000_000] {
            measure_state_root_at(key_count);
        }
    }
}
