use core::str;

use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;
use tracing::{
    debug, debug_span,
    field::{debug as dbg, display, Empty},
    info, info_span,
};

use cosmwasm_schema::cw_serde;
use cosmwasm_std::{BlockInfo, Coin, Decimal, StdError, Uint128};

use crate::genesis::GenesisState;
use crate::sm::StateMachine;
use crate::state_tree::{leaf_hash, merkle_path, merkle_root, merkle_root_parallel, StateTree};
use crate::{
    auth::TxData,
    error::{PulsarError, PulsarResult},
};
use layer_std::response::QueryResponse;
use layer_std::{
    api::{
        Block, BlockParams, FinalizeBlockResponse, GasInfo, InitChainRequest, InitChainResponse,
        TxResponse, TxResult,
    },
    HexEncode, TxError,
};
use layer_std::{GasMeter, Query, Rfc3339, Tx};
use layer_storage::{
    atomic, prefixed, prefixed_read, Item, PersistentStorage, ReadonlyStorage, ScratchTx, Storage,
    Transaction,
};

// FIXME: make this configurable on per-node basis
// Query gas is node-local (never consensus). Must exceed the heaviest
// legitimate smart query: in-contract MAYO-5 verify ≈ 726k SDK gas.
// 4M gives ~5× headroom while still bounding per-query CPU burn.
const DEFAULT_QUERY_GAS: u64 = 4_000_000;
const DEFAULT_SIMULATE_GAS: u64 = 10_000_000;

// these are all consensus critical and must be identical over all nodes
// FIXME: init them from genesis and store them somewhere
const MAX_VALIDATE_GAS: u64 = 200_000;
const MAX_BEGIN_BLOCK_GAS: u64 = 10_000_000;
const MAX_END_BLOCK_GAS: u64 = 10_000_000;

pub const GAS_COST_TX_BYTE: u64 = 10;

/// Validator-local minimum gas price — a mempool admission filter applied in
/// `check_tx` only (NOT in deliver). This mirrors Cosmos SDK `minimum-gas-prices`:
/// it is a per-validator policy, not a consensus rule, so validators may set
/// different floors without diverging. It prevents fee-less spam from entering
/// the mempool and prices block space. DeliverTx still deducts whatever fee was
/// set; it does not re-check the floor.
///
/// Parsed from a `<decimal><denom>` string like `"0.001ujclaw"`. A zero price
/// disables the floor (accepts any fee, including none).
#[derive(Debug, Clone)]
pub struct MinGasPrice {
    /// Fee per unit of gas (e.g. 0.001 ujclaw/gas).
    pub price: Decimal,
    /// The denom the fee must be paid in.
    pub denom: String,
}

impl MinGasPrice {
    /// Parse `"<decimal><denom>"` (e.g. `"0.001ujclaw"`). Returns `None` if the
    /// string is empty or malformed. A `"0<denom>"` price yields a struct whose
    /// `required_fee` is always 0 (floor disabled).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        // Split at the first non-numeric, non-dot character => "<decimal><denom>".
        let split = s
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(s.len());
        let (price_str, denom) = s.split_at(split);
        if denom.is_empty() {
            return None;
        }
        let price = if price_str.is_empty() {
            Decimal::zero()
        } else {
            price_str.parse::<Decimal>().ok()?
        };
        Some(MinGasPrice {
            price,
            denom: denom.to_string(),
        })
    }

    /// Minimum fee (in `denom`) required for `gas_wanted` gas: ceil(price * gas).
    pub fn required_fee(&self, gas_wanted: u64) -> Uint128 {
        // price.atomics() = price * 10^18. required = ceil(atomics * gas / 10^18).
        // Decimal::one().atomics() == 10^18 (DECIMAL_FRACTIONAL is private).
        let frac = Decimal::one().atomics().u128();
        let atomics = self.price.atomics().u128();
        let req = (atomics.saturating_mul(gas_wanted as u128) + (frac - 1)) / frac;
        Uint128::from(req)
    }

    /// Returns `Err(InsufficientFee)` if `fee` does not cover the floor for
    /// `gas_wanted` gas in the expected denom.
    pub fn check(&self, fee: &Option<Coin>, gas_wanted: u64) -> Result<(), TxError> {
        let required = self.required_fee(gas_wanted);
        let provided = fee.as_ref().map(|c| c.amount.u128()).unwrap_or(0);
        let denom_ok = fee.as_ref().map(|c| c.denom == self.denom).unwrap_or(false);
        if required.is_zero() || (denom_ok && provided >= required.u128()) {
            Ok(())
        } else {
            Err(TxError::InsufficientFee {
                required: required.u128(),
                provided,
                denom: self.denom.clone(),
                gas_wanted,
            })
        }
    }
}

/// This maintains all application global state and is a framework-agnostic entrypoint for the
/// application. It *should* be able to run inside an ABCI app as well as an Avalanche Subnet.
///
/// We assume this is wrapped in `Arc<RwLock<App>>` if done in multi-threaded context.
/// Some methods require &mut.
/// We also do a two-step creation. `::new()` constructs an App with no state (which can be stored
/// in the `Arc<RwLock<_>>`), and we need `&mut App` to `init()` or `load_from_storage()` to set
/// up the inner state.
/// All other methods require this inner state to be set up and will panic otherwise.
#[derive(Debug)]
pub struct App<T: PersistentStorage> {
    // State
    pub(crate) storage: T,

    // State Machine Logic
    pub(crate) logic: StateMachine,

    /// Validator-local minimum gas price (mempool admission filter, CheckTx
    /// only). `None` disables the floor. Not part of consensus state.
    min_gas_price: Option<MinGasPrice>,

    /// In-memory Merkle tree over all non-`'_'` consensus keys — the same
    /// set `state_root_over` scans, with every level kept so a block only
    /// rehashes what it changed (see `state_tree`). `None` until first use
    /// (one O(state) build) and dropped on bulk imports. It is updated only
    /// after a block's storage commit succeeds, so it always describes
    /// committed state; its roots and proofs are byte-identical to the full
    /// scan (KAT-tested).
    state_tree: Option<StateTree>,

    /// Counts every change to committed consensus state made through this
    /// `App` (block commits, genesis, reloads, snapshot imports). A staged
    /// block is only usable while this still equals the value it was
    /// executed against.
    consensus_state_generation: u64,

    /// Blocks executed without committing, kept so that the finalization of
    /// any one of them can commit its recorded writes instead of executing
    /// the block a second time. See `stage_finalize_block`. Every entry was
    /// executed against the current `consensus_state_generation`; the list is
    /// emptied whenever that changes, and holds at most
    /// `MAX_STAGED_BLOCKS` entries, oldest dropped first.
    staged_blocks: Vec<StagedBlock>,

    data: Option<InnerData>,
}

/// One write the block's storage transaction received, in order.
enum StorageOperation {
    Set { key: Vec<u8>, value: Vec<u8> },
    Remove { key: Vec<u8> },
}

/// A block that was executed against committed state but not committed.
///
/// Execution is a deterministic function of (committed consensus state,
/// block), so while that state is unchanged, replaying `operations` into a
/// fresh storage transaction produces exactly the transaction a second
/// execution would have produced — same writes, same order.
struct StagedBlock {
    /// Caller's identity for the block (the consensus payload digest).
    identity: [u8; 32],
    /// `consensus_state_generation` the block was executed against.
    state_generation: u64,
    block: BlockInfo,
    transaction_count: usize,
    /// Every set/remove the storage transaction received, sidecars included.
    operations: Vec<StorageOperation>,
    /// Where in `operations` the consensus payload write belongs (it is
    /// only known at finalization; a committing run writes it right after
    /// `LAST_BLOCK`).
    payload_position: usize,
    tree_update: crate::state_tree::PendingUpdate,
    stored_code: Vec<[u8; 32]>,
    code_was_deleted: bool,
    response: FinalizeBlockResponse<PulsarError>,
}

impl std::fmt::Debug for StagedBlock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StagedBlock")
            .field("height", &self.block.height)
            .field("state_generation", &self.state_generation)
            .field("operations", &self.operations.len())
            .finish()
    }
}

/// How many executed-but-uncommitted blocks are kept at once. Under view
/// churn several different payloads can be proposed at the same height
/// before one is finalized; each holds its write log and a pending tree
/// update, so the number is kept small.
const MAX_STAGED_BLOCKS: usize = 4;

/// What `finalize_block_impl` does with the executed block.
enum FinalizeMode {
    /// Commit it.
    Commit,
    /// Drop it; only the response is wanted.
    Simulate,
    /// Do not commit, but keep the writes so finalization can commit them.
    Stage { identity: [u8; 32] },
}

#[derive(Debug, Clone)]
struct InnerData {
    // Current Block
    block: BlockInfo,

    // cached chain_id
    chain_id: String,

    // FIXME: later these may become mutable
    params: BlockParams,
}

#[derive(Error, Debug, PartialEq)]
pub enum AppLoadError {
    #[error("No State Stored")]
    NoStoredState,

    #[error("Invalid State: {0}")]
    InvalidState(String),
}

pub const NAMESPACE_APP: &[u8] = b"app";
const APP_STATE: Item<AppState> = Item::new("state");
// _ prefix ensures it is not included in the app hash
const LAST_BLOCK: Item<BlockInfo> = Item::new("_last_block");

/// First bytes of a state tree snapshot file (`save_state_tree_snapshot`).
const STATE_TREE_SNAPSHOT_MAGIC: &[u8; 8] = b"JCTREE01";
/// A key longer than this in a snapshot file means the file is damaged.
const STATE_TREE_SNAPSHOT_MAX_KEY_BYTES: usize = 1 << 20;

/// Storage key prefix for BLS certificates keyed by block height.
/// The "_" prefix follows the same convention as LAST_BLOCK — it excludes
/// the certificate from app_hash computation. Certificate delivery timing
/// differs across validators and must not affect consensus determinism.
const BLOCK_CERTIFICATE_KEY_PREFIX: &str = "_cert/";

/// Storage key prefix for encoded consensus `Proposal` bytes, keyed by block
/// height. Persisted alongside the BLS certificate so that light clients
/// (08-wasm BLS light client) can reconstruct the exact signed message
/// (`encode(Proposal { round, parent, payload })`) without re-deriving it
/// from separate fields. Same "_" app_hash-exclusion convention as LAST_BLOCK
/// and BLOCK_CERTIFICATE_KEY_PREFIX.
const BLOCK_PROPOSAL_KEY_PREFIX: &str = "_proposal/";

/// Storage key prefix for block timestamps (nanoseconds since UNIX epoch),
/// keyed by block height. Served to light client relayers alongside the
/// certificate and proposal so they can build 08-wasm headers (IBC
/// timestamp semantics: nanoseconds). Same "_" app_hash-exclusion
/// convention as the certificate and proposal prefixes.
const BLOCK_TIMESTAMP_KEY_PREFIX: &str = "_ts/";

/// Storage key prefix for the full bincode-serialized `BlockPayload`, keyed
/// by block height. Persisted at execute_block time so that membership
/// proofs can carry the exact payload bytes — the light client recomputes
/// `sha256(payload_bytes)` and compares it to the consensus state's
/// `payload_digest`, then extracts `state_root` from the parsed payload.
/// Same "_" app_hash-exclusion convention.
const BLOCK_PAYLOAD_KEY_PREFIX: &str = "_payload/";

/// Storage key prefix for the persisted tx-result index (Q2). Values are
/// prost-encoded `cosmos.base.abci.v1beta1.TxResponse` keyed by the
/// upper-case hex txhash. Same "_" app_hash-exclusion convention — this is
/// node-local indexing state, never part of consensus.
const TX_RESPONSE_KEY_PREFIX: &str = "_txres/";

/// Sidecar watermarker: the highest block height whose `_payload/`, `_ts/`
/// and `_txres/` entries have already been pruned. Lets pruning resume
/// after a restart without re-scanning, and lets nodes adopt a pruning
/// tier on an already-synced chain (catch-up from the old floor).
/// Node-local — same "_" app_hash-exclusion convention.
const PRUNE_FLOOR: Item<u64> = Item::new("_prune_floor");
const FINALITY_PRUNE_FLOOR: Item<u64> = Item::new("_finality_prune_floor");

/// Storage item holding the latest committed state root — the Merkle root
/// over all non-`'_'`-prefixed KV entries, recomputed at the end of every
/// `finalize_block` (and at `init` for the genesis state). The next block's
/// `BlockPayload.state_root` carries this value, giving the signed payload
/// a commitment to the application state one block back (Tendermint
/// app-hash semantics). "_" prefix excludes it from app_hash and from the
/// state root computation itself.
const STATE_ROOT: Item<[u8; 32]> = Item::new("_state_root");

#[cw_serde]
pub struct AppState {
    pub chain_id: String,

    pub params: BlockParams,
}

/// A Merkle membership proof for a single key in committed app state.
/// Served by the `layer.lightclient.v1.Query/Proof` RPC; the relayer pairs
/// it with `BlockPayload.state_root` from the block at `state_height + 1`
/// to assemble the contract-side proof.
#[derive(Debug, Clone)]
pub struct StateProof {
    /// Height whose post-state this proof covers. The proof verifies
    /// against the consensus state at `state_height + 1`.
    pub state_height: u64,
    /// The proven storage key.
    pub key: Vec<u8>,
    /// The proven value at `key`.
    pub value: Vec<u8>,
    /// Index of the leaf in the sorted leaf list.
    pub leaf_index: u64,
    /// Sibling hashes bottom-up; `None` = promotion level (odd node count).
    pub siblings: Vec<Option<[u8; 32]>>,
}

// First step to creation
impl<T: PersistentStorage + 'static> App<T> {
    pub fn new(storage: T, logic: StateMachine) -> App<T> {
        App {
            storage,
            logic,
            min_gas_price: None,
            state_tree: None,
            consensus_state_generation: 0,
            staged_blocks: Vec::new(),
            data: None,
        }
    }

    /// Set the validator-local minimum gas price (mempool admission filter).
    /// Call after `new`, before serving `check_tx`. `None` disables the floor.
    pub fn set_min_gas_price(&mut self, min_gas_price: Option<MinGasPrice>) {
        self.min_gas_price = min_gas_price;
    }
}

// Second creation step
impl<T: PersistentStorage + 'static> App<T> {
    /// Re-create a blockchain from existing stored state.
    /// If this fails with AppLoadError::NoStoredState, then we wait for init to be called.
    /// Otherwise we fail on loading.
    pub fn load_from_storage(&mut self) -> Result<(), AppLoadError> {
        // Any (re)load supersedes whatever the tree was tracking.
        self.state_tree = None;
        self.logic.wasm.forget_committed_code();
        self.consensus_state_changed();
        let meter = GasMeter::infinite();
        let (state, block) = {
            let reader = self.storage.reader();
            let b = LAST_BLOCK
                .may_load(&reader, &meter)
                .map_err(|e| AppLoadError::InvalidState(e.to_string()))?;

            let app_store = prefixed_read(&reader, NAMESPACE_APP);
            let s = APP_STATE
                .may_load(&app_store, &meter)
                .map_err(|e| AppLoadError::InvalidState(e.to_string()))?;
            (s, b)
        };
        match (state, block) {
            (Some(state), Some(block)) => {
                debug!(?state, "Loaded state from storage");
                // If the bech32 cutover already executed (marker committed),
                // this seat must render/accept jclaw immediately on boot —
                // e.g. a state-synced joiner landing past the height.
                {
                    let reader = self.storage.reader();
                    let app_store = prefixed_read(&reader, NAMESPACE_APP);
                    if crate::wasm::bech32_migrate::already_migrated(&app_store, &meter)
                        .map_err(|e| AppLoadError::InvalidState(e.to_string()))?
                    {
                        layer_std::set_jclaw_mode(true);
                    }
                }
                let data = InnerData {
                    block,
                    chain_id: state.chain_id,
                    params: state.params,
                };
                self.data = Some(data);
                Ok(())
            }
            _ => Err(AppLoadError::NoStoredState),
        }
    }

    /// Called once upon blockchain startup with genesis info, before anything else is called
    pub fn init(&mut self, request: InitChainRequest) -> PulsarResult<InitChainResponse> {
        let _span = debug_span!("app.init").entered();
        // A chain born at/after the cutover height starts in jclaw mode
        // (with the const unset (0), every fresh genesis is born jclaw —
        // only existing state, which never re-runs init, stays legacy).
        if request.initial_height.saturating_sub(1)
            >= crate::wasm::bech32_migrate::BECH32_REENCODE_HEIGHT
        {
            layer_std::set_jclaw_mode(true);
        }
        // Store the state
        let chain_id = request.chain_id.clone();
        let last_block = BlockInfo {
            // If initial height is 10, that means the first block will be 10.
            // So, we store "last_block" as one less.
            height: request.initial_height.saturating_sub(1),
            time: request.time,
            chain_id: request.chain_id,
        };

        // start a transaction
        let mut writer = self.storage.writer();
        let meter = GasMeter::infinite();

        // Set up the state machine here
        let genesis = GenesisState::parse(&request.app_state)?;
        self.logic.init(&mut writer, &meter, &last_block, genesis)?;

        // Store the block info
        LAST_BLOCK.save(&mut writer, &meter, &last_block)?;
        // Store the application data
        let state = AppState {
            chain_id,
            params: request.consensus_params.block.clone(),
        };
        {
            // ensure we drop app_store before the commit
            let mut app_store = prefixed(&mut writer, NAMESPACE_APP);
            APP_STATE.save(&mut app_store, &meter, &state)?;
        }

        // commit to disk
        writer.commit(&meter)?;

        // Create the response
        self.data = Some(InnerData {
            block: last_block,
            chain_id: state.chain_id,
            params: state.params,
        });

        // Genesis state root — the first block's payload carries this so
        // membership proofs work from height 1 onward.
        self.state_tree = None; // genesis writes bypassed the tracker
        self.logic.wasm.forget_committed_code();
        self.consensus_state_changed();
        self.store_state_root()?;

        Ok(InitChainResponse {
            consensus_params: request.consensus_params,
            validators: request.validators,
            app_hash: self.app_hash(),
        })
    }
}

// All these require an initialized app and will panic if neither load_from_storage
// nor init have been successfully called before.
impl<T: PersistentStorage + 'static> App<T> {
    pub fn info(&self) -> Option<&BlockInfo> {
        self.data.as_ref().map(|d| &d.block)
    }

    /// The app hash reported in finalize/info responses. This is the
    /// `state_root` — a content hash over the committed KV — NOT the
    /// storage `FastHasher` value. The rolling hash is history-dependent:
    /// a node that bulk-loads state via `snapshot_import` ends up on a
    /// different lineage than replay peers, forever logging a different
    /// app_hash over identical data. state_root has no history, so every
    /// node reports the same value regardless of how it was populated.
    pub fn app_hash(&self) -> Vec<u8> {
        self.state_root()
            .map(|r| r.to_vec())
            .unwrap_or_else(|| self.storage.app_hash())
    }

    pub fn chain_id(&self) -> &str {
        &self.data.as_ref().unwrap().chain_id
    }

    /// Returns serialized response to the query that can be passed back verbatum
    pub fn query(&self, request: Query) -> PulsarResult<QueryResponse<PulsarError>> {
        let span = debug_span!("query", ?request, success = Empty, error = Empty).entered();
        let reader = self.storage.reader();
        // Read-only queries may take the `VmCache::ensure_cached` fast path.
        // A simulation runs the transaction path, so it does not.
        let _external =
            (!matches!(request, Query::Simulate(_))).then(crate::wasm::ExternalQueryScope::enter);

        // note, simulate needs different limit
        let meter = match &request {
            Query::Simulate(_) => self.simulate_gas_meter(),
            _ => self.query_gas_meter(),
        };

        let block = &self.data.as_ref().unwrap().block;
        let resp = self.logic.query(&reader, &meter, block, request);
        match &resp {
            Ok(response) => span.record("success", dbg(response)),
            Err(error) => span.record("error", display(error)),
        };
        reader.abort();
        resp
    }

    // initialize block gas meter from params, allow infinite if not set
    fn block_gas_meter(&self) -> GasMeter {
        let params = &self.data.as_ref().unwrap().params;
        params
            .max_gas
            .map(GasMeter::new)
            .unwrap_or_else(GasMeter::infinite)
    }

    // use block gas limit for simulations, or a default if not set
    fn simulate_gas_meter(&self) -> GasMeter {
        let params = &self.data.as_ref().unwrap().params;
        let limit = params.max_gas.unwrap_or(DEFAULT_SIMULATE_GAS);
        GasMeter::new(limit)
    }

    fn query_gas_meter(&self) -> GasMeter {
        GasMeter::new(DEFAULT_QUERY_GAS)
    }

    pub fn check_tx(&self, tx: Tx) -> TxResult<PulsarError> {
        let _span = debug_span!("check_tx").entered();
        // capture the declared fee before `tx` is moved into validate_tx
        let fee = match &tx {
            Tx::Signed(s) => s.fee.fee.clone(),
        };
        // temporary cache we will throw away
        let reader = self.storage.reader();
        let mut store = ScratchTx::new(&reader);

        // only run auth check — cap at MAX_VALIDATE_GAS so check_tx admits
        // exactly what deliver_tx can execute (audit: block meter here let
        // txs pass check that were guaranteed to fail at the 200k deliver cap)
        let meter = GasMeter::new(MAX_VALIDATE_GAS);
        let block = &self.data.as_ref().unwrap().block;
        let res = atomic(&mut store, &meter, |store, m| {
            self.logic.validate_tx(store, m, block, tx)
        });
        reader.abort();

        match res {
            Ok(TxData { gas_wanted, .. }) => {
                // Mempool admission: enforce the validator-local min gas price.
                // This is NOT a consensus rule — deliver does not re-check it.
                if let Some(mgp) = &self.min_gas_price {
                    if let Err(e) = mgp.check(&fee, gas_wanted) {
                        debug!(error = %e, "check_tx: below min gas price");
                        return TxResult {
                            gas: GasInfo::zero(),
                            result: Err(e.into()),
                        };
                    }
                }
                let gas_used = meter.used();
                let gas = GasInfo {
                    gas_used,
                    gas_wanted,
                };
                TxResult {
                    gas,
                    result: Ok(TxResponse::empty()),
                }
            }
            Err(e) => TxResult {
                gas: GasInfo::zero(),
                result: Err(e),
            },
        }
    }

    /// Run a tx for real against committed state — auth validation AND full
    /// message execution, metered — then throw the writes away. This is what
    /// backs the `Simulate` gRPC: gas numbers come from actually executing,
    /// not from `check_tx`-style auth-only validation.
    ///
    /// The tx runs in the context of the last committed block (SDK
    /// checkState semantics) on a `ScratchTx` overlay over a storage reader,
    /// so nothing persists and no commit/lock is taken.
    ///
    /// Uses `query_simulate` semantics (validate_sig=false): signature and
    /// sequence checks are skipped — clients estimating gas sign with an
    /// empty/dummy signature, and signature failure must not collapse the
    /// estimate into auth-only gas (POSTHUMAN g1 report, 2026-10-20: a
    /// client sizing gas from that response gets a tx that passes check_tx
    /// then dies Out-of-gas in deliver_tx). The tx's own declared gas limit
    /// is likewise ignored — metering uses the simulate block meter
    /// (params.max_gas, else DEFAULT_SIMULATE_GAS), matching SDK simulate.
    pub fn simulate(&self, tx: Tx) -> TxResult<PulsarError> {
        let _span = debug_span!("simulate").entered();
        let data = self.data.as_ref().unwrap();
        let block = data.block.clone();
        let reader = self.storage.reader();
        let mut store = ScratchTx::new(&reader);
        let block_meter = self.simulate_gas_meter();
        let res = self.logic.query_simulate(&mut store, &block_meter, &block, tx);
        reader.abort();
        TxResult {
            gas: GasInfo {
                gas_wanted: block_meter.limit(),
                gas_used: block_meter.used(),
            },
            result: res,
        }
    }

    fn execute_tx(
        &self,
        storage: &mut dyn Storage,
        block_meter: &GasMeter,
        block: &BlockInfo,
        tx: Tx,
    ) -> TxResult<PulsarError> {
        // Abel: here is where we record execute_tx. Note that BlockInfo doesn't have block hash, but does have height.
        // I just added the tx_hash here
        let tx_hash = tx.tx_hash();
        let _span = debug_span!("execute_tx", ?tx, tx_hash = %HexEncode::new(&tx_hash), height = block.height).entered();
        // validate the transaction. if this passes, we commit the auth info (sequence / fee)
        // even if messages fail and are reverted
        let val_meter = GasMeter::new(MAX_VALIDATE_GAS);
        // we need to calculate this now before moving tx away
        let tx_byte_gas = tx.tx_len() * GAS_COST_TX_BYTE;
        let val_res = atomic(storage, &val_meter, |store, m| {
            self.logic.validate_tx(store, m, block, tx)
        });
        let data = match val_res {
            Ok(x) => x,
            Err(e) => {
                debug!(error = %e, "Tx auth error");
                // ignore this out of gas error, aborting anyway and future txs will fail
                let _ = block_meter.charge(val_meter.used());
                return TxResult {
                    gas: GasInfo::from_meter(&val_meter),
                    result: Err(e),
                };
            }
        };

        // prepare this tx-specific gas meter and charge for previous validation
        let gas_wanted = data.gas_wanted;
        let meter = GasMeter::new(gas_wanted);
        // charge for validation gas an also tx bytes
        if let Err(e) = meter.charge(val_meter.used() + tx_byte_gas) {
            // ignore this out of gas error, aborting anyway and future txs will fail
            let _ = block_meter.charge(val_meter.used());
            debug!(error = %e, "Tx auth error");
            return TxResult {
                gas: GasInfo::from_meter(&meter),
                result: Err(e.into()),
            };
        }

        // cap at some block limit - if more requested that fits in the block,
        // abort before trying to run the tx
        if gas_wanted > block_meter.remaining() {
            let err = PulsarError::ExceedsRemainingBlockGas {
                requested: gas_wanted,
                remaining: block_meter.remaining(),
            };
            debug!(error = %err, "Tx auth error");
            return TxResult {
                gas: GasInfo::from_meter(&meter),
                result: Err(err),
            };
        }

        // execute all messages atomically. if any fail, we don't write any state changes
        // from any of the messages
        // We don't wrap with AppMeter here, we allow state machine to do that (for eg wasm)x
        let resps: PulsarResult<Vec<_>> = atomic(storage, &meter, |store, m| {
            data.msgs
                .into_iter()
                .map(|msg| self.logic.process_msg(store, m, &data.signer, block, msg))
                .collect()
        });
        // we checked block limit above, we shouldn't fail here, so just ignore error
        let _ = block_meter.charge(meter.used());

        // collect responses
        let result = resps.map(|all| {
            // Two separate steps to combine data, then events.
            // Data is much cheaper to clone, so we do that first.
            let data = all.iter().map(|r| r.data.clone()).collect();
            let events = all.into_iter().map(|r| r.events).collect();
            TxResponse { data, events }
        });
        match &result {
            Ok(r) => debug!(success = ?r, "Tx success"),
            Err(e) => debug!(error = %e, "Tx error"),
        };

        // return result
        let gas = GasInfo::from_meter(&meter);
        // Log the error string on failure so the cause is visible at info level
        // (the detailed debug! above is filtered out under RUST_LOG=info).
        let err_str = match &result {
            Ok(_) => String::new(),
            Err(e) => e.to_string(),
        };
        info!(
            tx_hash = %HexEncode::new(&tx_hash),
            height = block.height,
            gas_used = gas.gas_used,
            gas_wanted = gas.gas_wanted,
            success = result.is_ok(),
            error = %err_str,
            "tx executed"
        );
        TxResult { gas, result }
    }

    pub fn finalize_block(
        &mut self,
        full_block: Block,
    ) -> PulsarResult<FinalizeBlockResponse<PulsarError>> {
        self.finalize_block_with_payload(full_block, None)
    }

    /// `finalize_block`, additionally persisting the consensus payload bytes
    /// under `_payload/{height}`. State writes, `LAST_BLOCK`, the state root
    /// and the payload land in ONE storage commit, so a crash can never leave
    /// a committed height without its state root or payload (either of which
    /// would wedge the node on restart).
    pub fn finalize_block_with_payload(
        &mut self,
        full_block: Block,
        payload: Option<Vec<u8>>,
    ) -> PulsarResult<FinalizeBlockResponse<PulsarError>> {
        self.staged_blocks.clear();
        self.finalize_block_impl(full_block, payload, FinalizeMode::Commit)
    }

    /// Mark committed consensus state as changed: nothing staged against
    /// the earlier state may be used any more.
    fn consensus_state_changed(&mut self) {
        self.consensus_state_generation = self.consensus_state_generation.wrapping_add(1);
        self.staged_blocks.clear();
    }

    /// `simulate_finalize_block` that also keeps the executed block, under
    /// the caller's `identity` for it (the consensus payload digest), and
    /// returns the post-block state root.
    ///
    /// Nothing is committed here. If the same block is later finalized
    /// through `finalize_staged_block_with_payload` while committed state is
    /// still what this ran against, its recorded writes are committed as-is
    /// instead of executing the block again. Up to `MAX_STAGED_BLOCKS`
    /// different blocks are kept, so staging a sibling does not discard an
    /// earlier one.
    pub fn stage_finalize_block(
        &mut self,
        full_block: Block,
        identity: [u8; 32],
    ) -> PulsarResult<[u8; 32]> {
        self.staged_blocks.retain(|staged| staged.identity != identity);
        let response =
            self.finalize_block_impl(full_block, None, FinalizeMode::Stage { identity })?;
        let root: [u8; 32] = response
            .app_hash
            .as_slice()
            .try_into()
            .map_err(|_| StdError::generic_err("state root is not 32 bytes"))?;
        if let Some(staged) = self
            .staged_blocks
            .iter_mut()
            .find(|staged| staged.identity == identity)
        {
            staged.response = response;
        }
        Ok(root)
    }

    /// `finalize_block_with_payload` for a block the caller identifies as
    /// `identity`. If that block was staged against the committed state that
    /// is still current, its recorded writes are committed without executing
    /// it again; in every other case the block is executed normally. The
    /// committed bytes, the state root and the response are the same either
    /// way. This is the only place a staged block reaches storage, and it is
    /// only called for finalized blocks.
    pub fn finalize_staged_block_with_payload(
        &mut self,
        full_block: Block,
        payload: Option<Vec<u8>>,
        identity: [u8; 32],
    ) -> PulsarResult<FinalizeBlockResponse<PulsarError>> {
        let usable_position = self.staged_blocks.iter().position(|staged| {
            staged.identity == identity
                && staged.state_generation == self.consensus_state_generation
                && staged.block.height == full_block.height
                && staged.block.time == full_block.time
                && staged.transaction_count == full_block.txs.len()
                && self.state_tree.is_some()
        });
        // Whichever way the block is committed, committed state moves, so
        // nothing else staged can be used afterwards.
        let staged = usable_position.map(|position| self.staged_blocks.swap_remove(position));
        self.staged_blocks.clear();
        match staged {
            Some(staged) => self.commit_staged_block(staged, payload),
            None => self.finalize_block_impl(full_block, payload, FinalizeMode::Commit),
        }
    }

    /// Commit a staged block: replay its recorded writes, in their original
    /// order, into a fresh storage transaction, with the payload write where
    /// a committing run puts it.
    fn commit_staged_block(
        &mut self,
        staged: StagedBlock,
        payload: Option<Vec<u8>>,
    ) -> PulsarResult<FinalizeBlockResponse<PulsarError>> {
        let StagedBlock {
            block,
            operations,
            payload_position,
            tree_update,
            stored_code,
            code_was_deleted,
            response,
            ..
        } = staged;
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let mut payload = payload;
        for (position, operation) in operations.into_iter().enumerate() {
            if position == payload_position {
                if let Some(bytes) = payload.take() {
                    let key = format!("{}{}", BLOCK_PAYLOAD_KEY_PREFIX, block.height);
                    Item::<Vec<u8>>::new(&key).save(&mut writer, &meter, &bytes)?;
                }
            }
            match operation {
                StorageOperation::Set { key, value } => writer.set(&meter, &key, &value)?,
                StorageOperation::Remove { key } => writer.remove(&meter, &key)?,
            }
        }
        if let Some(bytes) = payload.take() {
            let key = format!("{}{}", BLOCK_PAYLOAD_KEY_PREFIX, block.height);
            Item::<Vec<u8>>::new(&key).save(&mut writer, &meter, &bytes)?;
        }
        writer.commit(&meter)?;
        tracing::info!(
            height = block.height,
            "block committed from its staged execution (not executed again)"
        );
        self.after_block_commit(block, tree_update, stored_code, code_was_deleted);
        Ok(response)
    }

    /// Bring everything held in memory to the state storage has just
    /// committed for `block`.
    fn after_block_commit(
        &mut self,
        block: BlockInfo,
        tree_update: crate::state_tree::PendingUpdate,
        stored_code: Vec<[u8; 32]>,
        code_was_deleted: bool,
    ) {
        self.consensus_state_changed();
        // Nothing deletes a code blob today. If a block ever does, the
        // record of committed blobs is no longer a subset of state, so
        // start it again from nothing rather than trust it.
        if code_was_deleted {
            self.logic.wasm.forget_committed_code();
        }
        self.logic.wasm.note_code_committed(stored_code);

        // An update that no longer fits the tree cannot happen while the
        // generation check holds; if it ever does, drop the tree so the
        // next block rebuilds it from committed state.
        let installed = self
            .state_tree
            .as_mut()
            .map(|tree| tree.install(tree_update));
        if !matches!(installed, Some(Ok(()))) {
            tracing::error!(
                height = block.height,
                "state tree update did not apply; rebuilding from storage on next use"
            );
            self.state_tree = None;
        }

        // update block in cache
        self.data.as_mut().unwrap().block = block;
    }

    /// Dry-run `finalize_block`: executes the block on a scratch writer and
    /// returns the post-block state root WITHOUT committing — the scratch
    /// transaction is dropped, not committed. Used by temporary-state
    /// verification to compute the post-state of a certified-but-unexecuted
    /// parent so a descendant built on it can be verified (dead-variant
    /// wedge escape — regression gate: app/slay3rd/tests/
    /// dead_variant_wedge.rs). Committed state, the root index and the
    /// block cache are untouched. Refuses blocks that are not direct
    /// children of the committed tip (same height check as finalize).
    pub fn simulate_finalize_block(
        &mut self,
        full_block: Block,
    ) -> PulsarResult<FinalizeBlockResponse<PulsarError>> {
        self.finalize_block_impl(full_block, None, FinalizeMode::Simulate)
    }

    fn finalize_block_impl(
        &mut self,
        full_block: Block,
        payload: Option<Vec<u8>>,
        mode: FinalizeMode,
    ) -> PulsarResult<FinalizeBlockResponse<PulsarError>> {
        let _span = info_span!(
            "finalize_block",
            height = full_block.height,
            block.time = %Rfc3339(full_block.time),
            block.nanos = full_block.time.nanos(),
            txs = full_block.txs.len(),
        )
        .entered();

        let data = self.data.as_ref().unwrap();

        // assert we are exactly one block ahead of last known state
        let block = BlockInfo {
            height: full_block.height,
            time: full_block.time,
            chain_id: data.chain_id.clone(),
        };
        let old_block = data.block.clone();
        if block.height != old_block.height + 1 {
            return Err(PulsarError::BadBlockHeight {
                got: block.height,
                previous: old_block.height,
            });
        }
        if block.time < old_block.time {
            return Err(PulsarError::DescendingBlockTime {
                got: old_block.time.nanos(),
                previous: block.time.nanos(),
            });
        }

        // RC17 incremental root: the leaf index must reflect committed
        // (pre-block) state — ensure it before opening the block writer,
        // but only once the block has passed validity checks.
        let root_rebuild_ms = self.ensure_state_tree()?;

        let transaction_count = full_block.txs.len();
        let mut writer = TrackingWriter::new(self.storage.writer());
        if matches!(mode, FinalizeMode::Stage { .. }) {
            writer.record_operations();
        }

        // Run begin block logic (not included in block gas)
        let begin_meter = GasMeter::new(MAX_BEGIN_BLOCK_GAS);
        let mut events = self
            .logic
            .begin_block(&mut writer, &begin_meter, &full_block)?;

        // One-shot storage rewrite for the juno1 -> jclaw1 cutover: runs
        // inside the upgrade block's commit so every seat applies the same
        // deterministic rewrite at the same height (marker-gated, see
        // wasm::bech32_migrate).
        if block.height == crate::wasm::bech32_migrate::BECH32_REENCODE_HEIGHT {
            crate::wasm::bech32_migrate::run(&mut writer, block.height)?;
        }

        // Set the block gas meter to limit total gas usage by all txs
        let meter = self.block_gas_meter();
        // Execute all transactions within this global limit
        let tx_results: Vec<_> = full_block
            .txs
            .into_iter()
            .map(|tx| {
                // execute tx takes care of atomically committing or aborting auth and msg state writes
                self.execute_tx(&mut writer, &meter, &block, tx)
            })
            .collect();

        // Run end block logic (not included in block gas)
        let end_meter = GasMeter::new(MAX_END_BLOCK_GAS);
        let end_events = self.logic.end_block(&mut writer, &end_meter, &block)?;
        events.extend(end_events);

        // Update block data and commit to underlying store.
        // Use infinite gas meter to ensure we don't fail here
        let meter = GasMeter::infinite();
        LAST_BLOCK.save(&mut writer, &meter, &block)?;
        let payload_position = writer.operations.as_ref().map_or(0, Vec::len);
        if let Some(bytes) = payload {
            let key = format!("{}{}", BLOCK_PAYLOAD_KEY_PREFIX, block.height);
            let payload_item: Item<Vec<u8>> = Item::new(&key);
            payload_item.save(&mut writer, &meter, &bytes)?;
        }

        // State root over the post-block state, computed through the writer
        // (which sees its own uncommitted writes). The NEXT block's payload
        // carries this root (app-hash semantics), which is what binds IBC
        // membership proofs to the signed certificate chain. Sidecar write —
        // excluded from app_hash and from the root itself.
        // RC17: incremental root — merge the block's dirty set into the
        // committed leaf index instead of re-scanning all of state.
        // Byte-identical to `state_root_over` on the post-write state
        // (KAT: incremental_root_matches_full_scan).
        let root_start = std::time::Instant::now();
        let tree_update = self
            .state_tree
            .as_ref()
            .expect("state tree ensured above")
            .prepare(&writer.dirty);
        let root = tree_update.root();
        tracing::info!(
            height = full_block.height,
            root_scan_ms = root_start.elapsed().as_millis() as u64,
            root_rebuild_ms,
            "state root computed"
        );
        STATE_ROOT.save(&mut writer, &meter, &root)?;
        let stored_code = crate::wasm::Wasm::code_checksums_among(
            writer
                .dirty
                .iter()
                .filter(|(_, operation)| operation.is_some())
                .map(|(key, _)| key.as_slice()),
        );
        let code_was_deleted = !crate::wasm::Wasm::code_checksums_among(
            writer
                .dirty
                .iter()
                .filter(|(_, operation)| operation.is_none())
                .map(|(key, _)| key.as_slice()),
        )
        .is_empty();
        let response = FinalizeBlockResponse {
            events,
            tx_results,
            validator_updates: vec![],
            consensus_param_updates: None,
            // app_hash = the content root just committed (portable across
            // state-sync restores; FastHasher lineage is not).
            app_hash: root.to_vec(),
        };
        match mode {
            FinalizeMode::Commit => {
                writer.commit(&meter)?;
                self.after_block_commit(block, tree_update, stored_code, code_was_deleted);
            }
            // `writer` drops at the end of this function — the underlying
            // transaction rolls back, so the block's writes never persist.
            // The response still carries the would-be post-block root.
            FinalizeMode::Simulate => {}
            // As Simulate, but the recorded writes are kept for finalization.
            // The caller puts the response in once it has read the root.
            FinalizeMode::Stage { identity } => {
                if self.staged_blocks.len() >= MAX_STAGED_BLOCKS {
                    self.staged_blocks.remove(0);
                }
                self.staged_blocks.push(StagedBlock {
                    identity,
                    state_generation: self.consensus_state_generation,
                    block,
                    transaction_count,
                    operations: writer.operations.take().unwrap_or_default(),
                    payload_position,
                    tree_update,
                    stored_code,
                    code_was_deleted,
                    response: FinalizeBlockResponse {
                        events: vec![],
                        tx_results: vec![],
                        validator_updates: vec![],
                        consensus_param_updates: None,
                        app_hash: root.to_vec(),
                    },
                });
            }
        }

        Ok(response)
    }

    /// Store a BLS12-381 threshold certificate for a previously committed block.
    ///
    /// Called by the consensus Reporter after the threshold signature is assembled
    /// from validator certify() votes. The certificate is NOT available at
    /// certify() time — it is produced by the consensus engine after a quorum
    /// of validators have certified the block.
    ///
    /// The certificate is stored under a "_cert/{height}" key. The "_" prefix
    /// excludes it from app_hash computation (same convention as LAST_BLOCK),
    /// because certificate delivery timing may differ across validators and
    /// must not affect consensus determinism.
    ///
    /// # Arguments
    /// * `height` - The block height this certificate belongs to
    /// * `certificate` - The raw BLS12-381 threshold signature bytes from the consensus engine
    ///
    /// # Returns
    /// `Ok(())` on success, or an error if the storage write fails.
    pub fn set_block_certificate(
        &mut self,
        height: u64,
        certificate: Vec<u8>,
    ) -> PulsarResult<()> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let key = format!("{}{}", BLOCK_CERTIFICATE_KEY_PREFIX, height);
        let cert_item: Item<Vec<u8>> = Item::new(&key);
        cert_item.save(&mut writer, &meter, &certificate)?;
        writer.commit(&meter)?;
        Ok(())
    }

    /// Retrieve the BLS certificate for a block at the given height, if stored.
    ///
    /// Returns `None` if no certificate has been stored for this height yet
    /// (e.g., the Reporter hasn't fired yet, or this is a genesis block).
    pub fn get_block_certificate(&self, height: u64) -> Option<Vec<u8>> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let key = format!("{}{}", BLOCK_CERTIFICATE_KEY_PREFIX, height);
        let cert_item: Item<Vec<u8>> = Item::new(&key);
        let result = cert_item.may_load(&reader, &meter).ok().flatten();
        reader.abort();
        result
    }

    /// Store the encoded consensus `Proposal` bytes for a previously committed
    /// block, alongside its BLS certificate.
    ///
    /// The `Proposal` (`round`, `parent`, `payload`) is exactly the message a
    /// BLS light client must reconstruct to verify `get_block_certificate`'s
    /// signature: `ops::verify_message::<MinSig>(pubkey, namespace,
    /// proposal_bytes, certificate)`. Without this, the light client cannot
    /// re-derive the signed message from height/timestamp/batch_hash alone.
    ///
    /// # Arguments
    /// * `height` - The block height this proposal belongs to
    /// * `proposal` - The commonware-codec encoded `Proposal<Sha256Digest>` bytes
    ///
    /// # Returns
    /// `Ok(())` on success, or an error if the storage write fails.
    pub fn set_block_proposal(&mut self, height: u64, proposal: Vec<u8>) -> PulsarResult<()> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let key = format!("{}{}", BLOCK_PROPOSAL_KEY_PREFIX, height);
        let proposal_item: Item<Vec<u8>> = Item::new(&key);
        proposal_item.save(&mut writer, &meter, &proposal)?;
        writer.commit(&meter)?;
        Ok(())
    }

    /// Retrieve the encoded `Proposal` bytes for a block at the given height,
    /// if stored. Returns `None` if no proposal has been stored for this
    /// height yet (e.g., the Reporter hasn't fired yet, or this is a genesis
    /// block).
    pub fn get_block_proposal(&self, height: u64) -> Option<Vec<u8>> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let key = format!("{}{}", BLOCK_PROPOSAL_KEY_PREFIX, height);
        let proposal_item: Item<Vec<u8>> = Item::new(&key);
        let result = proposal_item.may_load(&reader, &meter).ok().flatten();
        reader.abort();
        result
    }

    /// Store the block timestamp (nanoseconds since UNIX epoch) for a
    /// previously committed block, alongside its BLS certificate and
    /// consensus proposal.
    ///
    /// The 08-wasm light client header carries the block timestamp in IBC
    /// nanosecond semantics; relayers fetch it via this record to build
    /// `update_state` headers (packet timeout bookkeeping on the
    /// counterparty chain needs it).
    ///
    /// # Arguments
    /// * `height` - The block height this timestamp belongs to
    /// * `timestamp_nanos` - Block timestamp in nanoseconds since UNIX epoch
    ///
    /// # Returns
    /// `Ok(())` on success, or an error if the storage write fails.
    pub fn set_block_timestamp(&mut self, height: u64, timestamp_nanos: u64) -> PulsarResult<()> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let key = format!("{}{}", BLOCK_TIMESTAMP_KEY_PREFIX, height);
        let ts_item: Item<u64> = Item::new(&key);
        ts_item.save(&mut writer, &meter, &timestamp_nanos)?;
        writer.commit(&meter)?;
        Ok(())
    }

    /// Persist a finalized block's light-client record (BLS certificate,
    /// encoded consensus `Proposal`, timestamp) in ONE commit, so a crash can
    /// never leave a height with a certificate but no signed message (or
    /// vice versa). Sidecar keys only — no effect on app_hash / state root.
    pub fn set_block_finality(
        &mut self,
        height: u64,
        certificate: Vec<u8>,
        proposal: Vec<u8>,
        timestamp_nanos: u64,
    ) -> PulsarResult<()> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let cert_key = format!("{}{}", BLOCK_CERTIFICATE_KEY_PREFIX, height);
        Item::<Vec<u8>>::new(&cert_key).save(&mut writer, &meter, &certificate)?;
        let proposal_key = format!("{}{}", BLOCK_PROPOSAL_KEY_PREFIX, height);
        Item::<Vec<u8>>::new(&proposal_key).save(&mut writer, &meter, &proposal)?;
        let ts_key = format!("{}{}", BLOCK_TIMESTAMP_KEY_PREFIX, height);
        Item::<u64>::new(&ts_key).save(&mut writer, &meter, &timestamp_nanos)?;
        writer.commit(&meter)?;
        Ok(())
    }

    /// Retrieve the block timestamp (nanoseconds) for a block at the given
    /// height, if stored. Returns `None` if no timestamp has been stored for
    /// this height yet.
    pub fn get_block_timestamp(&self, height: u64) -> Option<u64> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let key = format!("{}{}", BLOCK_TIMESTAMP_KEY_PREFIX, height);
        let ts_item: Item<u64> = Item::new(&key);
        let result = ts_item.may_load(&reader, &meter).ok().flatten();
        reader.abort();
        result
    }

    /// Store the full bincode-serialized `BlockPayload` for a committed
    /// block. Called from `execute_block` (node.rs) after `finalize_block`
    /// succeeds — the payload is removed from `pending_payloads` there, so
    /// this is the only durable copy.
    ///
    /// Membership proofs carry these bytes: the light client recomputes
    /// `sha256(payload_bytes)` to match the consensus state's
    /// `payload_digest`, then parses the payload to extract `state_root`.
    pub fn set_block_payload(&mut self, height: u64, payload: Vec<u8>) -> PulsarResult<()> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let key = format!("{}{}", BLOCK_PAYLOAD_KEY_PREFIX, height);
        let payload_item: Item<Vec<u8>> = Item::new(&key);
        payload_item.save(&mut writer, &meter, &payload)?;
        writer.commit(&meter)?;
        Ok(())
    }

    /// Retrieve the serialized `BlockPayload` for a block at the given
    /// height, if stored.
    pub fn get_block_payload(&self, height: u64) -> Option<Vec<u8>> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let key = format!("{}{}", BLOCK_PAYLOAD_KEY_PREFIX, height);
        let payload_item: Item<Vec<u8>> = Item::new(&key);
        let result = payload_item.may_load(&reader, &meter).ok().flatten();
        reader.abort();
        result
    }

    /// Persist a prost-encoded `TxResponse` for `txhash` (Q2 — durable
    /// tx index). `txhash` is normalized (upper-case, `0x` stripped) by the
    /// caller-side `tx_index::normalize` convention.
    pub fn set_tx_response(&mut self, txhash: &str, encoded: &[u8]) -> PulsarResult<()> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let key = format!("{}{}", TX_RESPONSE_KEY_PREFIX, txhash);
        Item::<Vec<u8>>::new(&key).save(&mut writer, &meter, &encoded.to_vec())?;
        writer.commit(&meter)?;
        Ok(())
    }

    /// Persist a block's `TxResponse`s in ONE storage commit, keeping the
    /// first record for a hash (a re-included tx must not replace its
    /// original execution record). Each entry is `(lookup hash, stored hash,
    /// encoded response)`: an entry is skipped when a record already exists
    /// under its lookup hash, including one written earlier in this batch.
    ///
    /// Same end state as calling `get_tx_response` + `set_tx_response` per
    /// entry, without a commit per transaction. Sidecar keys only — no
    /// effect on the state root.
    pub fn set_tx_responses_keep_first(
        &mut self,
        entries: &[(String, String, Vec<u8>)],
    ) -> PulsarResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let mut wrote_any = false;
        for (lookup_hash, stored_hash, encoded) in entries {
            let lookup_key = format!("{}{}", TX_RESPONSE_KEY_PREFIX, lookup_hash);
            let existing = Item::<Vec<u8>>::new(&lookup_key)
                .may_load(&writer, &meter)
                .ok()
                .flatten();
            if existing.is_some() {
                continue;
            }
            let stored_key = format!("{}{}", TX_RESPONSE_KEY_PREFIX, stored_hash);
            Item::<Vec<u8>>::new(&stored_key).save(&mut writer, &meter, encoded)?;
            wrote_any = true;
        }
        if wrote_any {
            writer.commit(&meter)?;
        } else {
            writer.abort();
        }
        Ok(())
    }

    /// Retrieve the prost-encoded `TxResponse` for `txhash`, if indexed.
    pub fn get_tx_response(&self, txhash: &str) -> Option<Vec<u8>> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let key = format!("{}{}", TX_RESPONSE_KEY_PREFIX, txhash);
        let item: Item<Vec<u8>> = Item::new(&key);
        let result = item.may_load(&reader, &meter).ok().flatten();
        reader.abort();
        result
    }

    /// The highest height already pruned (`_prune_floor` sidecar), 0 when
    /// pruning has never run. Node-local watermark — see `prune_sidecars`.
    pub fn prune_floor(&self) -> u64 {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let result = PRUNE_FLOOR.may_load(&reader, &meter).ok().flatten().unwrap_or(0);
        reader.abort();
        result
    }

    /// Delete sidecar serving data for `heights` and the given txhash
    /// index entries, then advance `_prune_floor` to `new_floor` — all in
    /// ONE storage commit so a crash can never leave a floor ahead of the
    /// keys it claims are gone.
    ///
    /// `_payload/` (the dominant growth), `_ts/`, and `_txres/` are pruned.
    /// `_cert/` and `_proposal/` are pruned by `prune_finality`, which keeps
    /// its own watermark.
    ///
    /// Consensus-safe: every touched key is `_`-prefixed, so app_hash and
    /// the state root are untouched; two nodes with different tiers still
    /// commit byte-identical state.
    ///
    /// Returns the number of keys removed (payload + timestamp + txres).
    pub fn prune_sidecars(
        &mut self,
        heights: &[u64],
        txhashes: &[String],
        new_floor: u64,
    ) -> PulsarResult<usize> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let mut removed = 0usize;
        for h in heights {
            for prefix in [BLOCK_PAYLOAD_KEY_PREFIX, BLOCK_TIMESTAMP_KEY_PREFIX] {
                let key = format!("{}{}", prefix, h);
                Item::<Vec<u8>>::new(&key).remove(&mut writer, &meter)?;
                removed += 1;
            }
        }
        for hash in txhashes {
            let key = format!("{}{}", TX_RESPONSE_KEY_PREFIX, hash);
            Item::<Vec<u8>>::new(&key).remove(&mut writer, &meter)?;
            removed += 1;
        }
        PRUNE_FLOOR.save(&mut writer, &meter, &new_floor)?;
        writer.commit(&meter)?;
        Ok(removed)
    }

    pub fn finality_prune_floor(&self) -> u64 {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let result = FINALITY_PRUNE_FLOOR
            .may_load(&reader, &meter)
            .ok()
            .flatten()
            .unwrap_or(0);
        reader.abort();
        result
    }

    pub fn prune_finality(&mut self, heights: &[u64], new_floor: u64) -> PulsarResult<usize> {
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        let mut removed = 0usize;
        for h in heights {
            for prefix in [BLOCK_CERTIFICATE_KEY_PREFIX, BLOCK_PROPOSAL_KEY_PREFIX] {
                let key = format!("{}{}", prefix, h);
                Item::<Vec<u8>>::new(&key).remove(&mut writer, &meter)?;
                removed += 1;
            }
        }
        FINALITY_PRUNE_FLOOR.save(&mut writer, &meter, &new_floor)?;
        writer.commit(&meter)?;
        Ok(removed)
    }

    /// The latest committed state root (Merkle root over all non-`'_'` KV
    /// entries), as stored by the most recent `finalize_block`/`init`.
    /// `propose()` reads this to fill `BlockPayload.state_root`.
    /// Returns `None` before the first block is committed.
    pub fn state_root(&self) -> Option<[u8; 32]> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();
        let result = STATE_ROOT.may_load(&reader, &meter).ok().flatten();
        reader.abort();
        result
    }

    /// Compute the Merkle root over all committed application state.
    ///
    /// Iterates every KV entry in the store, skipping `'_'`-prefixed sidecar
    /// keys (certificates, proposals, timestamps, payloads, the state root
    /// itself — the same exclusion `FastHasher` uses for app_hash), and
    /// builds a domain-separated binary Merkle tree over the sorted entries:
    ///
    ///   leaf = sha256(0x00 || key || value)
    ///   node = sha256(0x01 || left || right)   (odd nodes promote unchanged)
    ///
    /// The empty tree hashes to sha256 of the empty input. This MUST match
    /// the verifier in `contracts/light-client/src/merkle.rs` byte-for-byte.
    ///
    /// Cost is O(state size) per call — fine at devnet scale; the upgrade
    /// path is a versioned Merkle store (JMT/IAVL-style) when state grows.
    pub fn compute_state_root(&self) -> PulsarResult<[u8; 32]> {
        let reader = self.storage.reader();
        let root = state_root_over(&reader);
        reader.abort();
        root
    }

    /// Rebuild the in-memory state tree from committed state — the one
    /// O(state) scan, paid at startup and after a snapshot import instead of
    /// every block (INC-exec-lag-idx2: the per-block scan was the wedge).
    fn rebuild_state_tree(&mut self) -> PulsarResult<()> {
        let reader = self.storage.reader();
        let meter = GasMeter::infinite();
        let mut entries: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
        for entry in consensus_entries(&reader, &meter)? {
            let (key, value) = entry?;
            let leaf = leaf_hash(&key, &value);
            entries.push((key, leaf));
        }
        reader.abort();
        // This scan saw all of committed state, so it also knows which wasm
        // blobs are committed.
        self.logic.wasm.note_code_committed(crate::wasm::Wasm::code_checksums_among(
            entries.iter().map(|(key, _)| key.as_slice()),
        ));
        let tree = StateTree::from_sorted_entries(entries).map_err(|_| {
            StdError::generic_err("storage returned consensus keys out of order")
        })?;
        self.state_tree = Some(tree);
        Ok(())
    }

    /// Write the state tree's keys and leaf hashes to `path`, so the next
    /// start can load them instead of scanning and hashing all of state
    /// (`load_state_tree_snapshot`). Meant for a clean shutdown: the file
    /// describes committed state at the moment it is written and is only
    /// accepted while that is still the committed state. Returns `false`
    /// when there is no tree to write.
    ///
    /// Layout: magic, height (u64 LE), root, key count (u64 LE), then per
    /// key a u32 LE length, the key, and its 32-byte leaf hash; last, the
    /// SHA-256 of everything before it. Written to a temporary file, synced
    /// and renamed, so a partial file is never found under `path`.
    pub fn save_state_tree_snapshot(&self, path: &std::path::Path) -> std::io::Result<bool> {
        use std::io::Write;
        let (Some(tree), Some(data)) = (self.state_tree.as_ref(), self.data.as_ref()) else {
            return Ok(false);
        };
        let temporary_path = path.with_extension("tmp");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&temporary_path)?);
        let mut checksum = Sha256::new();
        let mut write = |bytes: &[u8]| -> std::io::Result<()> {
            checksum.update(bytes);
            file.write_all(bytes)
        };
        write(STATE_TREE_SNAPSHOT_MAGIC)?;
        write(&data.block.height.to_le_bytes())?;
        write(&tree.root())?;
        write(&(tree.key_count() as u64).to_le_bytes())?;
        for (key, leaf) in tree.entries() {
            write(&(key.len() as u32).to_le_bytes())?;
            write(key)?;
            write(leaf)?;
        }
        let checksum: [u8; 32] = checksum.finalize().into();
        file.write_all(&checksum)?;
        let file = file.into_inner().map_err(|error| error.into_error())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary_path, path)?;
        Ok(true)
    }

    /// Load a tree written by `save_state_tree_snapshot`. The file is used
    /// only if its checksum holds, its height is the committed height, and
    /// the root of the tree built from it equals the committed
    /// `_state_root`; in every other case it is ignored and the tree is
    /// built by scanning state as before. The file is removed either way —
    /// it is stale as soon as the next block commits. Returns whether the
    /// tree was taken from the file.
    pub fn load_state_tree_snapshot(&mut self, path: &std::path::Path) -> bool {
        let loaded = self.read_state_tree_snapshot(path);
        let _ = std::fs::remove_file(path);
        match loaded {
            Some(tree) => {
                self.logic
                    .wasm
                    .note_code_committed(crate::wasm::Wasm::code_checksums_among(
                        tree.entries().map(|(key, _)| key),
                    ));
                self.state_tree = Some(tree);
                true
            }
            None => false,
        }
    }

    fn read_state_tree_snapshot(&self, path: &std::path::Path) -> Option<StateTree> {
        use std::io::Read;
        let committed_height = self.data.as_ref()?.block.height;
        let committed_root = self.state_root()?;
        let mut file = std::io::BufReader::new(std::fs::File::open(path).ok()?);
        let mut checksum = Sha256::new();
        let mut read = |length: usize| -> Option<Vec<u8>> {
            let mut bytes = vec![0u8; length];
            file.read_exact(&mut bytes).ok()?;
            checksum.update(&bytes);
            Some(bytes)
        };
        if read(STATE_TREE_SNAPSHOT_MAGIC.len())? != STATE_TREE_SNAPSHOT_MAGIC {
            return None;
        }
        let height = u64::from_le_bytes(read(8)?.try_into().ok()?);
        let root: [u8; 32] = read(32)?.try_into().ok()?;
        if height != committed_height || root != committed_root {
            return None;
        }
        let key_count = u64::from_le_bytes(read(8)?.try_into().ok()?);
        let mut entries: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
        for _ in 0..key_count {
            let key_length = u32::from_le_bytes(read(4)?.try_into().ok()?) as usize;
            if key_length > STATE_TREE_SNAPSHOT_MAX_KEY_BYTES {
                return None;
            }
            let key = read(key_length)?;
            let leaf: [u8; 32] = read(32)?.try_into().ok()?;
            entries.push((key, leaf));
        }
        let expected_checksum: [u8; 32] = checksum.finalize().into();
        let mut stored_checksum = [0u8; 32];
        file.read_exact(&mut stored_checksum).ok()?;
        if stored_checksum != expected_checksum {
            return None;
        }
        let tree = StateTree::from_sorted_entries(entries).ok()?;
        (tree.root() == committed_root).then_some(tree)
    }

    /// Returns the wall-clock ms spent rebuilding the tree (0 when it was
    /// already built) so callers can attribute the cold-path cost.
    fn ensure_state_tree(&mut self) -> PulsarResult<u64> {
        if self.state_tree.is_none() {
            let start = std::time::Instant::now();
            self.rebuild_state_tree()?;
            return Ok(start.elapsed().as_millis() as u64);
        }
        Ok(0)
    }

    /// Persist the root of committed state to the `_state_root` sidecar
    /// item. Called at `init` (post-genesis) and after a snapshot import.
    fn store_state_root(&mut self) -> PulsarResult<()> {
        let _ = self.ensure_state_tree()?;
        let root = self.state_tree.as_ref().expect("state tree ensured above").root();
        let meter = GasMeter::infinite();
        let mut writer = self.storage.writer();
        STATE_ROOT.save(&mut writer, &meter, &root)?;
        writer.commit(&meter)?;
        Ok(())
    }

    /// Build a Merkle membership proof for `key` over the latest committed
    /// state, all within one storage snapshot (the reported `state_height`
    /// comes from `LAST_BLOCK` in the same reader, so it always matches the
    /// proven state even if a block commits mid-request).
    ///
    /// Returns `None` if the key does not exist in committed state
    /// (non-membership proofs are not supported — they need a versioned
    /// tree; see BLS_LIGHT_CLIENT_SPEC §8).
    ///
    /// The proof verifies against `BlockPayload.state_root` of the block at
    /// `state_height + 1` — the relayer fetches that payload via the
    /// `Block` RPC and assembles the contract-side proof.
    pub fn state_proof(&self, key: &[u8]) -> PulsarResult<Option<StateProof>> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();

        // Height at snapshot time — read from the same reader as the leaves
        // so the proof and the height can never disagree.
        let state_height = LAST_BLOCK
            .may_load(&reader, &meter)?
            .map(|b| b.height)
            .unwrap_or(0);

        // Fast path: the tree already holds every level, so the path is a
        // lookup. The value comes from the same reader as the height, and
        // its leaf hash must equal the tree's leaf — otherwise fall through
        // to the full scan, which depends only on this reader.
        if let Some(tree) = self.state_tree.as_ref() {
            let value = reader.get(&meter, key)?;
            match (tree.proof(key), value) {
                (Some(proof), Some(value)) if proof.leaf == leaf_hash(key, &value) => {
                    reader.abort();
                    return Ok(Some(StateProof {
                        state_height,
                        key: key.to_vec(),
                        value,
                        leaf_index: proof.leaf_index as u64,
                        siblings: proof.siblings,
                    }));
                }
                (None, None) => {
                    reader.abort();
                    return Ok(None);
                }
                _ => {}
            }
        }

        let iter = consensus_entries(&reader, &meter)?;

        let mut leaves: Vec<[u8; 32]> = Vec::new();
        let mut found: Option<(usize, Vec<u8>)> = None;
        for entry in iter {
            let (k, v) = entry?;
            if k.first() == Some(&b'_') {
                continue; // sidecar keys are not consensus state
            }
            if k == key {
                found = Some((leaves.len(), v.clone()));
            }
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(&k);
            h.update(&v);
            leaves.push(h.finalize().into());
        }
        reader.abort();

        let (leaf_index, value) = match found {
            Some(f) => f,
            None => return Ok(None),
        };

        Ok(Some(StateProof {
            state_height,
            key: key.to_vec(),
            value,
            leaf_index: leaf_index as u64,
            siblings: merkle_path(&leaves, leaf_index),
        }))
    }

    /// One-pass state-sync snapshot export: streams all committed
    /// consensus KV (excluding `_` sidecar keys — the same filter
    /// `state_root_over` uses) into length-prefixed `[key_len|key|val_len|val]`
    /// records packed into ≤ `SNAPSHOT_CHUNK_TARGET` chunks with per-chunk
    /// sha256.
    ///
    /// Chunking is a transport detail, not a proof scheme — the flat
    /// sorted-leaf Merkle means the joiner authenticates the WHOLE dump
    /// with one `state_root` recomputation (docs/STATE_SYNC.md §3).
    /// Per-chunk checksums are corruption detection only.
    ///
    /// Height, records and `state_root` all come from the SAME storage
    /// reader, so the export can never disagree with itself if a block
    /// commits mid-request.
    pub fn snapshot_export(&self) -> PulsarResult<SnapshotExport> {
        let meter = GasMeter::infinite();
        let reader = self.storage.reader();

        let height = LAST_BLOCK
            .may_load(&reader, &meter)?
            .map(|b| b.height)
            .unwrap_or(0);

        let iter = consensus_entries(&reader, &meter)?;
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        let mut chunks: Vec<SnapshotChunk> = Vec::new();
        let mut cur: Vec<u8> = Vec::new();

        for entry in iter {
            let (key, value) = entry?;
            if key.first() == Some(&b'_') {
                continue; // sidecar keys are not consensus state
            }
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(&key);
            h.update(&value);
            leaves.push(h.finalize().into());

            let rec_len = 4 + key.len() + 4 + value.len();
            if cur.len() + rec_len > SNAPSHOT_CHUNK_TARGET && !cur.is_empty() {
                chunks.push(compress_chunk(std::mem::take(&mut cur))?);
            }
            cur.extend_from_slice(&(key.len() as u32).to_le_bytes());
            cur.extend_from_slice(&key);
            cur.extend_from_slice(&(value.len() as u32).to_le_bytes());
            cur.extend_from_slice(&value);
        }
        reader.abort();

        if !cur.is_empty() || chunks.is_empty() {
            chunks.push(compress_chunk(cur)?);
        }

        Ok(SnapshotExport {
            height,
            state_root: merkle_root_parallel(leaves),
            format: SNAPSHOT_FORMAT_V2,
            chunks,
        })
    }

    /// State-sync adopt step (joiner side — docs/STATE_SYNC.md §4).
    ///
    /// `records` is the full decoded chunk stream fetched via
    /// `/layer.statesync.v1.Query/LoadSnapshotChunk`; `expected_root` MUST
    /// be the `state_root` from a BLS-certified `BlockPayload` — never
    /// the snapshot metadata itself. The whole-dump root check runs
    /// BEFORE any write: a mismatch means the dump is doctored and
    /// nothing is imported.
    ///
    /// On success all KV land in ONE storage commit together with
    /// `LAST_BLOCK` at `block` and the `app/state` sidecar, `self.data`
    /// is populated, and the `_state_root` sidecar is recomputed — the
    /// same tail-of-commit invariants `finalize_block` maintains, so a
    /// restart loads cleanly and consensus resumes at `block.height + 1`.
    /// `tip_payload` is the serialized consensus `BlockPayload` for the
    /// block at `block.height` — REQUIRED: `LayerNode` links the executed
    /// tip via `get_block_payload(height)` (`_block_payload:` sidecar is
    /// `_`-prefixed and therefore NOT part of the dump). Without it the
    /// parent-digest chain can never reach the adopted tip and execution
    /// wedges on the first finalized block.
    pub fn snapshot_import(
        &mut self,
        block: BlockInfo,
        records: &[(Vec<u8>, Vec<u8>)],
        expected_root: &[u8; 32],
        tip_payload: &[u8],
    ) -> PulsarResult<()> {
        // The state tree can be taken straight from the verified records
        // (no second scan of the imported state) when the records are
        // exactly what a scan would return: strictly ascending consensus
        // keys, written into a store that held no consensus key before.
        let records_are_scan_ordered = records
            .iter()
            .all(|(key, _)| key.first() != Some(&b'_'))
            && records.windows(2).all(|pair| pair[0].0 < pair[1].0);
        // Leaf hashes in record order, kept only when that is already the
        // sorted order the root is defined over.
        let leaves: Vec<[u8; 32]> = if records_are_scan_ordered {
            let leaves: Vec<[u8; 32]> = records
                .iter()
                .map(|(key, value)| leaf_hash(key, value))
                .collect();
            if merkle_root_parallel(leaves.clone()) != *expected_root {
                return Err(StdError::generic_err(
                    "snapshot root mismatch — refusing to adopt state",
                )
                .into());
            }
            leaves
        } else {
            if !verify_snapshot_root(records, expected_root) {
                return Err(StdError::generic_err(
                    "snapshot root mismatch — refusing to adopt state",
                )
                .into());
            }
            Vec::new()
        };
        let store_was_empty = {
            let reader = self.storage.reader();
            let empty = consensus_entries(&reader, &GasMeter::infinite())?
                .next()
                .is_none();
            reader.abort();
            empty
        };

        let mut writer = self.storage.writer();
        let meter = GasMeter::infinite();
        for (k, v) in records {
            writer.set(&meter, k, v)?;
        }
        LAST_BLOCK.save(&mut writer, &meter, &block)?;
        let key = format!("{}{}", BLOCK_PAYLOAD_KEY_PREFIX, block.height);
        let payload_item: Item<Vec<u8>> = Item::new(&key);
        payload_item.save(&mut writer, &meter, &tip_payload.to_vec())?;
        writer.commit(&meter)?;

        // app/state comes from the dump — if it is missing, the dump was
        // not produced by snapshot_export and we refuse to continue.
        self.load_from_storage().map_err(|e| {
            StdError::generic_err(format!("snapshot import: state load failed: {e}"))
        })?;
        self.state_tree = None; // imported writes bypassed the tracker
        self.logic.wasm.forget_committed_code();
        self.consensus_state_changed();
        if records_are_scan_ordered && store_was_empty {
            let entries: Vec<(Vec<u8>, [u8; 32])> = records
                .iter()
                .map(|(key, _)| key.clone())
                .zip(leaves)
                .collect();
            if let Ok(tree) = StateTree::from_sorted_entries(entries) {
                // Same leaves in the same order as the check above, so the
                // same root; anything else falls back to the scan.
                if tree.root() == *expected_root {
                    self.logic
                        .wasm
                        .note_code_committed(crate::wasm::Wasm::code_checksums_among(
                            records.iter().map(|(key, _)| key.as_slice()),
                        ));
                    self.state_tree = Some(tree);
                }
            }
        }
        self.store_state_root()?;
        Ok(())
    }

    #[cfg(test)]
    pub fn copy_storage_to_memory(&self) -> layer_storage::MemoryStore {
        layer_storage::MemoryStore::import(&self.storage.reader(), None).unwrap()
    }
}

const SIDECAR_PREFIX: &[u8] = b"_";
const SIDECAR_PREFIX_END: &[u8] = b"`";

fn consensus_entries<'a>(
    store: &'a dyn ReadonlyStorage,
    meter: &'a GasMeter,
) -> PulsarResult<impl Iterator<Item = layer_std::GasResult<cosmwasm_std::Record>> + 'a> {
    let below = store.range(meter, None, Some(SIDECAR_PREFIX), cosmwasm_std::Order::Ascending)?;
    let above = store.range(meter, Some(SIDECAR_PREFIX_END), None, cosmwasm_std::Order::Ascending)?;
    Ok(below.chain(above))
}

/// State root over every non-sidecar (`'_'`-prefixed keys excluded) entry of
/// `store`, in ascending key order. Works over a reader (committed state) or
/// a writer (state including its uncommitted writes).
fn state_root_over(store: &dyn ReadonlyStorage) -> PulsarResult<[u8; 32]> {
    let meter = GasMeter::infinite();
    let iter = consensus_entries(store, &meter)?;
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    for entry in iter {
        let (key, value) = entry?;
        if key.first() == Some(&b'_') {
            continue; // sidecar keys are not consensus state
        }
        leaves.push(leaf_hash(&key, &value));
    }
    Ok(merkle_root(&leaves))
}

/// Per-block write tracker: wraps the block transaction and records the
/// final op (set/remove) for every non-sidecar key, so the incremental
/// root index can apply the block's mutations without re-reading
/// committed state. Reads delegate to the inner writer — tracked writes
/// stay visible to callers exactly as before. `as_ref`/`as_mut` return
/// `self` (not the inner writer) so nothing bypasses tracking.
struct TrackingWriter<W: Transaction> {
    inner: W,
    dirty: std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// When recording: every set/remove passed to `inner`, in order,
    /// sidecar keys included — enough to rebuild the same transaction.
    operations: Option<Vec<StorageOperation>>,
}

impl<W: Transaction> TrackingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            dirty: std::collections::BTreeMap::new(),
            operations: None,
        }
    }

    /// Start keeping the ordered write log (for a block being staged).
    fn record_operations(&mut self) {
        self.operations = Some(Vec::new());
    }
}

impl<W: Transaction> ReadonlyStorage for TrackingWriter<W> {
    fn abort(self) {
        self.inner.abort()
    }

    fn get(&self, meter: &GasMeter, key: &[u8]) -> layer_std::GasResult<Option<Vec<u8>>> {
        self.inner.get(meter, key)
    }

    fn range<'a>(
        &'a self,
        meter: &'a GasMeter,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
        order: cosmwasm_std::Order,
    ) -> layer_std::GasResult<Box<dyn Iterator<Item = layer_std::GasResult<cosmwasm_std::Record>> + 'a>>
    {
        self.inner.range(meter, start, end, order)
    }
}

impl<W: Transaction> Storage for TrackingWriter<W> {
    fn set(&mut self, meter: &GasMeter, key: &[u8], value: &[u8]) -> layer_std::GasResult<()> {
        self.inner.set(meter, key, value)?;
        if let Some(operations) = self.operations.as_mut() {
            operations.push(StorageOperation::Set {
                key: key.to_vec(),
                value: value.to_vec(),
            });
        }
        if key.first() != Some(&b'_') {
            self.dirty.insert(key.to_vec(), Some(value.to_vec()));
        }
        Ok(())
    }

    fn remove(&mut self, meter: &GasMeter, key: &[u8]) -> layer_std::GasResult<()> {
        self.inner.remove(meter, key)?;
        if let Some(operations) = self.operations.as_mut() {
            operations.push(StorageOperation::Remove { key: key.to_vec() });
        }
        if key.first() != Some(&b'_') {
            self.dirty.insert(key.to_vec(), None);
        }
        Ok(())
    }

    fn as_ref(&self) -> &dyn ReadonlyStorage {
        self
    }
}

impl<W: Transaction> Transaction for TrackingWriter<W> {
    fn commit(self, meter: &GasMeter) -> layer_std::GasResult<()> {
        self.inner.commit(meter)
    }

    fn as_mut(&mut self) -> &mut dyn Storage {
        self
    }
}

/// Snapshot wire format — bump if the record/chunk layout changes.
pub const SNAPSHOT_FORMAT_V1: u32 = 1;

/// V2: chunk `data` is zstd-compressed (level 3) before transmission; the
/// per-chunk sha256 checksum covers the COMPRESSED bytes exactly as they
/// travel. Decompressed content is byte-identical to the V1 record stream,
/// so the joiner's whole-dump merkle authentication is unchanged. RC22
/// archive compression — donor transfer cost was the joiner-sync bottleneck.
pub const SNAPSHOT_FORMAT_V2: u32 = 2;

/// Upper bound on one chunk's decompressed size. Honest chunks target
/// SNAPSHOT_CHUNK_TARGET (8 MiB) pre-compression and a record is never
/// split, so a chunk can exceed the target by one large record — 64 MiB
/// covers any plausible single state value while still bounding a
/// malicious donor's decompression bomb.
pub const SNAPSHOT_CHUNK_MAX_DECOMPRESSED: usize = 64 * 1024 * 1024;

/// Chunk payloads stay below this; a record is never split across chunks.
pub const SNAPSHOT_CHUNK_TARGET: usize = 8 * 1024 * 1024;

/// One transport chunk of a state-sync snapshot, stored in V2 form.
#[derive(Clone)]
pub struct SnapshotChunk {
    /// zstd-compressed record stream `[key_len u32le | key | val_len u32le
    /// | val]*`, keys ascending, `_`-prefixed sidecar keys excluded.
    pub data: Vec<u8>,
    /// sha256(data) — corruption detection only; authentication is the
    /// whole-dump `state_root` check on the joiner.
    pub checksum: [u8; 32],
    /// Length of the uncompressed record stream, so a donor can advertise
    /// the V1 transfer size without decompressing every chunk.
    pub raw_len: u64,
}

impl SnapshotChunk {
    /// Wire bytes and checksum for `format`. V2 serves the stored
    /// compressed bytes; V1 decompresses (bounded) and checksums the raw
    /// record stream, which is exactly what an RC21 joiner verifies and
    /// decodes. Any other format is unsupported.
    pub fn to_wire(&self, format: u32) -> PulsarResult<(Vec<u8>, [u8; 32])> {
        match format {
            SNAPSHOT_FORMAT_V2 => Ok((self.data.clone(), self.checksum)),
            SNAPSHOT_FORMAT_V1 => {
                let raw = zstd::bulk::Decompressor::new()
                    .and_then(|mut d| d.decompress(&self.data, SNAPSHOT_CHUNK_MAX_DECOMPRESSED))
                    .map_err(|e| {
                        StdError::generic_err(format!("snapshot chunk decompress failed: {e}"))
                    })?;
                let checksum = Sha256::digest(&raw).into();
                Ok((raw, checksum))
            }
            other => Err(StdError::generic_err(format!(
                "unsupported snapshot format {other}"
            ))
            .into()),
        }
    }
}

/// Formats a donor can serve from one stored export, in the order they
/// are advertised. V1 MUST stay last: RC21 joiners pick the offer with
/// `max_by_key(height)`, which returns the LAST maximum, so listing V1
/// last makes an un-upgraded joiner fetch the raw format it can decode.
/// RC22+ joiners pick the highest format they support at the top height.
pub const SNAPSHOT_FORMATS_SERVED: [u32; 2] = [SNAPSHOT_FORMAT_V2, SNAPSHOT_FORMAT_V1];

/// Exported state-sync snapshot: metadata + transport chunks.
#[derive(Clone)]
pub struct SnapshotExport {
    /// Committed height the snapshot was taken at.
    pub height: u64,
    /// `state_root` recomputed over the exported records (same storage
    /// snapshot as the records themselves).
    pub state_root: [u8; 32],
    /// Format the chunks are stored in (`SNAPSHOT_FORMAT_V2`). Donors also
    /// serve V1 on request via `SnapshotChunk::to_wire`.
    pub format: u32,
    /// Transport chunks, in order.
    pub chunks: Vec<SnapshotChunk>,
}

impl SnapshotExport {
    /// Total wire bytes of a full transfer in `format`.
    pub fn wire_bytes(&self, format: u32) -> u64 {
        match format {
            SNAPSHOT_FORMAT_V1 => self.chunks.iter().map(|c| c.raw_len).sum(),
            _ => self.chunks.iter().map(|c| c.data.len() as u64).sum(),
        }
    }
}

/// zstd-compress one chunk's record stream for wire transmission (V2).
/// The checksum covers the compressed bytes — verification is over what
/// actually traveled, and corruption detection semantics are unchanged.
fn compress_chunk(raw: Vec<u8>) -> PulsarResult<SnapshotChunk> {
    let data = zstd::bulk::compress(&raw, 3)
        .map_err(|e| StdError::generic_err(format!("snapshot chunk compress failed: {e}")))?;
    Ok(SnapshotChunk {
        checksum: Sha256::digest(&data).into(),
        raw_len: raw.len() as u64,
        data,
    })
}

/// Decode one wire chunk honoring its advertised format: V1 is the raw
/// record stream, V2 is zstd-compressed. Decompression is bounded by
/// SNAPSHOT_CHUNK_MAX_DECOMPRESSED so a malicious donor cannot trivially
/// memory-bomb a joiner. The checksum has already been verified over the
/// wire bytes by the caller — this is format handling, not authentication.
pub fn decode_snapshot_chunk_wire(
    data: &[u8],
    format: u32,
) -> PulsarResult<Vec<(Vec<u8>, Vec<u8>)>> {
    if format >= SNAPSHOT_FORMAT_V2 {
        let raw = zstd::bulk::Decompressor::new()
            .and_then(|mut d| d.decompress(data, SNAPSHOT_CHUNK_MAX_DECOMPRESSED))
            .map_err(|e| {
                StdError::generic_err(format!("snapshot chunk decompress failed: {e}"))
            })?;
        decode_snapshot_chunk(&raw)
    } else {
        decode_snapshot_chunk(data)
    }
}

/// Decode one snapshot chunk's records — the joiner side of the wire
/// format. Kept next to the encoder so the layout has exactly one
/// definition.
pub fn decode_snapshot_chunk(data: &[u8]) -> PulsarResult<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(StdError::generic_err("snapshot record: truncated key length").into());
        }
        let klen = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        rest = &rest[4..];
        if rest.len() < klen {
            return Err(StdError::generic_err("snapshot record: truncated key").into());
        }
        let key = rest[..klen].to_vec();
        rest = &rest[klen..];
        if rest.len() < 4 {
            return Err(StdError::generic_err("snapshot record: truncated value length").into());
        }
        let vlen = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        rest = &rest[4..];
        if rest.len() < vlen {
            return Err(StdError::generic_err("snapshot record: truncated value").into());
        }
        out.push((key, rest[..vlen].to_vec()));
        rest = &rest[vlen..];
    }
    Ok(out)
}

/// The joiner's whole-dump authentication: sort records by key (canonical
/// leaf order), recompute the Merkle root, compare to the `state_root`
/// extracted from a BLS-certified `BlockPayload`. One check authenticates
/// every byte — any missing, extra, or tampered record shifts the root.
pub fn verify_snapshot_root(records: &[(Vec<u8>, Vec<u8>)], expected_root: &[u8; 32]) -> bool {
    let mut sorted: Vec<&(Vec<u8>, Vec<u8>)> = records.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let leaves: Vec<[u8; 32]> = sorted
        .iter()
        .map(|(k, v)| {
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(k);
            h.update(v);
            h.finalize().into()
        })
        .collect();
    merkle_root_parallel(leaves) == *expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RC17 equivalence KAT: the incremental index + dirty-merge root must
    /// be byte-identical to the full `state_root_over` scan over the same
    /// post-write state — across inserts, updates, deletes, repeated
    /// writes to one key, deletes of absent keys, and sidecar keys.
    #[test]
    fn incremental_root_matches_full_scan() {
        use layer_storage::MemoryStore;
        let store = MemoryStore::default();
        let meter = GasMeter::infinite();
        {
            let mut w = store.writer();
            for i in 0u32..200 {
                let key = format!("key/{:04}", i).into_bytes();
                w.set(&meter, &key, format!("v{i}").as_bytes()).unwrap();
            }
            w.set(&meter, b"_sidecar/x", b"excluded").unwrap();
            w.commit(&meter).unwrap();
        }
        // committed-state tree — mirrors rebuild_state_tree
        let mut tree = {
            let reader = store.reader();
            let entries: Vec<(Vec<u8>, [u8; 32])> = consensus_entries(&reader, &meter)
                .unwrap()
                .map(|entry| {
                    let (key, value) = entry.unwrap();
                    let leaf = leaf_hash(&key, &value);
                    (key, leaf)
                })
                .collect();
            reader.abort();
            StateTree::from_sorted_entries(entries).unwrap()
        };
        // mixed write batch through TrackingWriter
        let mut tw = TrackingWriter::new(store.writer());
        tw.set(&meter, b"key/0003", b"updated").unwrap();
        tw.set(&meter, b"key/0500", b"new").unwrap();
        tw.remove(&meter, b"key/0007").unwrap();
        tw.set(&meter, b"key/0003", b"updated2").unwrap();
        tw.remove(&meter, b"key/9999").unwrap();
        tw.set(&meter, b"_sidecar/new", b"tracked-out").unwrap();
        let update = tree.prepare(&tw.dirty);
        let scanned = state_root_over(&tw).unwrap();
        assert_eq!(update.root(), scanned);
        // after commit + install, the tree root equals a fresh scan
        tw.commit(&meter).unwrap();
        tree.install(update).unwrap();
        let rescanned = {
            let reader = store.reader();
            let r = state_root_over(&reader).unwrap();
            reader.abort();
            r
        };
        assert_eq!(tree.root(), rescanned);
    }

    use bytes::Bytes;
    use cosmwasm_std::{coin, coins, to_json_binary, Binary, Timestamp};
    use hex_literal::hex;

    use layer_std::api::{TmPubKey, ValidatorUpdate};
    use layer_std::response::{
        AccountResponse, AuthQueryResponse, BalanceResponse, BankQueryResponse,
    };
    use layer_std::{
        must_id, AccountId, AuthQuery, BankMsg, BankQuery, FeeInfo, Msg, PubKey, SignedTx,
        SigningInfo,
    };
    use layer_storage::MemoryStore;

    use crate::genesis::{BankAccount, WasmParams};
    use crate::sm::AppConfig;

    fn mock_init(genesis: &GenesisState) -> InitChainRequest {
        let app_state = to_json_binary(genesis).unwrap();
        InitChainRequest {
            time: Timestamp::from_nanos(1_673_194_026_078_305_426),
            chain_id: "junoclaw-1".into(),
            consensus_params: Default::default(),
            validators: vec![ValidatorUpdate {
                pub_key: TmPubKey::Ed25519(vec![123u8; 32]),
                power: 1_000_000,
            }],
            app_state,
            initial_height: 1,
        }
    }

    #[test]
    fn transaction_workflow_memory() {
        let storage = MemoryStore::default();
        transaction_workflow(storage, "/tmp/slay3r/transaction_workflow_memory");
    }

    #[cfg(feature = "rocksdb")]
    #[test]
    fn transaction_workflow_rocksdb() {
        // always delete, ignore "does not exist" error
        let path = "/tmp/slay3r-test-rocksdb";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        // create rocksdb store and run same tests
        let storage = layer_storage::RockStore::open(path);
        // Its own wasm cache directory: sharing one with the memory variant,
        // which runs at the same time, crashed the test binary with SIGBUS
        // in 8 of 40 runs of the pair.
        transaction_workflow(storage, "/tmp/slay3r/transaction_workflow_rocksdb");
    }

    /// Measurement, not a pass/fail test: what the per-block root cost was
    /// before RC17 (`state_root_over`: read every key and value from
    /// storage, hash every leaf, hash the tree) against what RC17 left
    /// (copy every cached leaf hash, hash the tree), on RocksDB.
    ///
    ///   cargo test --release -p layer-app -p slay3rd --features layer-app/rocksdb \
    ///     -- --ignored --nocapture measure_pre_rc17
    #[cfg(feature = "rocksdb")]
    #[test]
    #[ignore]
    fn measure_pre_rc17_scan_versus_rc17_root() {
        for key_count in [100_000u64, 1_000_000] {
            let path = format!("/tmp/slay3r-measure-pre-rc17-{key_count}");
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            let store = layer_storage::RockStore::open(&path);
            let meter = GasMeter::infinite();
            let value = [7u8; 64];
            let keys_per_commit = 50_000u64;
            let mut next_key = 0u64;
            while next_key < key_count {
                let mut writer = store.writer();
                for number in next_key..(next_key + keys_per_commit).min(key_count) {
                    let key = format!("bank/balances/account/{number:018}");
                    writer.set(&meter, key.as_bytes(), &value).unwrap();
                }
                writer.commit(&meter).unwrap();
                next_key += keys_per_commit;
            }

            // Pre-RC17: the whole thing, every block.
            let reader = store.reader();
            let _warm = state_root_over(&reader).unwrap();
            let started = std::time::Instant::now();
            let scanned_root = state_root_over(&reader).unwrap();
            let pre_rc17 = started.elapsed();

            // Storage read + leaf hashing alone (what RC17 moved to startup).
            let started = std::time::Instant::now();
            let index: std::collections::BTreeMap<Vec<u8>, [u8; 32]> =
                consensus_entries(&reader, &meter)
                    .unwrap()
                    .map(|entry| {
                        let (key, value) = entry.unwrap();
                        let leaf = leaf_hash(&key, &value);
                        (key, leaf)
                    })
                    .collect();
            let index_build = started.elapsed();
            reader.abort();

            // RC17 per block: copy every leaf hash out of the index, hash the tree.
            let started = std::time::Instant::now();
            let leaves: Vec<[u8; 32]> = index.values().copied().collect();
            let rc17_root = merkle_root(&leaves);
            let rc17 = started.elapsed();
            assert_eq!(rc17_root, scanned_root);

            println!("MEASURE keys={key_count} (RocksDB, 40-byte keys, 64-byte values)");
            println!("MEASURE   pre-RC17 per-block root (scan + leaves + tree): {pre_rc17:?}");
            println!("MEASURE   RC17 per-block root (cached leaves + tree):     {rc17:?}");
            println!("MEASURE   RC17 one-time index build at startup:           {index_build:?}");
            let _ = std::fs::remove_dir_all(&path);
        }
    }

    /// Everything storage holds, sidecars and the legacy app hash included.
    fn storage_dump<T: PersistentStorage + 'static>(app: &App<T>) -> Vec<(Vec<u8>, Vec<u8>)> {
        let meter = GasMeter::infinite();
        let reader = app.storage.reader();
        let dump = reader
            .range(&meter, None, None, cosmwasm_std::Order::Ascending)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect();
        reader.abort();
        dump
    }

    /// A chain with one committed empty block, and a second block carrying
    /// a real signed bank transfer ready to run.
    fn chain_with_pending_transfer<T: PersistentStorage + 'static>(
        storage: T,
        cache_path: &str,
    ) -> (App<T>, Block) {
        let sender = must_id("juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx");
        let recipient = must_id("juno1y5hl7x8hxl72dc9gu920eaz6l7vhl0luag99fr");
        let sender_key = PubKey::Secp256k1(Binary::from(
            hex!("034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c70290").as_slice(),
        ));
        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: sender.to_string(),
                balance: coins(2_000_000_000, "ujclaw"),
            }],
            wasm: WasmParams {
                gov_account: sender.to_string(),
            },
        };
        let mut app = App::new(storage, StateMachine::new(&AppConfig::new(cache_path)));
        app.init(mock_init(&genesis)).unwrap();
        app.finalize_block(Block {
            txs: vec![],
            height: 1,
            time: Timestamp::from_seconds(1690406618),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        })
        .unwrap();
        let transfer = SignedTx {
            msgs: vec![Msg::Bank(BankMsg::Send {
                sender: sender.clone(),
                recipient,
                amount: coins(2_000_000, "ujclaw"),
            })],
            signer: sender,
            signing_info: SigningInfo {
                message_hash: Binary::from(
                    hex!("6d368a4b8436e0b19a2d06069e0b70086ba7c40e91a9d04d31946c10346d79a9")
                        .as_slice(),
                ),
                sequence: 0,
                pubkey: Some(sender_key),
                signature: Binary::from(hex!("e5367dc058d8942bddc453eb1b61119bf71186693d8fd0f1683ff7a1b4666e3b67d32f3ddf52360e365099f72b2417a9d6034883032ad1ac97b48f73e754351c").as_slice()),
            },
            fee: FeeInfo {
                fee: Some(coin(2500, "ujclaw")),
                gas_limit: 100000,
            },
            timeout_height: None,
            raw_tx: Bytes::from("Some text here"),
        };
        let block = Block {
            txs: vec![Tx::Signed(transfer)],
            height: 2,
            time: Timestamp::from_seconds(1690406620),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        };
        (app, block)
    }

    fn clone_block(block: &Block) -> Block {
        Block {
            txs: block.txs.clone(),
            height: block.height,
            time: block.time,
            proposer_address: block.proposer_address.clone(),
            last_votes: vec![],
            certificate: None,
        }
    }

    fn empty_block(height: u64, seconds: u64) -> Block {
        Block {
            txs: vec![],
            height,
            time: Timestamp::from_seconds(seconds),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        }
    }

    /// Committing a block from its staged execution must leave storage
    /// byte-for-byte as executing it at finalization does — every key,
    /// sidecars and the legacy rolling app hash included — and return the
    /// same response. Sidecar commits between staging and finalization (tx
    /// responses, certificates) must not matter.
    fn staged_commit_equals_direct_execution<T: PersistentStorage + 'static>(
        direct_storage: T,
        staged_storage: T,
        name: &str,
    ) {
        let identity = [7u8; 32];
        let payload = b"consensus payload bytes".to_vec();

        let (mut direct, block) =
            chain_with_pending_transfer(direct_storage, &format!("/tmp/slay3r/{name}-direct"));
        let direct_response = direct
            .finalize_block_with_payload(clone_block(&block), Some(payload.clone()))
            .unwrap();
        assert!(direct_response.tx_results[0].is_ok());

        let (mut staged, _) =
            chain_with_pending_transfer(staged_storage, &format!("/tmp/slay3r/{name}-staged"));
        let before_staging = storage_dump(&staged);
        let staged_root = staged.stage_finalize_block(clone_block(&block), identity).unwrap();
        assert_eq!(staged_root.to_vec(), direct_response.app_hash);
        // Staging commits nothing and moves nothing.
        assert_eq!(storage_dump(&staged), before_staging);
        assert_eq!(staged.info().unwrap().height, 1);

        // A sidecar write lands in between, on both chains.
        staged.set_tx_response("AB", b"earlier response").unwrap();
        direct.set_tx_response("AB", b"earlier response").unwrap();

        let staged_response = staged
            .finalize_staged_block_with_payload(clone_block(&block), Some(payload.clone()), identity)
            .unwrap();
        assert!(staged.staged_blocks.is_empty());
        assert_eq!(
            format!("{:?}", staged_response.events),
            format!("{:?}", direct_response.events)
        );
        assert_eq!(
            format!("{:?}", staged_response.tx_results),
            format!("{:?}", direct_response.tx_results)
        );
        assert_eq!(staged_response.app_hash, direct_response.app_hash);
        assert_eq!(storage_dump(&staged), storage_dump(&direct));
        assert_eq!(staged.storage.app_hash(), direct.storage.app_hash());
        assert_eq!(staged.state_root(), direct.state_root());
        assert_eq!(staged.state_root(), Some(staged.compute_state_root().unwrap()));
        assert_eq!(staged.get_block_payload(2), Some(payload));
        assert_eq!(staged.info().unwrap().height, 2);

        // The in-memory tree followed: the next block agrees too.
        let next_direct = direct.finalize_block(empty_block(3, 1690406622)).unwrap();
        let next_staged = staged.finalize_block(empty_block(3, 1690406622)).unwrap();
        assert_eq!(next_staged.app_hash, next_direct.app_hash);
        assert_eq!(storage_dump(&staged), storage_dump(&direct));
        assert_eq!(staged.state_root(), Some(staged.compute_state_root().unwrap()));
    }

    #[test]
    fn staged_commit_equals_direct_execution_memory() {
        staged_commit_equals_direct_execution(
            MemoryStore::default(),
            MemoryStore::default(),
            "staged-commit-memory",
        );
    }

    #[cfg(feature = "rocksdb")]
    #[test]
    fn staged_commit_equals_direct_execution_rocksdb() {
        let open = |path: &str| {
            let _ = std::fs::remove_dir_all(path);
            std::fs::create_dir_all(path).unwrap();
            layer_storage::RockStore::open(path)
        };
        staged_commit_equals_direct_execution(
            open("/tmp/slay3r-test-staged-direct"),
            open("/tmp/slay3r-test-staged-staged"),
            "staged-commit-rocksdb",
        );
    }

    /// A staged block is never used for anything but the block it is, on
    /// the state it ran against: another identity, or a different block
    /// committed first, both fall back to normal execution with the result
    /// a chain that never staged anything gets.
    #[test]
    fn staged_block_is_dropped_when_it_does_not_apply() {
        let payload = b"consensus payload bytes".to_vec();

        // Another identity: the block executes normally.
        let (mut plain, block) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/staged-drop-plain");
        plain
            .finalize_block_with_payload(clone_block(&block), Some(payload.clone()))
            .unwrap();
        let (mut other_identity, _) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/staged-drop-other");
        other_identity
            .stage_finalize_block(empty_block(2, 1690406620), [1u8; 32])
            .unwrap();
        other_identity
            .finalize_staged_block_with_payload(clone_block(&block), Some(payload.clone()), [2u8; 32])
            .unwrap();
        assert!(other_identity.staged_blocks.is_empty());
        assert_eq!(storage_dump(&other_identity), storage_dump(&plain));

        // A sibling is finalized instead: the staged block is gone, and
        // presenting its identity later executes normally (and is refused
        // as a wrong height, exactly as without staging).
        let (mut sibling_plain, _) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/staged-drop-sib-a");
        sibling_plain.finalize_block(empty_block(2, 1690406620)).unwrap();
        let (mut sibling, _) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/staged-drop-sib-b");
        sibling.stage_finalize_block(clone_block(&block), [3u8; 32]).unwrap();
        sibling.finalize_block(empty_block(2, 1690406620)).unwrap();
        assert!(sibling.staged_blocks.is_empty());
        assert_eq!(storage_dump(&sibling), storage_dump(&sibling_plain));
        assert!(sibling
            .finalize_staged_block_with_payload(clone_block(&block), Some(payload), [3u8; 32])
            .is_err());
        assert_eq!(storage_dump(&sibling), storage_dump(&sibling_plain));
    }

    /// Staging a sibling keeps the block staged before it: finalizing the
    /// earlier one still commits from its staged execution, and the result
    /// is what a chain that never staged anything gets.
    #[test]
    fn staging_a_sibling_keeps_the_earlier_staged_block() {
        let payload = b"consensus payload bytes".to_vec();
        let (mut plain, block) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/staged-multi-plain");
        let plain_response = plain
            .finalize_block_with_payload(clone_block(&block), Some(payload.clone()))
            .unwrap();

        let (mut staged, _) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/staged-multi-staged");
        staged.stage_finalize_block(clone_block(&block), [1u8; 32]).unwrap();
        staged
            .stage_finalize_block(empty_block(2, 1690406620), [2u8; 32])
            .unwrap();
        assert_eq!(staged.staged_blocks.len(), 2);
        let generation_before = staged.consensus_state_generation;
        let staged_response = staged
            .finalize_staged_block_with_payload(clone_block(&block), Some(payload), [1u8; 32])
            .unwrap();
        // Committed without a second execution: one generation step, and
        // nothing staged survives the commit.
        assert_eq!(staged.consensus_state_generation, generation_before + 1);
        assert!(staged.staged_blocks.is_empty());
        assert_eq!(staged_response.app_hash, plain_response.app_hash);
        assert_eq!(staged_response.tx_results.len(), plain_response.tx_results.len());
        assert_eq!(storage_dump(&staged), storage_dump(&plain));

        // The list is bounded.
        let (mut bounded, _) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/staged-multi-bound");
        for identity in 0..(MAX_STAGED_BLOCKS as u8 + 3) {
            bounded
                .stage_finalize_block(empty_block(2, 1690406620), [identity; 32])
                .unwrap();
        }
        assert_eq!(bounded.staged_blocks.len(), MAX_STAGED_BLOCKS);
    }

    /// A tree saved at shutdown and loaded at the next start is the tree a
    /// scan builds; a file for any other state, or a damaged one, is ignored.
    #[test]
    fn state_tree_snapshot_roundtrip_and_rejection() {
        let directory = std::path::PathBuf::from("/tmp/slay3r/state-tree-snapshot");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("state-tree.snapshot");

        let (mut app, block) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/state-tree-snap-app");
        assert!(app.save_state_tree_snapshot(&path).unwrap());
        let saved = std::fs::read(&path).unwrap();
        let scanned_root = app.state_tree.as_ref().unwrap().root();

        // Same committed state: accepted, removed, and identical.
        app.state_tree = None;
        assert!(app.load_state_tree_snapshot(&path));
        assert!(!path.exists());
        assert_eq!(app.state_tree.as_ref().unwrap().root(), scanned_root);
        let loaded_response = app.finalize_block(clone_block(&block)).unwrap();
        let (mut plain, _) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/state-tree-snap-plain");
        let plain_response = plain.finalize_block(clone_block(&block)).unwrap();
        assert_eq!(loaded_response.app_hash, plain_response.app_hash);
        assert_eq!(storage_dump(&app), storage_dump(&plain));

        // The old file no longer describes committed state: ignored.
        std::fs::write(&path, &saved).unwrap();
        app.state_tree = None;
        assert!(!app.load_state_tree_snapshot(&path));
        assert!(app.state_tree.is_none());
        assert!(!path.exists());

        // A damaged file for the right state: ignored.
        let (mut damaged_app, _) =
            chain_with_pending_transfer(MemoryStore::default(), "/tmp/slay3r/state-tree-snap-bad");
        let mut damaged = saved.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0x01;
        std::fs::write(&path, &damaged).unwrap();
        damaged_app.state_tree = None;
        assert!(!damaged_app.load_state_tree_snapshot(&path));
        std::fs::write(&path, &saved[..saved.len() - 7]).unwrap();
        assert!(!damaged_app.load_state_tree_snapshot(&path));
        // And the intact file is accepted by a second app on the same state.
        std::fs::write(&path, &saved).unwrap();
        assert!(damaged_app.load_state_tree_snapshot(&path));
        assert_eq!(damaged_app.state_tree.as_ref().unwrap().root(), scanned_root);
    }

    /// A1 regression: the state root is computed inside the block commit and
    /// must equal a fresh post-commit computation; the payload sidecar lands
    /// in the same commit; neither sidecar affects app_hash.
    #[test]
    fn finalize_block_with_payload_is_atomic_and_consistent() {
        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
                balance: coins(1_000, "ujclaw"),
            }],
            wasm: WasmParams {
                gov_account: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
            },
        };
        let block = || Block {
            txs: vec![],
            height: 1,
            time: Timestamp::from_seconds(1690406618),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        };

        let mut with_payload = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/atomic_commit_a")),
        );
        with_payload.init(mock_init(&genesis)).unwrap();
        let res_a = with_payload
            .finalize_block_with_payload(block(), Some(b"payload-bytes".to_vec()))
            .unwrap();

        let mut plain = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/atomic_commit_b")),
        );
        plain.init(mock_init(&genesis)).unwrap();
        let res_b = plain.finalize_block(block()).unwrap();

        assert_eq!(
            with_payload.state_root(),
            Some(with_payload.compute_state_root().unwrap()),
            "in-commit state root must match post-commit recomputation"
        );
        assert_eq!(with_payload.get_block_payload(1), Some(b"payload-bytes".to_vec()));
        assert_eq!(plain.get_block_payload(1), None);
        assert_eq!(res_a.app_hash, res_b.app_hash, "payload sidecar must not affect app_hash");
        assert_eq!(with_payload.state_root(), plain.state_root());
    }

    /// Role-tier sidecar pruning: `prune_sidecars` removes `_payload/`,
    /// `_ts/` and `_txres/` for pruned heights, retains newer heights,
    /// advances `_prune_floor`, and never touches app_hash — the property
    /// that makes tier-by-role pruning consensus-safe.
    #[test]
    fn prune_sidecars_removes_old_heights_without_touching_consensus() {
        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
                balance: coins(1_000, "ujclaw"),
            }],
            wasm: WasmParams {
                gov_account: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
            },
        };
        let mut app = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/prune_sidecars")),
        );
        app.init(mock_init(&genesis)).unwrap();

        let mut app_hash = vec![];
        for h in 1..=3u64 {
            let res = app
                .finalize_block_with_payload(
                    Block {
                        txs: vec![],
                        height: h,
                        time: Timestamp::from_seconds(1690406618 + h),
                        proposer_address: vec![1u8; 32],
                        last_votes: vec![],
                        certificate: None,
                    },
                    Some(format!("payload-{h}").into_bytes()),
                )
                .unwrap();
            app.set_block_timestamp(h, 1690406618 + h).unwrap();
            app_hash = res.app_hash;
        }
        app.set_tx_response("DEADBEEF", b"txresp").unwrap();

        // Prune heights 1 and 2 (floor = 2), keep 3.
        let removed = app
            .prune_sidecars(&[1, 2], &["DEADBEEF".to_string()], 2)
            .unwrap();

        assert_eq!(removed, 5, "2 payloads + 2 timestamps + 1 txres");
        assert_eq!(app.get_block_payload(1), None);
        assert_eq!(app.get_block_payload(2), None);
        assert_eq!(app.get_block_payload(3), Some(b"payload-3".to_vec()));
        assert_eq!(app.get_block_timestamp(1), None);
        assert_eq!(app.get_block_timestamp(3), Some(1690406621));
        assert_eq!(app.get_tx_response("DEADBEEF"), None);
        assert_eq!(app.prune_floor(), 2);
        assert_eq!(
            app.app_hash(),
            app_hash,
            "pruning '_' sidecar keys must not change app_hash"
        );
    }

    #[test]
    fn prune_finality_removes_old_records_without_touching_consensus() {
        let genesis = GenesisState {
            bank: vec![],
            wasm: WasmParams {
                gov_account: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
            },
        };
        let mut app = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/prune_finality")),
        );
        app.init(mock_init(&genesis)).unwrap();

        let mut app_hash = vec![];
        for h in 1..=3u64 {
            let res = app
                .finalize_block(Block {
                    txs: vec![],
                    height: h,
                    time: Timestamp::from_seconds(1690406618 + h),
                    proposer_address: vec![1u8; 32],
                    last_votes: vec![],
                    certificate: None,
                })
                .unwrap();
            app.set_block_finality(h, vec![h as u8; 4], vec![h as u8; 8], 1690406618 + h)
                .unwrap();
            app_hash = res.app_hash;
        }
        assert_eq!(app.finality_prune_floor(), 0);

        let removed = app.prune_finality(&[1, 2], 2).unwrap();

        assert_eq!(removed, 4, "2 certificates + 2 proposals");
        assert_eq!(app.get_block_certificate(1), None);
        assert_eq!(app.get_block_proposal(2), None);
        assert_eq!(app.get_block_certificate(3), Some(vec![3u8; 4]));
        assert_eq!(app.get_block_proposal(3), Some(vec![3u8; 8]));
        assert_eq!(app.get_block_timestamp(1), Some(1690406619));
        assert_eq!(app.finality_prune_floor(), 2);
        assert_eq!(app.app_hash(), app_hash);
    }

    // this emulates the run of a transaction being submitted
    // query account + balances
    // run simulate
    // run check_tx
    // run finalize_block
    // query account + balances for update
    fn transaction_workflow<T: PersistentStorage + 'static>(storage: T, cache_path: &str) {
        let sender = must_id("juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx");
        let recipient = must_id("juno1y5hl7x8hxl72dc9gu920eaz6l7vhl0luag99fr");
        let denom: &str = "ujclaw";

        let expected_gas = 16_000u64;

        // assert the proper pubkey for the account
        let sender_key = PubKey::Secp256k1(Binary::from(
            hex!("034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c70290").as_slice(),
        ));
        assert_eq!(sender, sender_key.account_id().unwrap());

        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: sender.to_string(),
                balance: coins(2_000_000_000, denom),
            }],
            wasm: WasmParams {
                gov_account: sender.to_string(),
            },
        };
        // TODO: remove from App args, build inside (with config)
        let logic = StateMachine::new(&AppConfig::new(cache_path));
        let request = mock_init(&genesis);

        // create the app
        let mut app = App::new(storage, logic);
        app.init(request).unwrap();

        // first empty block
        let block = Block {
            txs: vec![],
            height: 1,
            time: Timestamp::from_seconds(1690406618),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        };
        app.finalize_block(block).unwrap();

        // query the sender account
        assert_balance(&app, &sender, denom, 2_000_000_000);
        assert_balance(&app, &recipient, denom, 0);

        // query the sender account
        let acct = query_account(&app, &sender);
        assert_eq!(
            acct,
            AccountResponse::External {
                address: sender.clone(),
                pubkey: None,
                sequence: 0
            }
        );

        // simulate to calculate gas
        let mut tx = SignedTx {
            msgs: vec![Msg::Bank(BankMsg::Send {
                sender: sender.clone(),
                recipient: recipient.clone(),
                amount: coins(2_000_000, denom),
            })],
            signer: must_id("juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx"),
            signing_info: SigningInfo {
                message_hash: Binary::from(
                    hex!("6d368a4b8436e0b19a2d06069e0b70086ba7c40e91a9d04d31946c10346d79a9")
                        .as_slice(),
                ),
                sequence: 0,
                pubkey: Some(sender_key.clone()),
                signature: Binary::from(b""),
            },
            fee: FeeInfo {
                fee: None,
                gas_limit: 0,
            },
            timeout_height: None,
            raw_tx: Bytes::from("Some text here"),
        };
        let sim = Query::Simulate(Tx::Signed(tx.clone()));
        let sim_res = app.query(sim).unwrap();
        let gas_used = match sim_res {
            QueryResponse::<PulsarError>::Simulate(TxResult {
                gas:
                    GasInfo {
                        gas_used,
                        gas_wanted,
                    },
                ..
            }) => {
                assert_eq!(gas_wanted, layer_std::api::DEFAULT_BLOCK_GAS);
                gas_used
            }
            x => panic!("Expected SimulateResponse, got {:?}", x),
        };
        // check gas range
        println!("gas used: {}", gas_used);
        assert!(gas_used > expected_gas);
        assert!(gas_used < expected_gas + 2000);

        // create proper tx (from cosmjs)
        tx.fee = FeeInfo {
            fee: Some(coin(2500, "ujclaw")),
            gas_limit: 100000,
        };
        tx.signing_info.signature = Binary::from(hex!("e5367dc058d8942bddc453eb1b61119bf71186693d8fd0f1683ff7a1b4666e3b67d32f3ddf52360e365099f72b2417a9d6034883032ad1ac97b48f73e754351c").as_slice());

        // pass via check_tx
        app.check_tx(Tx::Signed(tx.clone())).result.unwrap();

        // execute in finalize_block (next height)
        let block = Block {
            txs: vec![Tx::Signed(tx)],
            height: 2,
            time: Timestamp::from_seconds(1690406620),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        };
        let block_res = app.finalize_block(block).unwrap();
        assert_eq!(block_res.tx_results.len(), 1);
        let tx_res = &block_res.tx_results[0];
        // TODO: more checks
        assert!(tx_res.is_ok());
        // check gas range
        let gas_used = tx_res.gas.gas_used;
        println!("gas used: {:?}", gas_used);
        assert!(gas_used > expected_gas);
        assert!(gas_used < expected_gas + 2000);

        // check balances updated (note sender deducts 2500 in gas fees)
        assert_balance(&app, &sender, denom, 1_997_997_500);
        assert_balance(&app, &recipient, denom, 2_000_000);

        // check account set
        let acct = query_account(&app, &sender);
        assert_eq!(
            acct,
            AccountResponse::External {
                address: sender,
                pubkey: Some(sender_key),
                sequence: 1
            }
        );
    }

    fn assert_balance<T: PersistentStorage + 'static>(
        app: &App<T>,
        account: &AccountId,
        denom: &str,
        amount: u128,
    ) {
        let result = app
            .query(
                BankQuery::Balance {
                    address: account.clone(),
                    denom: denom.to_string(),
                }
                .into(),
            )
            .unwrap();
        assert_eq!(
            result,
            BankQueryResponse::Balance(BalanceResponse {
                amount: coin(amount, denom)
            })
            .into()
        );
    }

    fn query_account<T: PersistentStorage + 'static>(
        app: &App<T>,
        account: &AccountId,
    ) -> AccountResponse {
        let result = app
            .query(
                AuthQuery::Account {
                    address: account.clone(),
                }
                .into(),
            )
            .unwrap();
        match result {
            QueryResponse::Auth(AuthQueryResponse::Account(res)) => res,
            x => panic!("Exected AccountResponse, got {:?}", x),
        }
    }

    /// timeout_height: a tx is valid through the given height and expired
    /// strictly above it — enforced identically in check_tx and deliver.
    #[test]
    fn timeout_height_is_enforced() {
        let sender = must_id("juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx");
        let recipient = must_id("juno1y5hl7x8hxl72dc9gu920eaz6l7vhl0luag99fr");
        let denom = "ujclaw";

        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: sender.to_string(),
                balance: coins(1_000_000, denom),
            }],
            wasm: WasmParams {
                gov_account: sender.to_string(),
            },
        };
        let logic = StateMachine::new(&AppConfig::new("/tmp/slay3r/timeout_height"));
        let mut app = App::new(MemoryStore::default(), logic);
        app.init(mock_init(&genesis)).unwrap();

        let block = Block {
            txs: vec![],
            height: 1,
            time: Timestamp::from_seconds(1690406618),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        };
        app.finalize_block(block).unwrap();
        // committed height is now 1

        let mk_tx = |timeout_height: Option<u64>| {
            Tx::Signed(SignedTx {
                msgs: vec![Msg::Bank(BankMsg::Send {
                    sender: sender.clone(),
                    recipient: recipient.clone(),
                    amount: coins(1, denom),
                })],
                signer: sender.clone(),
                signing_info: SigningInfo {
                    message_hash: Binary::from(vec![0u8; 32]),
                    sequence: 0,
                    pubkey: Some(PubKey::Secp256k1(Binary::from(
                        hex!("034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c70290")
                            .as_slice(),
                    ))),
                    signature: Binary::from(b""),
                },
                fee: FeeInfo {
                    fee: None,
                    gas_limit: 0,
                },
                timeout_height,
                raw_tx: Bytes::from("x"),
            })
        };

        // expired in check_tx: committed height 1 > timeout_height 0
        let err = app.check_tx(mk_tx(Some(0))).result.unwrap_err();
        assert!(
            err.to_string().contains("expired"),
            "expected TxExpired, got {err}"
        );

        // boundary: timeout_height == committed height is still valid — the
        // tx must pass the expiry check and fail later (empty signature)
        let err = app.check_tx(mk_tx(Some(1))).result.unwrap_err();
        assert!(
            !err.to_string().contains("expired"),
            "tx at timeout_height boundary must not expire, got {err}"
        );

        // deliver path: the same boundary tx expires one height later
        let block = Block {
            txs: vec![mk_tx(Some(1))],
            height: 2,
            time: Timestamp::from_seconds(1690406620),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        };
        let res = app.finalize_block(block).unwrap();
        assert_eq!(res.tx_results.len(), 1);
        let tx_res = &res.tx_results[0];
        assert!(!tx_res.is_ok(), "expired tx must fail in deliver");
        let err = tx_res.result.as_ref().unwrap_err().to_string();
        assert!(
            err.contains("expired"),
            "deliver must surface TxExpired, got {err}"
        );
    }

    #[test]
    fn test_set_and_get_block_certificate() {
        let storage = MemoryStore::default();
        let logic = StateMachine::new(&AppConfig::new("/tmp/slay3r/cert_test"));
        let mut app = App::new(storage, logic);

        let genesis = GenesisState {
            bank: vec![],
            wasm: WasmParams {
                gov_account: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
            },
        };
        let request = mock_init(&genesis);
        app.init(request).unwrap();

        // Finalize block 1 so the App has a block at height 1
        let block = Block {
            txs: vec![],
            height: 1,
            time: Timestamp::from_seconds(1690406618),
            proposer_address: vec![1u8; 32],
            last_votes: vec![],
            certificate: None,
        };
        app.finalize_block(block).unwrap();

        // No certificate stored yet for block 1
        assert_eq!(app.get_block_certificate(1), None);

        // Store a certificate for block 1 (simulating the Reporter path)
        let fake_cert = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04];
        app.set_block_certificate(1, fake_cert.clone()).unwrap();

        // Retrieve and verify it matches what was stored
        assert_eq!(app.get_block_certificate(1), Some(fake_cert));

        // Block 2 has no certificate (no Reporter fired for it yet)
        assert_eq!(app.get_block_certificate(2), None);
    }

    #[test]
    fn test_set_and_get_tx_response() {
        let storage = MemoryStore::default();
        let logic = StateMachine::new(&AppConfig::new("/tmp/slay3r/txres_test"));
        let mut app = App::new(storage, logic);

        // Miss before any write.
        assert_eq!(app.get_tx_response("ABCD"), None);

        let encoded = vec![0x08, 0x07, 0x12, 0x04, 0xAA, 0xBB, 0xCC, 0xDD];
        app.set_tx_response("ABCDEF", &encoded).unwrap();
        assert_eq!(app.get_tx_response("ABCDEF"), Some(encoded));

        // Independent hashes miss; overwriting the same key updates in place.
        assert_eq!(app.get_tx_response("1234"), None);
        let updated = vec![0x01, 0x02];
        app.set_tx_response("ABCDEF", &updated).unwrap();
        assert_eq!(app.get_tx_response("ABCDEF"), Some(updated));
    }

    #[test]
    fn state_root_scan_skips_sidecar_range() {
        let storage = MemoryStore::default();
        let meter = GasMeter::infinite();
        let keys: [&[u8]; 11] = [
            b"\x00", b"A", b"^", b"^\xff", b"_", b"_cert/1", b"_\xff\xff", b"`", b"`a", b"a",
            b"\xff\xff",
        ];
        let mut writer = storage.writer();
        for (i, key) in keys.into_iter().enumerate() {
            writer.set(&meter, key, &[i as u8]).unwrap();
        }
        writer.commit(&meter).unwrap();

        let reader = storage.reader();
        let expected: Vec<(Vec<u8>, Vec<u8>)> = reader
            .range(&meter, None, None, cosmwasm_std::Order::Ascending)
            .unwrap()
            .map(Result::unwrap)
            .filter(|(k, _)| k.first() != Some(&b'_'))
            .collect();
        let scanned: Vec<(Vec<u8>, Vec<u8>)> = consensus_entries(&reader, &meter)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(expected.len(), 8);
        assert_eq!(scanned, expected);

        let leaves: Vec<[u8; 32]> = expected
            .iter()
            .map(|(k, v)| {
                let mut h = Sha256::new();
                h.update([0x00u8]);
                h.update(k);
                h.update(v);
                h.finalize().into()
            })
            .collect();
        assert_eq!(state_root_over(&reader).unwrap(), merkle_root(&leaves));
        reader.abort();
    }

    /// Proofs served from the stored tree must be identical to the ones the
    /// full scan builds, for every key in state, and a key that is not in
    /// state must get no proof on either path.
    #[test]
    fn state_proof_from_tree_matches_full_scan() {
        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
                balance: coins(1_000, "ujclaw"),
            }],
            wasm: WasmParams {
                gov_account: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
            },
        };
        let mut app = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/state_proof_tree_test")),
        );
        app.init(mock_init(&genesis)).unwrap();
        assert!(app.state_tree.is_some(), "init builds the tree");

        let keys: Vec<Vec<u8>> = {
            let meter = GasMeter::infinite();
            let reader = app.storage.reader();
            let keys = consensus_entries(&reader, &meter)
                .unwrap()
                .map(|entry| entry.unwrap().0)
                .collect();
            reader.abort();
            keys
        };
        assert!(!keys.is_empty());

        let from_tree: Vec<_> = keys
            .iter()
            .map(|key| app.state_proof(key).unwrap().expect("key is in state"))
            .collect();
        assert!(app.state_proof(b"no such key").unwrap().is_none());

        // Same questions answered by the scan.
        app.state_tree = None;
        let root = app.compute_state_root().unwrap();
        for (key, tree_proof) in keys.iter().zip(&from_tree) {
            let scan_proof = app.state_proof(key).unwrap().expect("key is in state");
            assert_eq!(tree_proof.state_height, scan_proof.state_height);
            assert_eq!(tree_proof.value, scan_proof.value);
            assert_eq!(tree_proof.leaf_index, scan_proof.leaf_index);
            assert_eq!(tree_proof.siblings, scan_proof.siblings);

            // And the proof folds to the committed root.
            let mut node = leaf_hash(key, &tree_proof.value);
            let mut position = tree_proof.leaf_index;
            for sibling in &tree_proof.siblings {
                if let Some(sibling) = sibling {
                    let mut hasher = Sha256::new();
                    hasher.update([0x01u8]);
                    if position % 2 == 0 {
                        hasher.update(node);
                        hasher.update(sibling);
                    } else {
                        hasher.update(sibling);
                        hasher.update(node);
                    }
                    node = hasher.finalize().into();
                }
                position /= 2;
            }
            assert_eq!(node, root);
        }
        assert!(app.state_proof(b"no such key").unwrap().is_none());
    }

    /// One commit for a block's tx responses: first record for a hash wins,
    /// against earlier blocks and within the batch.
    #[test]
    fn tx_responses_batch_keeps_first_record() {
        let mut app = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/tx_response_batch_test")),
        );
        app.set_tx_response("AA", b"original").unwrap();
        app.set_tx_responses_keep_first(&[
            ("AA".to_string(), "AA".to_string(), b"replacement".to_vec()),
            ("BB".to_string(), "BB".to_string(), b"first".to_vec()),
            ("BB".to_string(), "BB".to_string(), b"second".to_vec()),
        ])
        .unwrap();
        assert_eq!(app.get_tx_response("AA").unwrap(), b"original");
        assert_eq!(app.get_tx_response("BB").unwrap(), b"first");
        app.set_tx_responses_keep_first(&[]).unwrap();
        assert!(app.get_tx_response("CC").is_none());
    }

    /// State-sync export: chunk round-trip decodes every record, the
    /// embedded root matches a fresh `compute_state_root`, and the
    /// joiner-side root check rejects tampered/dropped records while
    /// tolerating reshuffles (canonical key sort).
    #[test]
    fn snapshot_export_roundtrip_and_tamper_detection() {
        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
                balance: coins(1_000, "ujclaw"),
            }],
            wasm: WasmParams {
                gov_account: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
            },
        };
        let mut app = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/snapshot_export_test")),
        );
        app.init(mock_init(&genesis)).unwrap();

        let exp = app.snapshot_export().unwrap();
        assert_eq!(exp.format, SNAPSHOT_FORMAT_V2);
        assert!(!exp.chunks.is_empty());
        // embedded root equals the committed root
        assert_eq!(exp.state_root, app.compute_state_root().unwrap());
        // per-chunk checksums are real
        for c in &exp.chunks {
            let cksum: [u8; 32] = Sha256::digest(&c.data).into();
            assert_eq!(c.checksum, cksum);
        }

        // decode all records across chunk boundaries
        let mut records = Vec::new();
        for c in &exp.chunks {
            // the joiner's path: format-aware wire decode, not the raw decoder
            records.extend(decode_snapshot_chunk_wire(&c.data, exp.format).unwrap());
        }
        assert!(!records.is_empty(), "genesis must produce KV records");
        // no sidecar keys leaked into the dump
        assert!(records.iter().all(|(k, _)| k.first() != Some(&b'_')));

        // V1 serving for RC21 joiners: raw bytes, checksum over the raw
        // bytes, exact advertised length, and the raw decoder yields the
        // identical record stream the V2 path produced.
        let mut v1_records = Vec::new();
        for c in &exp.chunks {
            let (raw, cksum) = c.to_wire(SNAPSHOT_FORMAT_V1).unwrap();
            assert_eq!(raw.len() as u64, c.raw_len);
            let expect: [u8; 32] = Sha256::digest(&raw).into();
            assert_eq!(cksum, expect);
            v1_records.extend(decode_snapshot_chunk(&raw).unwrap());
            let (v2_bytes, v2_cksum) = c.to_wire(SNAPSHOT_FORMAT_V2).unwrap();
            assert_eq!((v2_bytes, v2_cksum), (c.data.clone(), c.checksum));
        }
        assert_eq!(v1_records, records);
        assert_eq!(
            exp.wire_bytes(SNAPSHOT_FORMAT_V1),
            exp.chunks.iter().map(|c| c.raw_len).sum::<u64>()
        );
        assert!(exp.chunks[0].to_wire(99).is_err());

        // whole-dump root check: clean, shuffled, tampered, dropped
        assert!(verify_snapshot_root(&records, &exp.state_root));

        let mut shuffled = records.clone();
        shuffled.reverse();
        assert!(
            verify_snapshot_root(&shuffled, &exp.state_root),
            "canonical sort must tolerate record order"
        );

        let mut tampered = records.clone();
        tampered[0].1.push(0xFF);
        assert!(
            !verify_snapshot_root(&tampered, &exp.state_root),
            "tampered value must shift root"
        );

        let mut dropped = records.clone();
        dropped.pop();
        assert!(
            !verify_snapshot_root(&dropped, &exp.state_root),
            "missing record must shift root"
        );

        // decoder rejects truncation — through the wire path, since V2
        // chunks are compressed: a truncated zstd frame must fail
        // decompression before record parsing is even reached
        let truncated = &exp.chunks[0].data[..exp.chunks[0].data.len() - 1];
        assert!(
            exp.chunks[0].data.is_empty()
                || decode_snapshot_chunk_wire(truncated, exp.format).is_err(),
            "truncated chunk must fail decode"
        );
    }

    /// The joiner path: a fresh App adopts a verified snapshot, lands at
    /// the same state_root, and `info()` reflects the imported height —
    /// the same tail-of-commit state a `finalize_block` would leave.
    /// A doctored dump is refused without touching storage.
    #[test]
    fn snapshot_import_adopts_verified_state() {
        let genesis = GenesisState {
            bank: vec![BankAccount {
                address: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
                balance: coins(1_000, "ujclaw"),
            }],
            wasm: WasmParams {
                gov_account: "juno1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmdyychx".to_string(),
            },
        };
        let mut producer = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/snap_import_producer")),
        );
        producer.init(mock_init(&genesis)).unwrap();
        let exp = producer.snapshot_export().unwrap();

        let records: Vec<(Vec<u8>, Vec<u8>)> = exp
            .chunks
            .iter()
            .flat_map(|c| decode_snapshot_chunk_wire(&c.data, exp.format).unwrap())
            .collect();

        let block = cosmwasm_std::BlockInfo {
            height: exp.height,
            time: Timestamp::from_seconds(1690406618),
            chain_id: "junoclaw-1".to_string(),
        };

        // joiner: fresh, never inited
        let mut joiner = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/snap_import_joiner")),
        );
        assert!(joiner.info().is_none(), "joiner must start uninitialized");

        // doctored dump refused: mutate one record's value
        let mut doctored = records.clone();
        doctored[0].1.push(0xAA);
        assert!(joiner
            .snapshot_import(block.clone(), &doctored, &exp.state_root, b"tip-payload")
            .is_err());
        assert!(joiner.info().is_none(), "refused import must not set info");

        // honest dump adopts
        joiner
            .snapshot_import(block.clone(), &records, &exp.state_root, b"tip-payload")
            .unwrap();
        assert_eq!(joiner.info().unwrap().height, exp.height);
        // tip payload sidecar must be restored — LayerNode links the
        // executed tip's last_digest via get_block_payload(height).
        assert_eq!(
            joiner.get_block_payload(exp.height),
            Some(b"tip-payload".to_vec())
        );
        assert_eq!(
            joiner.compute_state_root().unwrap(),
            exp.state_root,
            "joiner must land on the same state root"
        );
        // app_hash is the content root, not the FastHasher lineage — a
        // state-synced joiner reports the same app_hash as the producer.
        assert_eq!(
            joiner.app_hash(),
            producer.app_hash(),
            "app_hash must converge across snapshot restore"
        );
        // exported over the joined state reproduces an identical dump
        let re = joiner.snapshot_export().unwrap();
        assert_eq!(re.state_root, exp.state_root);
        assert_eq!(re.height, exp.height);
        assert_eq!(re.chunks.len(), exp.chunks.len());
        for (a, b) in re.chunks.iter().zip(&exp.chunks) {
            assert_eq!(a.data, b.data);
        }

        // The tree was taken from the verified records, and it is the tree
        // a scan of the imported state builds: same root now, and the same
        // root as the producer after the next block.
        let imported_root = joiner
            .state_tree
            .as_ref()
            .expect("import builds the tree from its records")
            .root();
        joiner.state_tree = None;
        joiner.rebuild_state_tree().unwrap();
        assert_eq!(joiner.state_tree.as_ref().unwrap().root(), imported_root);
        let mut second_joiner = App::new(
            MemoryStore::default(),
            StateMachine::new(&AppConfig::new("/tmp/slay3r/snap_import_joiner_2")),
        );
        second_joiner
            .snapshot_import(block.clone(), &records, &exp.state_root, b"tip-payload")
            .unwrap();
        let next_seconds = block.time.seconds() + 5;
        let producer_next = producer
            .finalize_block(empty_block(exp.height + 1, next_seconds))
            .unwrap();
        let joiner_next = second_joiner
            .finalize_block(empty_block(exp.height + 1, next_seconds))
            .unwrap();
        assert_eq!(joiner_next.app_hash, producer_next.app_hash);
    }
}
