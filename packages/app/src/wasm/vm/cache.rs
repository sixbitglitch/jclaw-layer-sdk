use std::{collections::HashSet, fmt};

use cosmwasm_std::{Binary, Env, MessageInfo, Reply, Response};
use cosmwasm_std::Checksum;
use cosmwasm_vm::{
    call_execute, call_instantiate, call_migrate, call_query, call_reply, call_sudo,
    AnalysisReport, BackendError, Cache, CacheOptions, InstanceOptions, Size, VmError,
};
use layer_std::{AccountId, GasMeter};
use layer_storage::{prefixed_read, AppMeter, ReadonlyStorage, ScratchTx, Storage, WeakSubTx};

use crate::wasm::keeper::{contract_storage, CODE_BYTES, NAMESPACE_WASM};
use crate::StateMachine;

use super::backend::{make_backend, out_of_gas, VmApi, VmQuerier, VmStore};

const DEFAULT_CACHE_MB: usize = 500;
const DEFAULT_INSTANCE_MB: usize = 32;
const CAPABILITIES: &[&str] = &[
    "iterator",
    "staking",
    "stargate",
    "cosmwasm_1_1",
    "cosmwasm_1_2",
    "cosmwasm_1_3",
    "cosmwasm_1_4",
    "cosmwasm_2_0",
    // cosmwasm-std 2.3.2 emits requires_cosmwasm_2_1 / requires_cosmwasm_2_2
    // markers via feature unification; the 2.3.2 VM supports the full 2.x API
    // surface, so advertise them.
    "cosmwasm_2_1",
    "cosmwasm_2_2",
    // JunoClaw extension: BN254 (alt_bn128) host functions, ported into
    // lib/cosmwasm (v2.3.2 fork). Contracts built with the cosmwasm_2_3
    // feature emit `requires_cosmwasm_2_3` and import env.bn254_*.
    "cosmwasm_2_3",
];

// Changed by 1000 in 2.0 upgrade: https://github.com/CosmWasm/cosmwasm/pull/1884
const SDK_TO_WASMER_GAS_FACTOR: u64 = 150_000;

pub fn sdk_gas_to_wasmer(gas: u64) -> u64 {
    gas.saturating_mul(SDK_TO_WASMER_GAS_FACTOR)
}

pub fn wasmer_gas_to_sdk(gas: u64) -> u64 {
    gas / SDK_TO_WASMER_GAS_FACTOR
}

// DETERMINISM-SAFE: capabilities() is not called in certify/verify paths, only at VM
// instantiation (cache init). The HashSet returned here feeds into cosmwasm_vm's structural
// capability check — it is not iterated for consensus-affecting output. cosmwasm_vm's
// CacheOptions::new() requires impl Into<HashSet<String>>, so HashSet is kept at this boundary.
fn capabilities() -> HashSet<String> {
    CAPABILITIES.iter().map(|s| s.to_string()).collect()
}

thread_local! {
    /// Set while this thread runs a read-only query through `App::query`.
    static EXTERNAL_QUERY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Marks the current thread as running a read-only external query until dropped.
pub struct ExternalQueryScope(bool);

impl ExternalQueryScope {
    pub fn enter() -> Self {
        ExternalQueryScope(EXTERNAL_QUERY.with(|flag| flag.replace(true)))
    }
}

impl Drop for ExternalQueryScope {
    fn drop(&mut self) {
        EXTERNAL_QUERY.with(|flag| flag.set(self.0));
    }
}

pub struct VmCache {
    cache: Cache<VmApi, VmStore, VmQuerier>,
    /// Checksums that have passed the full check in `ensure_cached` in this
    /// process. Read only on the fast paths.
    warm: std::sync::RwLock<HashSet<[u8; 32]>>,
    /// Checksums whose `wasm/code_bytes` blob is known to be in COMMITTED
    /// state. Filled by the app from committed blocks and from its scan of
    /// committed state, never from a transaction's own uncommitted view, and
    /// cleared whenever committed state is replaced wholesale.
    committed: std::sync::RwLock<HashSet<[u8; 32]>>,
}

impl fmt::Debug for VmCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmCache").finish()
    }
}

impl VmCache {
    // TODO: make more args?
    pub fn init(cache_dir: &str) -> Self {
        let cache_options = CacheOptions::new(
            cache_dir,
            capabilities(),
            // The in-memory module cache only decides how many compiled
            // modules stay in RAM; modules that do not fit are loaded from
            // the on-disk cache. `JC_WASM_CACHE_MB` sizes it for the host.
            Size::mebi(
                std::env::var("JC_WASM_CACHE_MB")
                    .ok()
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .filter(|megabytes| *megabytes > 0)
                    .unwrap_or(DEFAULT_CACHE_MB),
            ),
            Size::mebi(DEFAULT_INSTANCE_MB),
        );
        let cache = unsafe { Cache::new(cache_options).unwrap() };
        VmCache {
            cache,
            warm: std::sync::RwLock::new(HashSet::new()),
            committed: std::sync::RwLock::new(HashSet::new()),
        }
    }

    pub fn store_code(&self, wasm: &[u8]) -> Result<(Checksum, AnalysisReport), VmError> {
        let checksum = self.cache.store_code(wasm, true, true)?;
        let analysis = self.cache.analyze(&checksum)?;
        Ok((checksum, analysis))
    }

    /// Ensure the module for `checksum` is materialized in the node-local VM
    /// cache, hydrating it from committed state (`wasm/code_bytes`) on miss.
    ///
    /// The cache dir is node-local and is COLD after a state-sync (snapshots
    /// carry the KV, not the dir). The committed blob is therefore the
    /// required source of truth: if it is absent we fail on EVERY node
    /// (deterministic), if present we `store_code` it and verify the derived
    /// checksum. Deliberately unmetered — cache warmth is node-local, so
    /// charging gas here would itself be a divergence.
    ///
    /// Root-cause fix for the 2026-10-02 h142867 divergence: a state-synced
    /// node failed `get_instance` on the first post-sync wasm tx while peers
    /// with warm caches succeeded -> divergent state root.
    pub(crate) fn ensure_cached(
        &self,
        storage: &dyn ReadonlyStorage,
        checksum: &Checksum,
    ) -> Result<(), VmError> {
        // Require the committed blob first — never depend on node-local cache
        // state alone, or warm/cold nodes disagree on tx outcome.

        // The full check loads the whole blob from state (a JSON integer
        // array several times the wasm's size) and re-hashes the cached file,
        // on every contract call. It is skipped only when its outcome is
        // already known to be `Ok` — see `on_fast_path`.
        if self.on_fast_path(checksum) {
            return Ok(());
        }
        self.full_check(storage, checksum)
    }

    /// True when this call may skip the full check.
    ///
    /// The full check answers two questions: is the blob in the state this
    /// call sees (consensus-relevant — absent must fail on every node), and
    /// is the node-local cache usable (node-local — repaired from the blob).
    ///
    /// * `warm`: the cache passed the full check in this process.
    /// * Blob presence: nothing ever deletes a `code_bytes` entry, so a blob
    ///   in committed state is in every view layered on it. `committed`
    ///   records exactly those. External queries only ever read committed
    ///   state and keep their earlier rule (`warm` alone).
    ///
    /// A checksum seen only in an uncommitted view (a StoreCode earlier in
    /// the same block, a simulation, check_tx) is not in `committed`, so it
    /// takes the full check. If the cache turns out damaged after all,
    /// callers retry through the full check (`get_instance` failure path).
    fn on_fast_path(&self, checksum: &Checksum) -> bool {
        <[u8; 32]>::try_from(checksum.as_slice()).is_ok_and(|key| {
            self.is_warm(&key)
                && (EXTERNAL_QUERY.with(|flag| flag.get()) || self.is_committed(&key))
        })
    }

    fn is_committed(&self, key: &[u8; 32]) -> bool {
        self.committed
            .read()
            .map(|committed| committed.contains(key))
            .unwrap_or(false)
    }

    /// Record that the blob for `checksum` is in committed state.
    pub(crate) fn note_code_committed(&self, checksum: [u8; 32]) {
        if self.is_committed(&checksum) {
            return;
        }
        if let Ok(mut committed) = self.committed.write() {
            committed.insert(checksum);
        }
    }

    /// Forget every committed-blob record: committed state is being replaced
    /// (reload, genesis, snapshot import).
    pub(crate) fn forget_committed_code(&self) {
        if let Ok(mut committed) = self.committed.write() {
            committed.clear();
        }
    }

    fn full_check(
        &self,
        storage: &dyn ReadonlyStorage,
        checksum: &Checksum,
    ) -> Result<(), VmError> {
        let reader = prefixed_read(storage, NAMESPACE_WASM);
        let key = <[u8; 32]>::try_from(checksum.as_slice()).ok();
        let blob = CODE_BYTES
            .load(&reader, &GasMeter::infinite(), checksum.as_slice())
            .map_err(|e| {
                VmError::from(BackendError::user_err(format!(
                    "wasm bytecode missing from state: {e}"
                )))
            })?;
        if self.cache.load_wasm(checksum).is_ok() {
            self.mark_warm(key);
            return Ok(());
        }
        let derived = self.cache.store_code(&blob, true, true)?;
        if derived != *checksum {
            return Err(VmError::from(BackendError::user_err(
                "hydrated wasm checksum mismatch — refusing to execute",
            )));
        }
        self.mark_warm(key);
        Ok(())
    }

    fn is_warm(&self, key: &[u8; 32]) -> bool {
        self.warm.read().map(|warm| warm.contains(key)).unwrap_or(false)
    }

    /// Takes the write lock only the first time a checksum is seen.
    fn mark_warm(&self, key: Option<[u8; 32]>) {
        let Some(key) = key else { return };
        if self.is_warm(&key) {
            return;
        }
        if let Ok(mut warm) = self.warm.write() {
            warm.insert(key);
        }
    }

    #[allow(dead_code)]
    pub fn load_code(&self, checksum: &Checksum) -> Result<Vec<u8>, VmError> {
        self.cache.load_wasm(checksum)
    }

    pub fn pin(&self, checksum: &Checksum) -> Result<(), VmError> {
        self.cache.pin(checksum)
    }

    pub fn unpin(&self, checksum: &Checksum) -> Result<(), VmError> {
        self.cache.unpin(checksum)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn instantiate(
        &self,
        checksum: &Checksum,
        env: &Env,
        info: &MessageInfo,
        msg: &[u8],
        global_storage: &mut dyn Storage,
        contract: &AccountId,
        meter: &GasMeter,
        sm: &StateMachine,
    ) -> (
        Result<Result<Response<super::CustomMsg>, String>, VmError>,
        u64,
    ) {
        // Hydrate from committed state if the node-local cache is cold
        // (e.g. after state-sync). Deterministic across nodes.
        let fast_path = self.on_fast_path(checksum);
        if let Err(e) = self.ensure_cached(global_storage.as_ref(), checksum) {
            return (Err(e), 0);
        }
        let gas_limit = sdk_gas_to_wasmer(meter.remaining());
        let options = InstanceOptions { gas_limit };

        // Create WeakSubTx that only holds readable access, so we can query underlying storage as contract is working
        let query = global_storage.as_ref();
        let mut wrap = WeakSubTx::new(query);
        let mut working = contract_storage(&mut wrap, contract);

        // SAFETY: backend consumed within this function; all pointed-to data lives on this stack frame
        let backend = unsafe { make_backend(sm, &mut working, query, meter, &env.block) };

        let mut instance = match self.cache.get_instance(checksum, backend, options) {
            Ok(i) => i,
            // The fast path trusted the node-local cache. If the code will not load,
            // run the check that was skipped (it rehydrates from state) and try once
            // more, so the call ends as it would have without the fast path.
            Err(_) if fast_path => {
                if let Err(e) = self.full_check(query, checksum) {
                    return (Err(e), 0);
                }
                // SAFETY: as above
                let backend =
                    unsafe { make_backend(sm, &mut working, query, meter, &env.block) };
                match self.cache.get_instance(checksum, backend, options) {
                    Ok(i) => i,
                    Err(e) => return (Err(e), 0),
                }
            }
            // No gas used yet
            Err(e) => return (Err(e), 0),
        };

        // execute the contract and get gas_used
        instance.set_storage_readonly(false);
        let result = call_instantiate(&mut instance, env, info, msg);
        let result = result.map(|x| x.into_result());
        let gas_used = wasmer_gas_to_sdk(instance.create_gas_report().used_internally);

        // commit or abort the open WeakSubTx
        match &result {
            Ok(Ok(_)) => {
                let ops = wrap.prepare();
                if let Err(e) = ops.commit(global_storage, meter).map_err(out_of_gas) {
                    return (Err(e.into()), gas_used);
                }
            }
            _ => working.abort(),
        };
        let _ = instance.recycle();

        (result, gas_used)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &self,
        checksum: &Checksum,
        env: &Env,
        info: &MessageInfo,
        msg: &[u8],
        global_storage: &mut dyn Storage,
        contract: &AccountId,
        meter: &GasMeter,
        sm: &StateMachine,
    ) -> (
        Result<Result<Response<super::CustomMsg>, String>, VmError>,
        u64,
    ) {
        // Hydrate from committed state if the node-local cache is cold
        // (e.g. after state-sync). Deterministic across nodes.
        let fast_path = self.on_fast_path(checksum);
        if let Err(e) = self.ensure_cached(global_storage.as_ref(), checksum) {
            return (Err(e), 0);
        }
        let gas_limit = sdk_gas_to_wasmer(meter.remaining());
        let options = InstanceOptions { gas_limit };

        // Create WeakSubTx that only holds readable access, so we can query underlying storage as contract is working
        let query = global_storage.as_ref();
        let mut wrap = WeakSubTx::new(query);
        let mut working = contract_storage(&mut wrap, contract);

        // SAFETY: backend consumed within this function; all pointed-to data lives on this stack frame
        let backend = unsafe { make_backend(sm, &mut working, query, meter, &env.block) };

        let mut instance = match self.cache.get_instance(checksum, backend, options) {
            Ok(i) => i,
            // The fast path trusted the node-local cache. If the code will not load,
            // run the check that was skipped (it rehydrates from state) and try once
            // more, so the call ends as it would have without the fast path.
            Err(_) if fast_path => {
                if let Err(e) = self.full_check(query, checksum) {
                    return (Err(e), 0);
                }
                // SAFETY: as above
                let backend =
                    unsafe { make_backend(sm, &mut working, query, meter, &env.block) };
                match self.cache.get_instance(checksum, backend, options) {
                    Ok(i) => i,
                    Err(e) => return (Err(e), 0),
                }
            }
            // No gas used yet
            Err(e) => return (Err(e), 0),
        };

        // execute the contract and get gas_used
        instance.set_storage_readonly(false);
        let result = call_execute(&mut instance, env, info, msg);
        let result = result.map(|x| x.into_result());
        let gas_used = wasmer_gas_to_sdk(instance.create_gas_report().used_internally);

        // commit or abort the open WeakSubTx
        match &result {
            Ok(Ok(_)) => {
                let ops = wrap.prepare();
                if let Err(e) = ops.commit(global_storage, meter).map_err(out_of_gas) {
                    return (Err(e.into()), gas_used);
                }
            }
            _ => working.abort(),
        };
        let _ = instance.recycle();

        (result, gas_used)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn migrate(
        &self,
        checksum: &Checksum,
        env: &Env,
        msg: &[u8],
        global_storage: &mut dyn Storage,
        contract: &AccountId,
        meter: &GasMeter,
        sm: &StateMachine,
    ) -> (
        Result<Result<Response<super::CustomMsg>, String>, VmError>,
        u64,
    ) {
        // Hydrate from committed state if the node-local cache is cold
        // (e.g. after state-sync). Deterministic across nodes.
        let fast_path = self.on_fast_path(checksum);
        if let Err(e) = self.ensure_cached(global_storage.as_ref(), checksum) {
            return (Err(e), 0);
        }
        let gas_limit = sdk_gas_to_wasmer(meter.remaining());
        let options = InstanceOptions { gas_limit };

        // Create WeakSubTx that only holds readable access, so we can query underlying storage as contract is working
        let query = global_storage.as_ref();
        let mut wrap = WeakSubTx::new(query);
        let mut working = contract_storage(&mut wrap, contract);

        // SAFETY: backend consumed within this function; all pointed-to data lives on this stack frame
        let backend = unsafe { make_backend(sm, &mut working, query, meter, &env.block) };

        let mut instance = match self.cache.get_instance(checksum, backend, options) {
            Ok(i) => i,
            // The fast path trusted the node-local cache. If the code will not load,
            // run the check that was skipped (it rehydrates from state) and try once
            // more, so the call ends as it would have without the fast path.
            Err(_) if fast_path => {
                if let Err(e) = self.full_check(query, checksum) {
                    return (Err(e), 0);
                }
                // SAFETY: as above
                let backend =
                    unsafe { make_backend(sm, &mut working, query, meter, &env.block) };
                match self.cache.get_instance(checksum, backend, options) {
                    Ok(i) => i,
                    Err(e) => return (Err(e), 0),
                }
            }
            // No gas used yet
            Err(e) => return (Err(e), 0),
        };

        // execute the contract and get gas_used
        instance.set_storage_readonly(false);
        let result = call_migrate(&mut instance, env, msg);
        let result = result.map(|x| x.into_result());
        let gas_used = wasmer_gas_to_sdk(instance.create_gas_report().used_internally);

        // commit or abort the open WeakSubTx
        match &result {
            Ok(Ok(_)) => {
                let ops = wrap.prepare();
                if let Err(e) = ops.commit(global_storage, meter).map_err(out_of_gas) {
                    return (Err(e.into()), gas_used);
                }
            }
            _ => working.abort(),
        };
        let _ = instance.recycle();

        (result, gas_used)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sudo(
        &self,
        checksum: &Checksum,
        env: &Env,
        msg: &[u8],
        global_storage: &mut dyn Storage,
        contract: &AccountId,
        meter: &GasMeter,
        sm: &StateMachine,
    ) -> (
        Result<Result<Response<super::CustomMsg>, String>, VmError>,
        u64,
    ) {
        // Hydrate from committed state if the node-local cache is cold
        // (e.g. after state-sync). Deterministic across nodes.
        let fast_path = self.on_fast_path(checksum);
        if let Err(e) = self.ensure_cached(global_storage.as_ref(), checksum) {
            return (Err(e), 0);
        }
        let gas_limit = sdk_gas_to_wasmer(meter.remaining());
        let options = InstanceOptions { gas_limit };

        // Create WeakSubTx that only holds readable access, so we can query underlying storage as contract is working
        let query = global_storage.as_ref();
        let mut wrap = WeakSubTx::new(query);
        let mut working = contract_storage(&mut wrap, contract);

        // SAFETY: backend consumed within this function; all pointed-to data lives on this stack frame
        let backend = unsafe { make_backend(sm, &mut working, query, meter, &env.block) };

        let mut instance = match self.cache.get_instance(checksum, backend, options) {
            Ok(i) => i,
            // The fast path trusted the node-local cache. If the code will not load,
            // run the check that was skipped (it rehydrates from state) and try once
            // more, so the call ends as it would have without the fast path.
            Err(_) if fast_path => {
                if let Err(e) = self.full_check(query, checksum) {
                    return (Err(e), 0);
                }
                // SAFETY: as above
                let backend =
                    unsafe { make_backend(sm, &mut working, query, meter, &env.block) };
                match self.cache.get_instance(checksum, backend, options) {
                    Ok(i) => i,
                    Err(e) => return (Err(e), 0),
                }
            }
            // No gas used yet
            Err(e) => return (Err(e), 0),
        };

        // execute the contract and get gas_used
        instance.set_storage_readonly(false);
        let result = call_sudo(&mut instance, env, msg);
        let result = result.map(|x| x.into_result());
        let gas_used = wasmer_gas_to_sdk(instance.create_gas_report().used_internally);

        // commit or abort the open WeakSubTx
        match &result {
            Ok(Ok(_)) => {
                let ops = wrap.prepare();
                if let Err(e) = ops.commit(global_storage, meter).map_err(out_of_gas) {
                    return (Err(e.into()), gas_used);
                }
            }
            _ => working.abort(),
        };
        let _ = instance.recycle();

        (result, gas_used)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reply(
        &self,
        checksum: &Checksum,
        env: &Env,
        reply: &Reply,
        global_storage: &mut dyn Storage,
        contract: &AccountId,
        meter: &GasMeter,
        sm: &StateMachine,
    ) -> (
        Result<Result<Response<super::CustomMsg>, String>, VmError>,
        u64,
    ) {
        // Hydrate from committed state if the node-local cache is cold
        // (e.g. after state-sync). Deterministic across nodes.
        let fast_path = self.on_fast_path(checksum);
        if let Err(e) = self.ensure_cached(global_storage.as_ref(), checksum) {
            return (Err(e), 0);
        }
        let gas_limit = sdk_gas_to_wasmer(meter.remaining());
        let options = InstanceOptions { gas_limit };

        // Create WeakSubTx that only holds readable access, so we can query underlying storage as contract is working
        let query = global_storage.as_ref();
        let mut wrap = WeakSubTx::new(query);
        let mut working = contract_storage(&mut wrap, contract);

        // SAFETY: backend consumed within this function; all pointed-to data lives on this stack frame
        let backend = unsafe { make_backend(sm, &mut working, query, meter, &env.block) };

        let mut instance = match self.cache.get_instance(checksum, backend, options) {
            Ok(i) => i,
            // The fast path trusted the node-local cache. If the code will not load,
            // run the check that was skipped (it rehydrates from state) and try once
            // more, so the call ends as it would have without the fast path.
            Err(_) if fast_path => {
                if let Err(e) = self.full_check(query, checksum) {
                    return (Err(e), 0);
                }
                // SAFETY: as above
                let backend =
                    unsafe { make_backend(sm, &mut working, query, meter, &env.block) };
                match self.cache.get_instance(checksum, backend, options) {
                    Ok(i) => i,
                    Err(e) => return (Err(e), 0),
                }
            }
            // No gas used yet
            Err(e) => return (Err(e), 0),
        };

        // execute the contract and get gas_used
        instance.set_storage_readonly(false);
        let result = call_reply(&mut instance, env, reply);
        let result = result.map(|x| x.into_result());
        let gas_used = wasmer_gas_to_sdk(instance.create_gas_report().used_internally);

        // commit or abort the open WeakSubTx
        match &result {
            Ok(Ok(_)) => {
                let ops = wrap.prepare();
                if let Err(e) = ops.commit(global_storage, meter).map_err(out_of_gas) {
                    return (Err(e.into()), gas_used);
                }
            }
            _ => working.abort(),
        };
        let _ = instance.recycle();

        (result, gas_used)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query(
        &self,
        checksum: &Checksum,
        env: &Env,
        msg: &[u8],
        global_storage: &dyn ReadonlyStorage,
        contract_addr: &AccountId,
        meter: &GasMeter,
        sm: &StateMachine,
    ) -> (Result<Result<Binary, String>, VmError>, u64) {
        // Hydrate from committed state if the node-local cache is cold
        // (e.g. after state-sync). Deterministic across nodes.
        let fast_path = self.on_fast_path(checksum);
        if let Err(e) = self.ensure_cached(global_storage, checksum) {
            return (Err(e), 0);
        }
        let gas_limit = sdk_gas_to_wasmer(meter.remaining());
        let options = InstanceOptions { gas_limit };

        // Create WeakSubTx that only holds readable access, so we can query underlying storage as contract is working
        let mut scratch = ScratchTx::new(global_storage);
        let mut unmetered = contract_storage(&mut scratch, contract_addr);
        let mut contract = AppMeter::new(&mut unmetered);

        // SAFETY: backend consumed within this function; all pointed-to data lives on this stack frame
        let backend =
            unsafe { make_backend(sm, &mut contract, global_storage, meter, &env.block) };

        let mut instance = match self.cache.get_instance(checksum, backend, options) {
            Ok(i) => i,
            // The fast path trusted the node-local cache. If the code will not load,
            // run the check that was skipped (it rehydrates from state) and try once
            // more, so the query ends as it would have without the fast path.
            Err(_) if fast_path => {
                if let Err(e) = self.full_check(global_storage, checksum) {
                    return (Err(e), 0);
                }
                // SAFETY: as above
                let backend =
                    unsafe { make_backend(sm, &mut contract, global_storage, meter, &env.block) };
                match self.cache.get_instance(checksum, backend, options) {
                    Ok(i) => i,
                    Err(e) => return (Err(e), 0),
                }
            }
            // No gas used yet
            Err(e) => return (Err(e), 0),
        };

        // execute the contract and get gas_used
        instance.set_storage_readonly(false);
        let result = call_query(&mut instance, env, msg);
        let result = result.map(|x| x.into_result());
        let gas_used = wasmer_gas_to_sdk(instance.create_gas_report().used_internally);

        // always abort scratch, as we don't want to commit anything
        scratch.abort();
        let _ = instance.recycle();

        (result, gas_used)
    }
}

#[cfg(test)]
mod tests {
    use cosmwasm_std::{
        coin, from_json,
        testing::{mock_env, mock_info},
        to_json_vec, Order, Uint128,
    };
    use cw20::Cw20Coin;
    use layer_std::AccountId;
    use layer_storage::{prefixed, MemoryStore, PersistentStorage};

    use crate::AppConfig;

    use super::*;

    // v1.0.1
    const CW20_BASE: &[u8] = include_bytes!("../../../fixtures/cw20_base.wasm");

    // Mirrors the keeper's StoreCode write: the blob lives in committed state
    // (wasm/code_bytes) as well as the node-local VM cache. Tests that bypass
    // the keeper must seed it or ensure_cached fails.
    fn commit_code(writer: &mut dyn Storage, checksum: &Checksum, wasm: &[u8]) {
        let mut ws = prefixed(writer, NAMESPACE_WASM);
        CODE_BYTES
            .save(
                &mut ws,
                &GasMeter::infinite(),
                checksum.as_slice(),
                &wasm.to_vec(),
            )
            .unwrap();
    }

    #[test]
    fn fast_path_is_for_external_queries_only() {
        let path = "/tmp/slay3r/test-ensure-cached-fast-path";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        let (checksum, _) = vm.store_code(CW20_BASE).unwrap();
        let with_code = MemoryStore::new();
        let mut writer = with_code.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);
        let without_code = MemoryStore::new();
        let empty = without_code.writer();

        // First call for this checksum: even a query runs the full check.
        {
            let _scope = ExternalQueryScope::enter();
            assert!(vm.ensure_cached(&empty, &checksum).is_err());
        }
        // The full check passes against state that holds the code.
        vm.ensure_cached(&writer, &checksum).unwrap();
        // A transaction still runs it every time.
        assert!(vm.ensure_cached(&empty, &checksum).is_err());
        // An external query now skips it.
        {
            let _scope = ExternalQueryScope::enter();
            vm.ensure_cached(&empty, &checksum).unwrap();
        }
        // The flag is cleared when the scope ends.
        assert!(vm.ensure_cached(&empty, &checksum).is_err());
    }

    #[test]
    fn fast_path_query_recovers_from_a_damaged_cache() {
        let path = "/tmp/slay3r/test-fast-path-recovers";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let checksum = VmCache::init(path).store_code(CW20_BASE).unwrap().0;
        let store = MemoryStore::new();
        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);

        // A second cache on the same directory: nothing compiled in memory yet.
        let vm = VmCache::init(path);
        vm.ensure_cached(&writer, &checksum).unwrap();

        // Damage the node-local cache: the wasm file and the compiled modules go.
        std::fs::remove_dir_all(path).unwrap();
        std::fs::create_dir_all(path).unwrap();

        let env = mock_env();
        let contract = AccountId::unchecked("My first cw20");
        let meter = GasMeter::infinite();
        let sm = StateMachine::new(&AppConfig::new(path));
        let msg = br#"{"token_info":{}}"#;

        let _scope = ExternalQueryScope::enter();
        assert!(vm.on_fast_path(&checksum));
        let (res, _) = vm.query(&checksum, &env, msg, &writer, &contract, &meter, &sm);
        // The contract was never instantiated, so it answers with its own error;
        // what matters is that the code loaded.
        assert!(res.is_ok(), "{res:?}");
    }

    #[test]
    fn committed_code_skips_the_check_for_transactions() {
        let path = "/tmp/slay3r/test-committed-fast-path";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        let (checksum, _) = vm.store_code(CW20_BASE).unwrap();
        let checksum_bytes = <[u8; 32]>::try_from(checksum.as_slice()).unwrap();
        let with_code = MemoryStore::new();
        let mut writer = with_code.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);

        // The bucket's raw key is recognised as a code blob key.
        let raw_keys: Vec<Vec<u8>> = writer
            .range(&GasMeter::infinite(), None, None, Order::Ascending)
            .unwrap()
            .map(|entry| entry.unwrap().0)
            .collect();
        assert_eq!(
            crate::wasm::Wasm::code_checksums_among(raw_keys.iter().map(Vec::as_slice)),
            vec![checksum_bytes]
        );
        assert!(crate::wasm::Wasm::code_checksums_among([&b"wasm/other"[..]]).is_empty());

        // Known committed but not yet checked in this process: full check.
        vm.note_code_committed(checksum_bytes);
        assert!(!vm.on_fast_path(&checksum));
        // Checked but not known committed: full check.
        vm.forget_committed_code();
        vm.ensure_cached(&writer, &checksum).unwrap();
        assert!(!vm.on_fast_path(&checksum));
        // Both: the check is skipped.
        vm.note_code_committed(checksum_bytes);
        assert!(vm.on_fast_path(&checksum));
        // Committed state replaced: back to the full check.
        vm.forget_committed_code();
        assert!(!vm.on_fast_path(&checksum));
    }

    #[test]
    fn committed_fast_path_recovers_from_a_damaged_cache() {
        let path = "/tmp/slay3r/test-committed-fast-path-recovers";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let checksum = VmCache::init(path).store_code(CW20_BASE).unwrap().0;
        let store = MemoryStore::new();
        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);

        // A second cache on the same directory: nothing compiled in memory yet.
        let vm = VmCache::init(path);
        vm.ensure_cached(&writer, &checksum).unwrap();
        vm.note_code_committed(<[u8; 32]>::try_from(checksum.as_slice()).unwrap());
        assert!(vm.on_fast_path(&checksum));

        // Damage the node-local cache: the wasm file and the compiled modules go.
        std::fs::remove_dir_all(path).unwrap();
        std::fs::create_dir_all(path).unwrap();

        let env = mock_env();
        let sender = AccountId::unchecked("Sillyness");
        let contract = AccountId::unchecked("My first cw20");
        let info = mock_info(&sender.to_string(), &[]);
        let meter = GasMeter::infinite();
        let sm = StateMachine::new(&AppConfig::new(path));
        let msg = to_json_vec(&cw20_base::msg::InstantiateMsg {
            name: "slayer".to_string(),
            symbol: "SLAY".to_string(),
            decimals: 6,
            initial_balances: vec![],
            mint: None,
            marketing: None,
        })
        .unwrap();
        let (res, _) =
            vm.instantiate(&checksum, &env, &info, &msg, &mut writer, &contract, &meter, &sm);
        res.unwrap().unwrap();
    }

    /// Measurement, not a pass/fail test: what the per-call code check costs
    /// when it runs in full (the r22 behaviour for every execute) against
    /// the committed-code fast path.
    ///
    ///   cargo test --release -p layer-app --lib -- --ignored --nocapture measure_wasm
    #[test]
    #[ignore]
    fn measure_wasm_code_check_full_versus_fast_path() {
        let path = "/tmp/slay3r/measure-wasm-code-check";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        let (checksum, _) = vm.store_code(CW20_BASE).unwrap();
        let store = MemoryStore::new();
        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);
        let rounds = 200u32;

        vm.full_check(&writer, &checksum).unwrap();
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            vm.full_check(&writer, &checksum).unwrap();
        }
        let full_each = started.elapsed() / rounds;

        vm.note_code_committed(<[u8; 32]>::try_from(checksum.as_slice()).unwrap());
        assert!(vm.on_fast_path(&checksum));
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            vm.ensure_cached(&writer, &checksum).unwrap();
        }
        let fast_each = started.elapsed() / rounds;

        println!("MEASURE wasm blob size: {} bytes", CW20_BASE.len());
        println!("MEASURE code check, full (r22, every execute): {full_each:?} per call");
        println!("MEASURE code check, committed fast path:       {fast_each:?} per call");
    }

    #[test]
    fn can_instatiate() {
        let path = "/tmp/slay3r/test-can-instantiate";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        let (checksum, _) = vm.store_code(CW20_BASE).unwrap();

        // try to instantiate
        let env = mock_env();
        let sender = AccountId::unchecked("Sillyness");
        let contract = AccountId::unchecked("My first cw20");
        let info = mock_info(&sender.to_string(), &[coin(55_000, "ujclaw")]);
        let meter = GasMeter::infinite();
        let sm = StateMachine::new(&AppConfig::new(path));
        let store = MemoryStore::new();

        let msg = cw20_base::msg::InstantiateMsg {
            name: "slayer".to_string(),
            symbol: "SLAY".to_string(),
            decimals: 6,
            initial_balances: vec![Cw20Coin {
                address: sender.to_string(),
                amount: Uint128::new(1234567),
            }],
            mint: None,
            marketing: None,
        };
        let msg = to_json_vec(&msg).unwrap();

        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);
        let (res, gas_used) = vm.instantiate(
            &checksum,
            &env,
            &info,
            &msg,
            &mut writer,
            &contract,
            &meter,
            &sm,
        );
        let res = res.unwrap().unwrap();
        assert_eq!(res.messages.len(), 0);
        assert_eq!(res.events.len(), 0);
        assert_eq!(res.attributes.len(), 0);
        assert_eq!(gas_used, 140);

        // query the state was written - token_info and total supply
        // (3 contract keys + 1 committed code_bytes blob under wasm/)
        let num = writer
            .range(&meter, None, None, Order::Ascending)
            .unwrap()
            .count();
        assert_eq!(num, 4);
    }

    #[test]
    fn happy_path_create_send_query() {
        let path = "/tmp/slay3r/test-happy-path-create-send-query";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let mut vm = VmCache::init(path);
        let (checksum, _) = vm.store_code(CW20_BASE).unwrap();

        // try to instantiate
        let env = mock_env();
        let sender = AccountId::unchecked("Sillyness");
        let contract = AccountId::unchecked("My Token");
        let info = mock_info(&sender.to_string(), &[]);
        let meter = GasMeter::infinite();
        let sm = StateMachine::new(&AppConfig::new(path));
        let store = MemoryStore::new();
        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);

        // instantiate
        let msg = cw20_base::msg::InstantiateMsg {
            name: "slayer".to_string(),
            symbol: "SLAY".to_string(),
            decimals: 6,
            initial_balances: vec![Cw20Coin {
                address: sender.to_string(),
                amount: Uint128::new(1234567),
            }],
            mint: None,
            marketing: None,
        };
        let msg = to_json_vec(&msg).unwrap();
        let (res, _) = vm.instantiate(
            &checksum,
            &env,
            &info,
            &msg,
            &mut writer,
            &contract,
            &meter,
            &sm,
        );
        let _ = res.unwrap().unwrap();

        // query two addresses
        let rcpt = AccountId::unchecked("Bystander");
        let hero = query_balance(
            &mut vm,
            &checksum,
            &env,
            &sender,
            writer.as_ref(),
            &contract,
            &meter,
            &sm,
        );
        assert_eq!(hero.u128(), 1234567u128);
        let zero = query_balance(
            &mut vm,
            &checksum,
            &env,
            &rcpt,
            writer.as_ref(),
            &contract,
            &meter,
            &sm,
        );
        assert_eq!(zero.u128(), 0u128);

        // send some surpise tokens
        let msg = cw20_base::msg::ExecuteMsg::Transfer {
            recipient: rcpt.to_string(),
            amount: Uint128::new(23456),
        };
        let msg = to_json_vec(&msg).unwrap();
        let (res, _) = vm.execute(
            &checksum,
            &env,
            &info,
            &msg,
            &mut writer,
            &contract,
            &meter,
            &sm,
        );
        let _ = res.unwrap().unwrap();

        // query two addresses wirh new balances
        let rcpt = AccountId::unchecked("Bystander");
        let hero = query_balance(
            &mut vm,
            &checksum,
            &env,
            &sender,
            writer.as_ref(),
            &contract,
            &meter,
            &sm,
        );
        assert_eq!(hero.u128(), 1211111u128);
        let zero = query_balance(
            &mut vm,
            &checksum,
            &env,
            &rcpt,
            writer.as_ref(),
            &contract,
            &meter,
            &sm,
        );
        assert_eq!(zero.u128(), 23456u128);
    }

    #[test]
    fn query_with_iterator() {
        let path = "/tmp/slay3r/test-query-with-iterator";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        let (checksum, _) = vm.store_code(CW20_BASE).unwrap();

        // try to instantiate
        let env = mock_env();
        let one = AccountId::unchecked("One");
        let two = AccountId::unchecked("Two");
        let three = AccountId::unchecked("Xyz");
        let contract = AccountId::unchecked("Another Token");
        let info = mock_info(&one.to_string(), &[]);
        let meter = GasMeter::infinite();
        let sm = StateMachine::new(&AppConfig::new(path));
        let store = MemoryStore::new();
        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, CW20_BASE);

        // instantiate
        let msg = cw20_base::msg::InstantiateMsg {
            name: "slayer".to_string(),
            symbol: "SLAY".to_string(),
            decimals: 6,
            initial_balances: vec![
                Cw20Coin {
                    address: one.to_string(),
                    amount: Uint128::new(1234567),
                },
                Cw20Coin {
                    address: two.to_string(),
                    amount: Uint128::new(7654321),
                },
                Cw20Coin {
                    address: three.to_string(),
                    amount: Uint128::new(818818),
                },
            ],
            mint: None,
            marketing: None,
        };
        let msg = to_json_vec(&msg).unwrap();
        let (res, _) = vm.instantiate(
            &checksum,
            &env,
            &info,
            &msg,
            &mut writer,
            &contract,
            &meter,
            &sm,
        );
        let _ = res.unwrap().unwrap();

        // now list all accounts
        let msg = cw20_base::msg::QueryMsg::AllAccounts {
            start_after: None,
            limit: None,
        };
        let msg = to_json_vec(&msg).unwrap();
        let (res, _) = vm.query(
            &checksum,
            &env,
            &msg,
            writer.as_ref(),
            &contract,
            &meter,
            &sm,
        );
        let res = res.unwrap().unwrap();
        let cw20::AllAccountsResponse { accounts } = from_json(res).unwrap();
        assert_eq!(
            accounts,
            vec![two.to_string(), one.to_string(), three.to_string()]
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn query_balance(
        vm: &mut VmCache,
        checksum: &Checksum,
        env: &Env,
        account: &AccountId,
        global_storage: &dyn ReadonlyStorage,
        contract_addr: &AccountId,
        meter: &GasMeter,
        sm: &StateMachine,
    ) -> Uint128 {
        let msg = cw20_base::msg::QueryMsg::Balance {
            address: account.to_string(),
        };
        let msg = to_json_vec(&msg).unwrap();
        let (res, _) = vm.query(
            checksum,
            env,
            &msg,
            global_storage,
            contract_addr,
            meter,
            sm,
        );
        let res = res.unwrap().unwrap();
        let balance: cw20::BalanceResponse = from_json(res).unwrap();
        balance.balance
    }

    // ── zk-verifier (BN254 / cosmwasm_2_3) gas measurement ────────────────
    //
    // The artifact is `zk-verifier` built with `--features bn254-precompile`,
    // which enables cosmwasm-std's `cosmwasm_2_3` feature. It imports the
    // `env.bn254_*` host functions and emits metered bulk-memory ops, so it
    // only loads on the JunoClaw VM (the `cosmwasm_2_3` capability plus the
    // Gatekeeper length-aware bulk-memory metering in engine.rs). The wasm is
    // read from `ZK_VERIFIER_WASM` if set, else the sibling-repo build output;
    // the test skips (rather than fails) when the artifact isn't built.
    const ZK_VERIFIER_WASM_REL: &str =
        "/../../../junoclaw/contracts/target/wasm32-unknown-unknown/release/zk_verifier.wasm";

    // Groth16 fixtures for SquareCircuit x=3 (y=9), deterministic seed 42 —
    // produced by `cargo +1.95 run -p zk-verifier --example generate_proof`.
    const ZK_VK_B64: &str = "+7zaLtkeRoJtpwW9qmVvnM8XKq8J4eHVdwckLWfnzZaAg/nPhzWQVrH2vuTqFiR063hioTHe3uRjRE64MCijL+vSasFvl7LH3WVrj24QNztXZ6xqgz+XjmeZzAjrEFQT5066KO8NcqkABvqGELowehGmtc/1Qh63BQPs6Te78iyp1Da2e2qJ8qz8L08tkmkeAmJr2iY5qp5vS/xqZMG+K36am/FhHf+1lMz2qDQ/4EPAlCG/widWopwiR8CpXxMBoios4XXu0EO6jWqsXyM2qv4A7AHJa7vQtc9ReNkeOSMCAAAAAAAAAI1L7LGb+PVNcIAlMlW0NpbNad3lEp7FxgdIbRJzrHWi4OxrTbfuKm+axq5NCSEJ4EjViyMziVRXwfsm6DTUWYE=";
    const ZK_PROOF_B64: &str = "3s0boCztqb+oTya4AmY0uHHYXNwiL8ZD/AAK+qlm7JM4BIMkNmkzUVFEYxjPdlo3qVghx4+MRZKaIEcB7hqNK7Ou+8+ZWzPzeU+MQgiWJ8T1IG1TkTd7m25N4yF9kG6LtYI2V1JjwxNFu20+9TtnPXHuBDBxoqgZfjJGbnut7as=";
    const ZK_INPUTS_B64: &str = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    // ── jolt-cw-verifier (full-verification) check_wasm smoke test ─────────
    //
    // The artifact is jolt-cw-verifier built with `--features full-verification`,
    // which produces a ~4.6MB wasm with BN254 sumcheck + Dory PCS verification.
    // This test checks that it passes check_wasm (function count, params, etc.)
    // and can be stored in the VM cache. It skips if the artifact isn't built.
    const JOLT_VERIFIER_WASM_REL: &str =
        "/../../../junoclaw/contracts/target/wasm32-unknown-unknown/release/jolt_cw_verifier.wasm";

    #[test]
    fn jolt_cw_verifier_check_wasm() {
        let wasm_path = std::env::var("JOLT_VERIFIER_WASM").unwrap_or_else(|_| {
            format!("{}{}", env!("CARGO_MANIFEST_DIR"), JOLT_VERIFIER_WASM_REL)
        });
        let Ok(wasm) = std::fs::read(&wasm_path) else {
            eprintln!("skipping jolt_cw_verifier_check_wasm: wasm not found at {wasm_path}");
            return;
        };

        eprintln!("jolt-cw-verifier wasm size: {} bytes ({:.2} MB)", wasm.len(), wasm.len() as f64 / (1024.0 * 1024.0));

        let path = "/tmp/slay3r/test-jolt-cw-verifier-check";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        let result = vm.store_code(&wasm);
        match &result {
            Ok((checksum, analysis)) => {
                eprintln!("jolt-cw-verifier store_code OK, checksum={:?}", checksum);
                eprintln!("required_capabilities: {:?}", analysis.required_capabilities);
            }
            Err(e) => {
                eprintln!("jolt-cw-verifier store_code FAILED: {e}");
            }
        }
        assert!(result.is_ok(), "jolt-cw-verifier should pass check_wasm with current limits");
    }

    // ── jclaw-credential v2 check_wasm reproduction ────────────────────────
    //
    // The 464,247-byte artifact passed check_tx and was proposed at devnet
    // height 399193 but produced no code_id — a silent DeliverTx failure.
    // store_code → check_wasm is unmetered and runs auth-commit even on msg
    // failure, so this test surfaces the exact VmError that node logs hide.
    const JCLAW_CREDENTIAL_WASM_REL: &str =
        "/../../../junoclaw/devnet/artifacts/jclaw_credential_v2.wasm";

    #[test]
    fn jclaw_credential_v2_check_wasm() {
        let wasm_path = std::env::var("JCLAW_CREDENTIAL_WASM").unwrap_or_else(|_| {
            format!("{}{}", env!("CARGO_MANIFEST_DIR"), JCLAW_CREDENTIAL_WASM_REL)
        });
        let Ok(wasm) = std::fs::read(&wasm_path) else {
            eprintln!("skipping jclaw_credential_v2_check_wasm: wasm not found at {wasm_path}");
            return;
        };

        eprintln!("jclaw-credential v2 wasm size: {} bytes", wasm.len());

        let path = "/tmp/slay3r/test-jclaw-v2-check";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        match vm.store_code(&wasm) {
            Ok((checksum, analysis)) => {
                eprintln!("jclaw-credential v2 store_code OK, checksum={checksum:?}");
                eprintln!("required_capabilities: {:?}", analysis.required_capabilities);
            }
            Err(e) => panic!("jclaw-credential v2 store_code FAILED: {e}"),
        }
    }

    // ── jclaw-credential v2 smart-query round-trip ──────────────────────────
    //
    // On devnet the deployed v2 contract executes `Bud` fine but EVERY smart
    // query (`{"list_members":{}}`, `{"member":{...}}`, `{"mayo_pk_hash":{...}}`)
    // fails with "Error parsing into type jclaw_credential::msg::QueryMsg:
    // Invalid type". This test replays the exact same JSON against the exact
    // same artifact through VmCache::query — if it passes here, the chain-side
    // query transport is mangling the msg bytes; if it fails here, the
    // artifact's QueryMsg ABI is not what the source claims.
    #[test]
    fn jclaw_credential_v2_query_roundtrip() {
        let wasm_path = std::env::var("JCLAW_CREDENTIAL_WASM").unwrap_or_else(|_| {
            format!("{}{}", env!("CARGO_MANIFEST_DIR"), JCLAW_CREDENTIAL_WASM_REL)
        });
        let Ok(wasm) = std::fs::read(&wasm_path) else {
            eprintln!("skipping jclaw_credential_v2_query_roundtrip: wasm not found at {wasm_path}");
            return;
        };

        let path = "/tmp/slay3r/test-jclaw-v2-query";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let mut vm = VmCache::init(path);
        let (checksum, _) = vm.store_code(&wasm).unwrap();

        let env = mock_env();
        let genesis = AccountId::unchecked("juno1dz875zg8p78anpjv3f0qt4gu5a3awpjfhtw992");
        let contract = AccountId::unchecked("juno10js5r3j43mhr40ffc8kpfdlntvpf2pl266y092ahqnm4f4wn07fshnhpek");
        let info = mock_info(&genesis.to_string(), &[]);
        let meter = GasMeter::infinite();
        let sm = StateMachine::new(&AppConfig::new(path));
        let store = MemoryStore::new();
        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, &wasm);

        // instantiate with default msg {} — genesis = sender
        let (res, inst_gas) = vm.instantiate(
            &checksum,
            &env,
            &info,
            b"{}",
            &mut writer,
            &contract,
            &meter,
            &sm,
        );
        match &res {
            Ok(Ok(_)) => eprintln!("instantiate OK (gas_used={inst_gas})"),
            other => panic!("instantiate failed: {other:?}"),
        }

        // the exact queries that fail on-chain — non-fatal, we only care
        // whether the msg PARSES (member existence is state-dependent)
        for q in [
            br#"{"list_members":{}}"#.as_slice(),
            br#"{"total_weight":{}}"#.as_slice(),
            br#"{"member":{"addr":"juno1df6kume3v3arsde40fnnsuph8pskuur2a8z5w2"}}"#.as_slice(),
            br#"{"mayo_pk_hash":{"addr":"juno1df6kume3v3arsde40fnnsuph8pskuur2a8z5w2"}}"#.as_slice(),
        ] {
            let (res, gas) = vm.query(
                &checksum,
                &env,
                q,
                writer.as_ref(),
                &contract,
                &meter,
                &sm,
            );
            match &res {
                Ok(Ok(data)) => eprintln!(
                    "query {} => OK (gas={gas}): {}",
                    String::from_utf8_lossy(q),
                    String::from_utf8_lossy(data.as_slice())
                ),
                Ok(Err(e)) => eprintln!(
                    "query {} => CONTRACT ERR: {e}",
                    String::from_utf8_lossy(q)
                ),
                Err(e) => eprintln!(
                    "query {} => VM ERR: {e}",
                    String::from_utf8_lossy(q)
                ),
            }
        }

        // ── corruption-matrix: which mangled input reproduces the devnet ────
        // "Error parsing into type jclaw_credential::msg::QueryMsg: Invalid type"
        let clean = br#"{"list_members":{}}"#;
        let double_encoded =
            to_json_vec(&String::from_utf8_lossy(clean).to_string()).unwrap();
        let grpc_framed = {
            let mut v = vec![0u8]; // compression flag
            v.extend_from_slice(&(clean.len() as u32).to_be_bytes()); // 4-byte len
            v.extend_from_slice(clean);
            v
        };
        // proto bytes of QuerySmartContractStateRequest{address, query_data}
        // field1=address(tag 0x0A,len,bytes) field2=query_data(tag 0x12,len,bytes)
        let proto_wrapped = {
            let addr = b"juno10js5r3j43mhr40ffc8kpfdlntvpf2pl266y092ahqnm4f4wn07fshnhpek";
            let mut v = vec![0x0A, addr.len() as u8];
            v.extend_from_slice(addr);
            v.push(0x12);
            v.push(clean.len() as u8);
            v.extend_from_slice(clean);
            v
        };
        let json_byte_array = {
            // serde_json::to_vec(&Vec<u8>) style: [123,34,108,...]
            let inner = clean
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",");
            format!("[{inner}]").into_bytes()
        };
        let mut candidates: Vec<(String, Vec<u8>)> = vec![
            ("double-encoded string".into(), double_encoded),
            ("grpc 5-byte frame + msg".into(), grpc_framed),
            ("proto QuerySmartContractStateRequest".into(), proto_wrapped),
            ("json byte array".into(), json_byte_array),
            ("base64 text".into(), Binary::from(clean.to_vec()).to_base64().into_bytes()),
            ("json null".into(), b"null".to_vec()),
            ("json string \"x\"".into(), b"\"x\"".to_vec()),
            ("json number".into(), b"5".to_vec()),
            ("json array".into(), b"[]".to_vec()),
            ("json true".into(), b"true".to_vec()),
            ("empty".into(), b"".to_vec()),
            ("lone {".into(), b"{".to_vec()),
            ("whitespace".into(), b"   ".to_vec()),
            ("utf8 bom + json".into(), {
                let mut v = vec![0xEF, 0xBB, 0xBF];
                v.extend_from_slice(clean);
                v
            }),
            ("msg wrapped in Smart".into(), br#"{"smart":{"msg":"e2xpc3RfbWVtYmVyczp7fX0="}}"#.to_vec()),
            ("QueryRequest json".into(), br#"{"wasm":{"smart":{"contract_addr":"x","msg":"e2xpc3RfbWVtYmVyczp7fX0="}}}"#.to_vec()),
        ];
        // every single byte 0x00..=0xFF
        for b in 0u8..=255 {
            candidates.push((format!("single byte 0x{b:02x}"), vec![b]));
        }
        let mut hits = 0;
        for (name, q) in &candidates {
            let (res, _) = vm.query(&checksum, &env, q, writer.as_ref(), &contract, &meter, &sm);
            let outcome = match &res {
                Ok(Ok(d)) => format!("OK: {}", String::from_utf8_lossy(d.as_slice())),
                Ok(Err(e)) => format!("CONTRACT ERR: {e}"),
                Err(e) => format!("VM ERR: {e}"),
            };
            // print only matches of the devnet signature + non-boilerplate ones
            if outcome.contains("Invalid type") {
                hits += 1;
                eprintln!("*** [HIT:{name}] {outcome}");
            } else if !name.starts_with("single byte") {
                eprintln!("[corrupt:{name}] {outcome}");
            }
        }
        eprintln!("=== 'Invalid type' hits: {hits} / {} candidates ===", candidates.len());
    }

    #[test]
    fn zk_verifier_bn254_gas() {
        let wasm_path = std::env::var("ZK_VERIFIER_WASM").unwrap_or_else(|_| {
            format!("{}{}", env!("CARGO_MANIFEST_DIR"), ZK_VERIFIER_WASM_REL)
        });
        let Ok(wasm) = std::fs::read(&wasm_path) else {
            eprintln!("skipping zk_verifier_bn254_gas: wasm not found at {wasm_path}");
            return;
        };

        let path = "/tmp/slay3r/test-zk-verifier-bn254";
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();

        let vm = VmCache::init(path);
        let (checksum, analysis) = vm.store_code(&wasm).unwrap();
        // The artifact must declare the cosmwasm_2_3 capability it relies on.
        assert!(analysis
            .required_capabilities
            .contains("cosmwasm_2_3"));

        let env = mock_env();
        let sender = AccountId::unchecked("deployer");
        let contract = AccountId::unchecked("zk-verifier");
        let info = mock_info(&sender.to_string(), &[]);
        let meter = GasMeter::infinite();
        let sm = StateMachine::new(&AppConfig::new(path));
        let store = MemoryStore::new();
        let mut writer = store.writer();
        commit_code(&mut writer, &checksum, &wasm);

        // instantiate {"admin":null} -> admin becomes the deployer
        let (res, g_inst) = vm.instantiate(
            &checksum,
            &env,
            &info,
            br#"{"admin":null}"#,
            &mut writer,
            &contract,
            &meter,
            &sm,
        );
        res.unwrap().unwrap();

        // store the verifying key (sender is admin)
        let store_vk =
            format!(r#"{{"store_vk":{{"vk_base64":"{ZK_VK_B64}"}}}}"#).into_bytes();
        let (res, g_vk) = vm.execute(
            &checksum, &env, &info, &store_vk, &mut writer, &contract, &meter, &sm,
        );
        res.unwrap().unwrap();

        // verify the proof — this is the path that exercises bn254_scalar_mul,
        // bn254_add and bn254_pairing_equality
        let verify = format!(
            r#"{{"verify_proof":{{"proof_base64":"{ZK_PROOF_B64}","public_inputs_base64":"{ZK_INPUTS_B64}"}}}}"#
        )
        .into_bytes();
        let (res, g_verify) = vm.execute(
            &checksum, &env, &info, &verify, &mut writer, &contract, &meter, &sm,
        );
        res.unwrap().unwrap();

        eprintln!(
            "zk-verifier bn254 gas: instantiate={g_inst} store_vk={g_vk} verify_proof={g_verify}"
        );
        // Pure-Wasm verification is ~371k SDK gas; the cosmwasm_2_3 host-fn
        // path targets ~187k. Assert a generous band so the test catches a
        // regression back to the pure-Wasm path without being flaky.
        assert!(
            g_verify < 300_000,
            "expected precompile verify_proof gas < 300k, got {g_verify}"
        );
    }
}
