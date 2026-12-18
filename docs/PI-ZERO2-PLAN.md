# Pi Zero 2 W target — runtime speed and memory plan

Status: plan only. Nothing below has been built or measured yet. Every
figure marked *(estimate)* is a guess from first principles, to be replaced
by a measurement in Phase 0.

## 1. The target

Raspberry Pi Zero 2 W:

| | Pi Zero 2 W | Current min spec (`main.rs:157-159`) |
|---|---|---|
| CPU | 4 x Cortex-A53 @ 1.0 GHz | 4 cores |
| RAM | 512 MB | 8 GiB |
| Disk | microSD | 50 GiB free |
| Network | 2.4 GHz 802.11n only | — |
| ARMv8 crypto extensions (AES/SHA/PMULL) | **none** | assumed by the arm64 build |

RAM is 1/16 of today's stated minimum. That is the binding constraint;
CPU is second; SD write endurance is third.

## 2. What blocks it today (from the code)

| # | Finding | Where | Effect on a Pi Zero 2 |
|---|---|---|---|
| B1 | arm64 build pins `target-cpu=cortex-a76` and MAYO-C `-mcpu=cortex-a76+crypto` | `docker/Dockerfile.slay3rd-arm64` | Illegal instruction at start. A53 has no AES/SHA instructions. |
| B2 | Wasm module memory cache capped at 500 MiB, 32 MiB per instance | `packages/app/src/wasm/vm/cache.rs:17-18` | Cap is 98% of total RAM. Out-of-memory kill once enough contracts are loaded. |
| B3 | RocksDB opened with library defaults + `increase_parallelism(8)` + mmap reads and writes, no bounded block cache | `packages/storage/src/rocks/mod.rs:31,53-67` | 8 background threads on 4 cores; default 64 MiB memtables; mmap'd writes on SD. |
| B4 | MAYO public key re-expanded with software AES on **every** signature check | `packages/junoclaw-mayo-verify/src/verify.rs:251-273`, called from `hybrid_scheme.rs:553,610,699` | Largest avoidable CPU cost, see §3. |
| B5 | `lto = false`, default codegen units, no `strip` | `Cargo.toml [profile.release]` | Slower and larger binary than necessary (amd64 binary is 38.5 MiB). |
| B6 | Tokio runner uses default worker count; gRPC shares it unless `query_threads` is set | `main.rs:872-874`, `config.rs:159-163` | Queries compete with consensus on 4 slow cores. |
| B7 | System allocator (glibc malloc) | no `#[global_allocator]` in the node | Fragmentation matters at 512 MB. |

## 3. The MAYO hot path (B4) — sums

MAYO2 as used here (186-byte signatures): n = 81, m = 64, o = 17, v = 64.

- P1 packed = m x v(v+1)/2 / 2 = 64 x 2080 / 2 = 66,560 bytes
- P2 packed = m x v x o / 2 = 64 x 64 x 17 / 2 = 34,816 bytes
- AES-128-CTR output per verification = 101,376 bytes = 6,336 AES blocks

Software AES on an A53 with the constant-time `aes` crate: ~80 cycles/byte
*(estimate)*. 101,376 x 80 = ~8.1M cycles = ~8 ms per verification at 1 GHz
*(estimate)*.

Per block the node checks each seat's notarize and finalize vote plus the
certificate's carried MAYO signatures. With 8 seats that is on the order of
16-24 verifications = ~130-190 ms of AES alone per ~500 ms block
*(estimate)* — 26-38% of one core spent regenerating data that never
changes.

The roster's MAYO public keys are fixed between reshares. Expand each once
at scheme construction and keep it:

- per key: (2080 + 1088 + 153) m-vectors x 32 bytes = 106,272 bytes
- 8 seats: ~850 KB total

Cost: ~850 KB RAM. Saving: all AES work in the consensus hot path. This is
not a consensus change — same inputs, same accept/reject — but the cached
path must be proven byte-identical to the streaming path (the existing
`test_mayo2_expand_pk_matches_c` cross-check is the model). The on-chain
contract copy of the verifier keeps the streaming path (it is the
low-memory variant and must stay in sync per the crate's header note).

## 4. Which node a Pi Zero 2 should be

Three tiers, cheapest first. Recommendation: ship A, then B, and treat C as
an experiment that has to earn its seat with soak data.

**A. Certificate-verifying light client.** No wasm VM, no RocksDB, no
execution. Follows finality by fetching certificates from donor gRPC and
checking the BLS threshold signature + MAYO quorum (`tools/verify-cert`
and `hybrid_scheme.rs` already hold the logic). Memory: single-digit MB
*(estimate)*. This is the honest "fastest lightweight client" and fits a
Pi Zero 2 with room to spare.

**B. Executing follower (non-voting).** Full data plane and state, no
votes. Needs B1-B7 fixed. Today's `[observer]` mode drops votes but still
occupies a roster slot (`config.rs:186-198`); a follower outside the
roster is a separate piece of work to scope.

**C. Voting seat.** B plus timing margin. Risks specific to this board:
2.4 GHz Wi-Fi latency (seats with slow links already lose the certificate
race — AGENTS.md "Bitmap semantics"), SD write stalls during journal
fsync, and thermal throttling. Not to be attempted on a live roster until
B has soaked; change-control rules 9-11 apply.

## 5. Memory budget for tier B (512 MB)

Target: resident set under 300 MB, leaving ~150 MB for kernel and page
cache. All rows are targets, not measurements.

| Component | Today | Target |
|---|---|---|
| Wasm module cache cap | 500 MiB | 48 MiB (configurable) |
| Wasm instance limit | 32 MiB | 32 MiB (consensus-visible — do not change; see §7) |
| RocksDB memtables | 64 MiB x up to 2 | 8 MiB x 2 |
| RocksDB block cache | library default | 16 MiB fixed LRU |
| RocksDB background threads | 8 | 2 |
| Consensus journal buffers | 2 x (1 MiB + 1 MiB) + 256 KiB page cache | unchanged |
| Expanded MAYO keys | 0 | ~0.85 MiB |
| Binary text | 38.5 MiB (amd64) | under 25 MiB with LTO + strip *(estimate)* |
| Sum of the bounded caches | ~630 MiB+ | ~81 MiB |

Sum of target caches: 48 + 16 + 16 + 0.85 = ~81 MiB, leaving ~220 MB of
the 300 MB target for instances, heap, stacks and mapped text.

## 6. Work plan

### Phase 0 — measure first (no node changes)

1. Build for the board: new `docker/Dockerfile.slay3rd-pizero2` with
   `-C target-cpu=cortex-a53` and MAYO-C `-mcpu=cortex-a53` (no `+crypto`,
   `ENABLE_AESNEON` off). Built in CI, not on a seat host (rule 13 / the
   no-builds policy).
2. Microbenchmarks on the real board: MAYO2 verify, BLS threshold verify,
   SHA-256 throughput, one contract execute with a cold and a warm module.
3. Replay a recorded window of g1 blocks as a follower under
   `systemd MemoryMax=400M` and record resident set, CPU per block, and
   fsync latency on the SD card.

Exit: the estimates in §3 and §5 replaced by measured numbers.

### Phase 1 — make it boot and stay alive (config only, no behaviour change)

4. Low-memory knobs in `node.toml`: wasm cache MB, RocksDB memtable/block
   cache/background threads, tokio worker count. Defaults unchanged for
   existing seats.
5. `NUM_CPUS` in the RocksDB options taken from the host instead of the
   constant 8.
6. Min-spec check gets a named low-power profile so the board does not log
   three warnings every boot.
7. SD protection: mmap writes off in the low-power profile, WAL and logs
   sized down, optional journal directory on separate media.

### Phase 2 — speed

8. Cached expanded MAYO keys (§3), with a byte-identical cross-check test
   against the streaming path.
9. Build profile for release artifacts: `lto = "fat"`, `codegen-units = 1`,
   `strip = true`. `panic` stays `unwind` and `overflow-checks` stays on —
   both are relied on for fault containment.
10. `query_threads = 1` default in the low-power profile so gRPC cannot
    starve consensus; evaluate `Sequential` vs a 2-thread strategy for
    batch vote verification once Phase 0 numbers exist.
11. Allocator trial (jemalloc or mimalloc with tight decay) measured
    against resident set, kept only if it wins.
12. Wasm: confirm singlepass emits for aarch64 A53 and measure compile
    time per contract; if cold compiles exceed the block budget, pre-warm
    the on-disk module cache at state-sync time.

### Phase 3 — tier A light client

13. `jc-light` binary: certificate fetch + BLS/MAYO verification only,
    sharing `hybrid_scheme` verification code; no VM, no RocksDB.
14. Trust model written down: what it verifies (finality certificates
    against a pinned group key and MAYO key set) and what it does not
    (execution).

### Phase 4 — soak and decide on tier C

15. Follower soak on devnet, then as a non-roster follower of g1: 7 days,
    with finalization lag and resident set recorded.
16. Only then decide whether a Pi Zero 2 gets a vote.

## 7. Guardrails

- Nothing consensus-visible changes: gas metering, the 32 MiB instance
  limit, wasm capabilities, block and certificate encodings stay as they
  are. Module-cache warmth is node-local by design
  (`cache.rs` `ensure_cached`), so shrinking the cache is safe; changing
  the instance limit is not.
- The dead-variant wedge harness (`app/slay3rd/tests/dead_variant_wedge.rs`)
  and the MAYO C cross-check tests must pass on the A53 build.
- No Pi joins a live roster outside a declared window (AGENTS.md rules
  9-11); no builds on seat hosts.

## 8. Scale — many small nodes without loading the seats

### The constraint

Every read surface today lives inside the consensus process, and the
project has already paid for that once:

- State-sync donors are source-locked by IP allowlist in two firewalls
  per donor (AGENTS.md "Donor-2 live"). Each new joiner is a manual
  firewall change on a live validator host. That is O(joiners) operator
  work and does not scale past a handful.
- The 2026-11-01 wedge was ~2,047 leaked client connections into one
  seat's gRPC listener. A fleet of small clients pointed at seats is the
  same failure, deliberately.
- gRPC has no latest-block, no tx search and no finality subscription, so
  clients must poll — which multiplies connections by poll rate.

So: **light nodes never talk to seats.** Scale comes from a fan-out tier
that seats do not know exists.

### The property that makes fan-out cheap

A finalized height's record (proposal, certificate, payload) is immutable
and self-authenticating: any holder of the pinned group key and MAYO key
set can check it (`hybrid_scheme.rs` verification, `tools/verify-cert`).
The server handing it over therefore needs no trust and no per-client
state. Immutable + self-authenticating = cacheable by anything: a plain
HTTP cache, a static file host, another Pi.

### Topology

```
seats (8-11, permissioned, source-locked)
   |   few fixed connections, allowlisted
edge followers (tier B, 3-5, non-roster, datacentre or Pi 5 class)
   |   plain HTTP, cacheable, rate-limited at the proxy (deploy/edge Caddy)
light clients (tier A, Pi Zero 2 class, unbounded count)
   |   optional: light clients re-serve what they hold to neighbours
```

Seat-side load is fixed by the number of edges, not the number of
clients. Sums: 5 edges x 1 persistent connection x 2 donor seats = 10
connections into consensus processes, whether there are 10 light clients
or 10,000.

### What has to be built

| # | Piece | Notes |
|---|---|---|
| S1 | Finality feed on the edge: `GET /finality/<height>` (immutable, cache forever) and `GET /finality/latest` (short max-age) | Served by the edge follower, fronted by the existing Caddy edge. Not on seats. |
| S2 | One push stream on the edge for new finalizations | Removes polling. One long-lived connection per client, bounded per IP at the proxy. |
| S3 | Edge follower as a config profile of tier B | gRPC query + S1/S2 on; never in the roster. |
| S4 | Checkpoint bootstrap for tier A: start from a pinned (height, digest, group key) triple shipped in the release | A new light client verifies forward from the checkpoint; it does not replay history. |
| S5 | Roster-change handling for tier A | Reshare preserves the group key (AGENTS.md rule 7), so BLS verification survives set changes. The MAYO key set does change — S5 is how a light client learns the new set and why it should believe it. Open design item; the largest unknown in this section. |
| S6 | Connection discipline in every client we ship: one reused session, bounded retries with jitter, fd audit before soak | Postmortem rule 1 made into a test, not a habit. |

### Per-client cost at the edge (targets, not measurements)

- Certificate + proposal per height: under 2 KB *(estimate; depends on
  how many MAYO signatures are carried — each is 186 bytes, so 6 carried
  = 1,116 bytes plus the BLS part)*.
- At ~2 blocks/s: ~4 KB/s per subscribed client. 1,000 clients = ~4 MB/s
  from one edge *(estimate)*. A light client that only needs "is height N
  final" can sample every Nth height and cut this proportionally.

## 9. Deployment — one command, one file, no ceremony

Today's install path (`dist/install.sh`) is amd64-only, pinned to an old
release, and ends with "place node-<i>.toml + keys.json from your bundle"
— it assumes a seat with DKG key material. A simple client has no keys
and should need no bundle.

### Target experience

```
curl -fsSL <release>/install.sh | sh -s -- light
```

and nothing else: no keys, no ports opened, no operator contact.

### What has to be built

| # | Piece | Notes |
|---|---|---|
| D1 | Release matrix adds `linux-arm64-a53` (and `linux-arm64-a76`) for `slay3rd` and `jc-light` | `release-slay3rd.yml` runs on one ubuntu-22.04 runner today. Built in CI only; sha256 published alongside, as now. |
| D2 | `install.sh` picks the artifact from `uname -m` + CPU feature flags (`/proc/cpuinfo` `aes`), verifies against the manifest, installs a systemd unit | Same verify-before-install order as today. Refuses the a76 build on a board without `aes`. |
| D3 | Role profiles compiled into the binary: `--profile light | follower | seat` | A profile is a set of defaults (cache sizes, threads, which listeners exist). `light` and `follower` need zero hand-written config. |
| D4 | Chain parameters embedded per network: group key, MAYO key set, checkpoint, edge URLs | Removes the bundle for non-seat roles. Signed with the release key (`docs/RELEASE-KEY.json`). |
| D5 | systemd unit with `MemoryMax`, `Restart=on-failure`, read-only root, no inbound listeners for `light` | A light client is outbound-only; nothing to firewall. |
| D6 | Pi image recipe: stock 64-bit Raspberry Pi OS Lite + first-boot unit that runs D2 | Flash, power on, it follows the chain. |
| D7 | Updates: client checks the release manifest signature and stages the new binary; applies on next restart | Light and follower roles only. Seats keep the coordinated window procedure (`ops/rollout`). |
| D8 | Fleet view: optional, off by default, a light client can report height + version to an edge | So a fleet operator sees "N of M at tip" without logging into boards. |

### Order

D1 and D2 are needed by Phase 0 already (they are how the test build
reaches the board). D3-D5 land with tier A (Phase 3). S1-S4 are the
server half of tier A and land with it. S5 is designed before tier A is
called done. D6-D8 follow once a single board works unattended for a week.

## 10. Replacing internals while staying network-compatible

Goal: swap out as many internal parts as possible for smaller, pure-Rust,
low-memory ones, with zero change visible to peers, clients or the state
root. The lockfile holds 650 packages today, several of them large C/C++
builds.

### The external contract (frozen)

Anything a peer, a client or a verifier can observe. A replacement is
acceptable only if every row stays byte-identical.

| Surface | Defined by |
|---|---|
| P2P handshake and framing | `commonware-p2p` authenticated lookup |
| Consensus messages, vote and certificate encodings | `commonware-consensus` simplex + `hybrid_scheme.rs` |
| Block / payload bytes and digest | `app/slay3rd/src/block.rs` (digest identity is consensus-critical even when state is equal — AGENTS.md rule 12) |
| Transaction format and sign bytes | `packages/cosmos`, `packages/std` |
| State transition: results, events, **gas used** | `packages/app` + the wasm VM's metering |
| `state_root` in every block payload | `packages/app/src/app.rs` `merkle_root` / `leaf_hash` |
| `app_hash` | `packages/storage/src/fast_hash.rs` |
| State-sync snapshot stream | `layer.sync.v1` proto |
| gRPC / REST query surface | `packages/proto`, `grpc.rs` |

Not part of the contract: on-disk layout, caches, threading, allocator,
build toolchain, logging. Those are free to change; a node can always
resync into a new layout.

### Why the storage engine is the easy one

Two hashes cover state, and neither depends on the database engine.
The block payload carries `state_root`: a binary Merkle tree over all
non-`_` keys in sorted order (`app.rs` `merkle_root`; block H carries the
root after H-1). Separately, `app_hash` is a running SHA-256 over the ordered stream of set/remove
operations (`FastHasher`), not a hash over the database's structure. The
engine underneath therefore has no influence on the state root, provided
it returns the same values and iterates keys in the same byte order.
Storage is already behind traits (`packages/storage/src/traits.rs`) with
two implementations (`RockStore`, `MemoryStore`).

### Replacement map

Ordered by value for the Pi target divided by risk. One swap per release,
never two at once.

| # | Part today | Replace with | Why | Compatibility risk |
|---|---|---|---|---|
| R1 | RocksDB (C++, bindgen, libclang; default-tuned) | Pure-Rust store behind the existing storage traits. First candidate: `commonware-storage`, already vendored and linked for the consensus journal; fallback: a small embedded B-tree store | Largest memory and build-time item; removes the C++ toolchain | Low. Needs identical key iteration order and identical conflict semantics for the optimistic transaction path |
| R2 | `cosmrs`, `cosmos-sdk-proto`, `cw-orch-core`, tendermint crates in the node path | Own prost structs in `packages/proto` | `packages/app/Cargo.toml` already notes these are pulled in "just for the responses"; drops a large dependency subtree | Low. Protobuf encoding must match field-for-field; covered by golden-byte tests |
| R3 | OpenTelemetry / Jaeger / reqwest in the node build | Feature-gate off by default | Not needed on a small node | None (not externally visible) |
| R4 | glibc dynamic binary | Static musl binary | One artifact runs on any Linux; ends the glibc-version failures of AGENTS.md rule 20 | None, but allocator choice (§6 item 11) becomes mandatory — musl's malloc is slow |
| R5 | `sriracha-mayo` (C signer, cmake, per-CPU `-mcpu` pin) | Pure-Rust MAYO2 signer beside the existing pure-Rust verifier | Removes the last C build in the signing path and the CPU-pin class of crashes | Medium. Output only has to verify, not match bytes. It handles a secret key, so constant-time behaviour needs review under the existing MAYO audit plan before any seat uses it |
| R6 | Streaming MAYO verify in the node | Cached expanded keys (§3) | Speed | Low; byte-identical cross-check |
| R7 | tonic + axum + hyper for every role | Keep for follower and seat; tier A light client ships none of it (plain HTTP client only) | Binary size and memory on the Pi | None for light; surface unchanged for the rest |
| R8 | `aws-lc-sys` and `ring` (two C crypto libraries) | Investigate which crate pulls each and whether pure-Rust backends can be selected | Build weight; cross-compile friction | Unknown until traced — cannot run `cargo tree` without the submodule |
| R9 | wasmer singlepass (JIT) | Leave. Possible later: an interpreter for tier B only | Interpreter would cut memory and remove executable-memory needs | **High.** Gas used is consensus-visible and is produced by wasmer's metering (`cache.rs:42-47,245`). A different engine must charge the same gas for every contract, including the out-of-gas point. Only attempt with the differential replay below over the full chain history |
| — | `commonware-consensus`, `commonware-p2p`, `blst` | Do not replace | They *are* the wire contract | — |

### How each swap is proven

1. **Golden vectors.** Before touching a part, record its outputs from the
   current binary: encoded blocks, certificates, tx responses, protobuf
   bytes, `app_hash` per height.
2. **Differential replay.** Old and new binary execute the same recorded
   g1 payloads from the same snapshot; compare `app_hash`, per-tx gas and
   events at every height. Any difference fails the swap.
3. **Shadow follower.** The new build follows live g1 as a non-roster
   follower beside a reference node; digest parity checked with
   `ops/rollout/fleet-parity.sh`-style comparison for 7 days.
4. **Seats last.** A replaced part reaches a voting seat only after 1-3,
   in a declared window, via the normal rollout.

The replay harness in step 2 is the first thing to build: every swap in
the table depends on it, and it is also the Phase 0 benchmark driver.

## 11. Clean-slate node — only the network contract is kept

Premise: throw away every internal design choice. Keep only what §10 lists
as the external contract. Use every available trick. Operational rules for
live seats (ceremony secrets, change windows) still stand; this section is
about what the software is, not how it is rolled out.

### 11.1 The finding that reorders everything: the state root

Every block, the node recomputes the full Merkle tree
(`app.rs:1428-1433`, `merkle_root` at `app.rs:1692`): it copies all N leaf
hashes and rehashes all N-1 internal nodes. It also keeps every key plus
its leaf hash in an in-memory `BTreeMap` (`rebuild_root_index`).

Sums, for N live keys:

- Each internal node hashes 1 + 32 + 32 = 65 bytes = 2 SHA-256
  compression blocks. Per block: 2 x (N-1) compressions.
- Software SHA-256 on an A53: ~1,600 cycles per compression *(estimate:
  ~25 cycles/byte x 64 bytes)*.
- N = 100,000 keys: 200,000 x 1,600 = 320M cycles = **~0.32 s per block**
  on one core at 1 GHz *(estimate)*. Block time is ~0.5 s.
- N = 1,000,000 keys: ~3.2 s per block *(estimate)* — cannot keep up.
- Memory for the index: key bytes + 32-byte hash + tree overhead, ~150
  bytes per key *(estimate)* = ~150 MB at 1M keys.

I do not know g1's current key count; the formula above gives the cost
once it is measured (`storage_census.rs` should have it). On this board
this cost outranks the MAYO cost in §3 as soon as state passes roughly
50,000 keys *(estimate: 0.16 s/block vs 0.13-0.19 s/block)*.

The tree's shape is part of the network contract (the light-client
contract verifies the same paths), so the root must stay bit-identical.
Inside that constraint:

1. **Keep the tree, not just the leaves.** Store every level. A value
   change on an existing key rehashes one path: ~log2(N) nodes (17 at
   100k keys) instead of N-1.
2. **Inserts and deletes shift every leaf to their right** — that is how
   a positional tree over sorted leaves behaves, and it cannot be designed
   away without changing the root. Rehash only from the leftmost changed
   position to the end. Average case roughly halves the work; worst case
   is unchanged.
3. **Hash four nodes at once.** A tree level is thousands of independent
   65-byte hashes. A 4-lane NEON SHA-256 gives ~2-3x per core
   *(estimate)*, and levels split cleanly across the 4 cores: ~8-10x
   combined *(estimate)* on whatever rehash remains.
4. **Tree lives in mmap'd flat files, not the heap.** Leaf array = 32 x N
   bytes, internal levels another ~32 x N: 64 MB on disk at 1M keys, paged
   in by the kernel on demand instead of pinned in process memory.

The real fix — a tree whose inserts are O(log N) — changes the root and is
therefore a network upgrade, not an internal swap. It is the one change in
this document worth proposing to the network for the sake of small nodes.

### 11.2 Three node shapes

**T0 — tip verifier (the "simple client").** Holds no history and no
state.

- Fetch the latest payload + certificate from any edge. Check
  sha256(payload) is what the certificate signs; check the certificate
  (BLS threshold + MAYO quorum) against the pinned keys. One certificate
  check gives a trusted `state_root`, however long the node was offline.
- Read state by asking any edge for (key, value, Merkle path) and
  checking it against that root — the proof endpoint already exists
  (`grpc.rs:585`, `app.rs:1179`). Verified reads from untrusted servers.
- No VM, no database, no p2p, no async runtime. One thread, one socket.
  Target: under 5 MB resident, under 2 MB static binary *(estimates)*.

**T1 — full-state follower with no VM.** The trick: block H carries the
state root after H-1. So a node that is handed the raw write-set of block
H-1 (final op per key) can apply it to its own tree and compare its root
to the one inside the finalized, certified payload H. A wrong or
incomplete write-set cannot match. The node holds full, verified state and
never executes a contract.

- Cost per block: hashing the changed leaves and paths (11.1) plus one
  certificate check. No wasm, no gas, no signature checks on
  transactions.
- Needs one new edge feed: raw key/value diffs per height. Today's
  `ChangesSince` stream carries decoded module/bucket/JSON forms, not raw
  keys, so it cannot be hashed into the root as is. Edges are ours; this
  is not a network change.
- Verification trails the tip by one block by construction.
- This is the node to run in volume: full state, a few tens of MB.

**T2 — voting seat.** A seat must check a proposal before finality
exists, so it has to execute; no trick removes that honestly. A seat that
votes on unexecuted proposals would be wire-compatible and would quietly
weaken the network's safety — excluded.

- Keeps `commonware-consensus` and `commonware-p2p`: they are the wire
  contract and reimplementing them buys nothing.
- Everything else from 11.1 and 11.3 applies.
- Contract native code: compiling on a 1 GHz A53 is the slow part.
  Fetch precompiled module artifacts for this exact CPU target from the
  release (signed), load via mmap, and recompile locally in idle time to
  confirm them. Gas accounting is unchanged because the same engine and
  metering produce the code.
- Remember transaction signature checks made at mempool admission and do
  not repeat them at execution when the bytes are identical.

### 11.3 Trick list

Crypto
- Fixed group key: precompute its pairing lines once; every certificate
  check reuses them.
- Verify certificates only. T0 and T1 never see individual votes, so the
  per-vote checks in §3 disappear for them entirely.
- MAYO: expanded keys cached (§3); the carried signatures in one
  certificate checked on separate cores. All carried signatures must
  still be checked — the acceptance rule requires every one to be valid.
- 4-lane NEON SHA-256 for tree levels and leaf hashing.

Memory
- No general-purpose allocator churn in T0/T1: fixed buffers sized at
  start.
- State as two mmap'd sorted files (keys/values, hashes) plus a small
  append-only delta log, merged in the background. No LSM tree, no
  memtables, no block cache — the kernel page cache is the cache.
- No multi-threaded async runtime outside T2: one event loop plus a
  fixed pool of hash workers.

Build
- `target-cpu=cortex-a53`, fat LTO, one codegen unit, static musl.
- Profile-guided optimisation driven by the replay harness (§10), then
  post-link layout optimisation.
- `panic = abort` for T0/T1 (nothing to unwind into); T2 keeps unwind.

Board and OS
- `gpu_mem=16`, Bluetooth/HDMI/audio off: returns ~50 MB of the 512 MB
  *(estimate; default GPU split is 64 MB)*.
- zram swap as a pressure valve, not a working set.
- CPU governor fixed at performance; modest overclock only with a
  heatsink and only after a thermal soak.
- USB-OTG Ethernet for T2 — removes 2.4 GHz Wi-Fi latency from the vote
  path. T0/T1 are fine on Wi-Fi.
- Read-only root, append-only state writes, F2FS or raw partition for
  the state files to spare the SD card; hardware watchdog on.
- Minimal image (no desktop, no package manager at runtime): boots
  straight into the node.

### 11.4 What this does to the earlier sections

- §4's tier A becomes T0 and gets verified state reads for free.
- §4's tier B splits: T1 (no VM, the volume node) and the executing
  follower, which is now only a stepping stone to T2.
- §6 Phase 2 gains item 0, ahead of the MAYO cache: the stored,
  incrementally updated, parallel-hashed state tree (11.1). It helps
  every existing seat too, not only the Pi.
- §8's edge gains two feeds: raw diffs per height (for T1) and Merkle
  proofs (for T0, already present on gRPC).
- Build order: replay harness -> state tree (11.1) -> T0 -> raw diff feed
  -> T1 -> T2 on the board.

## 12. Known blocker for working on this from a fresh checkout

`lib/cosmwasm` is a git submodule (`Dragonmonk111/cosmwasm`). Without it
the workspace does not resolve, so nothing in this plan can be compiled or
tested until the submodule is available to the build environment.
