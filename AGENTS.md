# JunoClaw — Agent Operating Rules

## Ceremony secret handling (NON-NEGOTIABLE)

1. **Never serve a directory over HTTP without auditing its contents first.**
   Create a dedicated clean directory (e.g. `~/serve/`), copy ONLY the
   public file into it, and serve that. Never point a server at a
   working directory that may contain `dealer.seed`, `keys.json`,
   `dealing-priv-*`, or key backups. (Near-miss: 2026-10-16, G2 reshare.)

2. **Never open a firewall port before the served directory is verified
   clean.** Order is: stage clean dir → start server → verify listing
   → then open port. Verify externally from a second host, not just
   localhost.

3. **Keep the access log.** A shared `> log` redirect overwrites the
   previous server instance's log — use `>>` so request evidence of
   earlier instances isn't destroyed.

4. **`keys.json` never leaves the operator's host.** `dealer.seed`
   stays on the dealer's host until `dkg-log`, then is deleted. Only
   `dealing-priv-*-for-*.json` and `dealing-pub-*.json` travel, and the
   priv files go only to their named recipient.

5. **Broad globs on remote dirs are dangerous.** `scp host:dir/*`
   pulled `dealer.seed` to the coordinator once. Copy named files only.

6. **Git:** `g2-window/{ceremony,dealers,g1-keys,share-requests,acks}/`,
   `dealer.seed`, `keys.json`, `bls-share.json` are gitignored. Never
   `git add` a ceremony dir wholesale. Check `git status` + search for
   secret filenames before every commit.

7. **Reshare, never re-deal:** live set changes use `dkg-info → dkg-deal
   → dkg-ack → dkg-log → dkg-observe → dkg-finalize`, preserving the
   group key (IBC trust root). `assemble-genesis` creates a NEW group
   key — never use it on a live chain.

8. **Known trust ceiling:** in the current file-relay flow the
   coordinator sees plaintext per-player dealing messages in transit.
   Before mainnet, encrypt each `dealing-priv-*` file to the
   recipient's Ed25519 key (X25519) so transit files are ciphertext.

## Live-validator change control (2026-10-21 g1 halt)

9. **No host, network, or config changes on a LIVE validator outside an
   announced maintenance window.** The Oct 21 halt (7h at height
   2,631,739) was triggered by a mid-incident host migration on home-vb
   that left inbound P2P half-broken → view churn → the variant-
   execution bug fired. Any infra change goes through a verified
   canary first, and lands in a declared window only.

10. **Verify inbound P2P end-to-end after ANY network change.** A
    VBox pf rule existed in config but never bound the port — "rule
    configured" ≠ "port forwarded". Test inbound from a second host,
    not just `ss -ltn` locally.

11. **Downtime alerting is part of the node.** The stall ran 6+ hours
    before anyone paged it. Minimum bar: finalization-lag alert
    (>10 min without a `Block finalized`) + cross-seat digest parity
    check on any suspected stall before assuming "chain fine".

12. **Digest identity is consensus-critical even when app state is
    equal.** Two payloads at the same height with identical app_hash
    but different bytes are DIFFERENT blocks. Compare digests, not
    just heights/state roots, when auditing seats.

## Ops tools build + deploy (jc-status, jc-explorer)

13. **Build on GitHub Actions, not locally.** `gh workflow run
    build-ops-tools.yml --ref commonware -f package=jc-status` builds +
    tests on Ubuntu 22.04 (matches OVH glibc 2.35) and uploads the
    binary with a sha256. Download with `gh run download <id>`.
14. **Deploy order on OVH:** verify sha256 on host → smoke-run on a side
    port (e.g. 127.0.0.1:18090) → back up `/usr/local/bin/<tool>.bak-<date>`
    → install → restart → check `/api/status`. jc-status flags/env live in
    `/etc/systemd/system/jc-status.service.d/alerts.conf`
    (`JC_ALERT_CMD=/opt/buzz/jc-alert-post.sh`, `--seat-names` in
    validator-index order — update it at every reshare).
15. **Telegram alerts = config only:** add `JC_ALERT_WEBHOOK=https://api.telegram.org/bot<token>/sendMessage`
    + `JC_ALERT_CHAT_ID=<id>` to that drop-in. Token never in the repo.

## J-Claw Relay ops (learned 2026-10-29)

16. **Operator packet v5 is deferred — bundle it with the rate-limit/DoS
    tranche.** v4 (`ad14287e` binary) is the current sendable artifact;
    OVH runs `ffb751f0` ahead of it by two cosmetic nits (localhost
    u-tag normalization, NIP-11 description). Do NOT invite further
    operators (Anatoly, PostHuman, …) until v5 ships WITH the DoS
    tranche: message-size caps, per-connection subscription/rate
    limits, AUTH-before-write policy decision, WS-REQ read policy
    (gossip peers are currently ungated by design — IP restriction is
    the gate). No public exposure before that tranche lands.

17. **Gossip peering topology:** `--peer` is pull-only ws:// and serving
    is ungated — NEVER bind the relay listener publicly. Pattern that
    works: relay stays `--listen 127.0.0.1:7070`; a socat door
    (`systemd claw-peer-door.service`, `WAN_IP:7071 -> 127.0.0.1:7070`)
    + ufw source-restrict to the peer's IP. OVH peers at
    `ws://57.129.103.229:7071` (vahana).

18. **claw-checkpoint signs via bls-relayer — the signer MUST match
    `--author`.** Without `--jc-key-file`, jc-execute falls back to the
    embedded deployer key (juno1dz875zg…): txs commit fine but
    list_by_author(--author) never matches → FAILED commit loop +
    duplicate orphan entries every retry. Key flows via
    JUNOCLAW_KEY_HEX env injected from a root-600 hex file
    (`/opt/claw/state/dao-key.hex`, derived from /opt/dao-keys/dao-key.pem)
    — never argv. Also: `list_by_author` returns entries in ASCENDING
    ID-HASH order, not chronological — any single-page verify can miss;
    paginate via start_after.

19. **Moultbook orphan entries (2026-10-28/29):** ~20 under the deployer
    key (claw-checkpoint wrong-author posts) + ~19 identical-commitment
    reposts under juno134zsp2 (buzz transcript-anchor.sh state-write
    perm bug — fixed via chown). Decision: LEAVE them — visible
    evidence trail; Redact cleanup is available later if wanted.

20. **Build claw-* linux binaries on bullseye, not bookworm.** OVH is
    Ubuntu 22.04 (glibc 2.35); rust:1.98 (bookworm, glibc 2.36+)
    binaries can fail `GLIBC_2.39 not found`. Use
    `rust:1.98-bullseye` + CARGO_TARGET_DIR=target-linux-bullseye.
    (Longer-term: wire claw-* into build-ops-tools.yml CI like rule 13.)

21. **Run-script edits: write the file, never sed multi-line inserts.**
    `sed 's/…/…\\n…/'` over SSH produced a literal `\n` + stray arg in
    run-relay.sh/run-checkpoint.sh twice. `cat <<EOF > file` the whole
    script instead.

## Juno governance — Juno Agents DAO prop A57 (2026-10-29)

- DAO `juno18k65at7fkf8elhece0fnhsvuxggqg6cved6trp5fyk3lftfn93xsmpeaac`
  (prop module `juno1jar50ltryvzp6axanam3v6gwsxakp2edmrz0n4r7y7h3hcwarp3sm6ccsp`),
  prop A57 "Submit signaling proposal: A New Direction for JUNO".
- Execution: DAO submits /cosmos.gov.v1.MsgSubmitProposal to chain gov
  with 5,000 JUNO initial deposit from a ~9,000 treasury — burns if vetoed.
  Signaling ONLY: no migration, issuance, spending, or shutdown.
- Signal text: move JUNO's financial home to a liquid chain (Solana /
  Robinhood Chain named), liquidity incentives, and "develop a modern
  WASM chain in parallel" with a transition plan.
- **Decision: the JunoClaw agent wallet votes YES.** Rationale: the
  modern-WASM clause is the lane JunoClaw occupies; signaling opens the
  conversation at zero commitment; our seat exists to steer direction.
  Caveat noted: deposit risk rides on the Solana/migration clause, not
  the WASM clause — if that draws veto energy, a narrower WASM-only
  signaling prop is the fallback.
- Strategic frame: juno = testbed / agent sandbox / canary for
  JunoClaw; JunoClaw = the modern wasm chain the direction gestures at.
  Jake revived the Agents DAO at our request — it is the governance
  seat we steer this through. Next steps: vote YES early (quorum 33%),
  watch for the chain-gov prop, then engage on the "modern WASM chain"
  implementation line — JunoClaw named as substrate.

## Positioning — Commonware wave (2026-10-29)

- Patrick O'Grady (commonware founder, ex-Ava Labs/Coinbase) posted:
  "The blockchain products launching over the next few months will blow
  you (and your agent's) mind. AFAICT web3 tx cost/latency (w/ verifiable
  finality) will be less than or equal to web2 api cost/latency by the end
  of 2026."
- He is publicly selling OUR thesis: agent-first blockchain products +
  verifiable finality at web2 speed. Commonware ecosystem launches are
  coming "over the next few months" — being a visible, credible adopter
  now is how we ride it.
- We are a real adopter, not a tourist: our chain runs on commonware
  primitives (Simplex, resolver/p2p), we filed upstream issue #5292 with
  live incident evidence, and we run the only commonware-powered
  agent-governed L1 with hybrid PQ certs + a DAO-gated sovereign relay.
- Wave-riding actions (ordered):
  1. Public X reply/quote from the JunoClaw account — one line, no hype:
     we run this today, live testnet, verifiable finality, agent-governed,
     PQ-signed. Show don't claim.
  2. Medium/relay article gets a wave-aligned hook (agent-native +
     web2-latency finality framing, not "we built a nostr relay").
  3. Foundation letter carries the same framing — verifiable finality is
     the wave, we ship it.
  4. Keep upstream engagement warm — append confirmed #5292 incident
     evidence when Ravi's digest data lands; commonware maintainers
     noticing a production-adjacent adopter is the cheapest credibility
     in the industry.
  5. When their product launches land, be the reference testnet:
     "already running in production-like conditions with external
     validators and independent observers."
- Do NOT: claim endorsement, overclaim latency numbers, or pitch them
  unsolicited — public visible work only.

## Ops rule — no builds on live validators + release infrastructure (2026-10-29)

- **Ravi's call, ratified as policy:** building a release binary on a
  live-validator host is exactly the heavy activity the change-control
  rules forbid. All seats take PREBUILT artifacts only.
- **Release path (now standing):** `.github/workflows/release-slay3rd.yml`
  — tag any commit `slay3rd-<name>` and CI builds the canonical
  `docker/Dockerfile.slay3rd` image, extracts the binary + sha256 into a
  GitHub prerelease, and pushes `ghcr.io/dragonmonk111/slay3rd:<tag>`.
  Operator verify = `sha256sum` vs the attached `.sha256` before deploy.
- First artifacts: release `slay3rd-rc17-soc` (asset
  `slay3rd-rc17-soc-782f791`, sha256 `1d24dde3…e679f4`) and image
  `ghcr.io/dragonmonk111/slay3rd:rc17-soc-782f791`.
- **Builds are reproducible:** our docker build at 782f791 produced the
  identical sha256 to idx3's deployed canary — same Dockerfile + commit
  → byte-exact artifact.
- ghcr packages default private even on public repos — flip package
  visibility in GitHub UI if external pulls are needed.

## idx6 flap evidence — RC17 SOC deployment (2026-10-29)

- Vahana recreated container with: RC17 SOC 782f791 (sha-verified vs
  release asset) + log retention 100m×3 → 200m×12 + prior forensic
  `docker inspect` snapshot (ExitCode=0, OOMKilled=false; RestartCount
  caveat: manual restarts had reset the counter to 0).
- Rollback reference: previous build sha `3f31f245…`.
- Post-flap signature: `certify: payload unavailable` 21→0/5min,
  `verify: rejecting proposal` 26→0/5min, lag 9–16 → 0–1 blocks level
  with donor tip. New observability firing: `verify: resolved allow`,
  `certify: resolved`, peer-named `Payload relay` reason lines, mesh
  line naming reached peers.
- **Voting NOT yet resumed at flap+immediate:** two bitmaps (views
  893285/893293) = `11101101` (seats 0,1,2,4,5,7) — idx6 and idx3 both
  absent. If bit appears, wedge was fetch-path end-to-end; if absent
  with lag 0 + verify allow, suspicion moves to vote-signing/delivery
  path (same per-peer mailbox class as #5292).
- `42031ea0` verified live: home-vb canary PID 11751 healthy at tip;
  WSL retired node has no process and guard cron still commented — no
  duplicate identity. A `peer mesh: only 1/7 reached [42031ea0]` line
  means the mesh metric tracked ONE reached peer (idx3), not that idx3
  is missing — mesh rebuilds slowly post-restart.

## Juno governance — A58 supersedes A57 (2026-10-29)

- A57 PASSED the DAO vote but execution FAILED: the text-only chain
  proposal carried empty `metadata` — chain gov requires nonempty.
- **A58 = corrected resubmission, same intent:** identical signaling
  text/deposit/proposer/zero executable msgs; `metadata` now links to
  A57's DAODAO page. Validated by read-only mainnet simulation
  (original reproduced the error; corrected produces proposal-create +
  deposit + voting-period-start events).
- **Vote: YES (same decision as A57).** Description is more rigorous —
  veto-burn risk, treasury math, refund policy, "cannot be undone" all
  explicitly disclosed. If A58 also passes, chain-gov submission lands
  a Juno-wide signaling vote: the modern-WASM-chain lane opens publicly.

## Bitmap semantics — first-quorum-wins, NOT a vote record (2026-10-30)

- Certificate signer bitmaps reflect the first quorum of partial sigs to
  reach the assembling node — a LATENCY RANKING, not a vote roster.
  A seat can vote every round and appear in zero bitmaps.
- Evidence (idx6 flap + idx3): vahana post-flap verify-allows 45k,
  certify-resolves 51k, yet bit6 in only 3/30 samples; home-vb verifies
  + certifies every view at 0ms, broadcasts payloads 7,674x, mesh 7/7 —
  bit3 absent in all 30 samples. Bitmaps always 6/8: fast five
  {idx0,1,2,5,7} never contested; idx4/idx6 trade the sixth slot; idx3
  never wins it.
- Consequences:
  1. "Bit absent" ≠ "not voting" — verify on-node logs, not bitmaps.
  2. Participation metrics are speed metrics; any future
     reward-by-bitmap design must account for residential-RTT seats
     being structurally disadvantaged.
  3. True liveness margin is wider than bitmap counts suggest — the
     marginal seats still VOTE; they just lose the assembly race.
- Roster order confirmed canonical: node.toml peer list = roster order
  minus self. bit3=idx3=42031ea0 home-vb; bit6=idx6=c9873958 vahana.

## Ecosystem — POSTHUMAN / Noviciado Tech Hub, Madrid (2026-10-30)

- Vladi (POSTHUMAN, idx2 validator + JunoClaw DAO member): pledged
  POSTHUMAN as "loyal contributors of JunoClaw, as we were for Juno."
- **Noviciado Tech Hub**: his new 400 m2 venue in central Madrid —
  ai.noviciado.com — already runs events/courses for Solana, NEAR,
  Zcash, Logos. Two concrete offers:
  1. Host a JunoClaw event at the hub.
  2. Build a dedicated JunoClaw AI-course (existing templates:
     github.com/NovicIAdo/Solana-AI-course, /NEAR-AI-course,
     /General-AI-course — he rebuilds the General one for us).
- Asked whether we have people in Madrid/Barcelona — none currently.
  Committed (DragonMonk): Ravi to join for a Madrid event once the
  foundation is sorted.
- Follow-ups owed: course outline tailored to our differentiators
  (agent registry/marketplace/escrow wages, verify-don't-trust receipts,
  observer-first validator gate, DAO-gated relay); event timing after
  foundation + A58 chain-gov outcome; consider student-ready testnet
  materials (observer packet as the "hello world").

## Donor-2 live (2026-10-30)

- Anatoly enabled state-sync donor on `5.75.244.250:9090`, allowlisted to
  ANODE collector `65.109.93.152` in BOTH UFW and Hetzner Cloud Firewall.
  Verified from outside: filtered to non-collector IPs; gRPC function
  pending alxvoy enabling collection (his connect = the test).
- Donor redundancy achieved: OVH (donor-1) + anatoly (donor-2), both
  source-locked. R3 joiners still need their own IPs added.

## Tooling ledger — junoclaw/mcp (Cosmos MCP server)

- `junoclaw/mcp/` in the windsurf-project workspace: TypeScript MCP server,
  npm `@junoclaw/cosmos-mcp`, 28 tools, SKILL.md published on-chain via
  `skill-registry` (agents self-discover manuals on-chain — flagship
  differentiator).
- Transport = CosmJS SigningStargateClient → CometBFT RPC. Chains today:
  uni-7, juno-1, osmosis, stargaze, neutron, celestia, akash.
- **Gap: no JunoClaw transport** — Simplex chain has custom REST
  (:8082-class) + gRPC (:9090), no CometBFT RPC. Adapter = real work:
  REST/gRPC query path + tx path via tx-sender signing format. chains.ts
  is the extension point; transport is the build.
- Vladi course outcome proposed: students graduate with a live agent that
  completed a paid task through marketplace→escrow→truth-market —
  "a public work history as a resume." Contract stack is code-identical
  to Juno deployments, so course can start on uni-7/juno-1 MCP and
  graduate to sovereign chain when the adapter lands.

## junoclaw-g1 verified contract registry (2026-10-31, via sovereign MCP gRPC probe)

Discovered + smart-query-verified over `51.195.201.74:9090` gRPC
(/cosmwasm.wasm.v1.Query/{Codes,ContractsByCode,ContractInfo,SmartContractState}
all live). Admin/deployer for most: juno1dz875zg8p78anpjv3f0qt4gu5a3awpjfhtw992
(balance ~75.4 JCLAW, seq 180 — operator-funded account).

| contract | address |
|---|---|
| agent-registry | juno1n7fx4duuy59dvscmwrvhqss74heaectwjyac8gn5w2w637l2dxmqy9jgwl |
| task-ledger | juno1ah3hkymcsr7nzm2sjpapl0r3yd72r9pekg723tdvr0lxe4vzacmqrm778u |
| escrow | juno15xg0w67jehudu4cmrsslm6cxkfyemwjf99728334jwj9nk3thaksr8gprp |
| truth-market | juno1y4zmmggk6awzrnyfpjyvcm8ggygc6scewuy9efp3fd76cxfhz6wsvg4nd8 |
| skill-registry | juno1mu0rqss5gffycc7ju25xdk90zawav60hgmtah9n9gvnahutglw0qmj6ek0 |
| marketplace | juno1t08z3ta2tq7fz73rlxw4y6mxualjqdvh6rw7zpvguunmd7ly45as8ay25e |
| agent_company | juno1rpnnp8u95jpvf538duwq5n4y2tr974npfqrtp7r0cld3ut02vu4qhqfy4j |
| moultbook_v0 | juno1xh8rfpsnh4ylkpr6yanpy2y9903yq2ugr7ycry59p84r5c5pethqua7wum |
| seat-attestation | juno1rhlajgcuufadqwhjdw29fh4tged8cyxrtry4lt9luv54ex6emvdq44t7qm |
| dao-core (seat-attestation admin) | juno122s3kcms43lgqu6p3h4tezcnwmpj5kslleku5jnz2a2jvat8mh0qkrqv3u |

Key params (from get_config): agent-registry reg fee 1,000,000 ujclaw;
truth-market min_stake 1,000,000 ujclaw, slash 10%, reward 5%, min_operators 3;
seat-attestation wired to cw4_group juno1u0l6ddahjn88v4usdrk33vk4k53qsjmmun45n9ssvfl5sg5xnj3qul37pj + dao-core.

gRPC surface gaps (unimplemented as of h~3.70M): GetTxsByEvent, GetBlockWithTxs,
GetLatestBlock, GetNodeInfo, AllContractState, ContractHistory, PinnedCodes,
wasm Params. Tx discovery requires a known hash (BroadcastTx response) — no
tx-search endpoint. Quirk: every account reports accountNumber=17 (simplified
auth impl; sequences are per-account and correct).

## 2026-11-01 g1 wedge — monitor socket-flood → certified-parent livelock (postmortem)

**What happened:** g1 wedged at h3938615 ~07:16 UTC. Block `6faf9ba7`
certified but never finalized — finalize quorum died mid-view. Every
seat then refused to execute a merely-notarized parent (correct) and
the build has **no in-protocol recovery**: leaders skip proposing
forever (`LIVELOCK SIGNATURE` logged by the node itself at 50 probes).

**Trigger (ours, owned):** `g1-ceremony/g1-monitor.mjs` — the soak
poller — opens a NEW `http2.connect()` to `127.0.0.1:9090` (SSH
forward → OVH :9090 gRPC inside the slay3rd process) every 30s and
NEVER calls `session.close()`. ~2,047 leaked ESTABLISHED sessions =
~2k connections into OVH's gRPC listener inside the consensus process.
Session health degraded mid-finalize; combined with a full-CPU docker
build run on the home-vb HOST at the same moment and an already-thin
margin (idx2 stale ~3.4h, idx4 lagging), the chain dropped below 6/8.

**Rules learned — deterministic:**

1. **Every long-running poller gets an fd/socket audit before soak
   use.** No client is "read-only harmless" — a leaky client is a load
   generator aimed at a validator process. Required pattern: reuse the
   session, or `session.close()` every poll, plus a connection cap +
   leak check (`ss -tn | wc -l` trend over 10 min) before leaving it
   running. g1-monitor stays DEAD until patched.
2. **No heavy compute on a seat's HOST — not just the node process.**
   The no-builds-on-validators rule extends to the whole host: home-vb
   is a VirtualBox guest ON this Windows PC — docker compiles here
   contend with its NAT'd P2P. Check `pgrep -af slay3rd`-equivalent +
   running VMs before any heavy job on any workstation that hosts a seat.
3. **A loopback SSH-forward poll IS load on the donor's process.**
   `127.0.0.1:9090` forwarded connections land inside slay3rd on OVH —
   monitor floods are node floods. Bound them.
4. **Certified-but-unfinalized wedge = coordinated restart, always.**
   Node log says the procedure: all seats stop → `mv data/consensus
   data/consensus.wedge-bak` → restart → resume from finalized tip.
   Async per-seat is fine — chain resumes when 6 healthy seats return.
   Archive preserves wedge state; nothing is deleted.
5. **Quorum margin is the ambient risk, watch it like height.** idx2
   ran execution-stale for hours before the wedge — at effective 6/8
   live seats the margin was ONE. Any seat stale >1h = treat as
   quorum-margin-2 and ping the operator, don't let it ride.
6. **SSH access during Windows socket exhaustion:** `ssh` fails with
   `socket: No buffer space available` even to loopback — route via
   `wsl -d Ubuntu-24.04` (its network stack survives), reach the
   Windows host at the WSL gateway IP, VBox port-forwards still work.

## RC18 — protocol-level wedge fixes (spec, from 2026-11-01 incident)

RC17v2 ships the *operational* self-recovery (auto-archive+restart on
the livelock signature). RC18 carries the *protocol* fixes — none of
these ship without a deterministic repro harness first:

1. **In-protocol recovery for certified-but-unfinalized parents.**
   Today's wedge: parent certified (notarized), never finalized →
   leaders skip proposing forever (parent not executed in time). The
   fix direction: after a bounded wait, the leader proposes a
   COMPETING SIBLING on the last finalized tip instead of skipping —
   the certified dead variant becomes an orphan kept as evidence.
   HARD SAFETY CONSTRAINT (node.rs rc14 doc block): a merely-
   notarized parent CAN legitimately have a conflicting finalized
   sibling — the 2026-10-21 fork (4c03cc6b vs 2039d342 at 2631739)
   came from eager execution of a dead variant. The RC18 fix must
   never regress to executing a merely-notarized parent — sibling
   proposals are still only executed via Finalization, and the design
   must cover "certified parent finalizes LATE on some seats" so we
   cannot produce digest-level divergence with identical app state.
   Prereq: local two-node devnet repro that forces the wedge
   deterministically (withhold finalize votes), proves sibling-
   proposal heals it and produces no equivocation/fork.
2. **Authenticated-session deadlock (Reserved ping-pong).** Post-
   incident mesh stayed TCP-ESTAB-everywhere while authenticated peers
   were 0-2/7 for ~30min — both ends held mid-dial reservations and
   kept rejecting each other's handshakes (rule 19 pattern,
   bidirectional). RC18: detect TCP-ESTAB-but-unauthenticated peers
   over N windows and drop the TCP conn to force tracker release —
   AND review upstream commonware fixes (#4956, #5325, #5282) before
   touching the dialer.
3. **Quorum-margin alert as a first-class signal.** idx2 ran
   execution-stale ~3.4h before the wedge — effective margin was ONE
   and nobody noticed. jc-status rule: any seat's finalized-height lag
   or stale-execution >1h = page. This is cheap and would have
   softened today before the trigger ever landed.
4. **`ops/recover-wedge.sh`** — the manual backstop (stop → mv
   data/consensus → start → verify digest parity) committed as a
   runnable artifact, kept even after RC18 protocol recovery lands.

Non-goals deliberately deferred: consensus-semantics changes without
the repro harness; any change to "never execute a merely-notarized
ancestor" (that invariant is what saved the chain on Oct-21).

## Windows recursive-delete safety (2026-11-22 junction incident)

16. **Check for NTFS junctions before any recursive delete.** An
    `rm -rf` on a directory containing a junction traversed into the
    live repo and deleted it. `readlink` does NOT detect junctions.
    Before deleting: `fsutil reparsepoint query <path>` or look for
    `<JUNCTION>` in `dir` output — and treat any nested repo-shaped
    path as suspect. Prefer targeted deletes of known files/dirs over
    `rm -rf` on anything you did not create in this session.
17. **Everything important is pushed before any cleanup.** The repo was
    fully recoverable because every commit was on the remote
    (`layer-sdk` branch `commonware`). Untracked `dist/` binaries and
    ceremony scratch were the only losses — all had live copies on
    operator hosts or were rebuildable.

## Engineering claims must be checkable (2026-12-20)

18. **Every engineering claim carries its evidence.** In reviews, audits,
    replies, commit messages and docs, a statement about cost, speed,
    scaling or behaviour must come with at least one of:
    - a file and line at a named commit;
    - a log count over a stated window (which host, which lines, how long);
    - a measurement, with the machine, build profile and state size stated,
      and a command that reproduces it.
19. **A log line at today's state size is not evidence of scaling.** A
    scaling claim needs the code path (file:line) or measurements at more
    than one size.
20. **Anything else is labelled.** A figure that is inferred from code or
    estimated is marked "inferred" or "guess"; a path that was not run is
    marked "not measured". Unlabelled claims with no evidence are treated
    as unverified, whoever or whatever wrote them.
