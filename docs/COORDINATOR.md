# Coordinator — how the QuIP v0.3 coordinator works

`quip-coordinator` is the one process that touches the chain. It follows the
chain head and stages work for the miners. Each miner runs as a subprocess and
speaks the gRPC miner protocol to the coordinator over a local socket. The
coordinator collects the solutions and submits the winning proofs. The miners
never see the chain.

The crate is `crates/quip-coordinator`. This document describes the modules and
how they fit together. For build and run commands, see `AGENTS.md`.

## Run modes

`main.rs` parses the command line, and `cli::dispatch` runs it. Each
subcommand has its own file in `cli/`:

- `quip-coordinator --config <config.toml>` — the production runtime
  (`cli/run.rs`, then `app::chain_env::run`, then `app::run`). Connects to the validators,
  spawns and supervises the configured miners, feeds them chain work, submits
  proofs.
- `quip-coordinator drive …` — generates or replays work for one miner.
  It can read a chain topology once, then drives the miner without submissions.
  Use this mode for benchmarking and comparisons under matched conditions.
- `quip-coordinator calibrate …` — runs one miner through calibration on the
  newest winners of a validator, then reports the outcome. See Calibration.
- `quip-coordinator seed-chain …` — makes a fresh runtime-120 chain mineable.
  It registers the dimer1200 family topology (`quip/twisted-ice-dimer`
  revision 1, solver-core's live recipe `x-w62-p1200`) on the
  `zephyr-z12t4-live` preset, sets its difficulty and energy band, adds it to
  the mineable whitelist, and makes it the default. It refuses a chain that
  already has a default topology.
- `quip-coordinator set-family …` — makes another `quip/twisted-ice-dimer`
  revision 1 topology the default, on a fresh chain or on a seeded one. It
  takes the parameters as `--weak-milli` and `--pairs`, or as
  `--params-hex`, the graph as `--topology` or `--topology-preset`, and the
  energy band and first ceiling as required inputs. On a seeded chain the
  batch also removes every other topology from the mineable whitelist, the
  old default last. The pallet accepts a proof on any mineable topology, so
  an old topology left on the whitelist would still pay out. `--dry-run`
  prints the calls, the family hash and the motion without signing.

Both commands run the same activation. Runtime 120 has no `Sudo` pallet, so
the calls go in one Foundation motion:
`Foundation.propose(ValidatorAdmission.dispatch_as_root(Utility.batch_all(...)))`.
`dispatch_as_root` needs two thirds of the Foundation, so the threshold is
⌈2N/3⌉ of N members, read from `Foundation.Members`. One member gives a
threshold of 1, which executes at once, as `//Alice` does on the `dev`
preset. With more members, each member runs the same command. The first run
proposes the motion. Every run votes aye on the motion with the same proposal
hash. The run whose vote reaches the threshold also calls `close`. Before
anything is signed, the command checks the descriptor against the runtime's
own family admission (`quantum_validation`, with the runtime's node and edge
caps) and against the coordinator's. The command reports success only when
`DefaultTopology` equals the locally computed family hash, because the outer
extrinsic succeeds even when the batch inside it fails. Both commands refuse
runtimes before 120.

## Logging

`observe/logging.rs` installs the subscriber, and `cli::dispatch` calls it
first through `app::init_logging`. The `tracing`
macros only dispatch to an installed subscriber. Without that call every log
statement in the process does nothing and `RUST_LOG` has no effect.

Verbosity comes from `--log-level {trace,debug,info,warn,error}`, default
`info`. An explicit flag wins over `RUST_LOG`. When the flag is absent,
`RUST_LOG` applies. The default filter holds third-party crates at
`warn` and this crate's targets at the chosen level, so `--log-level debug`
stays readable. Use `RUST_LOG` when you need jsonrpsee or subxt internals.

All output goes to stderr, because `drive` prints its timing table to stdout.
Color is on only when stderr is a terminal, so a captured log file stays plain
text.

Spawned miners inherit these streams and log for themselves, so miner lines
appear alongside the coordinator's own. Both spawn paths — supervised and
`drive` — pass `--log-level` through to the child. The quip-solver-core repo
describes what a miner logs at each level.

What each level carries:

- `info` — startup and the validator runtime, round transitions, miner spawn
  and registration, submit outcomes, and a one-minute throughput heartbeat.
- `debug` — per-poll feeder detail, difficulty changes, validator failover.
- `trace` — every RPC call.

The feeder logs state changes on transition, not per poll. It polls once a
second, so a validator that goes away logs one warning and then stays quiet
until reachability changes. The round machine logs each state at `trace` on
entry, once per transition, with the generation. A state held more than 10
seconds warns once.

## Startup checks

`main` refuses to start on three operator errors, all exit 64:

- **No backend section.** A config with no `[cpu]`, `[cuda.N]`, `[metal]`, or
  `[dwave]`/`[qpu]` launches no miners and can never mine. The error names the
  v0.2 `quip-miner` format when it sees that format's keys, because the two
  configs are not interchangeable.
- **An incompatible validator.** `chain::startup::preflight` reads the runtime version
  and checks `QuantumPowApi`. The coordinator drives version 2 or newer, the
  version that added `difficulty_for`, which every poll calls. Version 3,
  in runtime 120, adds a `family` field to the topology record. Each poll reads
  the version and decodes the record in the layout of that version.
- **An unfunded miner account.** `chain/registration/funding.rs` reads the account balance and,
  when the balance is below `min_balance_plancks` (2 UNIT), requests a top up
  from `faucet_url`. It retries with backoff for `funding_timeout_s` (10
  minutes by default), then gives up. An account that cannot pay transaction
  fees mines normally and fails every submit, which reads as a mining bug
  rather than an empty wallet.

The on-chain balance is the source of truth for funding, not the faucet's
reply. A faucet that answers 403 (already at its cap) or rate-limits is not a
failure by itself. Only HTTP 400 is permanent, because retrying a malformed
request cannot help. Set `faucet_url = ""` to turn autofunding off and fund
the account yourself.

An unreachable validator is not an error. The node manager starts the
coordinator and its validator together, so exiting because the node is still
booting would only crash-loop. The coordinator warns, starts, and retries.

## Waiting for the validator to sync

State 2 of the round machine waits until the node catches up. Every chain read
resolves against the node's best block. While the node imports history, that
block is far behind the real head. The miner account then reads as empty even
after the faucet has paid it, and any snapshot describes a round that ended
long ago.

`wait_until_synced` polls `system_health` every 5 seconds and warns with the
block from `system_syncState` every 30 seconds:

```
WARN validator is syncing at block 1108021 of 1240333 (132312 behind); waiting
     before funding and mining peers=8 waited_s=0
```

The wait has no ceiling while the node reports progress, because an initial
sync runs for hours and the funding budget is 10 minutes. Cutting it short is
what produced the misleading "miner account is not funded" exit, which is exit
64 and stops the supervisor respawning the coordinator.

The gate opens on `isSyncing`, the same signal the node manager reports. A node
flaps that flag near the tip, so the gate needs two consecutive clear polls once
it has seen a sync. The first answer settles a node that was never syncing, so a
normal start waits for nothing. When the node answers nothing at all for a
minute, the coordinator warns, starts, and leaves the retry to the feeder. Zero
peers on a node that expects peers draws its own warning, because that node has
no chain to catch up to.

`[miner].validators` is an ordered failover list, tried in order on every call.
When the key is absent it defaults to `["ws://quip-validator:9944",
"ws://127.0.0.1:9944"]`, matching v0.2. An explicit empty list stays empty.

## Runtime wiring

`app::run` (in `app/mod.rs`) is the production entry point. It runs over any
`Environment`: `app::chain_env::ChainEnv` in production, and a fake chain in
the tests. It:

1. Binds a Unix-domain socket and serves the gRPC `MinerService` on it
   (`miner::session::service::SessionService` over the coordinator's
   `CoordinatorService`). Miners connect back over this socket.
2. Seeds each miner's `Configure` from the launch plan so the server can answer
   the handshake.
3. Spawns one `supervise_miner` task per configured miner.
4. Spawns the `feeder_loop`, which follows the chain head and keeps every
   miner's staged queue full.
5. Waits for `shutdown` (SIGINT/SIGTERM). On stop it flips a `watch` channel,
   drains the feeder and supervisors (so in-band `Shutdown` and any kill-after-
   grace finish), aborts the server, and removes the socket.

`CoordinatorState` (in `coordinator/state.rs`) is the shared state behind an
`Arc<Mutex<…>>`: the `Router`, the in-flight map, the current `Topology` and
difficulty `target`, per-miner `Configure`, and the salt→job bookkeeping.

## The blockchain seam

Production mining uses the `ChainClient` trait in `chain/mod.rs`.
`RealChainClient` also exposes a read-only default-topology lookup for drive.

- `fetch_mining_snapshot` — the mining inputs at a block: topology
  (nodes/edges, allowed h/J/spin ranges), difficulty gates
  (`max_energy_milli`, `min_solutions`, `min_diversity_milli`), and the round
  anchor (`last_proof_block_hash`). The client pins every read at one head
  hash. Each poll reads the difficulty and the root: `difficulty_for`, the
  `LastProofBlock` and `LastProofBlockHash` values, the header, and
  `DefaultTopology` when the caller names no topology. The client keeps the
  last topology it read through `topology_meta` and reads again only when the
  hash changes, because a topology never changes under its hash.
- `fetch_open_order_ids` — the open mempool order ids at the head, in
  ascending order. This read does not load `JobOrders`.
- `fetch_mempool_orders_by_id` — the `JobOrders` rows for those ids. The
  rows follow the id list. A Bid admits the signing account when its account
  list or its registered solver type matches. An absent or empty list
  contributes no match. A missing, closed, expired, or excluded order is
  `None`.
- `fetch_solver_accounts` — the accounts registered in
  `QuantumComputeMempool.Solvers`.
- `submit_proof` — hybrid-sign and submit a proof extrinsic, then classify the
  receipt.
- `declare_participation` — hybrid-sign and submit
  `MinerRegistry.participate` for one qblock, then classify the pallet
  error.
- `file_descriptor` — hybrid-sign and submit
  `MinerRegistry.set_descriptor` with a V2 payload, then classify the
  pallet error.
- `ensure_miner_registered` — read `QuantumPow.Miners` for the signing
  account and, when the account is absent, submit
  `QuantumPow.register_miner`.
- `ensure_solver_registered` — read `QuantumComputeMempool.Solvers` for the
  signing account and cache its registered type. When the account is absent,
  submit `register_solver`. When the stored type differs from the configured
  type, submit `deregister_solver` first. Registration confirmation reads
  back the requested type and refreshes the cache.
- `submit_solution` — hybrid-sign and submit
  `QuantumComputeMempool.submit_solution` for one order, then confirm that
  `OrderSolutions` holds a submission from the inclusion block.

One key produces two different 32-byte values, and they are not
interchangeable. The **account** is `blake2b_256(domain ++ public_key)`: it
signs, holds the balance, and keys every account storage map. The
**identity** is `blake2_256(account.encode())`, one further hash of that
account. The identity is the PoW nonce input, and it must equal what the
pallet computes in `account_to_bytes`, or the pallet rejects the proof with
`InvalidNonce`. Fund and look up the account. Derive nonces from the
identity.

The H3-to-H4 signing migration keeps the keystore format and 32-byte master
seed unchanged, so existing keystore files still load. But account derivation
is domain-separated over the suite's full hybrid public key, and H4 derives
different public bytes from the same seed. So the resulting SS58 account
changes. Re-fund the new account from the faucet and submit a fresh
`register_miner` before mining. `miner_identity_bytes` changes with the
account because it is the pallet-matched hash of that account's SCALE encoding.

### Confirming a submission

The transaction status stream reports pool and inclusion progress only. It
cannot say whether the dispatch inside the block succeeded, because that
answer lives in the block events and decoding those needs runtime metadata
this client does not carry. Each call instead names the storage entry its own
success writes, and the client reads that entry back at the inclusion block.

When the extrinsic is in the block but the storage entry is absent, the
client reports why in the terms of that storage rather than as one generic
failure. For a proof it reads `QuantumPow.QBlocks` at the inclusion block and
compares the winner:

| What the qblock slot holds | Meaning | Action |
| --- | --- | --- |
| Another account | Another miner won the race. The proof was sound. | `StopRoundStale`, logged at info |
| The signing account | The read raced the write | `StopRoundStale` |
| Nothing | The pallet rejected the proof itself. Check diversity, energy, and registration. | `classify_receipt` |

Before the client encodes or signs a proof, it compares the proof topology
hash with the topology hash of the current snapshot. If they differ, the chain
would refuse the proof. The client then returns `StopRoundStale` and makes no
chain call. It logs this warning:
"proof was mined on a topology the chain no longer uses; dropping it".

A lost race is the one included-but-failed case that says nothing is wrong
with the proof, so it must not appear as a rejection.

`system_dryRun` cannot answer this question. At the chain head the nonce is
already spent. At the parent block the replay leaves out whatever the block
ordered ahead of the extrinsic, which is the exact thing that beats a proof.

Naming the pallet error variant itself, such as `InsufficientDiversity`,
still needs metadata decoding. `classify_receipt` matches those names, so it
only ever sees them for errors the node reports before inclusion.

`RealChainClient` (`chain/client/mod.rs`) is the live client over Substrate
JSON-RPC. `FakeChain` (`testing/fake_chain.rs`) backs the tests. The client's
operations live in the `chain` folders by concern. `chain/client/` holds the
transport and storage reads. `chain/codec/` holds `extrinsic` (H4 hybrid
sr25519 + FN-DSA-512 signing, `load_hybrid_pair`, `miner_identity_bytes`,
`signer_account_bytes`), `proof_encode`, and `scale_types`. `chain/sign/`
holds submission and `classify_receipt`. `chain/registration/`,
`chain/mining/`, `chain/governance/`, and `chain/startup/` hold the rest. The
plain data (`MiningSnapshot`, `DecayParams`, `JobOrder`, `Proof`,
`SubmitAction`) is in `types/`. Nothing outside `chain/` talks to the node
directly.

## Job production — the feeder

`feeder_loop` (in `coordinator/feeder/mod.rs`) runs one poll every `poll_interval_ms`
(1000 ms in production). The poll runs every 250 ms when the miners are
stopped for a pending win. A win is visible on the next poll, so the
worst-case delay before `Cancel` is one poll interval plus the snapshot RPC.

The round key is `last_proof_block_hash`. `fetch_mining_snapshot` computes it
from `LastProofBlock` at the head. At the block that includes the winning
proof, the key is that block's hash. The pallet stores the same value one
block later. The coordinator starts the next round one block early. A proof
built on it is valid from the next block on. If a reorg replaces the winning
block, the key changes again and the feeder restarts the round on the
replacement.

When `last_proof_block_hash` changes, the feeder drives the round state
machine. Startup drives the same machine. Mining is the last state. A new
qblock head in any state returns the machine to the first state.

### Round state machine

The states, in order:

1. **Stop mining.** The feeder raises the generation, drops staged and
   in-flight PoW jobs of the dead generation, and broadcasts
   `Cancel{max_generation}`. Miners stay connected and idle. The gRPC server
   is not blocked.
2. **Validator is synced.** The feeder calls `wait_until_synced`.
3. **Account is funded.** The feeder calls `ensure_funded` with the signing
   account. One balance read is the common case. A mid-run failure is not
   fatal. The feeder warns, holds this state, and retries. It does not exit.
4. **Miner registered.** The coordinator reads `QuantumPow.Miners` for the
   signing account. If the account is absent, the coordinator submits
   `QuantumPow.register_miner`, which reserves the miner deposit from that
   account. Later rounds skip both the read and the submit. Three transient
   failures warn and hold this state. The pallet rejects every proof from an
   unregistered account, so mining waits until registration succeeds.
5. **Requirements for the next qblock downloaded.** Topology, energy target,
   required solution count, and diversity come from a fresh snapshot after
   sync and funding.
6. **Descriptor filed.** On the first walk after the process starts, the
   coordinator submits `MinerRegistry.set_descriptor` with a V2 payload.
   Later rounds skip the submit and log at `trace`. A missing required
   value, a pallet rejection, or three transient failures warn and advance.
   This state never holds mining.
7. **Start mining.** The feeder always sends `Topology` and `SetTarget` for
   the new round, then stages jobs. A job of the new generation cannot leave
   before those two messages.
8. **Awaiting qblock.** Off the walk. On each poll in state 7 the feeder
   reads `author_pendingExtrinsics`, decodes every signed
   `QuantumPow.submit_proof`, and replays the pallet gates against the
   snapshot (`chain::mining::pool::judge_pending_proof`). The decoder drops an entry
   whose compact length does not match its bytes, and an entry with a mortal
   era. It verifies the hybrid signature with the genesis hash and the runtime
   versions. For `CheckMetadataHash` mode Enabled it checks only that the
   embedded public key derives the signing account. If one clears, the feeder
   raises the generation and cancels the miners. It then enters this state. It
   stages nothing here. It leaves on a new root, or it resumes on the same
   root when no clearing proof is pending for two polls or two blocks pass.
   A proof that held the miners and produced no qblock is ignored, by signer
   and nonce, for the rest of the root. A failed pool read counts toward neither exit.
   The pool is one node's view, so this stop is best effort.

Participation is not a walk step. The feeder submits
`MinerRegistry.participate` for the candidate qblock on the first poll after
a miner returns a `Result` for the round. See "Participation" below.

### Node descriptor

`set_descriptor` is pallet 13, call 0. The coordinator files schema V2.

Values come from `[miner]`:

| Field | Config key | Default |
| --- | --- | --- |
| `node_id` | `[miner].node_id` | 64-char hex of the miner account |
| `node_name` | `[miner].node_name` | SS58 address of the miner account |
| `public_host` | `[miner].public_host` | required |
| `public_port` | `[miner].public_port` | required |
| `rpc_endpoints` | `[miner].validators` | the validator list the coordinator already reads |
| `auto_mine` | `[miner].auto_mine` | `true` |
| `log_level` | `[miner].log_level` | `info` |
| `miners` | backend sections | one spec per launched miner |
| `system_info` | — | none |
| `runtime` | — | none |

`[miner].log_level` is the advertised node log level. It does not change
coordinator verbosity. Use `--log-level` or `RUST_LOG` for that.

`rest_host` and `rest_port` are v0.2 keys. The coordinator does not map
`rest_port` to `public_port`.

You must set `public_host` and `public_port`. `parse_config` rejects a
missing key. It also rejects a blank host and a port of 0.
`public_port` is the port a peer uses to reach this node from outside the
host. In the reference deployment that is the public front door, not the
validator peer port and not the dashboard port.

If `[miner].node_name` is missing or blank, the node uses the miner account's
SS58 address as its name. This is the same address shown in the dashboard.
Set `node_name` to use your own name. A custom `node_id` does not change the
default name.

The pallet reserves `DescriptorDepositBase` plus
`DescriptorDepositPerByte` times the payload length. The runtime sets those
to 1 milliUNIT and 1 microUNIT. A typical coordinator descriptor costs about
0.001 UNIT. The funding floor is 2 UNIT (`min_balance_plancks`). The deposit
fits under that floor.

### Participation

The node manager reads `MinerRegistry::LatestParticipation` and compares it
to `QuantumPow::QBlockCount`. The coordinator must call
`MinerRegistry.participate` once per mined qblock or that check stays behind.

The coordinator declares participation only after a miner has mined the
round. The evidence is the first `Result` for a job of the current
generation. Staged work is not evidence: a QPU sits a round out by
withholding credits and rejecting what the coordinator sends, and a miner
that is down returns nothing. A `Reject` never counts. A late `Result` for a
cancelled generation never counts. A round with no `Result` is not declared.

The pallet accepts only the current candidate qblock. That id is one past
`QuantumPowApi_latest_qblock_id`. The `new round` log line prints the last
minted id. The declaration uses the candidate.

`participate` takes one `MinerKind`. The coordinator derives that kind from
the miners it starts. A mixed fleet declares the highest-capability kind:
QPU, then ASIC, then Metal, then GPU, then CPU. The descriptor `miners`
list still carries every launched backend.

Pallet outcomes:

| Outcome | Action |
| --- | --- |
| success or `DuplicateParticipation` | treat as declared. Do not retry. |
| `InvalidQBlockId` | log at `debug`. Declare the new candidate next round. |
| `DescriptorRequired` | log at `warn` once, name the account, keep mining |
| transient chain error | warn and retry on the next poll |

A descriptor or participation failure never calls `process::exit` and never
holds mining.

Transitions:

| Current state | Event | Next state |
| --- | --- | --- |
| any | Shutdown | stop the machine |
| any | NewHead | Stop mining |
| any | Failed | same state (retry) |
| Stop mining | Succeeded | Validator is synced |
| Validator is synced | Succeeded | Account is funded |
| Account is funded | Succeeded | Miner registered |
| Miner registered | Succeeded | Requirements downloaded |
| Requirements downloaded | Succeeded | Descriptor filed |
| Descriptor filed | Succeeded | Start mining |
| Start mining | Succeeded | Start mining |
| Start mining | WinPending | Awaiting qblock |
| Awaiting qblock | Succeeded | Awaiting qblock |
| Awaiting qblock | Resume | Stop mining |
| other | WinPending or Resume | same state |

The feeder does the I/O. The transition function is pure. The feeder logs the
state at `trace` on each entry, once per transition, with the generation. A
state held more than 10 seconds warns once. An operator can read the current
state and the reason that mining has not started.

Startup drives states 2 through 6. A funding failure at startup is still exit
64. A missing snapshot at startup is a warning. The feeder retries that
download after miners connect.

One `info` line names the new generation, the cancelled staged-job count, the
miner count, and the refreshed target. The coordinator writes that line after
it queues each `Cancel`, before any miner has the `Cancel`.

Each session times its `Cancel` until the miner acknowledges it with a
`Status` whose `abandoned_generation` covers the `Cancel`. An `info` line,
`miner acknowledged cancel`, then reports these intervals:

| Field | Interval |
|-------|----------|
| `send_wait_ms` | The send waited for space in the full outbound channel. |
| `queue_delay_ms` | The `Cancel` waited in the outbound channel for the transport to take it. Jobs queued ahead of the `Cancel` add to this interval. |
| `ack_wait_ms` | From the transport taking the `Cancel` to the session reading the `Status`. This interval covers network and miner time. It also covers messages queued ahead of the `Status` in the session's read loop. |
| `total_ms` | From the start of the send to the session reading the `Status`. |

The session logs the validation time of each result at `debug`, as
`result validated` with `validation_us`.

Mempool jobs carry generation `0` (`coordinator::producer::mempool::job_order_to_job`).
Reseeds keep those jobs. PoW jobs carry the live generation. The feeder drops
them when their round ends. A cancelled in-flight job is not re-queued, not
scored, and not submitted. The miner refunds its credit with `JobRequest{1}`.

Bid eligibility uses the account's registered solver type. Metal registers
as GPU. The first solver-registration check after startup reads that type.
Later Bid checks reuse it. A Bid check with no cached registration reads
`Solvers` at the order head. An absent registration excludes Bids and stays
uncached. Read and decode errors leave the feeder free to retry. Open discovery
needs no type read. The feeder requires registration before staging any order.
Restart the coordinator after another process changes its solver registration.

The `[mempool]` section has one key, `enabled`, which defaults to `true`.
Set it to `false` to mine qblocks only. The coordinator then skips solver
registration and reads no mempool orders. It logs this once at `info` at
startup. Use it on a host whose miners cannot take mempool jobs. Also use it
when the validator cannot take the read load of the order feeder.

### Mempool assignment

Each block, the feeder lists `OpenOrders`. When a miner slot is free, it also
reads the registered solver accounts.
It ranks the solvers for each open order. It takes an order when this
coordinator is one of the top 5. It leaves every other order unread. Every
coordinator computes the same rank, so the coordinators do not talk to each
other.

The feeder holds at most one mempool order for each connected miner that is
not calibrating. It places the order on a ready miner that can take it and
does not already hold one. It skips an order that no connected miner can
take. It does not read that order again until the miner set or a miner's
capabilities change.

A ready miner that can take the order may already hold one. The feeder then
keeps that order in a list of at most 16 orders. A later pass does not read
a listed order from the chain. The next pass places a listed order that now
has room, and only then reads a new order. The feeder drops a listed order
when that order is no longer open. A listed order also leaves the list when
its deadline passes.

When the list is full, the feeder reads the next no-room order once and
defers it. It does not read a deferred order again until a mempool slot
frees, or until the miner set or a miner's capabilities change. One pass
reads at most 16 new orders.

When a miner rejects a staged order and no other miner takes it, the feeder
frees the slot. The feeder reads an overloaded order again on a later pass.
Any other reject stays recorded, so the feeder does not read it again.

Other solver implementations match this rule:

1. Copy the solver accounts. Sort them in ascending byte order and remove
   duplicates. `n` is that length. `k` is the smaller of 5 and `n`.
2. For each `i` from 0 through `k - 1`, build one hash input. The input is
   the domain `quip/mempool-assign/v1`, then the order id as 8 little-endian
   bytes, then `i` as 4 little-endian bytes. The hash is BLAKE2b-256 with no
   key. Read the first 8 bytes as a little-endian integer `r`. Swap the
   solver at `i` with the solver at `i + (r mod (n - i))`.
3. The first `k` solvers are the assignees, in that order.

With five solvers or fewer, the rule assigns every order to every solver.

If every assignee is offline, or if none of them can fit the order, that
order stays unserved. The rank list stops at five solvers.

### Adaptive staging window

The staged depth per miner tracks how fast that miner drains work, so a
many-core backend stays saturated while a slow one does not hoard jobs. Each
poll samples the miner's dispatch counter (`Router::take_consumed`,
read-and-reset), smooths it with an EMA (`α = 0.3`), and sizes the window to
`ceil(ema × 2.0)`, about two poll-intervals of drain, with `buffer_depth` as
the floor. The feeder then clamps the depth to `stage_ceiling`, a per-miner
budget of 64 MiB of staged Ising models (`MAX_STAGE_BYTES_PER_MINER`), so a
fast miner on a large topology cannot stage an unbounded reserve. The EMA
tracks queue drain. A job leaves the staged queue at dispatch, so that is the
signal the feeder sizes against. The default floor is 256 (`app/chain_env/run.rs`),
generous enough to keep every miner fed from the first poll. The one-minute
heartbeat reports completions, not this dispatch counter.

### Decay projection and the win-time stash

The chain eases `max_energy_milli` between wins. A solution that misses the
threshold now may clear it later in the same round, so the session path
stashes it and the feeder submits it at the projected block. `coordinator/round/decay.rs`
mirrors the chain's rule so the projection needs no per-block RPC.

The chain has shipped three rules. Runtime 117 steps the threshold once per
100-block epoch by 2.5% of the room to the easy cap. Runtime 118
(quip-validator !87) eases every block in closed form. Past 100 blocks in a
round it eases at twice the baseline rate. That doubling holds while the
room to the easy cap exceeds the 40,000 milli floor crossover. Under the
crossover both phases step 1,000 milli per epoch and the overdue term adds
nothing. Runtime 119 (quip-validator v0.4.0) holds the threshold at the
stored base through 100 blocks. From block 101 it eases every block at the
combined rate, `1 - 0.975 * 0.975` (4.9375%) of the room per epoch, for the
blocks past 100 only. The 1,000 milli floor per epoch still applies near the
easy cap. Runtime 120 (quip-validator 0.5.0) keeps the gated rule and
lets the council move the target with `set_target_proof_blocks`, from 80 to
400 blocks. The target is `TargetProofBlocksOverride`, with a default of
100. Each read of the difficulty recomputes the whole round from the stored
base with the current target.
A family topology has no expected ground-state curve. The chain runs its
difficulty on the band that Root sets with `set_topology_energy_band`, with
the knee at the midpoint of the band. `fetch_decay_params` reads
`TopologyEnergyBand`, and the feeder builds the curve from the band when one
exists.
`DecayAlgorithm` names the three rules. `DecayModel` holds the stored base
difficulty, the curve, the epoch length, the rule, and the target, and
answers the threshold at any elapsed block.

`fetch_mining_snapshot` reads `state_getRuntimeVersion` and
`TargetProofBlocksOverride` at the snapshot block. Runtime 119 has no
override item, so its target is always 100.
`DecayAlgorithm::for_spec_version` picks the rule from the `spec_version`.
Version 119 and later use the gated rule. Version 118 uses the continuous
rule, and earlier versions use the stepwise rule. The feeder builds the
model at each reseed. On every poll it swaps the rule and the target into
the stash when either changes. The stash keeps its candidates across the
swap. A runtime upgrade or a council target change needs no restart, and
neither starts a new generation.

`WinStash::viability_block` finds the first block whose threshold exceeds a
candidate's energy by binary search over 25,600 blocks. A candidate that
does not clear inside that window is not held.

At each poll the feeder calls `WinStash::win_time_check`. The call walks the
due candidates from the lowest energy up. A candidate is due when its
viability block has arrived by the block that a proof sent now lands in, the
feeder has not submitted it, and its energy beats the energy already sent. The
call returns the first due candidate that clears the gates of that block:
`min_solutions`, diversity, and the projected energy threshold. A due
candidate that fails the gates stays stashed, and the walk moves to the next
one. If none clears the gates, the call reports the best due candidate with
its failed check. The feeder logs that check at debug level and submits
nothing at that poll. The stash summary in `attempts.json` reports `decay_algorithm` and `target_proof_blocks` so an
operator can confirm which rule and target a round ran under.

The pallet checks a proof against the threshold of the block that includes
it. A proof sent while block N is the head lands in block N + 1 at the
earliest. `WinStash::win_time_check` therefore replays the chain's gates
against the threshold of the block after the head
(`WIN_TIME_LEAD_BLOCKS` = 1), not against the live target of the head. A
held candidate goes out one block before its viability block and lands in
the first block that admits it. `min_solutions` and `min_diversity_milli`
do not decay; the solution count and the diversity are recomputed over the
rows that the projected threshold admits. The projection applies only when
the decay model reproduces the live threshold at the head exactly. When the
two disagree, the feeder uses the live threshold, so a wrong model cannot
spend submit attempts on early proofs. Set `WIN_TIME_LEAD_BLOCKS` to 0 to
gate on the head's own threshold.

## Routing and credits

`Router` (`coordinator/router/`) indexes miner capabilities and holds a staged queue per miner.
`route` selects the first capable miner by sorted miner id.
`stage_on` targets a specific miner, which is what the feeder uses.
Both paths check job kinds, the lease generator, node and edge limits, and degree.
Inline graphs supply their own degree. Hash jobs and leases use the active session graph.
Lease node and edge counts also come from that graph.
An absent degree limit makes no claim. A degree limit of zero permits any degree.
If the graph is unknown, the miner's reject path remains the fallback.

The router retains the miner's native topology fingerprint, feature names,
and optional degree limit. A protocol-2 `Capabilities` message replaces the
stored envelope during a session. The update preserves credits and counters.
Queued jobs that no longer fit move to another capable miner, in queue order.
The dispatch path checks each queued job again before spending a credit.
Jobs already dispatched continue under the existing result and reject rules.
A snapshot with an incompatible protocol version leaves the current envelope intact.

A **credit pool** gates dispatch, not a queue depth. The miner grants
`width` credits with its first `JobRequest` and one more per terminal event
(`Result` or `Reject`). `Ready` grants nothing. Each dispatch spends one credit (`next_job`). Dispatch stays
one-to-one with completion, and the credits the miner has issued bound the
in-flight count. In-flight jobs live in `CoordinatorState`, so the
router keeps no separate outstanding counter.

The once-a-minute `miner throughput` line counts rejects in `jobs_rejected`,
apart from the `jobs_completed` count of finished work.

On a reject with `UnsupportedKind`, the router records that the miner cannot
serve that job kind and re-routes the job to another capable miner. On a miner
crash, `reclaim` returns its staged and in-flight jobs for re-queue, and the
miner stays registered while it restarts. When the supervisor stops restarting
a miner, `retire_miner` returns the same jobs and removes the miner from the
router. The jobs then go to the remaining miners. A reclaimed mempool order
that no miner can take leaves `mempool_orders`. A later block stages it again.

A miner with a native fingerprint receives hash jobs for the active session topology.
The miner keeps its refusal or defect handling for those jobs.
The native fingerprint uses a separate namespace from the chain topology hash
and is never a chain lookup key.

Inline work reaches that miner only when the coordinator proves graph membership.
It computes the graph-only fingerprint of the active topology. The fingerprint
is the FAM-19 topology order digest of the nodes in ascending order and the
`(min, max)` edges in ascending order, which quip-solver-core 0.0.14
advertises as `native_topology_hash`.
An equal fingerprint supplies the native nodes and edges for the subgraph check.
Each inline node and undirected edge must belong to that graph.
Inline ids are dense and start at zero without a mapping through the sparse
session node list. Isolated nodes must also exist on the chip.
If the native graph is unknown or the fingerprints differ, inline work goes
to another capable miner without embedding.

A reject re-routes to another capable miner and excludes the miner that
rejected it. If none exists, the job enters `unroutable`.
The production feeder does not retry it. Capability snapshots affect queued and future work.
They do not restore dropped jobs.

## The miner session

`SessionService` (`miner/session/service.rs`) is the server side of the gRPC
`MinerService`, the streaming miner protocol carried over the Unix socket. Each
session runs one loop (`miner/session/handlers.rs`), and the loop reports to a
`SessionEvents` impl: `CoordinatorService` (`coordinator/events.rs`) in
production, and the drive harness in `app/local_env/`. Per session the loop
runs the handshake (`Hello` → `Welcome`), applies `Configure`, then
services the bidirectional stream: a `JobRequest` grants credits, the
coordinator dispatches staged `Job`s, and each `Result` or `Reject` is a
terminal event that frees a credit and advances accounting. A periodic `Ping`
(every 15 s) draws a `Status` that reports how busy the miner is and surfaces
paused or stale-round liveness. `Shutdown` ends the session in-band. The
harness owns credits, reject reasons, and liveness, so each backend only has to
sample. `SPEC.md` in the quip-solver-core repo specifies this contract from the
miner's side.

### Protocol version

The coordinator accepts protocol versions 2 and 3, the list in
`COORDINATOR_PROTOCOL_VERSIONS`. A miner states one version in
`Hello.capabilities.protocol_version`, and `Welcome` carries the same version.
The coordinator sends no beta ladder fields, so both versions run the same
session.

A miner that states another version gets `Welcome` on version 3 and nothing
else. The miner then sends `Fatal` and exits with code 64. A miner with a bad
session token gets no reply. In both cases the coordinator logs the rejection
with the offered version and closes the session.

## Salt lease staging

The feeder stages `ISING_GENERATE` jobs only for miners that advertise the
BLAKE3/ChaCha8 generator. D-Wave does not advertise that generator and keeps
receiving plain jobs.

The coordinator sizes each lease from each miner's salts-per-second rate.
`LEASE_TARGET_SECS` sets the 60-second target. A lease completes only when its
slowest salt does, so a long lease keeps the miner busy through that tail.
`SaltRate` averages completed salts over elapsed time. `LEASE_RATE_WINDOW_SECS`
sets its window to 300 seconds. A miner's clock starts at its first lease. The
floor is one pipeline fill based on `stream_width`. `LEASE_MAX_SALTS` caps a
lease at 2²⁰ salts. Before a miner's first lease completes, the feeder assumes
75 salts per second for each pipeline slot. `LEASE_STAGE_DEPTH` sets the
two-lease staging limit per miner.

A lease miner on quip-solver-core 0.0.14 sends a `Result` for each salt it
reports, with every read and no target filter. The coordinator first checks
that the `Result` is authentic: `verify_lease_result` with a permissive target
redraws the problem and rescores every read. The coordinator drops a forged or
corrupt `Result`. It also drops a `Result` with no solutions, and that
`Result` does not count as participation. An authentic one counts as round
participation. The coordinator then
selects the proof set against the live target with the same gates as a plain
result. It submits a `Result` that clears the target and offers one that misses
to the win-time stash. `LeaseDone` completes the lease. If `salts_done` is greater
than zero, the miner counts as a round participant.

## Problem families

`FAMILY_CONTRACTS` in `crates/quip-coordinator/src/types/family.rs` is
`ising_generators::registry::CONTRACTS`, every family revision that the
generator crate ships. A snapshot with a family issues only family leases and
has no legacy fallback.

On runtime API version 3 a registered topology has an optional family
descriptor: one family revision with its parameter bytes. The descriptor is
part of the topology hash. The chain chooses the topology for each round, so
the coordinator needs no setting for a family topology. It works on one only
when both checks pass:

1. `ChallengeFamily::admit` accepts the descriptor on the registered node and
   edge order.
2. The family topology hash rebuilt from the descriptor equals the hash the
   chain names. The rebuild follows `hash_family_topology` in the pallet:
   `blake2_256` over `quip-family-topology-v1`, the legacy topology hash, the
   descriptor digest, and the topology order digest.

When a check fails, the snapshot names no work, and the coordinator
logs the reason once for each topology. The chain would reject every proof
from that round, because a miner that drew the legacy model cannot produce a
family witness. A topology without a descriptor keeps the legacy draw.

A family witness covers the instance that its nonce regenerates, not the base
topology. On a family topology, quip-validator 0.5.0-rc.2 and later accept only
the compact witness codec of the descriptor's family revision. They refuse the
one-bit packing. `submit_proof` encodes a family proof in two steps:

1. It regenerates the instance from the big-endian bytes of the proof nonce.
2. It encodes each row with the codec that the validator's
   `FamilyChallenge::prepare_witness_codec` supplies for that instance.

The pallet decodes and checks every row with
`FamilyChallenge::decode_witnesses`. One bad witness rejects the proof. The
pool watch makes the same call before it stops a round for a pending family
proof.

`ChallengeFamily::admit` checks a descriptor against the contract table and the
ordered topology. The descriptor is then fixed for that challenge.
`head_state_key` includes the family, so a family change starts a new generation.
The new generation cancels old work and resets the win-time stash.

The router sends a family lease only to a miner that advertises the generator
and a matching `generated_families` entry. The miner checks the family size
bounds at admission. An explicit job with a family binding can go to a generic
sampler, and the router applies the sampler's encoding, local-field, and
exact-resolution limits. A rejection applies to one family, revision, and
parameter set.

`[miner].solver_pin` limits family work to one miner id or `solver_id`. The pin
does not affect legacy work and does not admit an incompatible miner.

The coordinator regenerates each family `Result` from the descriptor of the
in-flight lease. It rejects a wrong salt, nonce, descriptor, topology order,
spin vector, or energy. The reported energy must include the instance offset.
For a `hard` family, each spin vector must also pass the family's feasibility
check, `ising_generators::family::feasible`. A `soft` family has no such
check. An authentic `Result` that misses the target follows the same stash path as a
legacy `Result`.

`drive --source lease` accepts `--family-id`, `--family-revision`, and
`--family-params <file>`. These options refuse a descriptor whose family and
revision are not in `FAMILY_CONTRACTS`.

## Supervision and shutdown

`supervise_miner` (`miner/supervisor.rs`) owns one miner for the run. It spawns the
binary with the session token in the `QUIP_SESSION_TOKEN` environment variable
(never argv) and three arguments — `--quip-coordinator <socket-uri>`,
`--miner-id <id>`, and `--log-level <level>` — and sets `kill_on_drop`. The
child inherits the coordinator's stdout and stderr, so its log lines appear
directly in the coordinator's output. `--log-level` keeps the child's verbosity
matched, because those bytes never pass through the coordinator's own filter.

Restarts follow the child's exit code (`restart_policy`):

- `0`: clean exit. Respawn on demand and reset backoff.
- `64`, `69`, or `77`: operator, environment, or token error. Do not respawn.
- `2`: clap usage error. The argv the coordinator built does not match the
  binary. Do not respawn.
- `70`, any other code, or a signal: crash. Respawn after exponential backoff
  (`2^consecutive × base`, capped at `max`) under a failure budget. Too many
  crashes inside the window marks the miner unhealthy and stops respawning.

On a crash the miner's staged and in-flight jobs are re-queued. The miner
stays registered while it restarts. If the policy does not respawn the miner
(`Never` or `Unhealthy`) or the spawn fails, the supervisor removes the miner
from the router. Its jobs go to the remaining miners. A mempool order that no
miner can take leaves `mempool_orders`, so a later block stages it again.

When the runtime stops, each live miner gets an in-band `Shutdown` first, then
a hard kill after the grace period (`grace_ms`).

## Config to launch plan

`parse_config` (`config/mod.rs`) turns `config.toml` into a `CoordinatorConfig`:
the `[miner]` section gives `validators`, `signer_key`, the required
descriptor keys (`public_host`, `public_port`), and the optional keys
(`node_name`, `log_level`, `node_id`, `auto_mine`). Before it contacts the
chain, the coordinator loads `signer_key` and exits with code 64 when the key
is empty, names a keystore file that does not exist, is an all-zero seed, or is
a public dev key that any other node can sign with. Each backend section
becomes one `LaunchEntry`. Section names map to miner ids `[cpu]`→`cpu-0`,
`[cuda.N]`→`cuda-N`, `[metal]`→`metal-0`, `[dwave]`/`[qpu]`→`qpu-0`. The
backend name stays on the entry so the coordinator can derive `MinerKind`.

`binary` selects the executable, defaulting to `quip-<backend>-sa` (and
`quip-dwave-qa` for D-Wave). The coordinator-owned keys (`binary`,
`queue_depth`, `idle_timeout_s`, `heartbeat_s`, `reconnect_window_s`) become
fields of the `Configure` message. Every other key passes through verbatim in
`Configure.backend_toml`, which the coordinator forwards to the miner. This is
how a backend receives its own settings without the coordinator knowing them.

Leave `queue_depth` out of a section to let the miner choose its depth. The
coordinator then sends `queue_depth = 0`, which means "not set" on the wire.
The CPU, CUDA and Metal miners use a depth of 3. The D-Wave miner uses 96,
so up to 96 QPU submissions are in flight at once. An explicit `queue_depth`
goes to the miner unchanged. `Ready` grants no credits. The miner sends its
first `JobRequest` after `Ready`, and the coordinator dispatches work only
against credits from `JobRequest`. A D-Wave miner with a budget sends no
`JobRequest` until it decides to spend QPU time, so it receives no jobs
before then.

For D-Wave, set `budget` and `budget_reset_day` in `[dwave]`:

```toml
[dwave]
binary = "quip-dwave-qa"
budget = "30s"
budget_reset_day = 1
```

`budget` is QPU access time for one monthly billing period.
The example allows 30 seconds for the whole period.
Set the amount to your Leap allotment.
Use a quoted duration with an `s`, `m`, `h`, `d`, or `w` suffix,
or numeric seconds. A quoted number also means seconds.

`budget_reset_day` is an integer from 1 through 31, with a default of 1.
Set it to your billing reset day. The reset occurs at midnight UTC.
If a month has fewer days, the reset occurs on that month's final day.
The allowance grows with the elapsed fraction of the period and gates new rounds.
Exhausting the whole period allowance can also stop an active round.

The miner stores usage in `/data/qpu-usage.db` by default.
Keep `/data` writable and persistent, including for native runs.
The examples omit `usage_db` because the miner supplies this default path.
A ledger open failure stops budgeted mining.

The Docker template keeps D-Wave disabled until you uncomment its backend section.
Updating an image does not replace an existing `/data/config.toml`.
Replace the previous D-Wave budget settings in that file with these period keys.
Restart the coordinator to apply them.

For CUDA, N is the device ordinal as well as the miner id. The coordinator
forwards it on the child argv as `--device N`. The id and the flag come from the
same parsed number, so they cannot disagree. The ordinal also reaches the
on-chain descriptor as `device_id`, which is how an operator confirms the
binding remotely. `quip-coordinator drive` has no config sections, so it takes
the ordinal from its own `--device` flag and defaults to GPU 0 without one. A `[cuda.N]` *section* whose key is
not a non-negative integer, and two sections that resolve to one ordinal
(`[cuda.1]` and `[cuda.01]`), are config errors. A non-table key under `[cuda]`
is ignored, as before.

**Upgrading:** two behaviors change for configs written against earlier
releases. `[cuda.N]` now binds GPU N, so miners that all shared GPU 0 on a
multi-GPU host spread across cards. Throughput and thermals change with them.
Check `nvidia-smi -L | wc -l` against the highest `[cuda.N]` first, because a
section naming a GPU the host does not have now fails at device open (exit 69,
never restarted) instead of mining on GPU 0. A non-numeric section such as
`[cuda.gpu0]`, which used to launch a miner named `cuda-gpu0` on GPU 0, is now
a startup error: rename the key to the device ordinal. `[cuda]` is the only
indexed backend, so `[metal.N]` and `[cpu.N]` are startup errors too: they used
to launch as `metal-0`/`cpu-0` on device 0 with the nested table leaking into
the miner's `backend_toml` and the `binary` key under it ignored. Write
`[metal]` or `[cpu]`. The coordinator never read the `device_index` key, and
`config.toml.example` no longer lists it. Leaving it in an existing config
costs one "unknown field" warning from the miner.

A backend key travels on the child argv only when the miner must know it
*before* it opens its device. Every other key travels in
`Configure.backend_toml`. `--device` is the only key that meets this test: the
CUDA context is created inside the miner `open` closure, before any wire byte is
read, while `apply_config` runs after the handshake. So the supervised path
never forwards keys such as `utilization` and `yielding` on argv.
They already arrive in `backend_toml`, and sending them twice would put one
operator value into two channels.

## Signer keystore

`quip-coordinator keygen --out PATH` writes the signer keystore. The keystore
holds the 32-byte master seed. The coordinator derives the signing pair from
that seed. The file has one of two formats.

The plain format is the default: `{"master_seed_hex":"<64 hex digits>"}`.
File mode 0600 and the operating system account boundary protect it. This is
the same model as a Transport Layer Security (TLS) private key on a server.
Anyone who can read the file has the key. Any process that runs as the
coordinator user also has the key.

The encrypted format protects copies of the file at rest: backups, a copied
data directory, or a leaked volume snapshot. It gives no protection from a
person who controls the running host, because that person can read the
passphrase from the environment of the coordinator.

Create an encrypted keystore with `--encrypt`. The passphrase comes from the
`QUIP_KEYSTORE_PASSPHRASE` environment variable. `keygen` has no interactive
prompt.

```bash
QUIP_KEYSTORE_PASSPHRASE=... quip-coordinator keygen --encrypt --out PATH
```

If the variable is unset or empty, `keygen --encrypt` exits with code 64. It
prints `--encrypt needs QUIP_KEYSTORE_PASSPHRASE`.

The coordinator reads the same variable at each start. It uses the variable to
decrypt the keystore that `signer_key` names. These errors stop the start:

| Cause | Error |
|-------|-------|
| An unset or empty variable | `keystore is encrypted; set QUIP_KEYSTORE_PASSPHRASE` |
| A wrong passphrase, or a damaged file | `cannot decrypt keystore: wrong passphrase or damaged file` |
| An unknown version or algorithm in the file, or Argon2id costs over the limits | `unsupported keystore format: <what>` |

A plain keystore ignores the variable. The plain format also covers the
version 1 keystore that the v0.2 entrypoint wrote. The coordinator removes the
variable from the environment of each miner that it starts, so miners do not
receive the passphrase.

No command converts a keystore in place or imports an existing seed into an
encrypted keystore. To use an encrypted keystore, generate a new key
with `keygen --encrypt`. The new key is a new account, so register it as
usual. Existing keys stay in the plain format, and the plain format keeps
working.

If you lose the passphrase, you lose the key. Nothing recovers the seed from
an encrypted keystore without the passphrase. Keep the passphrase in a secret
store, apart from the keystore backups.

The Docker entrypoint generates the keystore on the first run. If
`QUIP_KEYSTORE_PASSPHRASE` has a value, the entrypoint passes `--encrypt`.

The encrypted format is version 2:

```json
{"version":2,
 "kdf":{"name":"argon2id","m_kib":65536,"t":3,"p":1,"salt_hex":"<32 hex>"},
 "cipher":{"name":"xchacha20poly1305","nonce_hex":"<48 hex>"},
 "ciphertext_hex":"<96 hex>"}
```

| Step | Algorithm | Parameters |
|------|-----------|------------|
| Key derivation | Argon2id, version `0x13` | 64 MiB of memory, 3 passes, 1 lane, a 16-byte random salt, a 32-byte key |
| Encryption | XChaCha20-Poly1305 | The derived key, a 24-byte random nonce, the 32-byte seed as plaintext |

The coordinator reads the Argon2id costs from the file. A later file can use
other costs. The coordinator refuses a file whose memory cost is over 4 GiB,
or whose pass or lane count is over 16.

## Calibration

A miner that lists the `calibrate` feature in its capabilities can tune on
recent winning qblocks before its first job. The coordinator builds the
calibration once at startup. It then sends it to each capable miner.
`coordinator/calibration.rs` holds the plan. `app/chain_env/readiness.rs`
builds it.

### The `[calibration]` keys

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `true` | `false` sends no `Calibrate`. |
| `qblocks` | `40` | The most winners to send, from 1 to 1000. |
| `kinds` | `[]` | Hardware filter for the winners. Empty means no filter. |
| `deadline_s` | `1800` | Seconds a miner has to calibrate. Must exceed 0. |

The values of `kinds` are `cpu`, `gpu`, and `qpu`. The `gpu` value matches GPU
and Metal winners. The `qpu` value matches every QPU vendor. An unknown value is
a config error. The hardware kind of a winner is the kind its account declared
for that qblock on chain. A winner with no record passes only when `kinds` is
empty.

### When it runs

The coordinator downloads the winners once at startup, before it starts any
miner. It reads them for the topology of the startup snapshot, newest first,
and keeps the first `qblocks` that `kinds` admits.

The `qblocks` value is an upper bound. The walk visits at most 4 x `qblocks`
recent qblocks. A rare topology or a narrow `kinds` filter can give fewer
winners than `qblocks`. If no winner matches, the coordinator skips
calibration.

Each miner id calibrates at most once per coordinator process, and only if it
lists the `calibrate` feature. The coordinator sends `Calibrate` after
`Topology`. If the topology is already cached, `Calibrate` goes out at the
handshake. Otherwise it goes out right after the first topology broadcast.

The `Calibrate` message carries the problem family, the winners as
instances, and a deadline of `deadline_s` seconds from the send time.

### Job gating

A calibrating miner gets no jobs until it answers `CalibrateDone` or until the
deadline plus 30 seconds has passed. Its job credits stay in place, and the
router stages jobs for it as usual. When the calibration ends, the dispatcher
wakes and the staged jobs flow. The router also picks a calibrating miner last
when another miner can take the job. A miner without the feature is not
affected.

### Limits

- The coordinator skips calibration when `enabled` is `false` or when the
  chain has no family. It also skips calibration when no winner matches or
  when the read fails. Mining continues in each case.
- With no mining snapshot at startup, the run never calibrates. This stays
  true if a snapshot appears later in the run.
- The startup download has a budget of 60 seconds. When the budget runs out,
  the coordinator logs a warning and starts the miners without calibration.
- The coordinator reads the winners once. If the chain topology changes mid-run,
  every later miner takes jobs without calibration until the coordinator
  restarts.
- A miner that reconnects while its calibration is open gets jobs at once.
  The new process never saw the `Calibrate`, and calibration runs once per
  miner id.
- When the supervisor gives up on a miner, the router removes it and releases
  its calibration hold.

### Log lines

Each line below names its level and its message text. The structured fields
follow in parentheses.

| Level | Message | Fields |
|-------|---------|--------|
| info | `calibration prepared` | `qblocks`, `count`, `kinds`, `family`, `deadline_s` |
| info | `calibration skipped` | `reason`, `kinds` |
| info | `calibration skipped: no mining snapshot at startup` | none |
| warn | `calibration skipped` | `reason` (bad topology hash or bad kinds) |
| warn | `calibration skipped: cannot read reference winners; miners take jobs without it` | `error` |
| warn | `calibration skipped for this run: the reference winner download did not finish within the budget; miners take jobs without it` | `budget_s` |
| info | `calibration sent; the miner takes jobs after it answers` | `miner`, `instances`, `deadline_s` |
| info | `miner finished calibration` | `miner`, `outcome` (`DONE`), `summary` |
| warn | `miner finished calibration without new tuning; it keeps its current tuning` | `miner`, `outcome`, `summary` |
| warn | `miner did not answer Calibrate by its deadline and grace; giving it jobs` | `miner`, `waited_s` |
| warn | `miner reconnected during calibration; giving it jobs without one` | `miner` |
| warn | `miner sent CalibrateDone with no calibration outstanding; ignoring` | `miner` |

The `reason` of the info-level skip is one of `[calibration].enabled is false`,
`the challenge has no problem family`, or `no reference winner on this
topology`. The `outcome` of the second `miner finished` line is
`CALIBRATE_OUTCOME_FAILED`, `CALIBRATE_OUTCOME_DEADLINE_PASSED`, or
`CALIBRATE_OUTCOME_UNSPECIFIED`. For an outcome number that the protocol does
not define, the value is `Unknown(n)`. The miner keeps its current tuning in
each case. The stdout line of the offline command uses the short labels
`DONE`, `FAILED`, `DEADLINE_PASSED`, and `TIMED_OUT`.

### The offline `calibrate` subcommand

`quip-coordinator calibrate` runs one miner through calibration without a full
coordinator. It reads the mining snapshot and the winners from a validator.
Then it spawns the miner, sends `Topology` and then `Calibrate`, and prints how
the miner answered. It sends no job and submits nothing. It only reads, and it
needs no signer. The code is in `cli/calibrate.rs` and `app/local_env/calibrate.rs`.

```bash
quip-coordinator calibrate --miner ./miners/quip-cpu-sa \
  --validator ws://127.0.0.1:9944 --qblocks 40 --kinds cpu --deadline-s 1800
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--miner <path>` | required | Miner binary to spawn. |
| `--validator <url>` | required | Validator RPC address for the snapshot and the winners. |
| `--qblocks <n>` | `40` | Winners to send, from 1 to 1000. |
| `--kinds <list>` | empty | Winner hardware, comma separated: `cpu`, `gpu`, `qpu`. Empty admits every winner. |
| `--deadline-s <n>` | `1800` | Seconds the miner has to calibrate. The run waits 30 seconds longer. |

On stdout the command prints one line, `outcome=<NAME> summary=<text>`. The name
is `DONE`, `FAILED`, `DEADLINE_PASSED`, or `TIMED_OUT`. The command escapes
each control character in the summary. A newline prints as `\n`.
Errors go to stderr as `error: <text>`.

The command spawns the miner as a CPU miner with no device. It does not run a
`[cuda.N]` or `[metal]` configuration.

| Exit code | Meaning |
|-----------|---------|
| 0 | The outcome is `DONE`. |
| 1 | The outcome is `FAILED`, `DEADLINE_PASSED`, or `TIMED_OUT`. Exit 1 also covers a miner that left or sent `Fatal` before it answered, an interrupt, and the internal error that no `Calibrate` was due. |
| 64 | The request, the miner, or the chain cannot calibrate. Examples are a bad value, a miner without the `calibrate` feature, a chain with no family, or no matching winner. |
| 69 | A chain RPC read failed. |
| 70 | The miner never completed the handshake, as in `drive`, or the command could not create its async runtime. |

`TIMED_OUT` means a miner that joined did not answer by the deadline plus 30
seconds. The command shuts the miner down before it exits.

## Dashboard and REST surface

The optional `[dashboard]` section starts a read-only HTTP server. `listen`
gives the bind address. `data_dir` gives the directory that holds the
mining-attempt records. The coordinator writes every solved model as JSONL
under `data_dir/<qblock_id>/attempts.jsonl`. Omit the section to turn the
server off.

| Route | Response |
|-------|----------|
| `GET /healthz` | `ok` |
| `GET /qblocks` | JSON array of the available qblock ids |
| `GET /api/v1/status` | indexer status envelope |
| `GET /api/v1/stats` | indexer stats envelope |
| `GET /api/v1/mining/attempts?solution_number=N` | submission and attempts for one solution |
| anything else | static files under `data_dir` |

Add `&limit=N` to the attempts route to receive only the newest N attempts by
timestamp. The response then also carries a `totals` object for the whole
trail. `totals` holds four fields: `attempt_count`, the lowest
`best_energy_milli`, the summed `qpu_access_time_us`, and `num_valid` from
the newest submitted attempt.

A long qblock records thousands of attempts, and the full trail reaches
megabytes, so a client that shows a bounded tail can poll the route without
downloading every row.

Without `limit`, the response carries every attempt and no `totals`. That is
the behavior every client had before the parameter existed.

The server serves reads only. It exposes no control endpoint. Bind it to an
address the operator trusts, because it applies no authentication.

## Drive mode

`quip-coordinator drive` spawns one miner and feeds it generated or replayed
work. Sources are random draws (`--source random`), salt leases
(`--source lease`), and JSONL replay (`--source list`). Drive reports per-job
and total timing. `--num-reads` and `--num-sweeps` override the miner's
sampling settings through `SetTarget`.

Choose one topology selector: `--topology <spec.json>`,
`--topology-preset <name>`, or `--topology-from-chain <url>`.
Without a selector, random and lease use `zephyr-z12t4-live`.
List replay has no default topology. Nonce entries need one.

The chain selector reads `QuantumPow.DefaultTopology` and calls
`QuantumPowApi_topology_meta` at the same best-block hash.
`RealChainClient::fetch_default_topology` supplies this read-only lookup.
The coordinator validates the returned discrete h/J/spin sets and the
canonical topology hash before creating jobs. It preserves node, edge,
and set order. A failed lookup stops before miner launch.

This lookup does not read difficulty gates or follow later chain heads.
Gates use the JSON parser's defaults: `min_solutions = 0`,
`max_energy_milli = i64::MAX`, and `min_diversity_milli = 0`. `--target-energy` and
`--min-solutions` override the first two gates. Drive uses synthetic round
inputs and submits no proofs. The Aglais preset supports the same graph
and coefficient distribution without a validator connection.

Drive applies protocol-2 capability snapshots to queued jobs. A miner can send
snapshots after Configure. Jobs must meet the new model limits. For a native
graph, drive requires proof that each inline job is a subgraph. Snapshots keep
credits and counters. Jobs that no longer fit become failing report rows and
count toward run completion. Drive ignores snapshots with an incompatible
protocol version.

Use `--report <path.jsonl>` for both energy fields. For ordinary `Result` rows,
the coordinator recomputes energies from returned spins and the dispatched
problem. Report energies use milli units.

`best_energy_milli` is the minimum after the strict energy ceiling, Z2
deduplication, and diversity selection. The field equals `i64::MAX` if no row
clears the energy ceiling. A finite value can appear with `passed = false` when
the count or diversity gate fails. The stdout column `best_energy` shows this
selected value.

`raw_best_energy_milli` is the minimum across all shape-valid returned rows,
before the ceiling, deduplication, and selection. The field equals `i64::MAX` if
no shape-valid row exists. Rejected rows use `i64::MAX` for both energy fields.

Miner per-job logs show the raw minimum in whole energy units, rounded down.
Compare the logged energy with `raw_best_energy_milli.div_euclid(1000)`.
Diversity selection can exclude that raw minimum, so the two report fields can
differ.

Lease summary rows copy the miner's lease-wide `LeaseDone.best_energy_milli`
into both energy fields and set diversity to zero. The coordinator verifies
reported winning salts for these lease summaries.

Negative energy arguments accept a separate value, such as
`--target-energy -10000`. The drive target uses energy units and becomes
`-10_000_000` milli in `SetTarget`. The seed-chain option
`--max-energy-milli -4850000` already uses milli units.

The `zephyr-z12t4-live`, `aglais`, and `smoke` preset JSON files stay under
`crates/quip-coordinator/fixtures/drive/`. The binary embeds those files.
`zephyr-z12t4-live` is byte-identical to the 2026-09-21 hardware snapshot that
solver-core pins by sha256. The `aglais` file is the older Advantage2
snapshot without native edge `(938, 2812)`, with `allowed_h_milli` set to
`[0]`. Its 41,514 edges and hash prefix `cbec1eb4` match the Aglais topology.
