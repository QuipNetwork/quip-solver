# Architecture

This repository is the v0.3 mining stack for the
[quip-validator](https://gitlab.com/quip.network/quip-validator) chain. It
holds the coordinator: it follows the chain, stages Ising problems, and
submits proofs. The solver contract (the wire protocol, the consensus
primitives, and the shared solver harness) lives in
[quip-solver-core](https://gitlab.com/quip.network/quip-solver-core) and is
consumed from crates.io. The miners themselves live in their own repositories.
Consensus rules live in the chain pallet. This document maps how the pieces
fit and names the seams that keep them apart.

For task-level detail, read the two guides this document ties together:
`COORDINATOR.md` (the coordinator internals) and `NEWMINER.md` (adding a
backend). The solver side is specified in quip-solver-core's `SPEC.md`.
`VERSIONING.md` covers release tags. `CHAINSTORAGE.md` covers the on-chain
storage layout.

## Crate layout

The workspace members under `crates/` do not depend on each other. Each one
depends on the solver-contract crates from crates.io.

| Crate | Role | Depends on |
|-------|------|-----------|
| `quip-solver-exec` | Generic external-solver miner: JSON model + exec over the session protocol | `quip-solver-core` |
| `quip-coordinator` | The `quip-coordinator` binary: chain access, feeder, router, supervisor | `quip-proto`, `quip-protocol`, `ising-generators` |
| `quip-mock-miner` | Miner test double | `quip-proto`, `quip-protocol` |

Four dependencies come from crates.io at v0.0.18, published from the
quip-solver-core repository: `quip-proto` (generated protocol types and gRPC
service), `quip-protocol` (consensus primitives: `wire`, `session`, `scoring`,
`chacha8`, `lease`, `diversity`, `target`, `family`), `quip-solver-core` (the
`Sampler` trait, session client, and adaptive params, which re-exports the
other two), and `ising-generators` (nonce derivation, problem-family
contracts, and instance generation, which the coordinator uses to build and
verify lease work). The coordinator's tests also use `quip-solver-conformance`
from the same repository.

`quip-coordinator` does not depend on `quip-solver-core`. The two sides share
nothing but the wire protocol (`quip-proto`) and the codec and session
primitives (`quip-protocol`). This is the central decision of the v0.3 design.
A miner is any process that speaks the protocol. Miners ship from separate
repositories, and the D-Wave miner ships from Python over the
`quip-solver-core` PyPI wheel.

## Coordinator module layout

`quip-coordinator` is one library and one binary. The library has ten
top-level modules under `crates/quip-coordinator/src/`. Each module has one
concern, and imports point down the layers only.

| Module | Concern | May import |
|--------|---------|------------|
| `types` | Plain data that every module shares | nothing in the crate |
| `observe` | Metrics, the dashboard record writer, log setup | `types` |
| `config` | `config.toml` parsing and the per-miner launch plan | `types` |
| `host` | The hardware survey | `types` |
| `chain` | Validator operations behind `ChainClient` | `types`, `observe`, `host` |
| `miner` | The miner session protocol and process supervision | `types`, `observe`, `config` |
| `coordinator` | The solver logic: rounds, routing, scoring, settlement | `types`, `observe`, `miner` |
| `dashboard` | The `/api/v1` REST surface | `types`, `observe` |
| `app` | The composition root: the chain and drive environments | every module except `cli` |
| `cli` | One file per subcommand, and dispatch | `app`, `chain`, `config`, `types` |

A trait lives in the module that calls it. The module that supplies the
behavior provides the `impl`. The `miner` module defines `SessionEvents`,
`SessionGate`, and `MinerBroadcast`. The `coordinator` module defines
`WorkSource` and `ResultSink`. The `app` module defines `Environment`, which
is a `WorkSource` and a `ResultSink` together. `app::chain_env` provides it
over the chain. `app::local_env` runs the drive path without a chain.

The four areas in the middle (`coordinator`, `miner`, `chain`, `dashboard`) do
not import each other, with one exception. The `coordinator` module imports
`miner` to provide the `SessionEvents` impl. The design also keeps one
exception to the table: `config` reads the funding defaults from
`chain::registration::funding`.

The `testing` module holds the test doubles, `testing::fake_chain` and
`testing::session_harness`. The crate builds it for unit tests, and for other
builds only with the `test-support` feature. The integration tests turn that
feature on through a dev-dependency on the crate itself.

`crates/quip-coordinator/tests/layering.rs` checks these rules on every
`cargo test -p quip-coordinator`. It reads every production `crate::` path and
fails on a forbidden import, on any import cycle, and on a listed exception
that no longer occurs.

The `chain` module splits by concern:

| Folder | Holds |
|--------|-------|
| `chain/client/` | `RealChainClient`, the RPC transport, storage reads, extrinsic watch, dry runs |
| `chain/codec/` | SCALE types, extrinsic assembly, proof encoding, the signer keystore format |
| `chain/sign/` | Signing, submission, inclusion checks, failure explanation |
| `chain/registration/` | Miner and solver registration, the node descriptor, funding, account reads |
| `chain/mining/` | The snapshot, the challenge family, participation, proofs, the transaction pool, mempool orders |
| `chain/governance/` | `seed-chain`, `set-family`, and the Foundation motion |
| `chain/startup/` | The compatibility check and the sync wait |

## The five seams

The architecture rests on five boundaries. The source references below back
each one.

### 1. One blockchain touchpoint

Every chain interaction sits in `crates/quip-coordinator/src/chain/` behind the
`ChainClient` trait (`chain/mod.rs`). Its core methods are
`fetch_mining_snapshot` and `submit_proof` for proof-of-work, and
`ensure_solver_registered`, `fetch_open_order_ids`,
`fetch_mempool_orders_by_id`, and `submit_solution` for mempool orders. Two types
provide it: `RealChainClient` over Substrate JSON-RPC (`chain/client/mod.rs`)
and `FakeChain` for tests (`testing/fake_chain.rs`). The JSON-RPC transport is
`jsonrpsee`, wrapped in `chain/client/jsonrpsee.rs`. The module owns
everything downstream of the seam:
extrinsic building, SCALE types, proof encoding, snapshot decoding, mempool
decoding, and submission. Nothing outside `chain/` talks to the node.

### 2. Feeder and per-miner dispatch

Job staging runs through three parts of `coordinator/` that form one control
path. `coordinator/producer/` builds jobs: `pow.rs` derives the proof-of-work
job from the chain snapshot, and `mempool.rs` converts fetched `JobOrder`s into
wire `Job`s. `coordinator::feeder::feeder_loop` (`coordinator/feeder/mod.rs`)
follows the chain head. On each new `last_proof_block_hash` it bumps the
generation. It stages jobs per miner in a window that adapts to the
router's drain rate (`adaptive_depth`, `coordinator/feeder/pow.rs`). The
staging for proof-of-work, leases, and mempool orders is in
`coordinator/feeder/pow.rs`, `lease.rs`, and `mempool.rs`.
`coordinator/router/` holds the capability-indexed staged queues and the
dispatch credits. The router is a reusable queue primitive, and the feeder is
the policy on top of it.

### 3. Spawn, kill, and the protocol kill line

`supervise_miner` (`miner/supervisor.rs`) starts each miner: it spawns the
binary (`miner/process.rs`) with a fresh per-spawn session token and applies
the exit-code restart policy (`restart_policy`, `miner/supervisor.rs`). Clean
exits respawn on demand, operator and environment errors (64, 69, 77) never
respawn, and crashes back off by `2^consecutive` within a failure budget. A clap
usage error (2) also never respawns: the argv does not match the binary, and no
retry can fix that.
When a miner crashes, `supervise_miner` re-queues its jobs and keeps it
registered with the router. When it gives up on a miner (`Never`, `Unhealthy`,
or a failed spawn), it removes the miner from the router, and the jobs go to
the remaining miners.
`supervise_miner` also ends the run: on a stop signal it sends an in-band
`Shutdown`, waits the grace period, then kills any survivor. The protocol kill
line is the `Shutdown` and `Cancel` control messages. The coordinator emits
them: `send_cancel` in `miner/session/stream.rs` sends `Cancel`, and the
`SessionGate` impl sends the in-band `Shutdown`.
The `quip-solver-core` harness honors them and drains in-flight work (its
session loop and `SPEC.md` section 5, "Cancellation", cover the cancel
semantics).

### 4. The generic miner harness

`quip-solver-core` (crates.io, from the quip-solver-core repository) is the
standard interface every miner builds on. A backend supplies a `Sampler`. The
`sample` method is required. Streaming, warm-start, family, throttling, and
config hooks have defaults. The crate's `run` entry point handles the `--capabilities`,
`--check`, and `--solve` modes and drives the gRPC session loop. The crate is
library-only, with no binary of its own.

The CPU, CUDA, and Metal miners are native binaries in their own repositories
that call `run`. The D-Wave miner is Python, built on the `quip-solver-core`
PyPI wheel. For a backend that is a standalone executable rather than a
Rust `Sampler`, `quip-solver-exec` is the plug-in point: it serializes each job
to a JSON model, execs a configured external solver (by file or stdin), and
parses the solver's JSON solutions back over the same session protocol.

The random, list, and lease job sources (the driver for benchmarking without a
chain) live coordinator-side in `app/local_env/` (`random_source.rs`,
`list_source.rs`, `lease_source.rs`, and the harness in `mod.rs`), reached
through the `drive` subcommand. The sources generate jobs, so they belong to the
coordinator. The miner stays a pure solver.

### 5. Miners are isolated solvers

`quip-solver-core` carries no chain or consensus logic. A lease miner draws
problems from the chain-derived nonce in its generator specification, but it
uses `quip-protocol` for wire, session, and lease primitives. A miner cannot
directly or transitively reach the node. It
receives an Ising problem and samples it. It returns spins with energies. This
isolation is why the contract could move to its own repository: the solver side
depends on the chain through nothing but the wire.

## Job lifecycle

A proof-of-work job flows through the system in one pass:

1. `feeder_loop` calls `ChainClient::fetch_mining_snapshot` and reads the
   difficulty target, topology, and the last proof block hash.
2. On a new block hash, the feeder bumps the generation and cancels the prior
   one, so miners stop working on stale problems. The hash is taken from the
   block that includes the winning proof, one block before the pallet stores
   it. A proof pending in the pool that clears the round also stops the
   miners, until the block that includes it arrives.
3. `coordinator::producer::pow::derive_pow_job` builds the job from the snapshot. Mempool orders
   take a parallel path. The feeder registers the signing account in
   `QuantumComputeMempool.Solvers` once per round until the call succeeds, and
   proof-of-work mining does not wait for it. After registration, the feeder
   reads the open orders once per block and stages each order one time through
   `job_order_to_job`. An order job carries `generation = 0`, so a round
   turnover does not cancel it.
4. The feeder stages jobs on each miner's queue up to the adaptive depth. The
   router dispatches them and tracks a dispatch-to-completion credit.
5. The miner samples and streams results back over the session.
6. `coordinator/scoring/validate.rs` scores the returned set. A solution is energy-valid when its
   milli-energy is strictly below the gate floor. The coordinator accepts the
   set when `n_valid >= min_solutions` and `diversity_milli >= min_diversity_milli`
   (`check_proof_gates`). A mempool result uses the gates of
   its own order, not the round target.
7. On an accepted proof-of-work set, the coordinator submits the
   `QuantumPow.submit_proof` extrinsic through `ChainClient`. An accepted
   mempool set goes to `QuantumComputeMempool.submit_solution` with its
   `order_id`, and never touches the round best energy or the win-time stash.

For a miner that advertises the BLAKE3/ChaCha8 generator, the feeder stages
`ISING_GENERATE` leases instead of plain proof-of-work jobs. Each lease names a
range of salts. The miner draws, samples, and scores one problem per salt. It
sends a `Result` for each salt it reports, carrying every read, unfiltered by
target. `coordinator::scoring::lease::verify_and_select` checks each `Result` in two steps. First,
`quip_protocol::lease::verify_lease_result` with a permissive target redraws the
problem and rescores every read. Second, the gates and selection that plain
results use pick the proof set against the live target. An authentic `Result`
counts as round participation. It then uses the same submit and stash path as a
plain result. `LeaseDone` completes the lease after its result messages arrive.
A completed lease with positive `salts_done` also counts as round
participation.

Jobs carry a `job_id`, a `generation`, an optional `deadline_ms`, an optional
`generator`, an optional Ising problem, and a `provenance` field. A plain Ising
problem has an edge-list or CSR graph. Its coefficients use `encoding`,
`scale`, `h`, and `j`. A lease carries a generator and no Ising problem. The generator names
the algorithm, topology, round hash, miner account, base salt, and salt range.
Provenance marks proof-of-work or mempool work and carries the source
`order_id` for mempool jobs.

## Parameters and where they live

The harness owns the adaptive-parameter mechanism. The layer that knows the
concrete values supplies them.

`quip-solver-core`'s `adapt` module holds the ground-state-energy model that
turns a difficulty target into `num_reads` and `num_sweeps`. The
`quip-solver-conformance` crate's vectors pin cross-language parity.

Per-backend bounds are an `AdaptBounds` struct, not a fixed table in this
repository. Each miner binary constructs its own. `quip-solver-exec` uses
conservative CPU-SA-like bounds (`crates/quip-solver-exec/src/main.rs`). The
CUDA, Metal, and D-Wave bounds live in their own repositories.

Genesis and consensus defaults live in the chain pallet, not here. The
coordinator reads them from the mining snapshot. The one place this repository
names difficulty values is `seed-chain`: `DEFAULT_SEED_DIFFICULTY`
(`chain/governance/seed.rs`) writes `min_solutions = 1`,
`max_energy_milli = -4_850_000`, and `min_diversity_milli = 0` to a fresh
chain, with `DEFAULT_ENERGY_BAND` from -5,100,000 to -4,800,000 milli. The devnet acceptance test (`tests/devnet_submit.rs`) asserts that the
decoded gates are sane, not that they hold fixed values. For the difficulty
energy target, the per-topology energy ranges, and the mempool
section-election rules, read the pallet in quip-validator. This repository
consumes those values across the `ChainClient` seam and does not define them.

## Testing and the doubles

Each side of the protocol has a test double. The coordinator side is
`quip-solver-conformance` (in the quip-solver-core repository): a scripted
coordinator, driven by the `quip-solver-drive` binary, that can drive a real
miner binary and inject malformed handshakes. The miner side is this
workspace's `quip-mock-miner`, the double the coordinator's integration tests
spawn. Keeping both independent of the production serve loop is what lets
them script failures the real path would never produce.

The `drive` subcommand runs the coordinator against synthetic problems with no
chain, using the job sources in `app/local_env/`. It is the fast offline path for load
and behavior testing.

## Build and run

The Rust workspace builds from the repository root:

```bash
cargo build --workspace
cargo test  --workspace
```

See `AGENTS.md` for the full command set.
