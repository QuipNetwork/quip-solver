//! The feeder: follow the head, walk each round's readiness steps, and keep
//! every miner's staged queue full. One file per job kind does the staging.

mod assign;
mod lease;
mod mempool;
mod poll;
mod pow;

use crate::coordinator::round::{RoundEvent, RoundState};
use crate::coordinator::state::CoordinatorState;
use crate::coordinator::{ResultSink, WorkSource};
use crate::miner::session::stream::coord;
use crate::types::snapshot::MiningSnapshot;
use poll::{FeederLoopState, PollCtx, PollFlow};
use quip_proto::v1::{coord_msg, SetTarget};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex};

/// Inputs to the feeder loop.
pub struct FeederParams {
    /// `PoW` nonce input: `blake2_256(SCALE(account))`. Not an address.
    pub miner_identity: [u8; 32],
    /// The signing `AccountId32`. Pays fees and keys the chain maps.
    pub miner_account: [u8; 32],
    /// Floor for the adaptive staging window: the minimum staged jobs kept per
    /// miner (0 disables feeding). The window grows above this from the miner's
    /// observed drain rate — see [`feeder_loop`] — with no ceiling.
    pub buffer_depth: usize,
    /// How often the feeder polls the chain head and tops up buffers.
    pub poll_interval: Duration,
    /// Consecutive failed submissions of one proof, inside one quantum block,
    /// before the coordinator stops retrying it.
    pub max_submit_attempts: u32,
    /// Live controller counters, for `heads_observed`.
    pub metrics: Arc<crate::observe::metrics::CoordinatorMetrics>,
}

/// Poll interval while the miners are stopped for a pending win. The block
/// that includes the proof lands within one block time, so a tight poll wins
/// most of the configured interval back. Never slower than `poll_interval`.
const AWAIT_QBLOCK_POLL: Duration = Duration::from_millis(250);

/// EMA smoothing for the per-miner consumption signal. Lower reacts slower but
/// steadier; 0.3 favors stability over reactivity for a ~1s poll, so a single
/// slow or fast poll doesn't swing the window.
const CONSUMPTION_EMA_ALPHA: f64 = 0.3;

/// How often the feeder emits its steady-state throughput line. The loop polls
/// once per `poll_interval` (1s in production), so narrating every poll at
/// `info` would bury everything else; the per-poll detail sits at `debug`.
const FEEDER_HEARTBEAT: Duration = Duration::from_mins(1);

/// Outcome of one snapshot poll. The feeder logs *transitions* between these
/// at `info`/`warn` rather than one line per poll, so a coordinator that cannot
/// mine says so once and loudly instead of either spamming or staying silent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FeedState {
    /// The chain returned a usable mining snapshot.
    Ready,
    /// The chain answered, but has no mining snapshot: no default topology is
    /// registered, or none is mineable yet. Nothing can be staged.
    Empty,
    /// The snapshot fetch itself failed (RPC down, runtime API absent, decode
    /// mismatch). Nothing can be staged.
    Failed,
}

/// Difficulty gates advertised to miners, from the snapshot.
fn target_from_snapshot(snap: &MiningSnapshot) -> SetTarget {
    SetTarget {
        max_proof_solutions: crate::types::proof::MAX_PROOF_SOLUTIONS_WIRE,
        max_energy_milli: snap.max_energy_milli,
        min_solutions: snap.min_solutions,
        min_diversity_milli: snap.min_diversity_milli,
        num_reads: 0,
        num_sweeps: 0,
        anneal_time_us: 0,
    }
}

/// One miner's line on the throughput heartbeat. Each count has a window,
/// the change since the last heartbeat, and a total since registration.
#[derive(Debug)]
struct MinerThroughput {
    id: String,
    /// Jobs finished with a `Result` or `LeaseDone`.
    completed: u64,
    completed_total: u64,
    /// Jobs the miner refused. Not mining work, so counted apart.
    rejected: u64,
    rejected_total: u64,
    window: usize,
    staged: usize,
    round_salts: u64,
    salts_per_s: f64,
}

/// Broadcast `target` to every live miner off-lock: clone the outbound senders
/// under the state lock, drop it, then await the sends so the fan-out never
/// holds the state lock across I/O.
async fn broadcast_set_target(state: &Arc<Mutex<CoordinatorState>>, target: SetTarget) {
    let senders: Vec<_> = {
        let st = state.lock().await;
        st.sessions.outbound.values().cloned().collect()
    };
    for tx in senders {
        let _ = tx.send(Ok(coord(coord_msg::Msg::SetTarget(target)))).await;
    }
}

/// Push a refreshed topology to every live miner off-lock. Live sessions only
/// receive `Topology` at handshake, so a topology that first becomes available
/// (miner connected before the first snapshot) or changes on reseed must be
/// fanned out here — otherwise those miners reject subsequent hash-based jobs as
/// topology-missing/mismatch.
pub(crate) async fn broadcast_topology(
    state: &Arc<Mutex<CoordinatorState>>,
    topo: quip_proto::v1::Topology,
) {
    let senders: Vec<_> = {
        let st = state.lock().await;
        st.sessions.outbound.values().cloned().collect()
    };
    for tx in senders {
        let _ = tx
            .send(Ok(coord(coord_msg::Msg::Topology(topo.clone()))))
            .await;
    }
    // A miner that joined before this topology was cached could not
    // calibrate at its handshake. Its `Calibrate` follows the `Topology`.
    crate::coordinator::calibration::send_due(state, &topo.hash).await;
}

/// Fan out a protocol `Cancel(max_generation)` to every live miner on reseed so
/// they abandon stale-generation work promptly. Belt-and-suspenders with the
/// miner-side cooperative-cancel guard and the cleared salts (which already make
/// a late stale-generation result unsubmittable). Returns how many miners were
/// told.
///
/// Each session times its `Cancel` until the miner's `Status` acknowledges
/// it, so the returned count says only that the `Cancel`s were queued.
async fn broadcast_cancel(state: &Arc<Mutex<CoordinatorState>>, max_generation: u64) -> usize {
    let senders: Vec<_> = {
        let st = state.lock().await;
        st.sessions
            .outbound
            .iter()
            .map(|(id, tx)| (tx.clone(), st.sessions.cancel_timings.get(id).cloned()))
            .collect()
    };
    let n = senders.len();
    for (tx, timing) in senders {
        let _ = crate::miner::session::stream::send_cancel(&tx, timing.as_deref(), max_generation)
            .await;
    }
    n
}

/// Enter `generation`: drop every staged and in-flight job of the previous
/// generation, forget its salts, and reset the round's best and stash.
/// Returns the count of staged jobs dropped. The caller broadcasts `Cancel`.
async fn stop_mining(coord: &Arc<Mutex<CoordinatorState>>, generation: u64) -> usize {
    let mut st = coord.lock().await;
    st.generation = generation;
    st.current_best_milli = None;
    st.stash.reset(generation, None, 0);
    let dropped = st.router.cancel(generation.saturating_sub(1));
    let _ = st.cancel_inflight(generation.saturating_sub(1));
    st.clear_salts();
    st.router.reset_round_salts();
    dropped
}

/// A state that is held this long is no longer a healthy walk.
const SLOW_STATE: Duration = Duration::from_secs(10);

/// Per-entry timer so a slow or retrying state warns once, not every poll.
struct StateHold {
    entered: std::time::Instant,
    warned: bool,
}

impl StateHold {
    fn new() -> Self {
        Self {
            entered: std::time::Instant::now(),
            warned: false,
        }
    }

    fn reset(&mut self) {
        self.entered = std::time::Instant::now();
        self.warned = false;
    }

    fn warn_once(&mut self, machine: RoundState, generation: u64) {
        if self.warned {
            return;
        }
        machine.log_unhealthy(generation);
        self.warned = true;
    }
}

/// Wait for `work`. Warn once if this state stays active longer than 10 seconds.
/// Returns `None` when shutdown is requested.
async fn await_round_step<T>(
    machine: RoundState,
    generation: u64,
    hold: &mut StateHold,
    stop: &mut watch::Receiver<bool>,
    work: impl Future<Output = T>,
) -> Option<T> {
    tokio::pin!(work);
    loop {
        let remaining = SLOW_STATE.saturating_sub(hold.entered.elapsed());
        tokio::select! {
            biased;
            _ = stop.changed() => return None,
            () = tokio::time::sleep(remaining), if !hold.warned => {
                hold.warn_once(machine, generation);
            }
            out = &mut work => return Some(out),
        }
    }
}

/// Why the next qblock's requirements could not be loaded, as the readiness
/// walk reports it.
fn requirements_error(reason: &str) -> String {
    format!("cannot load next qblock requirements: {reason}")
}

/// Mutable state accumulated while walking [`RoundState`] to [`RoundState::StartMining`].
struct ReadinessWalk {
    generation: u64,
    cancelled_jobs: usize,
    miners_told: usize,
    snap: Option<MiningSnapshot>,
    hold: StateHold,
}

impl ReadinessWalk {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            cancelled_jobs: 0,
            miners_told: 0,
            snap: None,
            hold: StateHold::new(),
        }
    }

    async fn step_stop_mining(&mut self, coord: &Arc<Mutex<CoordinatorState>>) -> RoundEvent {
        self.cancelled_jobs = stop_mining(coord, self.generation).await;
        self.miners_told = if self.generation > 1 {
            broadcast_cancel(coord, self.generation.saturating_sub(1)).await
        } else {
            0
        };
        RoundEvent::Succeeded
    }

    async fn step_validator_synced<W: WorkSource + ?Sized>(
        &mut self,
        work: &W,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<RoundEvent> {
        let outcome = await_round_step(
            RoundState::ValidatorSynced,
            self.generation,
            &mut self.hold,
            stop,
            work.wait_synced(),
        )
        .await?;
        if let Err(reason) = outcome {
            tracing::warn!(
                reason = %reason,
                "cannot confirm the validator has caught up; continuing, but funding and \
                 mining may fail until it does"
            );
        }
        Some(RoundEvent::Succeeded)
    }

    async fn step_account_funded<W: WorkSource + ?Sized>(
        &mut self,
        work: &W,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<RoundEvent> {
        let result = await_round_step(
            RoundState::AccountFunded,
            self.generation,
            &mut self.hold,
            stop,
            work.ensure_funded(),
        )
        .await?;
        match result {
            Ok(()) => Some(RoundEvent::Succeeded),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    generation = self.generation,
                    "round readiness failed; holding off mining"
                );
                Some(RoundEvent::Failed)
            }
        }
    }

    async fn step_miner_registered<W: WorkSource + ?Sized>(
        &mut self,
        work: &W,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<RoundEvent> {
        let registered = await_round_step(
            RoundState::MinerRegistered,
            self.generation,
            &mut self.hold,
            stop,
            work.ensure_miner_registered(),
        )
        .await?;
        // Mining without registration is guaranteed waste: the
        // pallet rejects every proof and the account still pays.
        Some(if registered {
            RoundEvent::Succeeded
        } else {
            RoundEvent::Failed
        })
    }

    async fn step_requirements_downloaded<W: WorkSource + ?Sized>(
        &mut self,
        work: &W,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<RoundEvent> {
        let result = await_round_step(
            RoundState::RequirementsDownloaded,
            self.generation,
            &mut self.hold,
            stop,
            work.mining_snapshot(),
        )
        .await?;
        match result {
            Ok(Some(s)) => {
                self.snap = Some(s);
                Some(RoundEvent::Succeeded)
            }
            Ok(None) => {
                tracing::warn!(
                    error = %requirements_error("chain has no mining snapshot"),
                    generation = self.generation,
                    "round readiness failed; holding off mining"
                );
                Some(RoundEvent::Failed)
            }
            Err(e) => {
                tracing::warn!(
                    error = %requirements_error(&e),
                    generation = self.generation,
                    "round readiness failed; holding off mining"
                );
                Some(RoundEvent::Failed)
            }
        }
    }
    async fn run_step<W: WorkSource + ?Sized>(
        &mut self,
        machine: RoundState,
        work: &W,
        coord: &Arc<Mutex<CoordinatorState>>,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<RoundEvent> {
        let event = match machine {
            RoundState::StopMining => self.step_stop_mining(coord).await,
            RoundState::ValidatorSynced => self.step_validator_synced(work, stop).await?,
            RoundState::AccountFunded => self.step_account_funded(work, stop).await?,
            RoundState::MinerRegistered => self.step_miner_registered(work, stop).await?,
            RoundState::RequirementsDownloaded => {
                self.step_requirements_downloaded(work, stop).await?
            }
            RoundState::DescriptorFiled => {
                work.file_descriptor().await;
                RoundEvent::Succeeded
            }
            // The feeder holds this state itself and never starts a walk
            // here. If one does start here, restart the round.
            RoundState::AwaitingQBlock => RoundEvent::Resume,
            RoundState::StartMining => return None,
        };
        Some(event)
    }
}

/// Drive [`RoundState`] from `machine` until [`RoundState::StartMining`].
///
/// The caller logs the entry into the first state and bumps `generation`.
/// This function does the I/O for each state, applies the pure transition,
/// and logs each new state once. A failed step stays in that state and
/// retries after `poll_interval`. Returns `None` when shutdown is requested.
async fn drive_to_mining<W: WorkSource + ?Sized>(
    mut machine: RoundState,
    work: &W,
    coord: &Arc<Mutex<CoordinatorState>>,
    params: &FeederParams,
    generation: u64,
    stop: &mut watch::Receiver<bool>,
) -> Option<(MiningSnapshot, usize, usize)> {
    let mut walk = ReadinessWalk::new(generation);

    loop {
        if machine == RoundState::StartMining {
            return walk
                .snap
                .map(|s| (s, walk.cancelled_jobs, walk.miners_told));
        }
        let event = walk.run_step(machine, work, coord, stop).await?;

        if event == RoundEvent::Failed {
            walk.hold.warn_once(machine, generation);
            tokio::select! {
                () = tokio::time::sleep(params.poll_interval) => {}
                _ = stop.changed() => {
                    let _ = machine.transition(RoundEvent::Shutdown);
                    return None;
                }
            }
        }

        let next = machine.transition(event)?;
        if next != machine {
            next.log_entry(generation);
            walk.hold.reset();
        }
        machine = next;
    }
}

/// Per-poll inputs every staging step shares.
struct Draw<'a> {
    /// The snapshot jobs are drawn from.
    snap: &'a MiningSnapshot,
    /// `PoW` nonce input: `blake2_256(SCALE(account))`.
    miner_identity: [u8; 32],
    /// The round the jobs belong to.
    generation: u64,
}

/// The replenished `PoW` feeder: follow the chain head, and keep each registered
/// miner's staged queue topped up to `buffer_depth` with fresh-salt jobs.
///
/// On a new `last_proof_block_hash` it drives the round state machine: stop
/// mining, wait until the validator is synced, confirm the miner account can
/// pay fees, download the next qblock's requirements, file a node descriptor
/// on the first walk, declare participation, then start mining under the new
/// seed. While mining, it also reads the transaction pool. When a pending proof
/// clears the round, it stops the miners and waits for the block that includes it.
/// Runs until `stop` flips. `pub` so it can be exercised directly in tests without
/// a gRPC server.
pub async fn feeder_loop<E: WorkSource + ResultSink + ?Sized>(
    env: Arc<E>,
    state: Arc<Mutex<CoordinatorState>>,
    params: FeederParams,
    mut stop: watch::Receiver<bool>,
) {
    let mut loop_state = FeederLoopState::new(params.max_submit_attempts);
    let ctx = PollCtx {
        env: &env,
        state: &state,
        params: &params,
    };

    loop {
        if let Some(mut snap) = loop_state.narrate_poll(env.as_ref()).await {
            loop_state.refresh_chain_view(&ctx, &snap).await;
            let Some(clearing) = loop_state.scan_pool(&ctx, &mut snap, &mut stop).await else {
                return;
            };
            match loop_state
                .await_including_block(&ctx, &snap, clearing, &mut stop)
                .await
            {
                PollFlow::Continue => {}
                PollFlow::NextPoll => continue,
                PollFlow::Stop => break,
            }
            loop_state.declare_participation(&ctx).await;
            let target = loop_state.push_difficulty(&state, &snap).await;
            let top_up = loop_state.top_up_queues(&ctx, &snap, target).await;
            loop_state.stage_mempool(&ctx, snap.block_number).await;
            loop_state
                .heartbeat(&top_up.stats, top_up.current_block, top_up.validated)
                .await;
            loop_state
                .win_time_submit(&ctx, &snap, target, top_up.win_time)
                .await;
        } else {
            let mut view = params.metrics.chain();
            view.is_mining = false;
            params.metrics.set_chain(view);
        }

        tokio::select! {
            () = tokio::time::sleep(params.poll_interval) => {}
            _ = stop.changed() => {
                loop_state.notify_shutdown();
                break;
            }
        }
    }
}
