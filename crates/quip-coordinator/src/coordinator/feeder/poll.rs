//! Per-poll state and phase helpers for [`super::feeder_loop`].

use super::{
    broadcast_cancel, broadcast_set_target, broadcast_topology, drive_to_mining, lease, mempool,
    pow, stop_mining, target_from_snapshot, Draw, FeedState, FeederParams, MinerThroughput,
    AWAIT_QBLOCK_POLL, CONSUMPTION_EMA_ALPHA, FEEDER_HEARTBEAT,
};
use crate::coordinator::round::decay::{DecayAlgorithm, DecayModel, EnergyCurve};
use crate::coordinator::round::log::RoundLog;
use crate::coordinator::round::pool_watch::{PoolObservation, PoolWatch};
use crate::coordinator::round::stash::{Candidate, WinTimeCheck};
use crate::coordinator::round::{RoundEvent, RoundState};
use crate::coordinator::state::CoordinatorState;
use crate::coordinator::{ResultSink, WorkSource};
use crate::types::proof::{Proof, SubmitAction, SubmitReceipt};
use crate::types::snapshot::MiningSnapshot;
use crate::types::topology::Topology;
use quip_proto::v1::SetTarget;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

/// Control flow returned by a poll phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PollFlow {
    /// Proceed to the next phase of this poll.
    Continue,
    /// Skip the remaining phases and start the next poll.
    NextPoll,
    /// Exit the feeder loop.
    Stop,
}

/// Shared handles for one poll iteration.
pub(super) struct PollCtx<'a, E: ?Sized> {
    pub(super) env: &'a Arc<E>,
    pub(super) state: &'a Arc<Mutex<CoordinatorState>>,
    pub(super) params: &'a FeederParams,
}

/// Outputs carried out of the locked queue top-up and win-time check.
pub(super) struct TopUpOutcome {
    pub(super) stats: Vec<MinerThroughput>,
    pub(super) current_block: u64,
    pub(super) validated: u64,
    pub(super) win_time: Option<WinTimeCheck>,
}

/// Mutable state carried across iterations of [`super::feeder_loop`].
pub(super) struct FeederLoopState {
    current_head: Option<[u8; 32]>,
    last_block_number: u64,
    generation: u64,
    salt_ctr: u64,
    /// Monotonic anchor for block-time estimation (win-time submission).
    start: std::time::Instant,
    /// Per-miner smoothed jobs-consumed-per-poll, driving the adaptive window.
    consumption_ema: HashMap<String, f64>,
    /// Per-miner lease throughput, for lease sizing.
    salt_rates: HashMap<String, crate::coordinator::scoring::lease::SaltRate>,
    /// When lease rates were last updated, so each update covers the real
    /// time since the previous one rather than the nominal poll interval.
    last_rate_update: std::time::Instant,
    /// Last difficulty triple broadcast to miners, so we only re-push on change
    /// within a round. A reseed always pushes `Topology` and `SetTarget` again.
    last_broadcast: Option<(i64, u32, u32)>,
    /// Last snapshot-poll outcome, so the feeder narrates transitions instead of
    /// one line per poll. `None` until the first poll completes.
    feed_state: Option<FeedState>,
    last_heartbeat: std::time::Instant,
    /// Completion and reject totals printed on the last heartbeat, per miner.
    /// The next heartbeat reports the delta from this map so the line does not
    /// depend on which poll it lands on.
    last_finished: HashMap<String, (u64, u64)>,
    round: Option<RoundState>,
    /// Participation bookkeeping. `last_declared` is the candidate qblock the
    /// chain has an answer for; `declared_generation` is the round that answer
    /// was obtained in, so the qblock id is read once per mined round.
    last_declared: Option<u64>,
    declared_generation: Option<u64>,
    /// Consecutive failed submits of one proof in one quantum block.
    submit_ledger: crate::coordinator::ledger::SubmitLedger,
    /// Round of the last solver-registration attempt, and the block the open
    /// mempool orders were last read at.
    solver_attempted: Option<u64>,
    orders_read_at: u64,
    /// Pool scan memory and the wait for the block that includes a pending win.
    pool_watch: PoolWatch,
    round_log: Option<Arc<Mutex<RoundLog>>>,
}

impl FeederLoopState {
    pub(super) fn new(max_submit_attempts: u32) -> Self {
        let now = std::time::Instant::now();
        Self {
            current_head: None,
            last_block_number: 0,
            generation: 0,
            salt_ctr: 0,
            start: now,
            consumption_ema: HashMap::new(),
            salt_rates: HashMap::new(),
            last_rate_update: now,
            last_broadcast: None,
            feed_state: None,
            last_heartbeat: now,
            last_finished: HashMap::new(),
            round: None,
            last_declared: None,
            declared_generation: None,
            submit_ledger: crate::coordinator::ledger::SubmitLedger::new(max_submit_attempts),
            solver_attempted: None,
            orders_read_at: 0,
            pool_watch: PoolWatch::new(),
            round_log: None,
        }
    }

    pub(super) fn notify_shutdown(&self) {
        if let Some(s) = self.round {
            let _ = s.transition(RoundEvent::Shutdown);
        }
    }

    /// Fetch the mining snapshot and narrate state transitions.
    pub(super) async fn narrate_poll<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        env: &E,
    ) -> Option<MiningSnapshot> {
        let (snap, state_now) = match env.mining_snapshot().await {
            Ok(Some(s)) => (Some(s), FeedState::Ready),
            Ok(None) => (None, FeedState::Empty),
            Err(e) => {
                self.log_snapshot_error(&e);
                (None, FeedState::Failed)
            }
        };

        // Narrate the transition. Without this, a coordinator that never mines
        // is indistinguishable from one that mines fine.
        if self.feed_state != Some(state_now) {
            log_feed_transition(state_now);
            self.feed_state = Some(state_now);
        }

        snap
    }

    fn log_snapshot_error(&self, error: &str) {
        // Repeat the detail every poll at debug: the transition line
        // carries it once, but a changing error matters while diagnosing
        // (e.g. RPC refused -> runtime API missing).
        tracing::debug!(error = %error, "feeder: snapshot fetch failed");
        if self.feed_state != Some(FeedState::Failed) {
            tracing::warn!(
                error = %error,
                "feeder: cannot fetch mining snapshot; staging nothing until this clears"
            );
        }
    }

    /// Update head-height metrics and the dashboard's chain view.
    pub(super) async fn refresh_chain_view<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &MiningSnapshot,
    ) {
        // The chain advances every block; `last_proof_block_hash` changes
        // only on a win. Counting block-number advances is what makes
        // `heads_observed` track chain height, which is what the dashboard
        // charts against.
        if snap.block_number > self.last_block_number {
            ctx.params.metrics.record_head_observed();
            self.last_block_number = snap.block_number;
        }

        // Refresh the dashboard's chain view. `miner_info` is a storage read,
        // so it is refreshed on a round turnover only, not on every poll.
        let refresh_miner_info = self.current_head != Some(snap.last_proof_block_hash);
        let miner_info = if refresh_miner_info {
            match ctx.env.miner_info().await {
                Ok(info) => info,
                Err(e) => {
                    tracing::debug!(error = %e, "feeder: miner info read failed");
                    ctx.params.metrics.chain().miner_info
                }
            }
        } else {
            ctx.params.metrics.chain().miner_info
        };
        ctx.params
            .metrics
            .set_chain(crate::observe::metrics::ChainView {
                head_hash: crate::types::hex::hex_encode(&snap.head_hash),
                head_number: snap.block_number,
                is_mining: self.round != Some(RoundState::AwaitingQBlock),
                miner_registered: miner_info.is_some(),
                miner_info,
            });
    }

    /// Scan the transaction pool and drive any round transition (new head or resume).
    pub(super) async fn scan_pool<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &mut MiningSnapshot,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<Option<crate::coordinator::round::pool_watch::Clearing>> {
        let head = snap.last_proof_block_hash;
        let (mut clearing, observed) = self.read_pool(ctx.env.as_ref(), snap, head).await;
        let event = self.round_event(head, observed, snap.block_number, &mut clearing);
        if let Some(event) = event {
            if !self.enter_new_round(ctx, snap, event, stop).await {
                return None;
            }
        }
        Some(clearing)
    }

    async fn read_pool<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        env: &E,
        snap: &MiningSnapshot,
        head: [u8; 32],
    ) -> (
        Option<crate::coordinator::round::pool_watch::Clearing>,
        PoolObservation,
    ) {
        // Pool scan. A proof that clears the round means the next block
        // mints a qblock. Scanned only on an unchanged root, in the two
        // states that care: mining (to stop) and awaiting (to resume).
        if self.current_head != Some(head)
            || !matches!(
                self.round,
                Some(RoundState::StartMining | RoundState::AwaitingQBlock)
            )
        {
            return (None, PoolObservation::Unknown);
        }
        match env.pending_proofs().await {
            Ok(pending) => {
                let clearing = self.pool_watch.scan(&pending, snap, |p, s| env.judge(p, s));
                let observed = if clearing.is_some() {
                    PoolObservation::Clearing
                } else {
                    PoolObservation::Clear
                };
                (clearing, observed)
            }
            Err(e) => {
                tracing::debug!(error = %e, "feeder: pool read failed");
                (None, PoolObservation::Unknown)
            }
        }
    }

    fn round_event(
        &mut self,
        head: [u8; 32],
        observed: PoolObservation,
        block_number: u64,
        clearing: &mut Option<crate::coordinator::round::pool_watch::Clearing>,
    ) -> Option<RoundEvent> {
        if self.current_head != Some(head) {
            return Some(RoundEvent::NewHead);
        }
        if self.round != Some(RoundState::AwaitingQBlock) {
            return None;
        }
        self.pool_watch
            .resume_reason(observed, block_number)
            .map(|reason| {
                self.pool_watch.expire_clearing();
                *clearing = None;
                tracing::info!(
                    generation = self.generation,
                    block = block_number,
                    reason = %reason,
                    "resuming the round on the same root"
                );
                RoundEvent::Resume
            })
    }

    async fn enter_new_round<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &mut MiningSnapshot,
        event: RoundEvent,
        stop: &mut watch::Receiver<bool>,
    ) -> bool {
        if let Some(log) = &self.round_log {
            let mut log = log.lock().await;
            if event == RoundEvent::NewHead {
                log.close();
            } else {
                log.resume();
            }
        }
        let next = match self.round {
            Some(s) => s.transition(event),
            None => Some(RoundState::start()),
        };
        let Some(machine) = next else {
            return false;
        };
        self.generation = self.generation.saturating_add(1);
        machine.log_entry(self.generation);

        let Some((fresh, cancelled_jobs, miners_told)) = drive_to_mining(
            machine,
            ctx.env.as_ref(),
            ctx.state,
            ctx.params,
            self.generation,
            stop,
        )
        .await
        else {
            return false;
        };
        *snap = fresh;
        self.round = Some(RoundState::StartMining);
        self.apply_new_round(ctx, snap, cancelled_jobs, miners_told)
            .await;
        true
    }

    async fn apply_new_round<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &MiningSnapshot,
        cancelled_jobs: usize,
        miners_told: usize,
    ) {
        let mut topo = Topology::from_nodes_edges(
            snap.nodes.clone(),
            snap.edges.clone(),
            &snap.allowed_h_milli,
            &snap.allowed_j_milli,
            &snap.allowed_spin_milli,
        );
        // The miners look the topology up by the hash a lease names,
        // which is the chain's. A family topology hash also covers the
        // descriptor, so the value sets alone cannot rebuild it.
        topo.hash.clone_from(&snap.topology_hash);
        let qblock_id = fetch_qblock_id(ctx.env.as_ref()).await;
        let (model, last_proof_block) = fetch_decay_model(ctx.env.as_ref(), snap).await;
        let topo_proto = topo.to_proto();
        let target = target_from_snapshot(snap);
        let target_key = target_key(&target);
        if self.current_head != Some(snap.last_proof_block_hash) {
            self.round_log = Some(Arc::new(Mutex::new(RoundLog::new(
                qblock_id,
                ctx.params.miner_account,
            ))));
        }
        log_new_round(
            self.generation,
            qblock_id,
            snap,
            &target,
            cancelled_jobs,
            miners_told,
        );
        {
            let mut st = ctx.state.lock().await;
            st.set_topology(Some(topo));
            st.target = Some(target);
            st.qblock_id = qblock_id;
            st.round_log.clone_from(&self.round_log);
            st.last_proof_block_hash = crate::types::hex::hex_encode(&snap.last_proof_block_hash);
            st.stash.reset(self.generation, model, last_proof_block);
        }
        // Requirements before any new-generation Job: Topology and
        // SetTarget go out on every reseed, even when the values match
        // the last round. Staging happens only after these sends.
        broadcast_topology(ctx.state, topo_proto).await;
        broadcast_set_target(ctx.state, target).await;
        self.last_broadcast = Some(target_key);
        self.current_head = Some(snap.last_proof_block_hash);
    }

    /// Stop miners when a clearing proof is pending and wait for the including block.
    pub(super) async fn await_including_block<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &MiningSnapshot,
        clearing: Option<crate::coordinator::round::pool_watch::Clearing>,
        stop: &mut watch::Receiver<bool>,
    ) -> PollFlow {
        if self.round == Some(RoundState::StartMining) {
            if let Some(win) = clearing {
                self.pause_for_pending_win(ctx, snap, win).await;
            }
        }
        if self.round != Some(RoundState::AwaitingQBlock) {
            return PollFlow::Continue;
        }
        if let Some(log) = &self.round_log {
            if let Some(win) = clearing {
                log.lock().await.observe_pending(win, snap.max_energy_milli);
            }
            if self.last_heartbeat.elapsed() >= FEEDER_HEARTBEAT {
                let validated = ctx.state.lock().await.results_validated;
                log.lock()
                    .await
                    .log_heartbeat(snap.block_number, self.generation, validated, true);
                self.last_heartbeat = std::time::Instant::now();
            }
        }
        let mut view = ctx.params.metrics.chain();
        view.is_mining = false;
        ctx.params.metrics.set_chain(view);
        tokio::select! {
            () = tokio::time::sleep(AWAIT_QBLOCK_POLL.min(ctx.params.poll_interval)) => PollFlow::NextPoll,
            _ = stop.changed() => {
                let _ = RoundState::AwaitingQBlock.transition(RoundEvent::Shutdown);
                PollFlow::Stop
            }
        }
    }

    async fn pause_for_pending_win<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &MiningSnapshot,
        win: crate::coordinator::round::pool_watch::Clearing,
    ) {
        // Decide before stop_mining moves the state generation.
        let owed = self.declared_generation != Some(self.generation)
            && ctx.state.lock().await.round_mined();
        if let Some(log) = &self.round_log {
            log.lock().await.observe_pending(win, snap.max_energy_milli);
        }
        self.round = self
            .round
            .and_then(|s| s.transition(RoundEvent::WinPending));
        self.generation = self.generation.saturating_add(1);
        RoundState::AwaitingQBlock.log_entry(self.generation);
        let cancelled_jobs = stop_mining(ctx.state, self.generation).await;
        let miners_told = broadcast_cancel(ctx.state, self.generation.saturating_sub(1)).await;
        self.pool_watch.stopped(snap.block_number);
        if let Some(log) = &self.round_log {
            log.lock().await.log_pause(
                self.generation,
                snap.block_number,
                cancelled_jobs,
                miners_told,
            );
        }
        // Declare after Cancel: inclusion can wait, but miners must stop first.
        if owed {
            let settled = ctx.env.declare_participation(&mut self.last_declared).await;
            if !settled {
                tracing::warn!(
                    generation = self.generation,
                    "participation for the stopped round did not settle"
                );
            }
        }
    }

    /// Declare participation once a miner has returned a Result for this round.
    pub(super) async fn declare_participation<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
    ) {
        // Declare participation only once a miner has returned a Result
        // for this round. Staged work is not evidence: a QPU sits a round
        // out by withholding credits and rejecting what it is sent, and a
        // miner that is down returns nothing. Declaring on the first
        // Result records the rounds that were actually mined and nothing
        // else. `declare_round_participation` deduplicates per candidate
        // qblock, so a reseed of the same qblock does not submit again.
        if self.declared_generation != Some(self.generation) && ctx.state.lock().await.round_mined()
        {
            let settled = ctx.env.declare_participation(&mut self.last_declared).await;
            if settled {
                self.declared_generation = Some(self.generation);
            }
        }
    }

    /// Push the refreshed difficulty to live miners when it changed.
    pub(super) async fn push_difficulty(
        &mut self,
        state: &Arc<Mutex<CoordinatorState>>,
        snap: &MiningSnapshot,
    ) -> SetTarget {
        let target = target_from_snapshot(snap);
        let key = target_key(&target);
        if self.last_broadcast != Some(key) {
            // Difficulty eases every block via the decay ratchet, so this is
            // debug: at info it would fire nearly every poll.
            tracing::debug!(
                max_energy = crate::observe::logging::energy_units(key.0),
                min_solutions = key.1,
                min_diversity_milli = key.2,
                "difficulty target changed; broadcasting to miners"
            );
            broadcast_set_target(state, target).await;
            self.last_broadcast = Some(key);
        }
        target
    }

    /// Top every registered miner up to its adaptive window and run the
    /// win-time check under the same coordinator lock.
    pub(super) async fn top_up_queues<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &MiningSnapshot,
        target: SetTarget,
    ) -> TopUpOutcome {
        let mut st = ctx.state.lock().await;
        // Persist the current difficulty so session-path validation gates on
        // the same target the miners were just told. Within one proof-block
        // the decay ratchet eases `max_energy` each block without a reseed;
        // without this, `st.target` would stay pinned at the last reseed's
        // (harder) gate and under-accept solutions viable at the eased one.
        st.target = Some(target);
        // A runtime upgrade or a council target change takes effect at
        // one block. The decay rule follows the spec version of the head
        // and the gate follows its target, so the projection switches on
        // the poll that reports either, with every stashed candidate kept.
        let algorithm = DecayAlgorithm::for_spec_version(snap.spec_version);
        if st.stash.set_rule(algorithm, snap.target_proof_blocks) {
            tracing::info!(
                spec_version = snap.spec_version,
                block = snap.block_number,
                decay_algorithm = algorithm.name(),
                target_proof_blocks = snap.target_proof_blocks,
                "decay rule or target changed; projection switched"
            );
        }
        let rate_secs = self.last_rate_update.elapsed().as_secs_f64();
        self.last_rate_update = std::time::Instant::now();
        let draw = Draw {
            snap,
            miner_identity: ctx.params.miner_identity,
            generation: self.generation,
        };
        let mut stats = Vec::new();
        for id in st.router.miner_ids() {
            stats.push(self.top_up_miner(&mut st, &id, rate_secs, ctx.params.buffer_depth, &draw));
        }
        if stats.is_empty() {
            // Miners are configured but none has completed a handshake, so
            // there is nowhere to stage work. Silent otherwise.
            tracing::debug!("feeder: no registered miners; nothing to stage");
        }

        // Win-time submission: observe the head for block estimation, pick
        // the best stashed candidate whose projected viability block is the
        // block a proof sent now lands in (and still improves on the
        // current best), then submit it off-lock. `mark_submitted` + the
        // `beats_current` guard keep this from double-submitting or
        // regressing what the session path sent.
        let now_mono = self.start.elapsed().as_secs_f64();
        let now_wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        st.timing
            .observe_head(snap.block_number, now_wall, now_mono, now_wall);
        let current_block = st
            .timing
            .estimate_block(now_mono)
            .unwrap_or(snap.block_number);
        let best = st.current_best_milli;
        let live_gates = crate::coordinator::scoring::validate::gates_from_target(Some(&target));
        let win_time = st.stash.win_time_check(
            snap.block_number,
            current_block,
            best,
            &live_gates,
            crate::coordinator::round::stash::WIN_TIME_LEAD_BLOCKS,
        );
        let validated = st.results_validated;
        drop(st);

        TopUpOutcome {
            stats,
            current_block,
            validated,
            win_time,
        }
    }

    fn top_up_miner(
        &mut self,
        st: &mut CoordinatorState,
        id: &str,
        rate_secs: f64,
        buffer_depth: usize,
        draw: &Draw<'_>,
    ) -> MinerThroughput {
        let consumed = f64::from(st.router.take_consumed(id));
        let ema = match self.consumption_ema.get(id) {
            Some(&prev) => CONSUMPTION_EMA_ALPHA * consumed + (1.0 - CONSUMPTION_EMA_ALPHA) * prev,
            // First sample seeds the EMA directly so a fast miner reaches
            // full depth in one poll instead of ramping over several.
            None => consumed,
        };
        let _ = self.consumption_ema.insert(id.to_owned(), ema);
        let lease_width = st
            .router
            .caps(id)
            .filter(|c| draw.snap.family.is_some() || c.accepts_leases())
            .map(|c| c.stream_width);
        let mut salts_per_s = 0.0;
        let depth = if let Some(stream_width) = lease_width {
            let finished = st.router.take_lease_salts(id);
            let rate = if let Some(r) = self.salt_rates.get_mut(id) {
                r.observe(finished, rate_secs)
            } else {
                let _ = self.salt_rates.insert(
                    id.to_owned(),
                    crate::coordinator::scoring::lease::SaltRate::default(),
                );
                0.0
            };
            salts_per_s = rate;
            lease::stage_leases(st, id, stream_width, rate, draw, &mut self.salt_ctr)
        } else {
            let depth = pow::window(ema, buffer_depth, draw.snap);
            pow::stage_pow(st, id, depth, draw, &mut self.salt_ctr);
            depth
        };
        st.sessions.wake_dispatcher(id);
        let completed_total = st.router.jobs_completed(id);
        let rejected_total = st.router.jobs_rejected(id);
        let (completed_before, rejected_before) =
            self.last_finished.get(id).copied().unwrap_or_default();
        MinerThroughput {
            id: id.to_owned(),
            completed: completed_total.saturating_sub(completed_before),
            completed_total,
            rejected: rejected_total.saturating_sub(rejected_before),
            rejected_total,
            window: depth,
            staged: st.router.staged_len(id),
            round_salts: st.router.round_salts(id),
            salts_per_s,
        }
    }

    /// Stage mempool orders alongside `PoW`, registering as a solver once per round.
    pub(super) async fn stage_mempool<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        block_number: u64,
    ) {
        if self.solver_attempted != Some(self.generation) {
            self.solver_attempted = Some(self.generation);
            ctx.env.ensure_solver_registered().await;
        }
        if ctx.env.solver_registered()
            && block_number > self.orders_read_at
            && mempool::stage_mempool_orders(ctx.env.as_ref(), ctx.state).await
        {
            self.orders_read_at = block_number;
        }
    }

    /// Emit per-poll debug narration and the periodic throughput heartbeat.
    pub(super) async fn heartbeat(
        &mut self,
        stats: &[MinerThroughput],
        current_block: u64,
        validated: u64,
    ) {
        tracing::debug!(
            block = current_block,
            generation = self.generation,
            miners = ?stats,
            "feeder: poll"
        );
        if self.last_heartbeat.elapsed() < FEEDER_HEARTBEAT {
            return;
        }
        for m in stats {
            tracing::info!(
                miner = %m.id,
                jobs_completed = m.completed,
                jobs_completed_total = m.completed_total,
                jobs_rejected = m.rejected,
                jobs_rejected_total = m.rejected_total,
                staged = m.staged,
                window = m.window,
                round_salts = m.round_salts,
                salts_per_s = %format!("{:.0}", m.salts_per_s),
                "miner throughput"
            );
            let _ = self
                .last_finished
                .insert(m.id.clone(), (m.completed_total, m.rejected_total));
        }
        if let Some(log) = &self.round_log {
            log.lock()
                .await
                .log_heartbeat(current_block, self.generation, validated, false);
        }
        self.last_heartbeat = std::time::Instant::now();
    }

    /// Submit a due win-time candidate off-lock and record the chain outcome.
    pub(super) async fn win_time_submit<E: WorkSource + ResultSink + ?Sized>(
        &mut self,
        ctx: &PollCtx<'_, E>,
        snap: &MiningSnapshot,
        target: SetTarget,
        win_time: Option<WinTimeCheck>,
    ) {
        let Some(cand) = due_candidate(win_time, snap.block_number) else {
            return;
        };
        let proof = Proof {
            job_id: cand.job_id.clone(),
            best_energy_milli: cand.best_energy_milli,
            diversity_milli: cand.diversity_milli,
            n_valid: cand.n_valid,
            solutions: cand.solutions.clone(),
            is_pow: cand.is_pow,
            order_id: cand.order_id.clone(),
            generation: cand.generation,
            salt: cand.salt.map(|s| s.to_vec()).unwrap_or_default(),
            device_access_time_us: cand.device_access_time_us,
            topology_hash: cand.topology_hash.clone(),
        };
        if let Some(log) = &self.round_log {
            log.lock().await.submission_started();
        }
        let receipt = ctx.env.submit_proof(&proof).await;
        if let Some(log) = &self.round_log {
            log.lock().await.submission_finished(
                receipt.as_ref().ok(),
                cand.best_energy_milli,
                target.max_energy_milli,
            );
        }
        self.apply_win_time_receipt(ctx.state, &cand, receipt).await;
    }

    async fn apply_win_time_receipt(
        &mut self,
        state: &Arc<Mutex<CoordinatorState>>,
        cand: &Candidate,
        receipt: Result<SubmitReceipt, String>,
    ) {
        let job_hex = crate::types::hex::hex_encode(&cand.job_id);
        match receipt.as_ref().map(|r| r.action) {
            Ok(SubmitAction::Success) => self.on_win_time_success(state, cand).await,
            Ok(SubmitAction::Retry) => self.on_win_time_retry(state, cand, &job_hex).await,
            Ok(SubmitAction::StopRoundStale) => {
                tracing::info!(job = %job_hex, "win-time submit stale for round; dropping candidate");
                state.lock().await.stash.mark_submitted(&cand.job_id);
            }
            Ok(SubmitAction::StopFatal) => {
                tracing::error!(job = %job_hex, "win-time submit fatally rejected by pallet; dropping candidate");
                state.lock().await.stash.mark_submitted(&cand.job_id);
            }
            Err(e) => {
                tracing::error!(job = %job_hex, error = %e, "win-time submit failed (transient); leaving stashed for retry");
            }
        }
    }

    async fn on_win_time_success(
        &mut self,
        state: &Arc<Mutex<CoordinatorState>>,
        cand: &Candidate,
    ) {
        let mut st = state.lock().await;
        st.stash.mark_submitted(&cand.job_id);
        let qblock_key = st.qblock_id.unwrap_or(0);
        self.submit_ledger.record_success(qblock_key, &cand.job_id);
        st.current_best_milli = Some(cand.best_energy_milli);
        let qblock_id = st.qblock_id;
        let body = crate::observe::attempt::summary_body(
            qblock_id,
            st.current_best_milli,
            st.results_validated,
            st.stash.summary(),
        );
        if let Some(tx) = st.attempt_tx.as_ref() {
            let _ = tx.send(crate::observe::attempt::WriterMsg::Summary { qblock_id, body });
        }
    }

    async fn on_win_time_retry(
        &mut self,
        state: &Arc<Mutex<CoordinatorState>>,
        cand: &Candidate,
        job_hex: &str,
    ) {
        let qblock_key = state.lock().await.qblock_id.unwrap_or(0);
        let decided = self.submit_ledger.record_failure(qblock_key, &cand.job_id);
        let attempts = self.submit_ledger.attempts(qblock_key, &cand.job_id);
        if decided == SubmitAction::StopFatal {
            tracing::error!(
                job = %job_hex,
                attempts,
                "win-time submit refused repeatedly; stopping this proof"
            );
            state.lock().await.stash.mark_submitted(&cand.job_id);
        } else {
            tracing::warn!(
                job = %job_hex,
                attempts,
                "win-time submit rejected (retryable); leaving stashed"
            );
        }
    }
}

fn log_feed_transition(state_now: FeedState) {
    match state_now {
        FeedState::Ready => tracing::info!("feeder: mining snapshot available"),
        FeedState::Empty => tracing::warn!(
            "feeder: chain has no mining snapshot (no registered/mineable topology); \
             staging nothing"
        ),
        // Already reported above, with the error attached.
        FeedState::Failed => {}
    }
}

fn target_key(target: &SetTarget) -> (i64, u32, u32) {
    (
        target.max_energy_milli,
        target.min_solutions,
        target.min_diversity_milli,
    )
}

async fn fetch_qblock_id<E: WorkSource + ?Sized>(env: &E) -> Option<u64> {
    match env.latest_qblock_id().await {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(error = %e, "feeder: qblock id read failed; attempt logs lose the qblock key");
            None
        }
    }
}

async fn fetch_decay_model<E: WorkSource + ?Sized>(
    env: &E,
    snap: &MiningSnapshot,
) -> (Option<DecayModel>, u64) {
    let Ok(hash) = <[u8; 32]>::try_from(snap.topology_hash.as_slice()) else {
        return (None, 0);
    };
    let decay = match env.decay_params(hash).await {
        Ok(dp) => dp,
        Err(e) => {
            tracing::warn!(error = %e, "feeder: decay params read failed; running without decay projection");
            None
        }
    };
    let Some(dp) = decay else {
        return (None, 0);
    };
    let curve = match dp.energy_band_milli {
        Some((hard, easy)) => EnergyCurve::from_band(hard, easy),
        None => Some(EnergyCurve::from_topology(
            snap.nodes.len() as u64,
            snap.edges.len() as u64,
            dp.c_easy_milli,
            dp.c_knee_milli,
            dp.c_hard_milli,
            &snap.allowed_h_milli,
            &snap.allowed_j_milli,
        )),
    };
    (
        Some(DecayModel {
            base_max_energy_milli: dp.base_max_energy_milli,
            curve,
            epoch_length: dp.epoch_length,
            algorithm: DecayAlgorithm::for_spec_version(snap.spec_version),
            target_proof_blocks: snap.target_proof_blocks,
        }),
        dp.last_proof_block,
    )
}

fn log_new_round(
    generation: u64,
    qblock_id: Option<u64>,
    snap: &MiningSnapshot,
    target: &SetTarget,
    cancelled_jobs: usize,
    miners_told: usize,
) {
    tracing::info!(
        generation,
        qblock_id = %crate::observe::logging::display_option(qblock_id.map(|id| id.saturating_add(1))),
        block = snap.block_number,
        spec_version = snap.spec_version,
        decay_algorithm = DecayAlgorithm::for_spec_version(snap.spec_version).name(),
        target_proof_blocks = snap.target_proof_blocks,
        cancelled_jobs,
        miners_told,
        topology = %crate::types::hex::hex_encode(&snap.topology_hash),
        nodes = snap.nodes.len(),
        edges = snap.edges.len(),
        max_energy = crate::observe::logging::energy_units(target.max_energy_milli),
        min_solutions = target.min_solutions,
        min_diversity_milli = target.min_diversity_milli,
        allowed_h_milli = ?snap.allowed_h_milli,
        allowed_j_milli = ?snap.allowed_j_milli,
        allowed_spin_milli = ?snap.allowed_spin_milli,
        "new round"
    );
}

fn due_candidate(win_time: Option<WinTimeCheck>, block_number: u64) -> Option<Candidate> {
    win_time.and_then(|w| {
        if !w.check.accepted {
            tracing::debug!(
                job = %crate::types::hex::hex_encode(&w.candidate.job_id),
                head = block_number,
                n_valid = w.check.n_valid,
                diversity_milli = w.check.diversity_milli,
                min_solutions = w.gates.min_solutions,
                min_diversity_milli = w.gates.min_diversity_milli,
                max_energy = %crate::observe::logging::energy_units(w.gates.min_energy_milli),
                "win-time candidate does not clear the next block's difficulty; leaving stashed"
            );
        }
        w.check.accepted.then_some(w.candidate)
    })
}
