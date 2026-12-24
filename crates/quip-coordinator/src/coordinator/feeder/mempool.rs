//! Mempool staging: orders assigned to this solver, up to free miner capacity.

use crate::coordinator::feeder::assign::SortedSolvers;
use crate::coordinator::producer::job_order_to_job;
use crate::coordinator::scoring::validate::QualityGates;
use crate::coordinator::state::CoordinatorState;
use crate::coordinator::WorkSource;
use crate::types::order::JobOrder;
use quip_proto::v1::Job;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::Mutex;

pub(super) use crate::coordinator::router::MEMPOOL_SLOTS_PER_MINER;

/// Most order-body reads in one pass.
pub(super) const MEMPOOL_READS_PER_PASS: usize = 16;

/// Validation gates for results on `order`.
///
/// The pallet keeps a row when `energy <= min_energy_milli`, but
/// [`crate::coordinator::scoring::validate::validate_result`] admits only `energy < min_energy_milli`,
/// so the ceiling moves up one milli. An order without `min_solutions` keeps
/// every submitted row; asking for two keeps a diversity gate reachable, since
/// a single row scores zero diversity.
fn order_gates(order: &JobOrder) -> QualityGates {
    let min_diversity_milli = order.min_diversity_milli.unwrap_or(0);
    QualityGates {
        min_energy_milli: order
            .min_energy_milli
            .map_or(i64::MAX, |e| e.saturating_add(1)),
        min_diversity_milli,
        min_solutions: order
            .min_solutions
            .unwrap_or(if min_diversity_milli > 0 { 2 } else { 1 }),
    }
}

/// Stage the orders assigned to this solver, up to free miner capacity.
///
/// Every coordinator ranks the registered solvers with the same shuffle and
/// takes an order only when its account is one of the top
/// [`super::assign::ASSIGNEES_PER_ORDER`]. One pass reads at most [`MEMPOOL_READS_PER_PASS`]
/// orders and holds at most [`MEMPOOL_SLOTS_PER_MINER`] order per miner that
/// is not calibrating. An order no connected miner can take is not read again
/// until the miner set or its capabilities change. An order that fits only
/// miners who already hold one is stored, up to [`MEMPOOL_READS_PER_PASS`]
/// orders, and is not read again. The next pass places a stored order that
/// now has room before it reads a new order. When the list is full, such an
/// order is deferred: it is not read again until a mempool slot frees or the
/// miner set or its capabilities change. A stored order whose deadline has
/// passed is dropped.
///
/// Returns whether the pass finished. `false` means no miner was ready, or a
/// read failed. A full coordinator still lists open ids, so an order that has
/// left the index can release its slot, and that pass reads no order bodies.
pub(super) async fn stage_mempool_orders<W: WorkSource + ?Sized>(
    work: &W,
    state: &Arc<Mutex<CoordinatorState>>,
) -> bool {
    if state.lock().await.router.ready_miner_count() == 0 {
        return false;
    }
    let open = match work.open_order_ids().await {
        Ok(ids) => ids,
        Err(error) => {
            tracing::debug!(error = %error, "feeder: mempool order read failed");
            return false;
        }
    };
    let Some(free) = eligible_miners(state, &open).await else {
        return false;
    };
    if free == 0 {
        return true;
    }
    let mut queue = match fetch_new_orders(work, state, &open).await {
        Ok(Some(queue)) => queue,
        Ok(None) => return true,
        Err(()) => return false,
    };
    let assigned = queue.len();
    let Ok(staged) = assign_orders(work, state, &mut queue, free).await else {
        return false;
    };
    if assigned > free {
        tracing::info!(
            assigned,
            free,
            staged,
            "feeder: more assigned mempool orders than free capacity"
        );
    }
    true
}

/// Reconcile open orders, place waiting orders, and return free capacity on
/// non-calibrating ready miners (`None` when no ready miner is connected).
async fn eligible_miners(state: &Arc<Mutex<CoordinatorState>>, open: &[u64]) -> Option<usize> {
    let open_set: HashSet<u64> = open.iter().copied().collect();
    let mut st = state.lock().await;
    retain_open(&mut st, &open_set);
    if st.router.ready_miner_count() == 0 {
        return None;
    }
    let _ = admit_waiting(&mut st, now_unix_ms());
    Some(open_slots(&st))
}

/// Read solver accounts and build the ranked queue of new open orders assigned
/// to this coordinator. Returns `Ok(None)` when this coordinator is not
/// registered as a solver, and `Err(())` when the chain read fails.
async fn fetch_new_orders<W: WorkSource + ?Sized>(
    work: &W,
    state: &Arc<Mutex<CoordinatorState>>,
    open: &[u64],
) -> Result<Option<VecDeque<(usize, u64)>>, ()> {
    let solvers = work.solver_accounts().await.map_err(|error| {
        tracing::debug!(error = %error, "feeder: mempool order read failed");
    })?;
    let me = work.solver_account();
    if !solvers.iter().any(|account| account == &me) {
        tracing::debug!("feeder: this coordinator is not a registered mempool solver");
        return Ok(None);
    }
    let skip: HashSet<u64> = {
        let st = state.lock().await;
        st.mempool_seen
            .iter()
            .chain(st.mempool_waiting.keys())
            .chain(st.mempool_deferred.iter())
            .copied()
            .collect()
    };
    Ok(Some(assigned_queue(
        open,
        &skip,
        &me,
        &SortedSolvers::new(&solvers),
    )))
}

/// Read order bodies in batches up to `free` capacity and [`MEMPOOL_READS_PER_PASS`],
/// staging each order onto an eligible miner.
async fn assign_orders<W: WorkSource + ?Sized>(
    work: &W,
    state: &Arc<Mutex<CoordinatorState>>,
    queue: &mut VecDeque<(usize, u64)>,
    free: usize,
) -> Result<usize, ()> {
    let mut staged = 0usize;
    let mut reads = 0usize;
    while staged < free && reads < MEMPOOL_READS_PER_PASS && !queue.is_empty() {
        let room = free.saturating_sub(staged);
        let budget = MEMPOOL_READS_PER_PASS.saturating_sub(reads);
        let count = room.min(budget).min(queue.len());
        let batch: Vec<u64> = (0..count)
            .filter_map(|_| queue.pop_front().map(|(_, id)| id))
            .collect();
        reads = reads.saturating_add(batch.len());
        let orders = work.mempool_orders_by_id(&batch).await.map_err(|error| {
            tracing::debug!(error = %error, "feeder: mempool order read failed");
        })?;
        let mut st = state.lock().await;
        for (id, order) in orders {
            if admit_order(&mut st, id, order) {
                staged = staged.saturating_add(1);
            }
        }
    }
    Ok(staged)
}

/// Drop decisions for orders that are no longer open. A capability change
/// makes unfit and deferred orders readable again, and so does a slot that a
/// closed order frees.
fn retain_open(state: &mut CoordinatorState, open: &HashSet<u64>) {
    let epoch = state.router.caps_epoch();
    if epoch != state.mempool_unfit_epoch {
        let unfit = std::mem::take(&mut state.mempool_unfit);
        for id in unfit {
            let _ = state.mempool_seen.remove(&id);
        }
        state.mempool_deferred.clear();
        state.mempool_unfit_epoch = epoch;
    }
    state.mempool_seen.retain(|id| open.contains(id));
    state.mempool_unfit.retain(|id| open.contains(id));
    state.mempool_waiting.retain(|id, _order| open.contains(id));
    state.mempool_deferred.retain(|id| open.contains(id));
    retain_settleable_gates(state, open);
    let held = state.router.mempool_in_flight.len();
    state.router.mempool_in_flight.retain(|raw, _miner| {
        <[u8; 8]>::try_from(raw.as_slice())
            .ok()
            .is_some_and(|bytes| open.contains(&u64::from_le_bytes(bytes)))
    });
    if state.router.mempool_in_flight.len() < held {
        state.mempool_deferred.clear();
    }
}

/// Drop the gates of orders that are not open and whose job can no longer
/// settle. A job can settle while it holds a slot, is dispatched, or is
/// staged. Runs before [`retain_open`] frees the slots of closed orders.
fn retain_settleable_gates(state: &mut CoordinatorState, open: &HashSet<u64>) {
    let done: Vec<Vec<u8>> = state
        .mempool_orders
        .keys()
        .filter(|key| {
            let is_open = <[u8; 8]>::try_from(key.as_slice())
                .ok()
                .is_some_and(|bytes| open.contains(&u64::from_le_bytes(bytes)));
            !is_open
                && !state.router.mempool_in_flight.contains_key(*key)
                && !state.inflight.contains_key(*key)
                && state.router.staged_miner(key).is_none()
        })
        .cloned()
        .collect();
    for key in done {
        let _ = state.mempool_orders.remove(&key);
    }
}

/// Slots still open on ready miners. A calibrating miner's order does not
/// consume a ready miner's slot.
fn open_slots(state: &CoordinatorState) -> usize {
    state
        .router
        .ready_miner_ids()
        .iter()
        .map(|id| MEMPOOL_SLOTS_PER_MINER.saturating_sub(held(state, id)))
        .sum()
}

/// Mempool orders `miner` currently holds.
fn held(state: &CoordinatorState, miner: &str) -> usize {
    state.router.mempool_held(miner)
}

/// Lowest-id ready miner that can take `job` and still has a free slot.
fn miner_with_room(state: &CoordinatorState, job: &Job) -> Option<String> {
    let blocked: HashSet<String> = state
        .router
        .ineligible_reasons(job)
        .into_iter()
        .map(|(id, _reason)| id)
        .collect();
    state
        .router
        .ready_miner_ids()
        .into_iter()
        .find(|id| !blocked.contains(id) && held(state, id) < MEMPOOL_SLOTS_PER_MINER)
}

/// Open ids assigned to `me` and not in `skip`, lowest rank first.
fn assigned_queue(
    open: &[u64],
    skip: &HashSet<u64>,
    me: &[u8; 32],
    solvers: &SortedSolvers,
) -> VecDeque<(usize, u64)> {
    let mut once = HashSet::new();
    let mut queue = Vec::new();
    for &id in open {
        if !once.insert(id) || skip.contains(&id) {
            continue;
        }
        if let Some(rank) = solvers.rank(id, me) {
            queue.push((rank, id));
        }
    }
    queue.sort_unstable();
    VecDeque::from(queue)
}

/// What one read order did.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    /// The order took a miner slot.
    Staged,
    /// The body is stored, or the waiting list was full and the id is deferred.
    NoRoom,
    /// The order is closed, broken, or unfit. It is in `mempool_seen`.
    Decided,
}

/// Place stored orders that now have room. Returns how many took a slot.
///
/// A stored order whose deadline is at or before `now_ms` (Unix
/// milliseconds) is dropped and recorded as decided. A zero deadline means
/// none.
fn admit_waiting(state: &mut CoordinatorState, now_ms: u64) -> usize {
    let seen = &mut state.mempool_seen;
    state.mempool_waiting.retain(|id, order| {
        let expired = order.deadline_ms != 0 && order.deadline_ms <= now_ms;
        if expired {
            let _ = seen.insert(*id);
        }
        !expired
    });
    let mut ids: Vec<u64> = state.mempool_waiting.keys().copied().collect();
    ids.sort_unstable();
    let mut staged = 0usize;
    for id in ids {
        if open_slots(state) == 0 {
            break;
        }
        let Some(order) = state.mempool_waiting.get(&id).cloned() else {
            continue;
        };
        match consider(state, id, Some(order), false) {
            Decision::Staged => {
                let _ = state.mempool_waiting.remove(&id);
                staged = staged.saturating_add(1);
            }
            Decision::Decided => {
                let _ = state.mempool_waiting.remove(&id);
            }
            Decision::NoRoom => {}
        }
    }
    staged
}

/// Keep `order` until a later pass can place it. A full list defers the id,
/// so a later pass does not read it again until a mempool slot frees or the
/// miner set changes.
fn store_waiting(state: &mut CoordinatorState, id: u64, order: JobOrder) {
    if state.mempool_waiting.contains_key(&id) {
        return;
    }
    if state.mempool_waiting.len() >= MEMPOOL_READS_PER_PASS {
        let _ = state.mempool_deferred.insert(id);
        return;
    }
    let _ = state.mempool_waiting.insert(id, order);
}

/// The current time in Unix milliseconds, the clock the chain client uses to
/// project an order's `deadline_ms`.
fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Record `id` when the pass decides it. Returns whether the order took a slot.
fn admit_order(state: &mut CoordinatorState, id: u64, order: Option<JobOrder>) -> bool {
    consider(state, id, order, true) == Decision::Staged
}

/// Decide `order`. `store_wait` writes a no-room order into the waiting list.
fn consider(
    state: &mut CoordinatorState,
    id: u64,
    order: Option<JobOrder>,
    store_wait: bool,
) -> Decision {
    let Some(order) = order else {
        let _ = state.mempool_seen.insert(id);
        return Decision::Decided;
    };
    let Some(job) = build_order_job(state, id, &order) else {
        return Decision::Decided;
    };
    if is_unfit_for_all_miners(state, id, &job) {
        return Decision::Decided;
    }
    let Some(miner) = miner_with_room(state, &job) else {
        return record_no_room(state, id, order, store_wait);
    };
    if !state.router.stage_on(&miner, job) {
        return Decision::NoRoom;
    }
    record_staged(state, id, &order, &miner);
    Decision::Staged
}

fn build_order_job(state: &mut CoordinatorState, id: u64, order: &JobOrder) -> Option<Job> {
    let Some(job) = job_order_to_job(order) else {
        let _ = state.mempool_seen.insert(id);
        tracing::warn!(
            order = %crate::types::hex::hex_encode(&order.order_id),
            nodes = order.nodes.len(),
            edges = order.edges.len(),
            "feeder: mempool order's node list cannot index its own edges; skipping it"
        );
        return None;
    };
    Some(job)
}

fn is_unfit_for_all_miners(state: &mut CoordinatorState, id: u64, job: &Job) -> bool {
    let reasons = state.router.ineligible_reasons(job);
    if reasons.len() != state.router.miner_ids().len() {
        return false;
    }
    let _ = state.mempool_seen.insert(id);
    let _ = state.mempool_unfit.insert(id);
    tracing::debug!(
        order = id,
        reasons = ?reasons,
        "feeder: no connected miner can take this mempool order"
    );
    true
}

fn record_no_room(
    state: &mut CoordinatorState,
    id: u64,
    order: JobOrder,
    store_wait: bool,
) -> Decision {
    tracing::debug!(
        order = id,
        "feeder: no ready miner has room for this mempool order"
    );
    if store_wait {
        store_waiting(state, id, order);
    }
    Decision::NoRoom
}

fn record_staged(state: &mut CoordinatorState, id: u64, order: &JobOrder, miner: &str) {
    let _ = state.mempool_seen.insert(id);
    let key = order.order_id.clone();
    let _ = state.mempool_orders.insert(key.clone(), order_gates(order));
    let _ = state.router.mempool_in_flight.insert(key, miner.to_owned());
    tracing::info!(
        order = %crate::types::hex::hex_encode(&order.order_id),
        miner = %miner,
        nodes = order.nodes.len(),
        "feeder: staged mempool order"
    );
    state.sessions.wake_dispatcher(miner);
}

#[cfg(test)]
mod tests {
    use super::{
        admit_waiting, order_gates, retain_open, stage_mempool_orders, MEMPOOL_READS_PER_PASS,
    };
    use crate::chain::ChainClient;
    use crate::coordinator::events::CoordinatorService;
    use crate::coordinator::feeder::assign::assignment_rank;
    use crate::coordinator::producer::job_order_to_job;
    use crate::coordinator::router::MinerCaps;
    use crate::coordinator::state::CoordinatorState;
    use crate::coordinator::{ResultSink, WorkSource};
    use crate::miner::session::handlers::SessionLink;
    use crate::miner::{SessionEvents, SessionGate};
    use crate::testing::fake_chain::FakeChain;
    use crate::types::miner::MinerInfo;
    use crate::types::order::{JobMode, JobOrder};
    use crate::types::proof::{Proof, SubmitReceipt};
    use crate::types::snapshot::{
        DecayParams, MiningSnapshot, PendingProof, Verdict, TARGET_PROOF_BLOCKS,
    };
    use async_trait::async_trait;
    use quip_proto::v1::{Reject, RejectReason};
    use std::collections::HashSet;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    fn order(min_energy: Option<i64>, min_diversity: Option<u32>) -> JobOrder {
        JobOrder {
            order_id: 5u64.to_le_bytes().to_vec(),
            mode: JobMode::Open,
            nodes: vec![0, 1],
            edges: vec![(0, 1)],
            h_milli: vec![0, 0],
            j_milli: vec![1000],
            min_energy_milli: min_energy,
            min_diversity_milli: min_diversity,
            min_solutions: None,
            deadline_ms: 0,
        }
    }

    /// The pallet keeps `energy == min_energy`; the local gate is strict.
    #[test]
    fn order_gates_admit_the_pallets_inclusive_energy_bound() {
        let gates = order_gates(&order(Some(-1000), None));
        assert_eq!(gates.min_energy_milli, -999);
        assert_eq!(gates.min_solutions, 1);
        assert_eq!(order_gates(&order(None, None)).min_energy_milli, i64::MAX);
    }

    /// One row scores zero diversity, so an order with a diversity gate and
    /// no `min_solutions` needs at least two rows to pass.
    #[test]
    fn order_gates_ask_for_two_rows_when_diversity_is_gated() {
        let gates = order_gates(&order(None, Some(300)));
        assert_eq!(gates.min_diversity_milli, 300);
        assert_eq!(gates.min_solutions, 2);
    }

    fn empty_snapshot() -> MiningSnapshot {
        MiningSnapshot {
            head_hash: [0; 32],
            last_proof_block_hash: [7; 32],
            topology_hash: vec![9; 32],
            nodes: vec![0, 1],
            edges: vec![(0, 1)],
            allowed_h_milli: vec![0],
            allowed_j_milli: vec![1000],
            allowed_spin_milli: vec![-1000, 1000],
            min_solutions: 1,
            max_energy_milli: 0,
            min_diversity_milli: 0,
            block_number: 1,
            spec_version: 117,
            target_proof_blocks: TARGET_PROOF_BLOCKS,
            family: None,
        }
    }

    fn scripted_order(id: u64, nodes: u32) -> JobOrder {
        let nodes: Vec<u32> = (0..nodes).collect();
        let edges = if nodes.len() >= 2 {
            vec![(0, 1)]
        } else {
            Vec::new()
        };
        JobOrder {
            order_id: id.to_le_bytes().to_vec(),
            mode: JobMode::Open,
            h_milli: vec![0; nodes.len()],
            j_milli: vec![0; edges.len()],
            nodes,
            edges,
            min_energy_milli: None,
            min_diversity_milli: None,
            min_solutions: None,
            deadline_ms: 0,
        }
    }

    fn caps() -> MinerCaps {
        MinerCaps {
            max_nodes: 10_000,
            max_edges: 10_000,
            ..MinerCaps::default()
        }
    }

    fn solvers(n: u8) -> Vec<[u8; 32]> {
        (0..n).map(|byte| [byte; 32]).collect()
    }

    struct ScriptedWork {
        chain: Arc<FakeChain>,
        me: [u8; 32],
    }

    #[async_trait]
    impl WorkSource for ScriptedWork {
        async fn mining_snapshot(&self) -> Result<Option<MiningSnapshot>, String> {
            Ok(None)
        }

        async fn miner_info(&self) -> Result<Option<MinerInfo>, String> {
            Ok(None)
        }

        async fn pending_proofs(&self) -> Result<Vec<PendingProof>, String> {
            Ok(Vec::new())
        }

        fn judge(&self, _pending: &PendingProof, _snap: &MiningSnapshot) -> Verdict {
            Verdict::BelowGates
        }

        async fn latest_qblock_id(&self) -> Result<Option<u64>, String> {
            Ok(None)
        }

        async fn decay_params(
            &self,
            _topology_hash: [u8; 32],
        ) -> Result<Option<DecayParams>, String> {
            Ok(None)
        }

        async fn open_order_ids(&self) -> Result<Vec<u64>, String> {
            self.chain
                .fetch_open_order_ids()
                .await
                .map_err(|error| error.to_string())
        }

        async fn mempool_orders_by_id(
            &self,
            ids: &[u64],
        ) -> Result<Vec<(u64, Option<JobOrder>)>, String> {
            self.chain
                .fetch_mempool_orders_by_id(ids, self.me)
                .await
                .map_err(|error| error.to_string())
        }

        async fn solver_accounts(&self) -> Result<Vec<[u8; 32]>, String> {
            self.chain
                .fetch_solver_accounts()
                .await
                .map_err(|error| error.to_string())
        }

        fn solver_account(&self) -> [u8; 32] {
            self.me
        }

        async fn wait_synced(&self) -> Result<(), String> {
            Ok(())
        }

        async fn ensure_funded(&self) -> Result<(), String> {
            Ok(())
        }

        async fn ensure_miner_registered(&self) -> bool {
            true
        }

        async fn file_descriptor(&self) {}

        async fn declare_participation(&self, _last_declared: &mut Option<u64>) -> bool {
            true
        }

        async fn ensure_solver_registered(&self) {}

        fn solver_registered(&self) -> bool {
            true
        }
    }

    fn work_for(orders: Vec<JobOrder>, solver_list: Vec<[u8; 32]>, me: [u8; 32]) -> ScriptedWork {
        let chain = Arc::new(FakeChain::new(empty_snapshot(), None));
        chain.set_solver_accounts(solver_list);
        chain.set_orders(orders);
        ScriptedWork { chain, me }
    }

    async fn register_miner(state: &Arc<Mutex<CoordinatorState>>, id: &str, caps: MinerCaps) {
        state.lock().await.router.register_miner(id, caps);
    }

    async fn staged_ids(
        state: &Arc<Mutex<CoordinatorState>>,
        me: &[u8; 32],
        solver_list: &[[u8; 32]],
    ) -> Vec<u64> {
        let st = state.lock().await;
        let mut ids = Vec::new();
        for raw in st.router.mempool_in_flight.keys() {
            let Ok(bytes) = <[u8; 8]>::try_from(raw.as_slice()) else {
                continue;
            };
            ids.push(u64::from_le_bytes(bytes));
        }
        ids.sort_by_key(|id| {
            (
                assignment_rank(*id, me, solver_list).unwrap_or(usize::MAX),
                *id,
            )
        });
        ids
    }

    fn mine_sorted_by_rank(mine: &[u64], me: &[u8; 32], solver_list: &[[u8; 32]]) -> Vec<u64> {
        let mut ids = mine.to_vec();
        ids.sort_by_key(|id| {
            (
                assignment_rank(*id, me, solver_list).unwrap_or(usize::MAX),
                *id,
            )
        });
        ids
    }

    /// A successful settle: the slot is free and the decision stays, so the
    /// order is not read again.
    async fn release_all(state: &Arc<Mutex<CoordinatorState>>) {
        state.lock().await.router.mempool_in_flight.clear();
    }

    #[tokio::test]
    async fn only_orders_assigned_to_this_solver_are_read() {
        // 10 solvers incl. me; 100 open orders; 100 miners so capacity is not
        // the limit. One pass still stops at the read budget, so the staged
        // ids are the rank-sorted prefix of the assigned orders.
        let me = [0u8; 32];
        let solver_list = solvers(10);
        let orders: Vec<JobOrder> = (1..=100).map(|id| scripted_order(id, 2)).collect();
        let work = work_for(orders, solver_list.clone(), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        for index in 0..100 {
            register_miner(&state, &format!("m{index:03}"), caps()).await;
        }
        assert!(stage_mempool_orders(&work, &state).await);
        let mine: Vec<u64> = (1..=100)
            .filter(|&id| assignment_rank(id, &me, &solver_list).is_some())
            .collect();
        let mut expected = mine_sorted_by_rank(&mine, &me, &solver_list);
        let reads = mine.len().min(MEMPOOL_READS_PER_PASS);
        expected.truncate(reads);
        assert_eq!(staged_ids(&state, &me, &solver_list).await, expected);
        assert_eq!(work.chain.mempool_order_reads(), reads);
    }

    #[tokio::test]
    async fn one_miner_takes_one_order_per_pass() {
        // 1 miner; 5 solvers incl. me, so every order is assigned to me; 50 open orders.
        let me = [0u8; 32];
        let orders: Vec<JobOrder> = (1..=50).map(|id| scripted_order(id, 2)).collect();
        let work = work_for(orders, solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(state.lock().await.router.mempool_in_flight.len(), 1);
        assert_eq!(
            work.chain.mempool_order_reads(),
            1,
            "reads only what it can stage"
        );
    }

    #[tokio::test]
    async fn a_full_coordinator_reads_nothing() {
        // 1 miner, 1 order in flight, 50 open orders. The in-flight order is
        // still open, so the slot stays taken.
        let me = [0u8; 32];
        let orders: Vec<JobOrder> = (1..=50).map(|id| scripted_order(id, 2)).collect();
        let work = work_for(orders, solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        let _ = state
            .lock()
            .await
            .router
            .mempool_in_flight
            .insert(1u64.to_le_bytes().to_vec(), "only".to_owned());
        let before = work.chain.mempool_order_reads();
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(work.chain.mempool_order_reads(), before);
    }

    #[tokio::test]
    async fn an_unregistered_coordinator_takes_nothing() {
        // solver list does not contain me
        let me = [9u8; 32];
        let orders = vec![scripted_order(1, 2)];
        let work = work_for(orders, solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(work.chain.mempool_order_reads(), 0);
    }

    /// Lowest assignment rank first. With 5 solvers the ranks are not tied.
    fn ids_by_rank(me: &[u8; 32], solvers: &[[u8; 32]]) -> Vec<u64> {
        let mut ids: Vec<u64> = (1..=40).collect();
        ids.sort_by_key(|id| (assignment_rank(*id, me, solvers).unwrap_or(usize::MAX), *id));
        ids
    }

    #[tokio::test]
    async fn an_order_no_miner_can_take_is_skipped_and_not_read_again() {
        // 1 miner with max_nodes = 10; 5 solvers incl. me. The better-ranked
        // order has 20 nodes, so it is read before the order the miner can take.
        let me = [0u8; 32];
        let solver_list = solvers(5);
        let ranked = ids_by_rank(&me, &solver_list);
        let unfit_id = ranked.first().copied().unwrap_or(0);
        let fit_id = ranked.get(1).copied().unwrap_or(0);
        assert_ne!(unfit_id, 0);
        assert_ne!(fit_id, 0);
        let orders = vec![scripted_order(unfit_id, 20), scripted_order(fit_id, 2)];
        let work = work_for(orders, solver_list, me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(
            &state,
            "small",
            MinerCaps {
                max_nodes: 10,
                ..caps()
            },
        )
        .await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert!(state.lock().await.mempool_unfit.contains(&unfit_id));
        let reads = work.chain.mempool_order_reads();
        release_all(&state).await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(
            work.chain.mempool_order_reads(),
            reads,
            "order 1 is not read again"
        );
    }

    #[tokio::test]
    async fn a_new_miner_makes_unfit_orders_eligible_again() {
        // 1 miner with max_nodes = 10; 5 solvers incl. me; order 1 has 20 nodes and is the only open order.
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 20)], solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(
            &state,
            "small",
            MinerCaps {
                max_nodes: 10,
                ..caps()
            },
        )
        .await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert!(state.lock().await.mempool_unfit.contains(&1));
        register_miner(
            &state,
            "big",
            MinerCaps {
                max_nodes: 0,
                ..caps()
            },
        )
        .await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert!(state
            .lock()
            .await
            .router
            .mempool_in_flight
            .contains_key(1u64.to_le_bytes().as_slice()));
    }

    #[tokio::test]
    async fn unfit_orders_cannot_burst_past_the_read_budget() {
        // 1 miner with max_nodes = 10; 5 solvers incl. me; 40 open orders, all with 20 nodes.
        let me = [0u8; 32];
        let orders: Vec<JobOrder> = (1..=40).map(|id| scripted_order(id, 20)).collect();
        let work = work_for(orders, solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(
            &state,
            "small",
            MinerCaps {
                max_nodes: 10,
                ..caps()
            },
        )
        .await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(work.chain.mempool_order_reads(), MEMPOOL_READS_PER_PASS);
    }

    #[tokio::test]
    async fn an_order_that_leaves_the_index_is_forgotten() {
        // 1 miner; 5 solvers incl. me; order 1 staged; then remove 1 from the open ids.
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 2)], solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        work.chain.set_open_order_ids(vec![]);
        assert!(stage_mempool_orders(&work, &state).await);
        let st = state.lock().await;
        assert!(st.mempool_seen.is_empty());
        assert!(st.router.mempool_in_flight.is_empty());
    }

    struct IdleSink;

    #[async_trait]
    impl ResultSink for IdleSink {
        async fn submit_proof(&self, _proof: &Proof) -> Result<SubmitReceipt, String> {
            Err("unused".to_owned())
        }

        async fn submit_solution(&self, _proof: &Proof) -> Result<SubmitReceipt, String> {
            Err("unused".to_owned())
        }
    }

    fn service(state: &Arc<Mutex<CoordinatorState>>) -> CoordinatorService<IdleSink> {
        CoordinatorService {
            state: Arc::clone(state),
            sink: Arc::new(IdleSink),
            submit_notify: Arc::new(Mutex::new(None)),
        }
    }

    /// Dispatch the staged order, then reject it the way a miner session does.
    async fn reject_staged(
        state: &Arc<Mutex<CoordinatorState>>,
        miner: &str,
        reason: RejectReason,
    ) {
        let events = service(state);
        let jobs = events.job_request(miner, 1).await;
        let job = jobs.first().expect("the miner was holding a staged order");
        let _ = events
            .reject(
                &SessionLink::for_test(miner),
                Reject {
                    job_id: job.job_id.clone(),
                    reason: reason as i32,
                },
            )
            .await;
    }

    #[tokio::test]
    async fn two_ready_miners_each_hold_one_order() {
        // 2 miners; 5 solvers incl. me, so both orders are assigned; one pass.
        let me = [0u8; 32];
        let orders = vec![scripted_order(1, 2), scripted_order(2, 2)];
        let work = work_for(orders, solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "b", caps()).await;
        register_miner(&state, "a", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        let st = state.lock().await;
        let mut holders: Vec<&str> = st
            .router
            .mempool_in_flight
            .values()
            .map(String::as_str)
            .collect();
        holders.sort_unstable();
        assert_eq!(holders, vec!["a", "b"]);
    }

    #[tokio::test]
    async fn an_overloaded_reject_frees_the_slot_and_the_order_is_read_again() {
        // 1 miner; 5 solvers incl. me; one open order.
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 2)], solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        reject_staged(&state, "only", RejectReason::Overloaded).await;
        {
            let st = state.lock().await;
            assert!(st.router.mempool_in_flight.is_empty(), "the slot is free");
            assert!(
                !st.mempool_seen.contains(&1),
                "an overload can be staged again"
            );
        }
        let reads = work.chain.mempool_order_reads();
        assert!(stage_mempool_orders(&work, &state).await);
        assert!(
            work.chain.mempool_order_reads() > reads,
            "the next pass reads the order again"
        );
        assert_eq!(state.lock().await.router.mempool_in_flight.len(), 1);
    }

    #[tokio::test]
    async fn repeated_overloaded_rejects_on_a_single_miner_park_no_order() {
        // 1 miner; 5 solvers incl. me; one open order. The only miner answers
        // Overloaded on every pass, so no other miner can take the order.
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 2)], solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        for pass in 0..5 {
            assert!(stage_mempool_orders(&work, &state).await);
            reject_staged(&state, "only", RejectReason::Overloaded).await;
            let st = state.lock().await;
            assert!(
                st.router.unroutable.is_empty(),
                "pass {pass} parked the order"
            );
            assert!(
                st.router.mempool_in_flight.is_empty(),
                "pass {pass} kept the slot"
            );
            assert!(!st.mempool_seen.contains(&1), "pass {pass} kept the read");
        }
        assert_eq!(
            work.chain.mempool_order_reads(),
            5,
            "each pass reads the order again"
        );
    }

    #[tokio::test]
    async fn a_malformed_reject_frees_the_slot_and_the_order_is_not_read_again() {
        // 1 miner; 5 solvers incl. me; one open order.
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 2)], solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        reject_staged(&state, "only", RejectReason::Malformed).await;
        {
            let st = state.lock().await;
            assert!(st.router.mempool_in_flight.is_empty(), "the slot is free");
            assert!(
                st.mempool_seen.contains(&1),
                "a malformed order stays decided"
            );
            assert!(st.router.unroutable.is_empty(), "the order is not parked");
        }
        let reads = work.chain.mempool_order_reads();
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(
            work.chain.mempool_order_reads(),
            reads,
            "the next pass does not read the order"
        );
        assert!(state.lock().await.router.mempool_in_flight.is_empty());
    }

    #[tokio::test]
    async fn a_rerouted_reject_points_the_slot_at_the_new_miner() {
        // 2 miners; one order lands on "a". A malformed reject moves it to "b".
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 2)], solvers(5), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "b", caps()).await;
        register_miner(&state, "a", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(
            state
                .lock()
                .await
                .router
                .mempool_in_flight
                .get(1u64.to_le_bytes().as_slice())
                .map(String::as_str),
            Some("a")
        );
        reject_staged(&state, "a", RejectReason::Malformed).await;
        {
            let st = state.lock().await;
            assert_eq!(
                st.router
                    .mempool_in_flight
                    .get(1u64.to_le_bytes().as_slice())
                    .map(String::as_str),
                Some("b")
            );
            assert!(st.mempool_seen.contains(&1));
        }
        let reads = work.chain.mempool_order_reads();
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(work.chain.mempool_order_reads(), reads);
    }

    fn park_mempool(state: &mut CoordinatorState, miner: &str, id: u64, nodes: u32) {
        let order = scripted_order(id, nodes);
        assert!(
            job_order_to_job(&order).is_some(),
            "scripted order is a job"
        );
        let Some(job) = job_order_to_job(&order) else {
            return;
        };
        assert!(state.router.stage_on(miner, job), "{miner} stages {id}");
        let key = id.to_le_bytes().to_vec();
        let _ = state
            .router
            .mempool_in_flight
            .insert(key.clone(), miner.to_owned());
        let _ = state.mempool_orders.insert(key, order_gates(&order));
        let _ = state.mempool_seen.insert(id);
    }

    fn holds_one(state: &CoordinatorState, miner: &str, id: u64) -> bool {
        state
            .router
            .mempool_in_flight
            .get(id.to_le_bytes().as_slice())
            .is_some_and(|holder| holder == miner)
            && state.router.mempool_held(miner) == 1
    }

    /// Two miners, each already holding one 2-node mempool order.
    async fn two_full_miners() -> Arc<Mutex<CoordinatorState>> {
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "small", caps()).await;
        register_miner(&state, "big", caps()).await;
        let mut st = state.lock().await;
        park_mempool(&mut st, "small", 1, 2);
        park_mempool(&mut st, "big", 2, 2);
        drop(st);
        state
    }

    #[tokio::test]
    async fn update_capabilities_does_not_stack_a_second_mempool_job() {
        let state = two_full_miners().await;
        {
            let mut st = state.lock().await;
            assert!(st.router.update_capabilities(
                "small",
                MinerCaps {
                    max_nodes: 1,
                    ..caps()
                },
            ));
            st.apply_mempool_cap_drops();
            assert!(holds_one(&st, "big", 2));
            assert!(!st.mempool_seen.contains(&1));
            assert_eq!(st.router.staged_len("small"), 0);
            assert_eq!(st.router.staged_len("big"), 1);
        }
    }

    #[tokio::test]
    async fn next_job_does_not_stack_a_second_mempool_job() {
        let state = two_full_miners().await;
        state.lock().await.router.testing_set_max_nodes("small", 1);
        let _ = service(&state).job_request("small", 1).await;
        let st = state.lock().await;
        assert!(holds_one(&st, "big", 2));
        assert!(!st.mempool_seen.contains(&1));
        assert_eq!(st.router.staged_len("big"), 1);
    }

    #[tokio::test]
    async fn reclaim_does_not_stack_a_second_mempool_job() {
        let state = two_full_miners().await;
        let dispatched = {
            let mut st = state.lock().await;
            st.router.grant_credits("small", 1);
            let job = st.router.next_job("small");
            assert!(job.is_some(), "small had a staged order");
            let Some(job) = job else {
                return;
            };
            st.dispatch_inflight("small", job.clone());
            job
        };
        assert_eq!(dispatched.job_id, 1u64.to_le_bytes());
        {
            let mut st = state.lock().await;
            assert!(st.router.update_capabilities(
                "small",
                MinerCaps {
                    max_nodes: 1,
                    ..caps()
                },
            ));
            st.apply_mempool_cap_drops();
        }
        state.reclaim("small").await;
        let st = state.lock().await;
        assert!(holds_one(&st, "big", 2));
        assert!(!st.mempool_seen.contains(&1));
        assert_eq!(st.router.staged_len("big"), 1);
    }

    #[tokio::test]
    async fn retire_does_not_stack_a_second_mempool_job() {
        let state = two_full_miners().await;
        {
            let mut st = state.lock().await;
            st.router.grant_credits("small", 1);
            let job = st.router.next_job("small");
            assert!(job.is_some(), "small had a staged order");
            let Some(job) = job else {
                return;
            };
            st.dispatch_inflight("small", job);
        }
        state.retire("small").await;
        let st = state.lock().await;
        assert!(holds_one(&st, "big", 2));
        assert!(!st.mempool_seen.contains(&1));
        assert_eq!(st.router.staged_len("big"), 1);
    }

    #[tokio::test]
    async fn a_busy_small_miner_does_not_hide_a_later_order_from_an_idle_big_miner() {
        // Prefix orders fit only the busy small miner. A later order fits the
        // idle big miner. The second pass does not read the prefix again.
        let me = [0u8; 32];
        let solver_list = solvers(5);
        let ranked = ids_by_rank(&me, &solver_list);
        assert!(ranked.len() >= 6, "ids_by_rank returns 40 ids");
        let prefix: Vec<u64> = ranked.iter().copied().take(4).collect();
        let later = ranked.iter().copied().nth(4).unwrap_or(0);
        let busy = ranked.iter().copied().nth(5).unwrap_or(0);
        let mut orders = Vec::new();
        for &id in &prefix {
            orders.push(scripted_order(id, 8));
        }
        orders.push(scripted_order(later, 2));
        orders.push(scripted_order(busy, 2));
        let work = work_for(orders, solver_list, me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(
            &state,
            "small",
            MinerCaps {
                max_nodes: 10,
                ..caps()
            },
        )
        .await;
        register_miner(
            &state,
            "big",
            MinerCaps {
                max_nodes: 3,
                ..caps()
            },
        )
        .await;
        {
            let mut st = state.lock().await;
            let _ = st.mempool_seen.insert(busy);
            let _ = st
                .router
                .mempool_in_flight
                .insert(busy.to_le_bytes().to_vec(), "small".to_owned());
        }
        assert!(stage_mempool_orders(&work, &state).await);
        let reads = work.chain.mempool_order_reads();
        {
            let st = state.lock().await;
            assert_eq!(reads, prefix.len() + 1, "the pass reads the later order");
            for id in &prefix {
                assert!(st.mempool_waiting.contains_key(id));
                assert!(!st.mempool_seen.contains(id));
            }
            assert!(holds_one(&st, "big", later));
            assert_eq!(
                st.router
                    .mempool_in_flight
                    .get(later.to_le_bytes().as_slice())
                    .map(String::as_str),
                Some("big")
            );
        }
        let mut still_open = prefix.clone();
        still_open.push(busy);
        work.chain.set_open_order_ids(still_open);
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(
            work.chain.mempool_order_reads(),
            reads,
            "the prefix is not read again"
        );
    }

    #[tokio::test]
    async fn a_full_waiting_list_reads_the_next_order_once() {
        let me = [0u8; 32];
        let solver_list = solvers(5);
        let ranked = ids_by_rank(&me, &solver_list);
        assert!(ranked.len() >= 21, "ids_by_rank returns 40 ids");
        let busy = ranked.first().copied().unwrap_or(0);
        let body: Vec<u64> = ranked.iter().copied().skip(1).take(20).collect();
        let mut orders = vec![scripted_order(busy, 2)];
        for &id in &body {
            orders.push(scripted_order(id, 8));
        }
        let work = work_for(orders, solver_list, me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(
            &state,
            "small",
            MinerCaps {
                max_nodes: 10,
                ..caps()
            },
        )
        .await;
        register_miner(
            &state,
            "big",
            MinerCaps {
                max_nodes: 3,
                ..caps()
            },
        )
        .await;
        {
            let mut st = state.lock().await;
            let _ = st.mempool_seen.insert(busy);
            let _ = st
                .router
                .mempool_in_flight
                .insert(busy.to_le_bytes().to_vec(), "small".to_owned());
        }
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(work.chain.mempool_order_reads(), MEMPOOL_READS_PER_PASS);
        assert!(stage_mempool_orders(&work, &state).await);
        let overflow_reads = body.len() - MEMPOOL_READS_PER_PASS;
        assert_eq!(
            work.chain.mempool_order_reads(),
            MEMPOOL_READS_PER_PASS + overflow_reads,
            "the second pass reads each overflow order once"
        );
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(
            work.chain.mempool_order_reads(),
            MEMPOOL_READS_PER_PASS + overflow_reads,
            "a deferred order is not read again"
        );
        let mut st = state.lock().await;
        assert_eq!(st.mempool_waiting.len(), MEMPOOL_READS_PER_PASS);
        let overflow = body
            .iter()
            .copied()
            .nth(MEMPOOL_READS_PER_PASS)
            .unwrap_or(0);
        assert!(!st.mempool_waiting.contains_key(&overflow));
        assert!(!st.mempool_seen.contains(&overflow));
        assert!(st.mempool_deferred.contains(&overflow));
        st.release_mempool_slot(&busy.to_le_bytes(), false);
        assert!(
            st.mempool_deferred.is_empty(),
            "a freed slot makes deferred orders readable"
        );
    }

    #[tokio::test]
    async fn a_full_waiting_list_does_not_starve_an_idle_miner() {
        // "small" (max 10 nodes) holds the busy order. "big" (max 3 nodes) is
        // idle. Ranks 1 to 36 have 8 nodes and fit only "small". Ranks 37 to
        // 39 have 2 nodes and fit "big" too.
        let me = [0u8; 32];
        let solver_list = solvers(5);
        let ranked = ids_by_rank(&me, &solver_list);
        assert_eq!(ranked.len(), 40, "ids_by_rank returns 40 ids");
        let busy = ranked.first().copied().unwrap_or(0);
        let first_fit = ranked.get(37).copied().unwrap_or(0);
        let mut orders = vec![scripted_order(busy, 2)];
        for (pos, &id) in ranked.iter().enumerate().skip(1) {
            orders.push(scripted_order(id, if pos <= 36 { 8 } else { 2 }));
        }
        let work = work_for(orders, solver_list, me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(
            &state,
            "small",
            MinerCaps {
                max_nodes: 10,
                ..caps()
            },
        )
        .await;
        register_miner(
            &state,
            "big",
            MinerCaps {
                max_nodes: 3,
                ..caps()
            },
        )
        .await;
        {
            let mut st = state.lock().await;
            let _ = st.mempool_seen.insert(busy);
            let _ = st
                .router
                .mempool_in_flight
                .insert(busy.to_le_bytes().to_vec(), "small".to_owned());
        }
        let mut per_pass = Vec::new();
        for _ in 0..5 {
            let before = work.chain.mempool_order_reads();
            assert!(stage_mempool_orders(&work, &state).await);
            per_pass.push(work.chain.mempool_order_reads() - before);
        }
        // Pass 1 fills the waiting list. Pass 2 reads and defers the next 16.
        // Pass 3 reads the last 4 small-only orders and the first order
        // "big" can take. After that, every slot is full.
        assert_eq!(
            per_pass,
            vec![MEMPOOL_READS_PER_PASS, MEMPOOL_READS_PER_PASS, 5, 0, 0]
        );
        let st = state.lock().await;
        assert!(holds_one(&st, "big", first_fit));
    }

    #[test]
    fn a_waiting_order_past_its_deadline_is_dropped() {
        let mut st = CoordinatorState::new();
        st.router.register_miner("only", caps());
        let mut late = scripted_order(1, 2);
        late.deadline_ms = 1_000;
        let mut due = scripted_order(2, 2);
        due.deadline_ms = 5_000;
        let _ = st.mempool_waiting.insert(1, late);
        let _ = st.mempool_waiting.insert(2, due);
        assert_eq!(admit_waiting(&mut st, 1_000), 1);
        assert!(st.mempool_waiting.is_empty());
        assert!(st.mempool_seen.contains(&1), "the late order is decided");
        assert!(holds_one(&st, "only", 2));
    }

    #[test]
    fn a_closed_orders_gates_stay_until_its_job_cannot_settle() {
        let mut st = CoordinatorState::new();
        st.router.register_miner("only", caps());
        park_mempool(&mut st, "only", 1, 2);
        let settled = 3u64.to_le_bytes().to_vec();
        let _ = st
            .mempool_orders
            .insert(settled.clone(), order_gates(&scripted_order(3, 2)));
        let staged = 1u64.to_le_bytes().to_vec();
        let none_open = HashSet::new();
        retain_open(&mut st, &none_open);
        assert!(!st.mempool_orders.contains_key(&settled));
        assert!(
            st.mempool_orders.contains_key(&staged),
            "a held slot can settle"
        );
        assert!(st.router.mempool_in_flight.is_empty());
        retain_open(&mut st, &none_open);
        assert!(
            st.mempool_orders.contains_key(&staged),
            "a staged job can settle"
        );
        st.router.grant_credits("only", 1);
        let job = st.router.next_job("only");
        assert!(job.is_some(), "only had a staged order");
        let Some(job) = job else {
            return;
        };
        st.dispatch_inflight("only", job);
        retain_open(&mut st, &none_open);
        assert!(
            st.mempool_orders.contains_key(&staged),
            "a dispatched job can settle"
        );
        let _ = st.complete_inflight(&staged);
        retain_open(&mut st, &none_open);
        assert!(st.mempool_orders.is_empty());
    }
}
