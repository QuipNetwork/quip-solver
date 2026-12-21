//! Mempool staging: orders assigned to this solver, up to free miner capacity.

use crate::coordinator::feeder::assign::assignment_rank;
use crate::coordinator::producer::job_order_to_job;
use crate::coordinator::scoring::validate::QualityGates;
use crate::coordinator::state::CoordinatorState;
use crate::coordinator::WorkSource;
use crate::types::order::JobOrder;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Mempool orders one miner holds at a time.
pub(super) const MEMPOOL_SLOTS_PER_MINER: usize = 1;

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
/// is not calibrating. An order no connected miner can take stays unread
/// until the miner set or its capabilities change.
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
    let open_set: HashSet<u64> = open.iter().copied().collect();
    let free = {
        let mut st = state.lock().await;
        retain_open(&mut st, &open_set);
        let ready = st.router.ready_miner_count();
        if ready == 0 {
            return false;
        }
        ready
            .saturating_mul(MEMPOOL_SLOTS_PER_MINER)
            .saturating_sub(st.mempool_in_flight.len())
    };
    if free == 0 {
        return true;
    }
    let solvers = match work.solver_accounts().await {
        Ok(accounts) => accounts,
        Err(error) => {
            tracing::debug!(error = %error, "feeder: mempool order read failed");
            return false;
        }
    };
    let me = work.solver_account();
    let mut queue = {
        let st = state.lock().await;
        if !solvers.iter().any(|account| account == &me) {
            tracing::debug!("feeder: this coordinator is not a registered mempool solver");
            return true;
        }
        assigned_queue(&open, &st.mempool_seen, &me, &solvers)
    };
    let assigned = queue.len();
    let mut staged = 0usize;
    let mut reads = 0usize;
    while staged < free && reads < MEMPOOL_READS_PER_PASS && !queue.is_empty() {
        let room = free.saturating_sub(staged);
        let budget = MEMPOOL_READS_PER_PASS.saturating_sub(reads);
        let count = room.min(budget).min(queue.len());
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some((_, id)) = queue.pop_front() {
                batch.push(id);
            }
        }
        reads = reads.saturating_add(batch.len());
        let orders = match work.mempool_orders_by_id(&batch).await {
            Ok(orders) => orders,
            Err(error) => {
                tracing::debug!(error = %error, "feeder: mempool order read failed");
                return false;
            }
        };
        let mut st = state.lock().await;
        for (id, order) in orders {
            if admit_order(&mut st, id, order) {
                staged = staged.saturating_add(1);
            }
        }
    }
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

/// Drop decisions for orders that are no longer open. A capability change
/// makes unfit orders readable again.
fn retain_open(state: &mut CoordinatorState, open: &HashSet<u64>) {
    let epoch = state.router.caps_epoch();
    if epoch != state.mempool_unfit_epoch {
        let unfit = std::mem::take(&mut state.mempool_unfit);
        for id in unfit {
            let _ = state.mempool_seen.remove(&id);
        }
        state.mempool_unfit_epoch = epoch;
    }
    state.mempool_seen.retain(|id| open.contains(id));
    state.mempool_unfit.retain(|id| open.contains(id));
    state.mempool_in_flight.retain(|raw| {
        <[u8; 8]>::try_from(raw.as_slice())
            .ok()
            .is_some_and(|bytes| open.contains(&u64::from_le_bytes(bytes)))
    });
}

/// Open ids assigned to `me` and not yet decided, lowest rank first.
fn assigned_queue(
    open: &[u64],
    seen: &HashSet<u64>,
    me: &[u8; 32],
    solvers: &[[u8; 32]],
) -> VecDeque<(usize, u64)> {
    let mut once = HashSet::new();
    let mut queue = Vec::new();
    for &id in open {
        if !once.insert(id) || seen.contains(&id) {
            continue;
        }
        if let Some(rank) = assignment_rank(id, me, solvers) {
            queue.push((rank, id));
        }
    }
    queue.sort_unstable();
    VecDeque::from(queue)
}

/// Record `id` as read. Returns whether the order took a free slot.
fn admit_order(state: &mut CoordinatorState, id: u64, order: Option<JobOrder>) -> bool {
    let _ = state.mempool_seen.insert(id);
    let Some(order) = order else {
        return false;
    };
    let Some(job) = job_order_to_job(&order) else {
        tracing::warn!(
            order = %crate::types::hex::hex_encode(&order.order_id),
            nodes = order.nodes.len(),
            edges = order.edges.len(),
            "feeder: mempool order's node list cannot index its own edges; skipping it"
        );
        return false;
    };
    let reasons = state.router.ineligible_reasons(&job);
    if reasons.len() == state.router.miner_ids().len() {
        let _ = state.mempool_unfit.insert(id);
        tracing::debug!(
            order = id,
            reasons = ?reasons,
            "feeder: no connected miner can take this mempool order"
        );
        return false;
    }
    let Some(miner) = state.router.route(job) else {
        tracing::warn!(
            order = %crate::types::hex::hex_encode(&order.order_id),
            nodes = order.nodes.len(),
            edges = order.edges.len(),
            "feeder: no connected miner can take this mempool order; skipping it"
        );
        return false;
    };
    let key = order.order_id.clone();
    let _ = state
        .mempool_orders
        .insert(key.clone(), order_gates(&order));
    let _ = state.mempool_in_flight.insert(key);
    tracing::info!(
        order = %crate::types::hex::hex_encode(&order.order_id),
        miner = %miner,
        nodes = order.nodes.len(),
        "feeder: staged mempool order"
    );
    state.sessions.wake_dispatcher(&miner);
    true
}

#[cfg(test)]
mod tests {
    use super::{order_gates, stage_mempool_orders, MEMPOOL_READS_PER_PASS};
    use crate::chain::ChainClient;
    use crate::coordinator::feeder::assign::assignment_rank;
    use crate::coordinator::router::MinerCaps;
    use crate::coordinator::state::CoordinatorState;
    use crate::coordinator::WorkSource;
    use crate::testing::fake_chain::FakeChain;
    use crate::types::miner::MinerInfo;
    use crate::types::order::{JobMode, JobOrder};
    use crate::types::snapshot::{
        DecayParams, MiningSnapshot, PendingProof, Verdict, TARGET_PROOF_BLOCKS,
    };
    use async_trait::async_trait;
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
        for raw in &st.mempool_in_flight {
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
        state.lock().await.mempool_in_flight.clear();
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
        // 1 miner; 3 solvers incl. me, so every order is assigned to me; 50 open orders.
        let me = [0u8; 32];
        let orders: Vec<JobOrder> = (1..=50).map(|id| scripted_order(id, 2)).collect();
        let work = work_for(orders, solvers(3), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(state.lock().await.mempool_in_flight.len(), 1);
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
        let work = work_for(orders, solvers(3), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        let _ = state
            .lock()
            .await
            .mempool_in_flight
            .insert(1u64.to_le_bytes().to_vec());
        let before = work.chain.mempool_order_reads();
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(work.chain.mempool_order_reads(), before);
    }

    #[tokio::test]
    async fn an_unregistered_coordinator_takes_nothing() {
        // solver list does not contain me
        let me = [9u8; 32];
        let orders = vec![scripted_order(1, 2)];
        let work = work_for(orders, solvers(3), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        assert_eq!(work.chain.mempool_order_reads(), 0);
    }

    #[tokio::test]
    async fn an_order_no_miner_can_take_is_skipped_and_not_read_again() {
        // 1 miner with max_nodes = 10; 3 solvers incl. me; order 1 has 20 nodes, order 2 has 2 nodes.
        // With 3 solvers both orders tie on rank, so order 1 is read first.
        let me = [0u8; 32];
        let orders = vec![scripted_order(1, 20), scripted_order(2, 2)];
        let work = work_for(orders, solvers(3), me);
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
        // 1 miner with max_nodes = 10; 3 solvers incl. me; order 1 has 20 nodes and is the only open order.
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 20)], solvers(3), me);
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
            .mempool_in_flight
            .contains(1u64.to_le_bytes().as_slice()));
    }

    #[tokio::test]
    async fn unfit_orders_cannot_burst_past_the_read_budget() {
        // 1 miner with max_nodes = 10; 3 solvers incl. me; 40 open orders, all with 20 nodes.
        let me = [0u8; 32];
        let orders: Vec<JobOrder> = (1..=40).map(|id| scripted_order(id, 20)).collect();
        let work = work_for(orders, solvers(3), me);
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
        // 1 miner; 3 solvers incl. me; order 1 staged; then remove 1 from the open ids.
        let me = [0u8; 32];
        let work = work_for(vec![scripted_order(1, 2)], solvers(3), me);
        let state = Arc::new(Mutex::new(CoordinatorState::new()));
        register_miner(&state, "only", caps()).await;
        assert!(stage_mempool_orders(&work, &state).await);
        work.chain.set_open_order_ids(vec![]);
        assert!(stage_mempool_orders(&work, &state).await);
        let st = state.lock().await;
        assert!(st.mempool_seen.is_empty());
        assert!(st.mempool_in_flight.is_empty());
    }
}
