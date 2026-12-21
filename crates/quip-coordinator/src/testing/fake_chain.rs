//! Scripted chain for tests: fixed snapshot, optional mempool order, captured submits.

use crate::chain::startup::sync::{SyncSource, SyncStatus};
use crate::chain::{
    ChainClient, ChainError, DescriptorOutcome, NodeDescriptorV2Input, ParticipationOutcome,
    RegistrationOutcome,
};
use crate::types::order::JobOrder;
use crate::types::snapshot::PendingProof;

use crate::chain::registration::funding::BalanceSource;
use crate::types::calibration::ReferenceWinner;
use crate::types::miner::{MinerInfo, MinerKind};
use crate::types::proof::{Proof, SubmitAction, SubmitReceipt};
use crate::types::snapshot::{DecayParams, MiningSnapshot};

use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

fn scripted_order_id(order: &JobOrder) -> Option<u64> {
    if order.order_id.len() != 8 {
        return None;
    }
    let bytes = order.order_id.get(..8)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(bytes);
    Some(u64::from_le_bytes(buf))
}

/// Test double: returns a scripted snapshot / order and records submits.
pub struct FakeChain {
    snapshot: Mutex<Option<MiningSnapshot>>,
    /// Scripted `OpenOrders` ids.
    open_ids: Mutex<Vec<u64>>,
    /// Scripted `JobOrders` values, looked up by the little-endian order id.
    orders: Mutex<Vec<JobOrder>>,
    /// How many order ids `fetch_mempool_orders_by_id` was asked to read.
    order_reads: AtomicUsize,
    /// Scripted `QuantumComputeMempool.Solvers` accounts.
    solver_accounts: Mutex<Vec<[u8; 32]>>,
    /// Scripted transaction-pool `submit_proof` entries (default empty).
    pending_proofs: Mutex<Vec<PendingProof>>,
    /// Captured proofs from [`ChainClient::submit_proof`].
    pub submitted: Mutex<Vec<Proof>>,
    /// Optional scripted submit receipt (default `Success`, no chain detail).
    submit_result: Mutex<Result<SubmitReceipt, ChainError>>,
    /// Scripted `latest_qblock_id` (default `None`).
    qblock_id: Mutex<Option<u64>>,
    /// Scripted `fetch_decay_params` (default `None`).
    decay_params: Mutex<Option<DecayParams>>,
    /// Scripted free balance. Defaults to a funded account so existing feeder
    /// tests keep mining without extra setup.
    balance: Mutex<Result<u128, String>>,
    /// Scripted sync status. Defaults to a caught-up validator.
    sync: Mutex<Result<SyncStatus, String>>,
    balance_calls: Mutex<usize>,
    sync_calls: Mutex<usize>,
    /// Captured `qblock_id` values from [`ChainClient::declare_participation`].
    participations: Mutex<Vec<u64>>,
    /// Scripted participate result (default `Declared`).
    participation_result: Mutex<Result<ParticipationOutcome, ChainError>>,
    /// Captured payloads from [`ChainClient::file_descriptor`].
    descriptors: Mutex<Vec<NodeDescriptorV2Input>>,
    /// Scripted descriptor result (default `Filed`).
    descriptor_result: Mutex<Result<DescriptorOutcome, ChainError>>,
    /// Scripted `QuantumPow.Miners` presence for the signing account.
    registered: Mutex<bool>,
    /// Scripted `register_miner` result (default `Registered`).
    registration_result: Mutex<Result<RegistrationOutcome, ChainError>>,
    /// Calls to [`ChainClient::ensure_miner_registered`], submitted or not.
    registration_calls: Mutex<usize>,
    /// Calls that reached the submit path (the account was not registered).
    registration_submits: Mutex<usize>,
    /// Accounts passed to [`BalanceSource::free_balance`], in call order.
    balance_accounts: Mutex<Vec<[u8; 32]>>,
    /// Scripted `QuantumPow.Miners[account]` value (default `None`).
    miner_info: Mutex<Option<MinerInfo>>,
    /// Scripted winners by qblock id (see [`FakeChain::script_qblock`]).
    qblocks: Mutex<HashMap<u64, ReferenceWinner>>,
    /// Calls to [`ChainClient::fetch_qblock_by_id`].
    qblock_reads: Mutex<usize>,
    /// Calls to [`ChainClient::fetch_participation_kind`].
    participation_reads: Mutex<usize>,
    /// Captured proofs from [`ChainClient::submit_solution`].
    pub solutions: Mutex<Vec<Proof>>,
    /// Scripted `QuantumComputeMempool.Solvers` presence for the signing account.
    solver_registered: Mutex<bool>,
    /// Scripted `register_solver` result (default `Registered`).
    solver_registration_result: Mutex<Result<RegistrationOutcome, ChainError>>,
    /// Calls that reached the `register_solver` submit path.
    solver_registration_submits: Mutex<usize>,
    /// Set by every [`ChainClient::ensure_solver_registered`] call.
    solver_registration_attempted: AtomicBool,
    /// How long each `submit_proof` takes before it returns.
    submit_delay: Mutex<std::time::Duration>,
    /// How long each `fetch_qblock_by_id` takes before it returns.
    qblock_read_delay: Mutex<std::time::Duration>,
}

impl FakeChain {
    /// Build a fake chain with a fixed snapshot and optional single order.
    #[must_use]
    pub fn new(snapshot: MiningSnapshot, order: Option<JobOrder>) -> Self {
        let orders: Vec<JobOrder> = order.into_iter().collect();
        let open_ids = orders.iter().filter_map(scripted_order_id).collect();
        Self {
            snapshot: Mutex::new(Some(snapshot)),
            open_ids: Mutex::new(open_ids),
            orders: Mutex::new(orders),
            order_reads: AtomicUsize::new(0),
            solver_accounts: Mutex::new(Vec::new()),
            pending_proofs: Mutex::new(Vec::new()),
            submitted: Mutex::new(Vec::new()),
            submit_result: Mutex::new(Ok(SubmitReceipt::action_only(SubmitAction::Success))),
            qblock_id: Mutex::new(None),
            decay_params: Mutex::new(None),
            balance: Mutex::new(Ok(u128::MAX)),
            sync: Mutex::new(Ok(SyncStatus {
                is_syncing: false,
                peers: 0,
                should_have_peers: false,
                current_block: Some(1),
                highest_block: Some(1),
            })),
            balance_calls: Mutex::new(0),
            sync_calls: Mutex::new(0),
            participations: Mutex::new(Vec::new()),
            participation_result: Mutex::new(Ok(ParticipationOutcome::Declared)),
            descriptors: Mutex::new(Vec::new()),
            descriptor_result: Mutex::new(Ok(DescriptorOutcome::Filed)),
            registered: Mutex::new(false),
            registration_result: Mutex::new(Ok(RegistrationOutcome::Registered)),
            registration_calls: Mutex::new(0),
            registration_submits: Mutex::new(0),
            balance_accounts: Mutex::new(Vec::new()),
            miner_info: Mutex::new(None),
            qblocks: Mutex::new(HashMap::new()),
            qblock_reads: Mutex::new(0),
            participation_reads: Mutex::new(0),
            solutions: Mutex::new(Vec::new()),
            solver_registered: Mutex::new(false),
            solver_registration_result: Mutex::new(Ok(RegistrationOutcome::Registered)),
            solver_registration_submits: Mutex::new(0),
            solver_registration_attempted: AtomicBool::new(false),
            submit_delay: Mutex::new(std::time::Duration::ZERO),
            qblock_read_delay: Mutex::new(std::time::Duration::ZERO),
        }
    }

    /// Make every later `fetch_qblock_by_id` take `delay`, as a slow or
    /// remote validator does.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_qblock_read_delay(&self, delay: std::time::Duration) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.qblock_read_delay.lock().unwrap() = delay;
        }
    }

    /// Make every later `submit_proof` take `delay`, as a slow validator does.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_submit_delay(&self, delay: std::time::Duration) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.submit_delay.lock().unwrap() = delay;
        }
    }

    /// Script the next `ensure_solver_registered` submit result.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_solver_registration_result(&self, result: Result<RegistrationOutcome, ChainError>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.solver_registration_result.lock().unwrap() = result;
        }
    }

    /// Whether anything called [`ChainClient::ensure_solver_registered`].
    #[must_use]
    pub fn solver_registration_attempted(&self) -> bool {
        self.solver_registration_attempted.load(Ordering::Relaxed)
    }

    /// How many `register_solver` extrinsics the fake chain was asked to submit.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn solver_registration_submits(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.solver_registration_submits.lock().unwrap()
        }
    }

    /// Drain and return captured `submit_solution` proofs.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn take_solutions(&self) -> Vec<Proof> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            std::mem::take(&mut *self.solutions.lock().unwrap())
        }
    }

    /// Script the winner of qblock `id`. `fetch_qblock_by_id` answers it with
    /// `kind` cleared, and `fetch_participation_kind` answers from `winner.kind`.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn script_qblock(&self, id: u64, winner: ReferenceWinner) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            let _ = self.qblocks.lock().unwrap().insert(id, winner);
        }
    }

    /// How many `fetch_qblock_by_id` calls the fake has answered.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn qblock_reads(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.qblock_reads.lock().unwrap()
        }
    }

    /// How many `fetch_participation_kind` calls the fake has answered.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn participation_reads(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.participation_reads.lock().unwrap()
        }
    }

    /// Script the next `fetch_latest_qblock_id` return value.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_qblock_id(&self, id: Option<u64>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.qblock_id.lock().unwrap() = id;
        }
    }

    /// Script the next `fetch_decay_params` return value.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_decay_params(&self, params: Option<DecayParams>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.decay_params.lock().unwrap() = params;
        }
    }

    /// Replace the scripted mining snapshot (`None` → empty snapshot fetch).
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_snapshot(&self, snap: Option<MiningSnapshot>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.snapshot.lock().unwrap() = snap;
        }
    }

    /// Replace the scripted orders and the open ids parsed from them.
    ///
    /// An order whose id is not eight little-endian bytes is stored for lookup
    /// and left off the open-id list. Call `set_open_order_ids` to script the
    /// open list on its own.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_orders(&self, orders: Vec<JobOrder>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            let open_ids = orders.iter().filter_map(scripted_order_id).collect();
            *self.orders.lock().unwrap() = orders;
            *self.open_ids.lock().unwrap() = open_ids;
        }
    }

    /// Replace the scripted open order ids without changing stored orders.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_open_order_ids(&self, ids: Vec<u64>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.open_ids.lock().unwrap() = ids;
        }
    }

    /// Replace the scripted solver accounts.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_solver_accounts(&self, accounts: Vec<[u8; 32]>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.solver_accounts.lock().unwrap() = accounts;
        }
    }

    /// How many order ids `fetch_mempool_orders_by_id` has been asked to read.
    #[must_use]
    pub fn mempool_order_reads(&self) -> usize {
        self.order_reads.load(Ordering::Relaxed)
    }

    /// Replace the scripted pool contents.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[expect(
        clippy::unwrap_used,
        reason = "test double; Mutex poison is a test failure"
    )]
    pub fn set_pending_proofs(&self, proofs: Vec<PendingProof>) {
        *self.pending_proofs.lock().unwrap() = proofs;
    }

    /// Number of proofs captured via `submit_proof`.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn submitted_count(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            self.submitted.lock().unwrap().len()
        }
    }

    /// Drain and return all captured submits.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn take_submitted(&self) -> Vec<Proof> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            std::mem::take(&mut *self.submitted.lock().unwrap())
        }
    }

    /// Script the next `submit_proof` action. The receipt carries no chain
    /// detail; use [`Self::set_submit_receipt`] when a test needs the hashes.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_submit_result(&self, action: Result<SubmitAction, ChainError>) {
        let receipt = action.map(SubmitReceipt::action_only);
        self.set_submit_receipt(receipt);
    }

    /// Script the next `submit_proof` receipt in full.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_submit_receipt(&self, receipt: Result<SubmitReceipt, ChainError>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.submit_result.lock().unwrap() = receipt;
        }
    }

    /// Script the next `free_balance` return value.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_balance(&self, balance: Result<u128, String>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.balance.lock().unwrap() = balance;
        }
    }

    /// Script the next `sync_status` return value.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_sync(&self, status: Result<SyncStatus, String>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.sync.lock().unwrap() = status;
        }
    }

    /// How many times `free_balance` has been called.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn balance_calls(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.balance_calls.lock().unwrap()
        }
    }

    /// How many times `sync_status` has been called.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn sync_calls(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.sync_calls.lock().unwrap()
        }
    }

    /// Script the next `declare_participation` return value.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_participation_result(&self, result: Result<ParticipationOutcome, ChainError>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.participation_result.lock().unwrap() = result;
        }
    }

    /// How many times `declare_participation` has been called.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn participation_calls(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            self.participations.lock().unwrap().len()
        }
    }

    /// Drain and return captured participation qblock ids.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn take_participations(&self) -> Vec<u64> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            std::mem::take(&mut *self.participations.lock().unwrap())
        }
    }

    /// Script the next `file_descriptor` return value.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_descriptor_result(&self, result: Result<DescriptorOutcome, ChainError>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.descriptor_result.lock().unwrap() = result;
        }
    }

    /// How many times `file_descriptor` has been called.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn descriptor_calls(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            self.descriptors.lock().unwrap().len()
        }
    }

    /// Script whether `QuantumPow.Miners` already holds the signing account.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_registered(&self, registered: bool) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.registered.lock().unwrap() = registered;
        }
    }

    /// Script the next `ensure_miner_registered` submit result.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_registration_result(&self, result: Result<RegistrationOutcome, ChainError>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.registration_result.lock().unwrap() = result;
        }
    }

    /// How many times `ensure_miner_registered` has been called.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn registration_calls(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.registration_calls.lock().unwrap()
        }
    }

    /// How many `register_miner` extrinsics the fake chain was asked to submit.
    /// An already-registered account submits none.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn registration_submits(&self) -> usize {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.registration_submits.lock().unwrap()
        }
    }

    /// Drain and return the accounts passed to `free_balance`, in call order.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn take_balance_accounts(&self) -> Vec<[u8; 32]> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            std::mem::take(&mut *self.balance_accounts.lock().unwrap())
        }
    }

    /// Drain and return captured descriptor payloads.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    #[must_use]
    pub fn take_descriptors(&self) -> Vec<NodeDescriptorV2Input> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            std::mem::take(&mut *self.descriptors.lock().unwrap())
        }
    }

    /// Script the value `fetch_miner_info` returns.
    ///
    /// # Panics
    /// Panics if a prior holder poisoned this mutex.
    pub fn set_miner_info(&self, info: Option<MinerInfo>) {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.miner_info.lock().unwrap() = info;
        }
    }
}

#[async_trait]
impl ChainClient for FakeChain {
    async fn fetch_mining_snapshot(
        &self,
        _at: Option<[u8; 32]>,
        _miner_account: [u8; 32],
        _topology_hash: Option<[u8; 32]>,
    ) -> Result<Option<MiningSnapshot>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            Ok(self.snapshot.lock().unwrap().clone())
        }
    }

    async fn fetch_open_order_ids(&self) -> Result<Vec<u64>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            let mut ids = self.open_ids.lock().unwrap().clone();
            ids.sort_unstable();
            Ok(ids)
        }
    }

    async fn fetch_mempool_orders_by_id(
        &self,
        ids: &[u64],
        _miner_account: [u8; 32],
    ) -> Result<Vec<(u64, Option<JobOrder>)>, ChainError> {
        let _ = self.order_reads.fetch_add(ids.len(), Ordering::Relaxed);
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        let orders = self.orders.lock().unwrap();
        let mut found = Vec::with_capacity(ids.len());
        for id in ids {
            let order = orders
                .iter()
                .find(|order| scripted_order_id(order) == Some(*id))
                .cloned();
            found.push((*id, order));
        }
        Ok(found)
    }

    async fn fetch_solver_accounts(&self) -> Result<Vec<[u8; 32]>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            Ok(self.solver_accounts.lock().unwrap().clone())
        }
    }

    async fn fetch_pending_proofs(&self) -> Result<Vec<PendingProof>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            Ok(self.pending_proofs.lock().unwrap().clone())
        }
    }

    async fn submit_proof(&self, proof: &Proof) -> Result<SubmitReceipt, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        let delay = *self.submit_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            self.submitted.lock().unwrap().push(proof.clone());
            // Can't move out of Mutex guard for Result with ChainError (not Clone);
            // reconstruct Success/Retry/etc from a stored pattern.
            match &*self.submit_result.lock().unwrap() {
                Ok(r) => Ok(*r),
                Err(ChainError::Unavailable(s)) => Err(ChainError::Unavailable(s.clone())),
                Err(ChainError::Decode(s)) => Err(ChainError::Decode(s.clone())),
                Err(ChainError::Submit(s)) => Err(ChainError::Submit(s.clone())),
            }
        }
    }

    async fn ensure_miner_registered(&self) -> Result<RegistrationOutcome, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.registration_calls.lock().unwrap() += 1;
            // Mirrors the real client: read the map first, submit only when the
            // account is absent.
            if *self.registered.lock().unwrap() {
                return Ok(RegistrationOutcome::AlreadyRegistered);
            }
            *self.registration_submits.lock().unwrap() += 1;
            match &*self.registration_result.lock().unwrap() {
                Ok(o) => {
                    *self.registered.lock().unwrap() = true;
                    Ok(*o)
                }
                Err(ChainError::Unavailable(s)) => Err(ChainError::Unavailable(s.clone())),
                Err(ChainError::Decode(s)) => Err(ChainError::Decode(s.clone())),
                Err(ChainError::Submit(s)) => Err(ChainError::Submit(s.clone())),
            }
        }
    }

    async fn ensure_solver_registered(&self) -> Result<RegistrationOutcome, ChainError> {
        self.solver_registration_attempted
            .store(true, Ordering::Relaxed);
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            if *self.solver_registered.lock().unwrap() {
                return Ok(RegistrationOutcome::AlreadyRegistered);
            }
            *self.solver_registration_submits.lock().unwrap() += 1;
            match &*self.solver_registration_result.lock().unwrap() {
                Ok(o) => {
                    *self.solver_registered.lock().unwrap() = true;
                    Ok(*o)
                }
                Err(ChainError::Unavailable(s)) => Err(ChainError::Unavailable(s.clone())),
                Err(ChainError::Decode(s)) => Err(ChainError::Decode(s.clone())),
                Err(ChainError::Submit(s)) => Err(ChainError::Submit(s.clone())),
            }
        }
    }

    async fn submit_solution(&self, proof: &Proof) -> Result<SubmitReceipt, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            self.solutions.lock().unwrap().push(proof.clone());
            Ok(SubmitReceipt::action_only(SubmitAction::Success))
        }
    }

    async fn file_descriptor(
        &self,
        descriptor: &NodeDescriptorV2Input,
    ) -> Result<DescriptorOutcome, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            self.descriptors.lock().unwrap().push(descriptor.clone());
            match &*self.descriptor_result.lock().unwrap() {
                Ok(o) => Ok(*o),
                Err(ChainError::Unavailable(s)) => Err(ChainError::Unavailable(s.clone())),
                Err(ChainError::Decode(s)) => Err(ChainError::Decode(s.clone())),
                Err(ChainError::Submit(s)) => Err(ChainError::Submit(s.clone())),
            }
        }
    }

    async fn declare_participation(
        &self,
        qblock_id: u64,
    ) -> Result<ParticipationOutcome, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            self.participations.lock().unwrap().push(qblock_id);
            match &*self.participation_result.lock().unwrap() {
                Ok(o) => Ok(*o),
                Err(ChainError::Unavailable(s)) => Err(ChainError::Unavailable(s.clone())),
                Err(ChainError::Decode(s)) => Err(ChainError::Decode(s.clone())),
                Err(ChainError::Submit(s)) => Err(ChainError::Submit(s.clone())),
            }
        }
    }

    async fn fetch_latest_qblock_id(&self) -> Result<Option<u64>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            Ok(*self.qblock_id.lock().unwrap())
        }
    }

    async fn fetch_decay_params(
        &self,
        _topology_hash: [u8; 32],
    ) -> Result<Option<DecayParams>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            Ok(self.decay_params.lock().unwrap().clone())
        }
    }

    async fn fetch_qblock_by_id(
        &self,
        qblock_id: u64,
    ) -> Result<Option<ReferenceWinner>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        let delay = *self.qblock_read_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.qblock_reads.lock().unwrap() += 1;
            Ok(self
                .qblocks
                .lock()
                .unwrap()
                .get(&qblock_id)
                .map(|w| ReferenceWinner {
                    kind: None,
                    ..w.clone()
                }))
        }
    }

    async fn fetch_participation_kind(
        &self,
        qblock_id: u64,
        _account: [u8; 32],
    ) -> Result<Option<MinerKind>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.participation_reads.lock().unwrap() += 1;
            Ok(self
                .qblocks
                .lock()
                .unwrap()
                .get(&qblock_id)
                .and_then(|w| w.kind))
        }
    }

    async fn fetch_miner_info(&self, _account: [u8; 32]) -> Result<Option<MinerInfo>, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            Ok(*self.miner_info.lock().unwrap())
        }
    }
}

#[async_trait]
impl BalanceSource for FakeChain {
    async fn free_balance(&self, account: [u8; 32]) -> Result<u128, String> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.balance_calls.lock().unwrap() += 1;
            self.balance_accounts.lock().unwrap().push(account);
            self.balance.lock().unwrap().clone()
        }
    }
}

#[async_trait]
impl SyncSource for FakeChain {
    async fn sync_status(&self) -> Result<SyncStatus, ChainError> {
        #[expect(
            clippy::unwrap_used,
            reason = "test double; Mutex poison is a test failure"
        )]
        {
            *self.sync_calls.lock().unwrap() += 1;
            self.sync
                .lock()
                .unwrap()
                .clone()
                .map_err(ChainError::Unavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FakeChain;
    use crate::chain::ChainClient;
    use crate::types::snapshot::{MiningSnapshot, TARGET_PROOF_BLOCKS};

    fn snapshot() -> MiningSnapshot {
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

    #[tokio::test]
    async fn open_order_ids_come_back_sorted() {
        let chain = FakeChain::new(snapshot(), None);
        chain.set_open_order_ids(vec![3, 1, 2]);
        assert_eq!(
            chain.fetch_open_order_ids().await.expect("ids"),
            vec![1, 2, 3]
        );
    }
}
