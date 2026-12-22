//! Chain access behind `ChainClient`. Real impl talks Substrate JSON-RPC;
//! tests use `FakeChain`.

pub mod client;
pub mod codec;
pub mod governance;
pub mod mining;
pub mod registration;
pub mod sign;
pub mod startup;

pub use client::dryrun::{decode_dispatch_error, describe_module_error, ModuleError};
pub use client::jsonrpsee::JsonrpseeTransport;
pub use client::transport::{BoxStream, RpcTransport};
pub use client::watch::{parse_tx_status, TxStatus};
pub use client::RealChainClient;
pub use codec::extrinsic::RuntimeTxContext;
pub use codec::scale_types::{MinerInfoScale, NodeDescriptorV2Input};
pub use governance::seed::{
    register_topology_call, seed_chain, ss58, SeedParams, SeedTopology, DEFAULT_ENERGY_BAND,
    DEFAULT_SEED_DIFFICULTY, MIN_SEED_SPEC_VERSION,
};
pub use governance::set_family::{
    apply_family, dimer_1200, family_root_calls, plan_family, twisted_dimer, twisted_dimer_params,
    ExistingDefault, FamilyOutcome, FamilyPlan,
};
pub use mining::mempool::{open_orders_prefix, order_id_from_map_key};
pub use mining::pool::decode_pending_proof;
pub use mining::snapshot::round_root;
pub use registration::account::{free_from_account_bytes, system_account_storage_key};
pub use sign::submit::{
    classify_descriptor, classify_participation, classify_receipt, classify_registration,
    DescriptorOutcome, ParticipationOutcome, RegistrationOutcome,
};

use crate::types::calibration::ReferenceWinner;
use crate::types::miner::{MinerInfo, MinerKind};
use crate::types::order::JobOrder;
use crate::types::proof::{Proof, SubmitReceipt};
use crate::types::snapshot::{DecayParams, MiningSnapshot, PendingProof};
use async_trait::async_trait;

/// Errors from chain I/O (RPC, decode, submit).
#[derive(Debug)]
pub enum ChainError {
    /// Node / transport unreachable or misconfigured.
    Unavailable(String),
    /// SCALE or hex decode of a chain response failed.
    Decode(String),
    /// Extrinsic submit or proof-encode path failed.
    Submit(String),
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(s) => write!(f, "chain unavailable: {s}"),
            Self::Decode(s) => write!(f, "decode error: {s}"),
            Self::Submit(s) => write!(f, "submit error: {s}"),
        }
    }
}

impl std::error::Error for ChainError {}

/// Async chain seam: snapshot fetch, mempool orders, extrinsic submit.
#[async_trait]
pub trait ChainClient: Send + Sync {
    /// Fetch the mining snapshot at `at` (or best head). `None` if not ready.
    async fn fetch_mining_snapshot(
        &self,
        at: Option<[u8; 32]>,
        miner_account: [u8; 32],
        topology_hash: Option<[u8; 32]>,
    ) -> Result<Option<MiningSnapshot>, ChainError>;

    /// Open order ids in `QuantumComputeMempool.OpenOrders` at the head, ascending.
    ///
    /// This reads no `JobOrders` storage.
    async fn fetch_open_order_ids(&self) -> Result<Vec<u64>, ChainError>;

    /// Read `JobOrders` for `ids` at one head, in the order given.
    ///
    /// `None` means the order is gone, is not `Opened`, is past its expiry, or
    /// is a `Bid` order that excludes `miner_account`. Any RPC or decode error
    /// fails the whole call.
    async fn fetch_mempool_orders_by_id(
        &self,
        ids: &[u64],
        miner_account: [u8; 32],
    ) -> Result<Vec<(u64, Option<JobOrder>)>, ChainError>;

    /// Accounts registered in `QuantumComputeMempool.Solvers` at the head.
    ///
    /// Each account is the last 32 bytes of a map key. This reads no values.
    async fn fetch_solver_accounts(&self) -> Result<Vec<[u8; 32]>, ChainError>;

    /// Every `QuantumPow.submit_proof` waiting in the connected node's
    /// transaction pool. Other pool entries are skipped.
    async fn fetch_pending_proofs(&self) -> Result<Vec<PendingProof>, ChainError>;

    /// Hybrid-sign and submit a proof extrinsic; classify the receipt.
    async fn submit_proof(&self, proof: &Proof) -> Result<SubmitReceipt, ChainError>;

    /// Register the signing account with `QuantumPow.register_miner`, unless
    /// `QuantumPow.Miners` already holds it.
    ///
    /// The signing account pays the call and has the miner deposit reserved
    /// from it. Until this succeeds, every `submit_proof` fails with
    /// `MinerNotRegistered`.
    async fn ensure_miner_registered(&self) -> Result<RegistrationOutcome, ChainError>;

    /// Register the signing account with `QuantumComputeMempool.register_solver`,
    /// unless `Solvers` already holds it with the configured type.
    ///
    /// A registration under a different type is deregistered first, because
    /// `register_solver` cannot overwrite one. Until this succeeds, every
    /// `submit_solution` fails with `SolverNotRegistered`.
    async fn ensure_solver_registered(&self) -> Result<RegistrationOutcome, ChainError>;

    /// Hybrid-sign and submit `QuantumComputeMempool.submit_solution` for the
    /// order named by `proof.order_id` (8 bytes, little-endian).
    ///
    /// `proof.solutions` must already respect the pallet bound
    /// ([`crate::types::order::MAX_ORDER_SOLUTIONS`] rows).
    async fn submit_solution(&self, proof: &Proof) -> Result<SubmitReceipt, ChainError>;

    /// Hybrid-sign and submit `MinerRegistry.set_descriptor`.
    async fn file_descriptor(
        &self,
        descriptor: &NodeDescriptorV2Input,
    ) -> Result<DescriptorOutcome, ChainError>;

    /// Hybrid-sign and submit `MinerRegistry.participate` for `qblock_id`.
    async fn declare_participation(
        &self,
        qblock_id: u64,
    ) -> Result<ParticipationOutcome, ChainError>;

    /// Current quantum-block id (`QuantumPowApi_latest_qblock_id`). `None` when
    /// the chain hasn't started a round or doesn't expose one; used to key the
    /// per-qblock mining-attempt logs.
    async fn fetch_latest_qblock_id(&self) -> Result<Option<u64>, ChainError>;

    /// Read the winning qblock `qblock_id` (`QuantumPowApi_qblock_by_id`).
    ///
    /// `None` when the chain holds no such block. The winner's `kind` is
    /// always `None` here; `fetch_participation_kind` supplies it.
    async fn fetch_qblock_by_id(
        &self,
        qblock_id: u64,
    ) -> Result<Option<ReferenceWinner>, ChainError>;

    /// Read the hardware kind `account` declared for `qblock_id`
    /// (`MinerRegistry.ParticipantsByQBlock`). `None` when it has no record.
    async fn fetch_participation_kind(
        &self,
        qblock_id: u64,
        account: [u8; 32],
    ) -> Result<Option<MinerKind>, ChainError>;

    /// Read `QuantumPow.Miners[account]` at the current head.
    ///
    /// `None` means the account is not registered, which is a normal state and
    /// not an error. The dashboard serves `miner_info: null` for it.
    async fn fetch_miner_info(&self, account: [u8; 32]) -> Result<Option<MinerInfo>, ChainError>;

    /// Fetch decay-projection inputs for `topology_hash`: base (un-decayed)
    /// difficulty, last-proof block, epoch length, and the curve c-triple — so
    /// the coordinator can locally project when a candidate becomes viable as
    /// difficulty eases, without polling the chain every block. `None` if the
    /// read fails.
    async fn fetch_decay_params(
        &self,
        topology_hash: [u8; 32],
    ) -> Result<Option<DecayParams>, ChainError>;
}
