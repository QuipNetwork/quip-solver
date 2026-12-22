//! The production environment: work comes from the chain head, results go
//! to the chain, and each round walks the readiness steps on chain.

pub mod readiness;
pub mod run;

use crate::chain::registration::funding::{
    ensure_funded, BalanceSource, FundingParams, HttpFaucet,
};
use crate::chain::startup::sync::{wait_until_synced, SyncOutcome, SyncSource};
use crate::chain::ChainClient;
use crate::config::DescriptorParams;
use crate::coordinator::{ResultSink, WorkSource};
use crate::types::miner::MinerInfo;
use crate::types::order::JobOrder;
use crate::types::proof::{Proof, SubmitReceipt};
use crate::types::snapshot::{DecayParams, MiningSnapshot, PendingProof, Verdict};
use async_trait::async_trait;
use readiness::{
    build_faucet, declare_round_participation, file_round_descriptor, register_round_miner,
    register_round_solver, ReadinessError,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// What the chain environment needs besides the client.
pub struct ChainEnvParams {
    /// The signing `AccountId32`. Pays fees and keys the chain maps.
    pub miner_account: [u8; 32],
    /// Account-funding knobs reused on every round, not only at process start.
    pub funding: FundingParams,
    /// Node identity and miner list for `set_descriptor`.
    pub descriptor: DescriptorParams,
    /// Set after the first `DescriptorFiled` walk in this process.
    pub descriptor_filed: Arc<AtomicBool>,
    /// Set once `QuantumPow.Miners` is known to hold the signing account.
    pub miner_registered: Arc<AtomicBool>,
    /// Set once `QuantumComputeMempool.Solvers` holds the signing account with
    /// the configured type. Mempool orders are staged only after this.
    pub solver_registered: Arc<AtomicBool>,
    /// `[mempool].enabled`. When false the coordinator never registers as a
    /// solver, so the feeder never reads or stages mempool orders.
    pub mempool_enabled: bool,
}

/// The chain as the coordinator's [`WorkSource`] and [`ResultSink`].
pub struct ChainEnv<C> {
    chain: Arc<C>,
    params: ChainEnvParams,
    faucet: Option<HttpFaucet>,
}

impl<C> ChainEnv<C> {
    /// Wrap `chain`. Builds the faucet client from `params.funding`.
    #[must_use]
    pub fn new(chain: Arc<C>, params: ChainEnvParams) -> Self {
        let faucet = build_faucet(params.funding.faucet_url.as_deref());
        Self {
            chain,
            params,
            faucet,
        }
    }
}

#[async_trait]
impl<C: ChainClient + SyncSource + BalanceSource + 'static> WorkSource for ChainEnv<C> {
    async fn mining_snapshot(&self) -> Result<Option<MiningSnapshot>, String> {
        self.chain
            .fetch_mining_snapshot(None, self.params.miner_account, None)
            .await
            .map_err(|e| e.to_string())
    }

    async fn miner_info(&self) -> Result<Option<MinerInfo>, String> {
        self.chain
            .fetch_miner_info(self.params.miner_account)
            .await
            .map_err(|e| e.to_string())
    }

    async fn pending_proofs(&self) -> Result<Vec<PendingProof>, String> {
        self.chain
            .fetch_pending_proofs()
            .await
            .map_err(|e| e.to_string())
    }

    fn judge(&self, pending: &PendingProof, snap: &MiningSnapshot) -> Verdict {
        crate::chain::mining::pool::judge_pending_proof(pending, snap)
    }

    async fn latest_qblock_id(&self) -> Result<Option<u64>, String> {
        self.chain
            .fetch_latest_qblock_id()
            .await
            .map_err(|e| e.to_string())
    }

    async fn decay_params(&self, topology_hash: [u8; 32]) -> Result<Option<DecayParams>, String> {
        self.chain
            .fetch_decay_params(topology_hash)
            .await
            .map_err(|e| e.to_string())
    }

    async fn open_order_ids(&self) -> Result<Vec<u64>, String> {
        self.chain
            .fetch_open_order_ids()
            .await
            .map_err(|e| e.to_string())
    }

    async fn mempool_orders_by_id(
        &self,
        ids: &[u64],
    ) -> Result<Vec<(u64, Option<JobOrder>)>, String> {
        self.chain
            .fetch_mempool_orders_by_id(ids, self.params.miner_account)
            .await
            .map_err(|e| e.to_string())
    }

    async fn solver_accounts(&self) -> Result<Vec<[u8; 32]>, String> {
        self.chain
            .fetch_solver_accounts()
            .await
            .map_err(|e| e.to_string())
    }

    fn solver_account(&self) -> [u8; 32] {
        self.params.miner_account
    }

    async fn wait_synced(&self) -> Result<(), String> {
        match wait_until_synced(self.chain.as_ref(), tokio::time::sleep).await {
            SyncOutcome::Synced => Ok(()),
            SyncOutcome::Unknown(reason) => Err(reason),
        }
    }

    async fn ensure_funded(&self) -> Result<(), String> {
        ensure_funded(
            self.chain.as_ref(),
            self.faucet.as_ref(),
            self.params.miner_account,
            &self.params.funding,
            tokio::time::sleep,
        )
        .await
        .map(|_| ())
        .map_err(|e| ReadinessError::Funding(e).to_string())
    }

    async fn ensure_miner_registered(&self) -> bool {
        register_round_miner(self.chain.as_ref(), self.params.miner_registered.as_ref()).await
    }

    async fn file_descriptor(&self) {
        file_round_descriptor(
            self.chain.as_ref(),
            self.params.descriptor_filed.as_ref(),
            &self.params.descriptor,
            self.params.miner_account,
        )
        .await;
    }

    async fn declare_participation(&self, last_declared: &mut Option<u64>) -> bool {
        declare_round_participation(
            self.chain.as_ref(),
            last_declared,
            self.params.miner_account,
        )
        .await
    }

    async fn ensure_solver_registered(&self) {
        if !self.params.mempool_enabled {
            return;
        }
        let _ = register_round_solver(self.chain.as_ref(), self.params.solver_registered.as_ref())
            .await;
    }

    fn solver_registered(&self) -> bool {
        self.params.mempool_enabled && self.params.solver_registered.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl<C: ChainClient + 'static> ResultSink for ChainEnv<C> {
    async fn submit_proof(&self, proof: &Proof) -> Result<SubmitReceipt, String> {
        ResultSink::submit_proof(self.chain.as_ref(), proof).await
    }

    async fn submit_solution(&self, proof: &Proof) -> Result<SubmitReceipt, String> {
        ResultSink::submit_solution(self.chain.as_ref(), proof).await
    }
}

/// Any chain client takes results directly: submission needs no round state.
#[async_trait]
impl<C: ChainClient> ResultSink for C {
    async fn submit_proof(&self, proof: &Proof) -> Result<SubmitReceipt, String> {
        ChainClient::submit_proof(self, proof)
            .await
            .map_err(|e| e.to_string())
    }

    async fn submit_solution(&self, proof: &Proof) -> Result<SubmitReceipt, String> {
        ChainClient::submit_solution(self, proof)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{ChainEnv, ChainEnvParams};
    use crate::chain::registration::funding::FundingParams;
    use crate::config::DescriptorParams;
    use crate::coordinator::WorkSource;
    use crate::testing::fake_chain::FakeChain;
    use crate::types::snapshot::MiningSnapshot;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    fn snap() -> MiningSnapshot {
        MiningSnapshot {
            head_hash: [0u8; 32],
            last_proof_block_hash: [1u8; 32],
            topology_hash: vec![0u8; 32],
            nodes: vec![0, 1],
            edges: vec![(0, 1)],
            allowed_h_milli: vec![0],
            allowed_j_milli: vec![0],
            allowed_spin_milli: vec![-1000, 1000],
            min_solutions: 1,
            max_energy_milli: 0,
            min_diversity_milli: 0,
            block_number: 1,
            spec_version: 117,
            target_proof_blocks: crate::types::snapshot::TARGET_PROOF_BLOCKS,
            family: None,
        }
    }

    fn env(mempool_enabled: bool) -> (Arc<FakeChain>, ChainEnv<FakeChain>) {
        let fake = Arc::new(FakeChain::new(snap(), None));
        let env = ChainEnv::new(
            Arc::clone(&fake),
            ChainEnvParams {
                miner_account: [0xab; 32],
                funding: FundingParams::default(),
                descriptor: DescriptorParams::default(),
                descriptor_filed: Arc::new(AtomicBool::new(false)),
                miner_registered: Arc::new(AtomicBool::new(false)),
                solver_registered: Arc::new(AtomicBool::new(false)),
                mempool_enabled,
            },
        );
        (fake, env)
    }

    #[tokio::test]
    async fn a_disabled_mempool_never_registers_the_solver() {
        let (fake, env) = env(false);
        env.ensure_solver_registered().await;
        assert!(!env.solver_registered());
        assert!(!fake.solver_registration_attempted());
    }

    #[tokio::test]
    async fn an_enabled_mempool_registers_the_solver() {
        let (fake, env) = env(true);
        env.ensure_solver_registered().await;
        assert!(env.solver_registered());
        assert!(fake.solver_registration_attempted());
    }
}
