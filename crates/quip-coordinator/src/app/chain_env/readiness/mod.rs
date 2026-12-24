//! Startup driver for the round state machine.
//!
//! Process start has no miners to stop and does not stage work. This module
//! drives [`crate::coordinator::round::RoundState`] through validator-synced, account-funded,
//! miner-registered, requirements-downloaded, and descriptor-filed. The feeder
//! drives the same machine, including stop-mining and start-mining, on every
//! later round, and declares participation once a miner has mined the round.
//!
//! A funding failure at startup is fatal. A missing snapshot is not: the
//! caller warns and the feeder retries after miners connect.

mod calibration;
mod descriptor;
mod participation;
mod registration;
#[cfg(test)]
mod test_support;

pub use calibration::{
    plan_calibration, prepare_calibration, CalibrationSkip, CALIBRATION_DOWNLOAD_BUDGET,
};
#[expect(
    unused_imports,
    reason = "preserves the readiness::* path for crate callers"
)]
pub(crate) use descriptor::build_descriptor_payload;
pub(crate) use descriptor::file_round_descriptor;
pub use descriptor::node_id_from_account;
#[expect(
    unused_imports,
    reason = "preserves the readiness::* path for crate callers"
)]
pub(crate) use participation::candidate_qblock_id;
pub(crate) use participation::declare_round_participation;
pub(crate) use registration::{register_round_miner, register_round_solver};

use crate::chain::registration::funding::{
    ensure_funded, BalanceSource, Faucet, FundingError, FundingParams, HttpFaucet,
};
use crate::chain::startup::sync::{wait_until_synced, SyncOutcome, SyncSource};
use crate::chain::ChainClient;
use crate::config::DescriptorParams;
use crate::coordinator::round::{RoundEvent, RoundState};
use crate::types::snapshot::MiningSnapshot;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Bounded retries for a transient descriptor or participation submit.
pub(crate) const SUBMIT_ATTEMPTS: u32 = 3;

/// Why the coordinator is not ready to mine.
#[derive(Debug)]
pub enum ReadinessError {
    /// The miner account cannot pay submit fees.
    Funding(FundingError),
    /// The next qblock's requirements could not be loaded.
    Snapshot(String),
}

impl std::fmt::Display for ReadinessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Funding(e) => write!(f, "{e}"),
            Self::Snapshot(e) => write!(f, "cannot load next qblock requirements: {e}"),
        }
    }
}

impl std::error::Error for ReadinessError {}

/// Steps that must happen once per process, not once per round.
///
/// Both start clear and are set when their step is known done, so the feeder's
/// re-walk of the same states is cheap and does not re-submit.
pub struct ProcessLatches<'a> {
    /// Set after the node descriptor is filed, rejected, or given up on.
    pub descriptor_filed: &'a AtomicBool,
    /// Set once `QuantumPow.Miners` is known to hold the signing account.
    pub miner_registered: &'a AtomicBool,
}

/// Build a faucet client from a URL. A URL that will not even construct a
/// client is reported and then treated as absent.
#[must_use]
pub fn build_faucet(url: Option<&str>) -> Option<HttpFaucet> {
    let url = url?;
    match HttpFaucet::new(url) {
        Ok(f) => Some(f),
        Err(e) => {
            tracing::error!(url = %url, error = %e, "cannot build faucet client");
            None
        }
    }
}

/// Drive the round machine through validator-synced, account-funded,
/// miner-registered, requirements-downloaded, and descriptor-filed. Used at
/// process start. Registration and descriptor never fail the walk. The feeder
/// walks the same states, plus stop-mining and start-mining, on every later
/// round. Participation is not declared here: no miner has mined yet.
///
/// `account` is the signing `AccountId32`, which is what pays fees, holds the
/// balance, and keys the on-chain maps. The `PoW` miner identity derived from
/// the same key is a different value and is not used here.
///
/// `sleep` is injected so tests do not wait on the real clock. A validator
/// that never answers sync is not a failure here: that matches startup, which
/// warns and continues.
///
/// # Errors
/// Returns [`ReadinessError::Funding`] when the account cannot be brought up
/// to the floor, or [`ReadinessError::Snapshot`] when the next round's
/// requirements cannot be read.
pub async fn prepare_round<C, F, S, Fut>(
    chain: &C,
    faucet: Option<&F>,
    account: [u8; 32],
    funding: &FundingParams,
    sleep: S,
    descriptor: &DescriptorParams,
    latches: &ProcessLatches<'_>,
) -> Result<MiningSnapshot, ReadinessError>
where
    C: ChainClient + SyncSource + BalanceSource,
    F: Faucet + ?Sized,
    S: FnMut(Duration) -> Fut + Send + Clone,
    Fut: std::future::Future<Output = ()> + Send,
{
    let mut state = RoundState::ValidatorSynced;
    state.log_entry(0);

    match wait_until_synced(chain, sleep.clone()).await {
        SyncOutcome::Synced => {}
        SyncOutcome::Unknown(reason) => {
            tracing::warn!(
                reason = %reason,
                "cannot confirm the validator has caught up; continuing, but funding and \
                 mining may fail until it does"
            );
        }
    }
    state = match state.transition(RoundEvent::Succeeded) {
        Some(next) => {
            next.log_entry(0);
            next
        }
        None => state,
    };

    let _ = ensure_funded(chain, faucet, account, funding, sleep)
        .await
        .map_err(ReadinessError::Funding)?;
    state = match state.transition(RoundEvent::Succeeded) {
        Some(next) => {
            next.log_entry(0);
            next
        }
        None => state,
    };

    // Not fatal at startup, for the same reason an unreachable validator is
    // not: the node manager starts the coordinator and its validator together,
    // so exiting here would crash-loop while the node boots. The latch stays
    // clear, and the feeder holds off mining and retries every round until it
    // succeeds.
    let _ = register_round_miner(chain, latches.miner_registered).await;
    state = match state.transition(RoundEvent::Succeeded) {
        Some(next) => {
            next.log_entry(0);
            next
        }
        None => state,
    };

    let snap = chain
        .fetch_mining_snapshot(None, account, None)
        .await
        .map_err(|e| ReadinessError::Snapshot(e.to_string()))?
        .ok_or_else(|| ReadinessError::Snapshot("chain has no mining snapshot".into()))?;
    state = match state.transition(RoundEvent::Succeeded) {
        Some(next) => {
            next.log_entry(0);
            next
        }
        None => state,
    };

    file_round_descriptor(chain, latches.descriptor_filed, descriptor, account).await;
    let _ = state.transition(RoundEvent::Succeeded);
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::test_support::{account, named_descriptor, snap};
    use super::{file_round_descriptor, prepare_round, ProcessLatches};
    use super::{HttpFaucet, ReadinessError};
    use crate::chain::registration::funding::FundingParams;
    use crate::chain::ChainError;
    use crate::config::DescriptorParams;
    use crate::testing::fake_chain::FakeChain;
    use crate::types::miner::MinerKind;
    use crate::types::snapshot::MiningSnapshot;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    async fn no_sleep(_d: Duration) {}

    /// Run the startup walk with the given latches against `chain`.
    async fn prepare(
        chain: &FakeChain,
        params: &DescriptorParams,
        filed: &AtomicBool,
        registered: &AtomicBool,
    ) -> Result<MiningSnapshot, ReadinessError> {
        prepare_round(
            chain,
            None::<&HttpFaucet>,
            account(),
            &FundingParams::default(),
            no_sleep,
            params,
            &ProcessLatches {
                descriptor_filed: filed,
                miner_registered: registered,
            },
        )
        .await
    }

    /// Participation is the feeder's to declare, after a miner has returned a
    /// Result for the round. The process-start walk has no such evidence.
    #[tokio::test]
    async fn prepare_round_registers_and_funds_but_does_not_declare() {
        let chain = FakeChain::new(snap(), None);
        chain.set_qblock_id(Some(20));
        let registered = AtomicBool::new(false);
        let _snap = prepare(
            &chain,
            &DescriptorParams::default(),
            &AtomicBool::new(false),
            &registered,
        )
        .await
        .expect("prepare_round");
        assert_eq!(chain.participation_calls(), 0);
        assert_eq!(chain.descriptor_calls(), 0);
        assert_eq!(chain.registration_submits(), 1);
        assert!(registered.load(Ordering::Relaxed));
        assert_eq!(chain.take_balance_accounts(), vec![account()]);
    }

    #[tokio::test]
    async fn prepare_round_files_a_v2_descriptor_once() {
        let chain = FakeChain::new(snap(), None);
        chain.set_qblock_id(Some(20));
        let filed = AtomicBool::new(false);
        let params = named_descriptor();
        let _snap = prepare(&chain, &params, &filed, &AtomicBool::new(false))
            .await
            .expect("prepare_round");
        assert!(filed.load(Ordering::Relaxed));
        assert_eq!(chain.descriptor_calls(), 1);
        let filed_payload = chain.take_descriptors();
        let desc = filed_payload.first().expect("one descriptor");
        assert_eq!(
            desc.node_id,
            super::node_id_from_account(&account()).into_bytes()
        );
        assert_eq!(desc.node_name, b"Tesla");
        assert_eq!(
            desc.public_host.as_deref(),
            Some(b"96.233.112.201".as_slice())
        );
        assert_eq!(desc.public_port, None);
        assert!(desc.auto_mine);
        assert_eq!(desc.miners.len(), 2);
        assert_eq!(desc.miners.get(1).map(|m| m.kind), Some(MinerKind::Metal));
        assert!(desc.system_info.is_none());
        assert!(desc.runtime.is_none());
        file_round_descriptor(&chain, &filed, &params, account()).await;
        assert_eq!(chain.descriptor_calls(), 0);
    }

    #[tokio::test]
    async fn a_registration_failure_does_not_fail_the_startup_walk() {
        let chain = FakeChain::new(snap(), None);
        chain.set_registration_result(Err(ChainError::Unavailable("rpc down".into())));
        let registered = AtomicBool::new(false);
        let _snap = prepare(
            &chain,
            &DescriptorParams::default(),
            &AtomicBool::new(false),
            &registered,
        )
        .await
        .expect("startup continues so the feeder can retry");
        assert!(!registered.load(Ordering::Relaxed));
    }
}
