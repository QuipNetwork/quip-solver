//! Miner and mempool-solver registration for the signing account.

use super::SUBMIT_ATTEMPTS;
use crate::chain::{ChainClient, RegistrationOutcome};
use std::sync::atomic::{AtomicBool, Ordering};

/// Register the signing account with `QuantumPow.register_miner`.
///
/// Returns whether the account is known to be registered. The chain client
/// reads `QuantumPow.Miners` first, so an account that registered in an earlier
/// process submits nothing; `miner_registered` then latches that answer for the
/// rest of this process so later rounds skip the read too.
///
/// Unlike the descriptor step, a failure does not latch. Without registration
/// every `submit_proof` is rejected with `MinerNotRegistered`, so the caller
/// holds off mining and this runs again on the next round.
pub(crate) async fn register_round_miner<C: ChainClient>(
    chain: &C,
    miner_registered: &AtomicBool,
) -> bool {
    if miner_registered.load(Ordering::Relaxed) {
        tracing::trace!("miner already registered this process");
        return true;
    }
    for attempt in 1..=SUBMIT_ATTEMPTS {
        let outcome = match chain.ensure_miner_registered().await {
            Ok(outcome) => outcome,
            Err(_) if attempt < SUBMIT_ATTEMPTS => continue,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    attempts = SUBMIT_ATTEMPTS,
                    "cannot register this account as a miner; proofs would be rejected \
                     with MinerNotRegistered, so mining waits until this succeeds"
                );
                return false;
            }
        };
        log_miner_registration(outcome);
        miner_registered.store(true, Ordering::Relaxed);
        return true;
    }
    false
}

fn log_miner_registration(outcome: RegistrationOutcome) {
    match outcome {
        RegistrationOutcome::Registered => {
            tracing::info!("registered this account as a miner on chain");
        }
        RegistrationOutcome::AlreadyRegistered => {
            tracing::debug!("this account is already a registered miner");
        }
    }
}

/// Register the signing account as a `QuantumComputeMempool` solver.
///
/// Returns whether the account is known to be registered, and latches that
/// answer in `solver_registered`. Unlike [`register_round_miner`], this makes
/// one attempt and never holds off mining: `PoW` does not need it. The feeder
/// stages mempool orders only once the latch is set, and calls this again on
/// the next round until it is.
pub(crate) async fn register_round_solver<C: ChainClient>(
    chain: &C,
    solver_registered: &AtomicBool,
) -> bool {
    if solver_registered.load(Ordering::Relaxed) {
        return true;
    }
    match chain.ensure_solver_registered().await {
        Ok(RegistrationOutcome::Registered) => {
            tracing::info!("registered this account as a mempool solver on chain");
        }
        Ok(RegistrationOutcome::AlreadyRegistered) => {
            tracing::debug!("this account is already a registered mempool solver");
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "cannot register this account as a mempool solver; PoW mining continues, \
                 mempool orders wait until this succeeds"
            );
            return false;
        }
    }
    solver_registered.store(true, Ordering::Relaxed);
    true
}

#[cfg(test)]
mod tests {
    use super::super::test_support::snap;
    use super::super::SUBMIT_ATTEMPTS;
    use super::register_round_miner;
    use crate::chain::{ChainError, RegistrationOutcome};
    use crate::testing::fake_chain::FakeChain;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn an_unregistered_account_registers_once_and_then_latches() {
        let chain = FakeChain::new(snap(), None);
        let registered = AtomicBool::new(false);
        assert!(register_round_miner(&chain, &registered).await);
        assert_eq!(chain.registration_submits(), 1);
        assert!(registered.load(Ordering::Relaxed));
        // The latch keeps later rounds off the chain entirely.
        assert!(register_round_miner(&chain, &registered).await);
        assert_eq!(chain.registration_calls(), 1);
        assert_eq!(chain.registration_submits(), 1);
    }

    #[tokio::test]
    async fn an_already_registered_account_submits_nothing() {
        let chain = FakeChain::new(snap(), None);
        chain.set_registered(true);
        let registered = AtomicBool::new(false);
        assert!(register_round_miner(&chain, &registered).await);
        assert_eq!(chain.registration_calls(), 1);
        assert_eq!(
            chain.registration_submits(),
            0,
            "a second register_miner would fail with MinerAlreadyRegistered and burn fees"
        );
        assert!(registered.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn a_failed_registration_retries_and_does_not_latch() {
        let chain = FakeChain::new(snap(), None);
        chain.set_registration_result(Err(ChainError::Unavailable("rpc down".into())));
        let registered = AtomicBool::new(false);
        assert!(!register_round_miner(&chain, &registered).await);
        assert_eq!(chain.registration_calls(), SUBMIT_ATTEMPTS as usize);
        assert!(
            !registered.load(Ordering::Relaxed),
            "a failed registration must not latch; mining cannot proceed without it"
        );
        // The next round tries again rather than assuming the miner is ready.
        chain.set_registration_result(Ok(RegistrationOutcome::Registered));
        assert!(register_round_miner(&chain, &registered).await);
        assert!(registered.load(Ordering::Relaxed));
    }
}
