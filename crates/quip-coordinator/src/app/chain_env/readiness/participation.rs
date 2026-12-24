//! Participation: declare the candidate qblock once a miner has mined it.

use crate::chain::{ChainClient, ParticipationOutcome};
use crate::types::hex::hex_encode;

/// Candidate qblock id the pallet accepts: one past the last minted qblock.
#[must_use]
pub(crate) fn candidate_qblock_id(latest: Option<u64>) -> u64 {
    latest.unwrap_or(0).saturating_add(1)
}

/// Submit `MinerRegistry.participate` for the current candidate qblock.
///
/// The feeder calls this once a miner has returned a Result for the round.
/// Mining does not wait on the result. A second call for the same qblock does
/// not submit again. Pallet errors never become a readiness failure.
///
/// Returns whether the candidate is now settled (declared, or a pallet answer
/// that will not change on retry). `false` means a transient chain error: the
/// caller may try again.
pub(crate) async fn declare_round_participation<C: ChainClient>(
    chain: &C,
    last_declared: &mut Option<u64>,
    account: [u8; 32],
) -> bool {
    let latest = match chain.fetch_latest_qblock_id().await {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "cannot read qblock id; will retry participation"
            );
            return false;
        }
    };
    let qblock_id = candidate_qblock_id(latest);
    if *last_declared == Some(qblock_id) {
        return true;
    }
    let outcome = match chain.declare_participation(qblock_id).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!(
                error = %e,
                qblock_id,
                "participation submit failed; will retry"
            );
            return false;
        }
    };
    log_participation_outcome(outcome, qblock_id, account);
    *last_declared = Some(qblock_id);
    true
}

fn log_participation_outcome(outcome: ParticipationOutcome, qblock_id: u64, account: [u8; 32]) {
    match outcome {
        ParticipationOutcome::Declared | ParticipationOutcome::AlreadyDeclared => {}
        ParticipationOutcome::StaleQBlock => {
            tracing::debug!(
                qblock_id,
                "candidate qblock moved; will declare the next one"
            );
        }
        ParticipationOutcome::DescriptorMissing => {
            tracing::warn!(
                account = %hex_encode(&account),
                qblock_id,
                "MinerRegistry has no descriptor for this account; participation cannot be recorded until one is set"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{account, snap};
    use super::{candidate_qblock_id, declare_round_participation};
    use crate::chain::{ChainError, ParticipationOutcome};
    use crate::observe::logging::test_support::{drain, init_capture, Capture};
    use crate::testing::fake_chain::FakeChain;
    use std::sync::{Arc, Mutex};

    #[test]
    fn candidate_is_one_past_latest() {
        assert_eq!(candidate_qblock_id(None), 1);
        assert_eq!(candidate_qblock_id(Some(0)), 1);
        assert_eq!(candidate_qblock_id(Some(4581)), 4582);
    }

    #[tokio::test]
    async fn participation_is_declared_once_per_qblock() {
        let chain = FakeChain::new(snap(), None);
        let mut last = None;
        // The same qblock declares once.
        chain.set_qblock_id(Some(10));
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        assert_eq!(chain.participation_calls(), 1);
        assert_eq!(last, Some(11));
        // A new qblock declares again.
        chain.set_qblock_id(Some(11));
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        assert_eq!(chain.participation_calls(), 2);
        assert_eq!(chain.take_participations(), vec![11, 12]);
        // A transient error does not record the qblock, so the next call retries.
        chain.set_qblock_id(Some(12));
        chain.set_participation_result(Err(ChainError::Unavailable("rpc down".into())));
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        assert_eq!(last, Some(12));
        chain.set_participation_result(Ok(ParticipationOutcome::Declared));
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        assert_eq!(chain.participation_calls(), 2);
        assert_eq!(last, Some(13));
    }

    #[tokio::test]
    async fn only_descriptor_required_warns_among_pallet_errors() {
        init_capture();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(Capture(Arc::clone(&buf)))
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let chain = FakeChain::new(snap(), None);
        chain.set_qblock_id(Some(4));

        chain.set_participation_result(Ok(ParticipationOutcome::AlreadyDeclared));
        let mut last = None;
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        let dup = drain(&buf);
        assert!(
            !dup.contains("WARN") && !dup.to_ascii_lowercase().contains("warn"),
            "DuplicateParticipation must not warn, got {dup:?}"
        );

        chain.set_qblock_id(Some(5));
        chain.set_participation_result(Ok(ParticipationOutcome::StaleQBlock));
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        let stale = drain(&buf);
        assert!(
            stale.is_empty(),
            "InvalidQBlockId must not warn, got {stale:?}"
        );

        chain.set_qblock_id(Some(6));
        chain.set_participation_result(Ok(ParticipationOutcome::DescriptorMissing));
        let _ = declare_round_participation(&chain, &mut last, account()).await;
        let missing = drain(&buf);
        assert!(
            missing.contains("no descriptor"),
            "DescriptorRequired must warn, got {missing:?}"
        );
        assert!(
            missing.contains("0xabababab"),
            "DescriptorRequired must name the account, got {missing:?}"
        );
    }
}
