//! The startup calibration download: the newest reference winners on the
//! snapshot topology.

use crate::chain::mining::winners::reference_winners;
use crate::chain::ChainClient;
use crate::config::CalibrationConfig;
use crate::coordinator::calibration::CalibrationPlan;
use crate::types::calibration::HardwareFilter;
use crate::types::hex::hex_encode;
use crate::types::snapshot::MiningSnapshot;
use std::time::Duration;

/// Why [`plan_calibration`] built no plan.
#[derive(Debug)]
pub enum CalibrationSkip {
    /// `[calibration].enabled` is false.
    Disabled,
    /// The challenge has no problem family.
    NoFamily,
    /// The snapshot topology hash is not 32 bytes.
    BadTopologyHash(String),
    /// `kinds` names an unknown hardware class.
    BadKinds(String),
    /// The winners could not be read.
    Read(crate::chain::ChainError),
    /// No winner qualifies on the snapshot topology.
    NoWinners,
}

impl std::fmt::Display for CalibrationSkip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "[calibration].enabled is false"),
            Self::NoFamily => write!(f, "the challenge has no problem family"),
            Self::BadTopologyHash(hash) => {
                write!(f, "the snapshot topology hash {hash} is not 32 bytes")
            }
            Self::BadKinds(e) => write!(f, "bad hardware kinds: {e}"),
            Self::Read(e) => write!(f, "cannot read reference winners: {e}"),
            Self::NoWinners => write!(f, "no reference winner on this topology"),
        }
    }
}

/// Build the calibration plan from the snapshot: the newest `qblocks` winners
/// on the snapshot topology whose hardware `kinds` admits.
///
/// # Errors
/// [`CalibrationSkip`] names why no plan exists.
pub async fn plan_calibration(
    chain: &(impl ChainClient + ?Sized),
    snapshot: &MiningSnapshot,
    cfg: &CalibrationConfig,
) -> Result<CalibrationPlan, CalibrationSkip> {
    if !cfg.enabled {
        return Err(CalibrationSkip::Disabled);
    }
    let family = snapshot.family.as_ref().ok_or(CalibrationSkip::NoFamily)?;
    let topology_hash = <[u8; 32]>::try_from(snapshot.topology_hash.as_slice())
        .map_err(|_| CalibrationSkip::BadTopologyHash(hex_encode(&snapshot.topology_hash)))?;
    // Config load already parsed `kinds`, so this only fails for a config
    // built without `parse_config`.
    let filter = HardwareFilter::parse(&cfg.kinds).map_err(CalibrationSkip::BadKinds)?;
    let count = usize::try_from(cfg.qblocks).unwrap_or(usize::MAX);
    let winners = reference_winners(chain, &topology_hash, &filter, count)
        .await
        .map_err(CalibrationSkip::Read)?;
    if winners.is_empty() {
        return Err(CalibrationSkip::NoWinners);
    }
    tracing::info!(
        qblocks = ?winners.iter().map(|w| w.qblock_id).collect::<Vec<_>>(),
        count = winners.len(),
        kinds = ?cfg.kinds,
        family = %family.descriptor().family_id,
        deadline_s = cfg.deadline_s,
        "calibration prepared"
    );
    Ok(CalibrationPlan::prepare(
        family.descriptor().clone(),
        topology_hash,
        &winners,
        cfg.deadline_s,
    ))
}

/// How long the startup winner download may take. No miner starts until it
/// ends, so a slow validator must not hold mining back for longer than this.
pub const CALIBRATION_DOWNLOAD_BUDGET: Duration = Duration::from_mins(1);

/// Download the calibration plan once at startup, from the snapshot the
/// readiness walk read; see [`plan_calibration`].
///
/// Returns `None`, and logs why, when calibration is off, the challenge has
/// no family, no winner qualifies, the read fails, or the download takes
/// longer than [`CALIBRATION_DOWNLOAD_BUDGET`]. Mining goes on in every
/// case; the miners just take jobs without calibrating.
pub async fn prepare_calibration(
    chain: &(impl ChainClient + ?Sized),
    snapshot: &MiningSnapshot,
    cfg: &CalibrationConfig,
) -> Option<CalibrationPlan> {
    let Ok(planned) = tokio::time::timeout(
        CALIBRATION_DOWNLOAD_BUDGET,
        plan_calibration(chain, snapshot, cfg),
    )
    .await
    else {
        tracing::warn!(
            budget_s = CALIBRATION_DOWNLOAD_BUDGET.as_secs(),
            "calibration skipped for this run: the reference winner download did not finish within the budget; miners take jobs without it"
        );
        return None;
    };
    match planned {
        Ok(plan) => Some(plan),
        Err(skip) => {
            log_calibration_skip(&skip, &cfg.kinds);
            None
        }
    }
}

/// Log why startup calibration was skipped.
fn log_calibration_skip(skip: &CalibrationSkip, kinds: &[String]) {
    match skip {
        CalibrationSkip::BadTopologyHash(_) | CalibrationSkip::BadKinds(_) => {
            tracing::warn!(reason = %skip, "calibration skipped");
        }
        CalibrationSkip::Read(e) => {
            tracing::warn!(
                error = %e,
                "calibration skipped: cannot read reference winners; miners take jobs without it"
            );
        }
        CalibrationSkip::Disabled | CalibrationSkip::NoFamily | CalibrationSkip::NoWinners => {
            tracing::info!(reason = %skip, kinds = ?kinds, "calibration skipped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::snap;
    use crate::testing::fake_chain::FakeChain;
    use crate::types::miner::MinerKind;
    use crate::types::snapshot::MiningSnapshot;
    use std::sync::Arc;
    use std::time::Duration;

    static FAMILY_TABLE: [ising_generators::descriptor::Contract; 1] =
        [quip_solver_conformance::families::layered::UNIFORM_V1];

    /// A four-node ring snapshot, with an admitted family when `family` is set.
    fn ring_snapshot(family: bool) -> MiningSnapshot {
        let nodes = vec![0, 1, 2, 3];
        let edges = vec![(0, 1), (1, 2), (2, 3), (0, 3)];
        let (h, j, spin) = (vec![-1000, 0, 1000], vec![-1000, 1000], vec![-1000, 1000]);
        let topology = crate::types::topology::Topology::from_nodes_edges(
            nodes.clone(),
            edges.clone(),
            &h,
            &j,
            &spin,
        );
        MiningSnapshot {
            topology_hash: topology.hash.clone(),
            nodes,
            edges,
            allowed_h_milli: h,
            allowed_j_milli: j,
            allowed_spin_milli: spin,
            family: family.then(|| {
                crate::types::family::ChallengeFamily::admit(
                    &FAMILY_TABLE,
                    "vectors/uniform-field",
                    1,
                    quip_solver_conformance::families::layered::P_SPEC.to_vec(),
                    &topology,
                )
                .expect("family admits on the ring")
            }),
            ..snap()
        }
    }

    /// Script qblocks `1..=kinds.len()` on the snapshot topology, newest last.
    fn script_winners(chain: &FakeChain, snapshot: &MiningSnapshot, kinds: &[MinerKind]) {
        let topology_hash: [u8; 32] = snapshot.topology_hash.clone().try_into().expect("32 bytes");
        for (i, kind) in kinds.iter().enumerate() {
            let id = u64::try_from(i + 1).expect("small id");
            chain.script_qblock(
                id,
                crate::types::calibration::ReferenceWinner {
                    qblock_id: id,
                    miner: [u8::try_from(id).expect("small id"); 32],
                    nonce: [u8::try_from(id).expect("small id"); 32],
                    energy_milli: -5000,
                    max_energy_milli: -4000,
                    topology_hash,
                    kind: Some(*kind),
                },
            );
        }
        chain.set_qblock_id(Some(u64::try_from(kinds.len()).expect("small count")));
    }

    fn calibrate_features() -> Vec<String> {
        vec![crate::miner::CALIBRATE_FEATURE.to_owned()]
    }

    #[tokio::test]
    async fn no_family_or_no_winners_skips_calibration() {
        use crate::coordinator::router::MinerCaps;
        use crate::miner::SessionEvents as _;

        let cfg = crate::config::CalibrationConfig::default();
        // No family on the challenge.
        let no_family = ring_snapshot(false);
        let chain = FakeChain::new(no_family.clone(), None);
        script_winners(&chain, &no_family, &[MinerKind::Gpu]);
        assert!(super::prepare_calibration(&chain, &no_family, &cfg)
            .await
            .is_none());
        // A family, but no winner yet.
        let with_family = ring_snapshot(true);
        let chain = FakeChain::new(with_family.clone(), None);
        assert!(super::prepare_calibration(&chain, &with_family, &cfg)
            .await
            .is_none());
        // Turned off: nothing is read.
        let chain = FakeChain::new(with_family.clone(), None);
        script_winners(&chain, &with_family, &[MinerKind::Gpu]);
        let off = crate::config::CalibrationConfig {
            enabled: false,
            ..cfg
        };
        assert!(super::prepare_calibration(&chain, &with_family, &off)
            .await
            .is_none());
        assert_eq!(chain.qblock_reads(), 0);

        // Without a plan, a miner that lists the feature takes jobs at once.
        let state = Arc::new(tokio::sync::Mutex::new(
            crate::coordinator::state::CoordinatorState::new(),
        ));
        let events = crate::coordinator::events::CoordinatorService {
            state: Arc::clone(&state),
            sink: Arc::new(FakeChain::new(with_family.clone(), None)),
            submit_notify: Arc::new(tokio::sync::Mutex::new(None)),
        };
        let caps = quip_proto::v1::Capabilities {
            protocol_version: quip_protocol::session::PROTOCOL_VERSION,
            features: calibrate_features(),
            ..quip_proto::v1::Capabilities::default()
        };
        events.joined("m", &caps).await;
        assert!(events
            .calibration("m", &caps, &with_family.topology_hash)
            .await
            .is_none());
        let mut st = state.lock().await;
        st.router.register_miner("m", MinerCaps::default());
        assert!(st.router.stage_on(
            "m",
            quip_proto::v1::Job {
                job_id: b"j".to_vec(),
                ..quip_proto::v1::Job::default()
            }
        ));
        st.router.grant_credits("m", 1);
        assert!(st.router.next_job("m").is_some(), "jobs flow");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_winner_download_gives_up_after_the_budget() {
        let snapshot = ring_snapshot(true);
        let chain = FakeChain::new(snapshot.clone(), None);
        script_winners(&chain, &snapshot, &[MinerKind::Gpu]);
        // Each read outlasts the whole budget, as a stalled validator does.
        chain.set_qblock_read_delay(Duration::from_hours(1));
        let cfg = crate::config::CalibrationConfig::default();
        let started = tokio::time::Instant::now();
        assert!(super::prepare_calibration(&chain, &snapshot, &cfg)
            .await
            .is_none());
        assert_eq!(started.elapsed(), super::CALIBRATION_DOWNLOAD_BUDGET);
        assert_eq!(super::CALIBRATION_DOWNLOAD_BUDGET, Duration::from_mins(1));
        assert_eq!(chain.qblock_reads(), 0, "the read never completed");
    }

    #[tokio::test]
    async fn startup_sends_configured_count_and_kinds() {
        let snapshot = ring_snapshot(true);
        let chain = FakeChain::new(snapshot.clone(), None);
        // Ids 1..=5, newest last: GPU, CPU, GPU, CPU, GPU.
        script_winners(
            &chain,
            &snapshot,
            &[
                MinerKind::Gpu,
                MinerKind::Cpu,
                MinerKind::Gpu,
                MinerKind::Cpu,
                MinerKind::Gpu,
            ],
        );
        let cfg = crate::config::CalibrationConfig {
            qblocks: 2,
            kinds: vec!["gpu".into()],
            ..crate::config::CalibrationConfig::default()
        };
        let mut plan = super::prepare_calibration(&chain, &snapshot, &cfg)
            .await
            .expect("a plan");
        let calibrate = plan
            .due_for("m", &calibrate_features(), &snapshot.topology_hash, 0)
            .expect("due");
        let ids: Vec<&str> = calibrate.instances.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["5", "3"], "the two newest GPU winners");
        assert_eq!(
            calibrate.family.as_ref(),
            snapshot
                .family
                .as_ref()
                .map(crate::types::family::ChallengeFamily::descriptor)
        );
        assert_eq!(calibrate.deadline_ms, 1_800_000);
    }
}
