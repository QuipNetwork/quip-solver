use super::*;
use crate::observe::logging::test_support::capture_logs;
use quip_proto::v1::{ising_problem, IsingProblem, JobKind, Provenance};

fn caps_ising() -> MinerCaps {
    MinerCaps {
        backend: "mock".into(),
        algorithm: "sa".into(),
        supported_kinds: vec![JobKind::IsingSample as i32],
        max_nodes: 1000,
        max_edges: 10000,
        ..MinerCaps::default()
    }
}

fn caps_lease() -> MinerCaps {
    MinerCaps {
        supported_kinds: vec![JobKind::IsingSample as i32, JobKind::IsingGenerate as i32],
        generators: vec![GeneratorAlgorithm::Blake3Chacha8V1 as i32],
        stream_width: 4,
        ..caps_ising()
    }
}

fn lease_job(start: u64) -> Job {
    let snap = crate::types::snapshot::MiningSnapshot {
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
        target_proof_blocks: crate::types::snapshot::TARGET_PROOF_BLOCKS,
        family: None,
    };
    crate::coordinator::scoring::lease::build_lease_job(
        crate::coordinator::scoring::lease::lease_generator(snap.family.as_ref()),
        &snap.topology_hash,
        snap.last_proof_block_hash,
        [0; 32],
        start,
        4,
        1,
    )
}

#[test]
fn job_topology_hash_reads_generate_and_sample_jobs() {
    assert_eq!(
        job_topology_hash(&lease_job(1)),
        Some([9u8; 32].as_slice()),
        "a generate job names its topology in the generator"
    );
    let sample = Job {
        kind: JobKind::IsingSample as i32,
        ising: Some(crate::types::problem::milli_problem(
            Some(ising_problem::Graph::TopologyHash(vec![5; 32])),
            &[0; 2],
            &[0; 1],
        )),
        ..Job::default()
    };
    assert_eq!(job_topology_hash(&sample), Some([5u8; 32].as_slice()));
    let inline = Job {
        kind: JobKind::IsingSample as i32,
        ising: Some(crate::types::problem::milli_problem(
            Some(ising_problem::Graph::Edges(quip_proto::v1::EdgeList {
                u: vec![0],
                v: vec![1],
            })),
            &[0; 2],
            &[0; 1],
        )),
        ..Job::default()
    };
    assert_eq!(job_topology_hash(&inline), None);
}

/// A lease needs both the generate kind and the generator: neither a
/// sample-only miner nor a generate-kind miner without the generator
/// takes one.
#[test]
fn lease_routes_only_to_a_miner_with_the_generator() {
    let no_generator = MinerCaps {
        generators: vec![],
        ..caps_lease()
    };
    assert!(!no_generator.accepts_leases());
    assert!(caps_lease().accepts_leases());
    let mut r = Router::new();
    r.register_miner("a-plain", caps_ising());
    r.register_miner("b-no-generator", no_generator);
    assert_eq!(r.route(lease_job(1)), None);
    r.register_miner("lease", caps_lease());
    assert_eq!(r.route(lease_job(1)).as_deref(), Some("lease"));
}

/// Lease salts read and reset per poll. Round salts survive a
/// re-registration and reset per round.
#[test]
fn salt_counters_reset_on_their_own_schedules() {
    let mut r = Router::new();
    r.register_miner("lease", caps_lease());
    r.record_lease_salts("lease", 7);
    r.record_lease_salts("lease", 3);
    assert_eq!(r.take_lease_salts("lease"), 10);
    assert_eq!(r.take_lease_salts("lease"), 0);
    assert_eq!(r.take_lease_salts("unknown"), 0);

    r.record_round_salts("lease", 7);
    r.register_miner("lease", caps_lease());
    r.record_round_salts("lease", 3);
    assert_eq!(r.round_salts("lease"), 10);
    r.reset_round_salts();
    assert_eq!(r.round_salts("lease"), 0);
    assert_eq!(r.round_salts("unknown"), 0);
}

/// A registration, a real capability change, and a retirement each move
/// the epoch. The same envelope, and removing an unknown id, do not.
#[test]
fn caps_epoch_moves_when_the_miner_set_or_its_caps_change() {
    let mut router = Router::new();
    assert_eq!(router.caps_epoch(), 0);
    router.register_miner("a", caps_ising());
    assert_eq!(router.caps_epoch(), 1);
    assert!(router.update_capabilities("a", caps_ising()));
    assert_eq!(
        router.caps_epoch(),
        1,
        "the same caps do not move the epoch"
    );
    let mut bigger = caps_ising();
    bigger.max_nodes = 2;
    assert!(router.update_capabilities("a", bigger));
    assert_eq!(router.caps_epoch(), 2);
    assert!(router.remove_miner("missing").is_empty());
    assert_eq!(router.caps_epoch(), 2, "an unknown id is not a retirement");
    let _ = router.remove_miner("a");
    assert_eq!(router.caps_epoch(), 3);
}

/// Removing a miner drops its entry and hands back its staged queue; the
/// next job goes to a remaining miner.
#[test]
fn remove_miner_drops_the_entry_and_returns_its_queue() {
    let mut r = Router::new();
    r.register_miner("cpu-0", caps_ising());
    r.register_miner("cpu-1", caps_ising());
    assert_eq!(
        r.route(make_job(1, JobKind::IsingSample)).as_deref(),
        Some("cpu-0")
    );
    let jobs = r.remove_miner("cpu-0");
    let ids: Vec<Vec<u8>> = jobs.into_iter().map(|j| j.job_id).collect();
    assert_eq!(ids, vec![b"g1".to_vec()]);
    assert_eq!(r.miner_ids(), vec!["cpu-1".to_string()]);
    assert_eq!(
        r.route(make_job(2, JobKind::IsingSample)).as_deref(),
        Some("cpu-1")
    );
    assert!(r.remove_miner("cpu-0").is_empty());
}

fn make_job(generation: u64, kind: JobKind) -> Job {
    Job {
        iqm: None,
        job_id: format!("g{generation}").into_bytes(),
        generator: None,
        kind: kind as i32,
        generation,
        deadline_ms: 9_999_999,
        ising: Some(crate::types::problem::milli_problem(None, &[0; 2], &[0; 1])),
        provenance: Some(Provenance {
            is_pow: generation != 0,
            order_id: vec![],
        }),
    }
}

#[test]
fn calibrating_miner_keeps_credits_and_is_routed_last() {
    let mut r = Router::new();
    r.register_miner("a", caps_ising());
    r.register_miner("b", caps_ising());
    r.begin_calibration("a");
    assert_eq!(
        r.route(make_job(1, JobKind::IsingSample)).as_deref(),
        Some("b"),
        "another capable miner goes first"
    );
    assert!(r.stage_on("a", make_job(1, JobKind::IsingSample)));
    r.grant_credits("a", 1);
    assert!(r.next_job("a").is_none(), "no job while calibrating");
    r.end_calibration("a");
    assert!(r.next_job("a").is_some(), "the earlier credit still counts");
    r.begin_calibration("b");
    let _ = r.remove_miner("b");
    r.register_miner("b", caps_ising());
    assert!(r.stage_on("b", make_job(1, JobKind::IsingSample)));
    r.grant_credits("b", 1);
    assert!(r.next_job("b").is_some(), "removal clears the hold");
}

#[test]
fn route_stages_and_next_job_consumes_credits() {
    let mut r = Router::new();
    r.register_miner("cpu-0", caps_ising());
    let id = r.route(make_job(1, JobKind::IsingSample));
    assert_eq!(id.as_deref(), Some("cpu-0"));
    assert_eq!(r.staged_len("cpu-0"), 1);
    let _ = r.route(make_job(2, JobKind::IsingSample));
    assert!(r.next_job("cpu-0").is_none()); // no credits
    r.grant_credits("cpu-0", 1);
    assert!(r.next_job("cpu-0").is_some()); // spends the one credit
    assert!(r.next_job("cpu-0").is_none()); // pool empty — a completion is
                                            // what refills it, not dispatch
    r.grant_credits("cpu-0", 1); // miner grants one per terminal event
    assert!(r.next_job("cpu-0").is_some()); // dispatches the replacement
}

/// The heartbeat must report completions, not the per-poll dispatch
/// counter. Stage 8, dispatch 8, complete 3, then drain the poll
/// counter twice. The reported number is 3, not 8 and not 0. The poll
/// counter itself counts dispatches and resets after each read.
#[test]
fn heartbeat_reports_completions_not_poll_dispatches() {
    let mut r = Router::new();
    r.register_miner("cpu-0", caps_ising());
    for generation in 1..=8 {
        let _ = r.route(make_job(generation, JobKind::IsingSample));
    }
    r.grant_credits("cpu-0", 8);
    for _ in 0..8 {
        assert!(r.next_job("cpu-0").is_some());
    }
    for _ in 0..3 {
        r.record_completion("cpu-0");
    }
    // A feeder poll reads and resets the dispatch counter. The
    // heartbeat used to print whatever that single poll held.
    assert_eq!(r.take_consumed("cpu-0"), 8);
    assert_eq!(r.take_consumed("cpu-0"), 0);
    assert_eq!(r.take_consumed("unknown"), 0);
    assert_eq!(r.jobs_completed("cpu-0"), 3);
    assert_eq!(r.jobs_completed("unknown"), 0);
}

/// A reject is not mining work: it moves its own counter and leaves the
/// completion total that the throughput heartbeat reports alone.
#[test]
fn rejects_count_apart_from_completions() {
    let mut r = Router::new();
    r.register_miner("cpu-0", caps_ising());
    r.record_completion("cpu-0");
    r.record_reject("cpu-0");
    r.record_reject("cpu-0");
    r.record_reject("unknown");
    assert_eq!(r.jobs_completed("cpu-0"), 1);
    assert_eq!(r.jobs_rejected("cpu-0"), 2);
    assert_eq!(r.jobs_rejected("unknown"), 0);
}

#[test]
fn cancel_drops_pow_keeps_mempool_and_newer() {
    let mut r = Router::new();
    r.register_miner("cpu-0", caps_ising());
    let _ = r.route(make_job(0, JobKind::IsingSample)); // mempool
    let _ = r.route(make_job(3, JobKind::IsingSample));
    let _ = r.route(make_job(5, JobKind::IsingSample));
    let _ = r.route(make_job(6, JobKind::IsingSample));
    assert_eq!(r.cancel(5), 2);
    // keep gen 0 and gen 6
    assert_eq!(r.staged_len("cpu-0"), 2);
    let mut gens: Vec<u64> = Vec::new();
    r.grant_credits("cpu-0", 10);
    while let Some(j) = r.next_job("cpu-0") {
        gens.push(j.generation);
    }
    assert_eq!(gens, vec![0, 6]);
}

#[test]
fn stage_on_targets_specific_capable_miner() {
    let mut r = Router::new();
    r.register_miner("cpu-1", caps_ising());
    r.register_miner("cpu-0", caps_ising());
    assert_eq!(
        r.miner_ids(),
        vec!["cpu-0".to_string(), "cpu-1".to_string()],
        "miner ids are sorted"
    );
    // Directly stage on cpu-1 (first-fit `route` would have picked cpu-0).
    assert!(r.stage_on("cpu-1", make_job(1, JobKind::IsingSample)));
    assert_eq!(r.staged_len("cpu-0"), 0);
    assert_eq!(r.staged_len("cpu-1"), 1);
    // Unknown miner → not staged.
    assert!(!r.stage_on("nope", make_job(2, JobKind::IsingSample)));
}

#[test]
fn on_reject_unsupported_stops_routing_kind() {
    let mut r = Router::new();
    r.register_miner("cpu-0", caps_ising());
    r.register_miner("cpu-1", caps_ising());
    let job = make_job(1, JobKind::IsingSample);
    let _ = r.route(job);
    r.grant_credits("cpu-0", 1);
    let dispatched = r.next_job("cpu-0").unwrap();
    r.on_reject("cpu-0", dispatched, RejectReason::UnsupportedKind as i32);
    // cpu-0 marked unsupported; re-route should land on cpu-1
    assert_eq!(r.staged_len("cpu-0"), 0);
    assert_eq!(r.staged_len("cpu-1"), 1);
    // further routes skip cpu-0
    let _ = r.route(make_job(2, JobKind::IsingSample));
    assert_eq!(r.staged_len("cpu-0"), 0);
    assert_eq!(r.staged_len("cpu-1"), 2);
}

/// A miner that rejects everything (an exhausted QPU budget) drops one job
/// per dispatch. Those drops must collapse into one line per window, or the
/// session log is unreadable for as long as the condition lasts. A one-off
/// drop still reaches the log immediately: rate limiting must not swallow
/// the first occurrence.
#[test]
fn repeated_drops_collapse_into_one_log_window() {
    let mut r = Router::new();
    r.register_miner("qpu-0", caps_ising());
    for g in 1..=50 {
        let job = make_job(g, JobKind::IsingSample);
        let _ = r.route(job);
        r.grant_credits("qpu-0", 1);
        let dispatched = r.next_job("qpu-0").expect("dispatched");
        r.on_reject("qpu-0", dispatched, RejectReason::Overloaded as i32);
        if g == 1 {
            let log = r.sit_outs.get("qpu-0").expect("drop log");
            assert_eq!(log.since_log, 0, "the first drop opens a window");
        }
    }
    let log = r.sit_outs.get("qpu-0").expect("drop log");
    // The first drop reports at once and resets the counter; the other 49
    // are counted for the next line instead of being logged one by one.
    assert_eq!(log.since_log, 49);
}

#[test]
fn overloaded_family_drop_is_an_info_sit_out() {
    let mut r = Router::new();
    r.register_miner("qpu-0", caps_lease());
    let mut job = lease_job(0);
    job.generator.as_mut().unwrap().family = Some(FamilyDescriptor {
        family_id: "quip/ice-fields".to_owned(),
        revision: 1,
        params: vec![1],
        params_digest: vec![5; 32],
    });
    let output = capture_logs(|| {
        for _ in 0..50 {
            r.on_reject("qpu-0", job.clone(), RejectReason::Overloaded as i32);
        }
    });
    assert!(!output.contains("WARN"), "{output}");
    assert_eq!(output.matches("INFO").count(), 1, "{output}");
    assert!(output.contains("declined jobs as overloaded"), "{output}");
    assert!(output.contains("miner=qpu-0"), "{output}");
    assert!(output.contains("reason=Overloaded"), "{output}");
    assert!(output.contains("jobs_not_mined=1"), "{output}");
    assert!(!output.contains("reason=4"), "{output}");
    assert_eq!(r.unroutable.len(), 50);

    r.sit_outs.get_mut("qpu-0").unwrap().last_log -= DROP_LOG_INTERVAL;
    let output = capture_logs(|| {
        r.on_reject("qpu-0", job, RejectReason::Overloaded as i32);
    });
    assert!(output.contains("jobs_not_mined=50"), "{output}");
    assert!(!output.contains("WARN"), "{output}");
}

#[test]
fn other_rejects_keep_named_drop_warnings() {
    for (reason, name) in [
        (RejectReason::Malformed as i32, "Malformed"),
        (RejectReason::UnsupportedKind as i32, "UnsupportedKind"),
        (RejectReason::FamilyUnsupported as i32, "FamilyUnsupported"),
        (999, "Unknown(999)"),
    ] {
        let mut r = Router::new();
        r.register_miner("cpu-0", caps_ising());
        let output = capture_logs(|| {
            r.on_reject("cpu-0", make_job(1, JobKind::IsingSample), reason);
        });
        assert!(output.contains("WARN"), "{output}");
        assert!(output.contains(&format!("reason={name}")), "{output}");
        assert!(output.contains("dropped=1"), "{output}");
        assert!(!output.contains("declined jobs as overloaded"), "{output}");
    }
}

#[test]
fn sit_outs_and_other_rejects_have_separate_log_windows() {
    for reasons in [
        [RejectReason::Overloaded, RejectReason::Malformed],
        [RejectReason::Malformed, RejectReason::Overloaded],
    ] {
        let mut r = Router::new();
        r.register_miner("qpu-0", caps_ising());
        let output = capture_logs(|| {
            for reason in reasons {
                r.on_reject("qpu-0", make_job(1, JobKind::IsingSample), reason as i32);
            }
            r.on_reject(
                "qpu-0",
                make_job(2, JobKind::IsingSample),
                RejectReason::Overloaded as i32,
            );
        });
        assert_eq!(output.matches("INFO").count(), 1, "{output}");
        assert_eq!(output.matches("WARN").count(), 1, "{output}");
        assert!(output.contains("jobs_not_mined=1"), "{output}");
        assert!(output.contains("dropped=1"), "{output}");

        r.sit_outs.get_mut("qpu-0").unwrap().last_log -= DROP_LOG_INTERVAL;
        let output = capture_logs(|| {
            r.on_reject(
                "qpu-0",
                make_job(3, JobKind::IsingSample),
                RejectReason::Overloaded as i32,
            );
        });
        assert!(output.contains("jobs_not_mined=2"), "{output}");
        assert!(!output.contains("WARN"), "{output}");
    }
}

#[test]
fn indexes_native_hash_features_and_degree() {
    let wire = Capabilities {
        native_topology_hash: Some(vec![7; 32]),
        features: vec!["streaming".to_owned(), "initial-spins".to_owned()],
        max_degree: Some(20),
        ..Capabilities::default()
    };
    let caps = MinerCaps::from_capabilities(&wire);
    assert_eq!(caps.native_topology_hash, wire.native_topology_hash);
    assert_eq!(caps.features, wire.features);
    assert_eq!(caps.max_degree, Some(20));
}

#[test]
fn capability_update_preserves_accounting_and_moves_incompatible_staged_jobs() {
    let mut r = Router::new();
    r.register_miner("a", caps_ising());
    r.register_miner("b", caps_ising());
    r.grant_credits("a", 2);
    assert!(r.stage_on("a", make_job(1, JobKind::IsingSample)));
    assert!(r.next_job("a").is_some());
    r.record_completion("a");
    r.record_lease_salts("a", 7);
    r.record_round_salts("a", 9);
    assert!(r.stage_on("a", make_job(2, JobKind::IsingSample)));

    assert!(r.update_capabilities(
        "a",
        MinerCaps {
            max_nodes: 1,
            ..caps_ising()
        }
    ));
    assert_eq!(r.staged_len("a"), 0);
    assert_eq!(r.staged_len("b"), 1);
    assert_eq!(r.jobs_completed("a"), 1);
    assert_eq!(r.take_consumed("a"), 1);
    assert_eq!(r.take_lease_salts("a"), 7);
    assert_eq!(r.round_salts("a"), 9);
    assert_eq!(r.miners.get("a").map(|q| q.granted_credits), Some(1));

    let mut small = make_job(3, JobKind::IsingSample);
    small.ising = Some(crate::types::problem::milli_problem(None, &[0], &[]));
    assert!(r.stage_on("a", small));
    assert!(r.next_job("a").is_some());
    assert!(!r.update_capabilities("missing", caps_ising()));
    assert_eq!(r.miner_ids(), vec!["a".to_owned(), "b".to_owned()]);
}

#[test]
fn fresh_snapshot_replaces_fields_and_clears_learned_unsupported_kinds() {
    let mut r = Router::new();
    r.register_miner(
        "a",
        MinerCaps {
            native_topology_hash: Some(vec![7; 32]),
            features: vec!["initial-spins".to_owned()],
            max_degree: Some(20),
            ..caps_ising()
        },
    );
    r.on_reject(
        "a",
        make_job(1, JobKind::IsingSample),
        RejectReason::UnsupportedKind as i32,
    );
    assert!(!r.stage_on("a", make_job(2, JobKind::IsingSample)));
    assert!(r.update_capabilities("a", caps_ising()));
    let caps = r.caps("a");
    assert_eq!(caps.and_then(|c| c.native_topology_hash.as_ref()), None);
    assert_eq!(caps.map(|c| c.features.as_slice()), Some(&[][..]));
    assert_eq!(caps.and_then(|c| c.max_degree), None);
    assert!(r.stage_on("a", make_job(3, JobKind::IsingSample)));
}

/// F8: a supervised restart of the same id must keep jobs re-staged onto
/// it while it was down (reclaim → re-route → re-handshake path). The
/// queue survives the re-handshake and dispatch rechecks it against the
/// new capabilities.
#[test]
fn dispatch_rechecks_a_queue_preserved_across_reregistration() {
    let mut r = Router::new();
    r.register_miner("a", caps_ising());
    r.register_miner("b", caps_ising());
    assert!(r.stage_on("a", make_job(1, JobKind::IsingSample)));
    r.register_miner(
        "a",
        MinerCaps {
            max_nodes: 1,
            ..caps_ising()
        },
    );
    assert_eq!(r.staged_len("a"), 1, "queue survives re-registration");
    r.grant_credits("a", 1);
    assert!(r.next_job("a").is_none());
    assert_eq!(r.staged_len("b"), 1);
    assert_eq!(r.miners.get("a").map(|q| q.granted_credits), Some(1));
}

fn degree_job(degree: u32) -> Job {
    let h: Vec<i32> = (0..=degree).map(|_| 0).collect();
    let j: Vec<i32> = (0..degree).map(|_| 0).collect();
    let edges = quip_proto::v1::EdgeList {
        u: (0..degree).map(|_| 0).collect(),
        v: (1..=degree).collect(),
    };
    Job {
        job_id: degree.to_le_bytes().to_vec(),
        kind: JobKind::IsingSample as i32,
        ising: Some(crate::types::problem::milli_problem(
            Some(ising_problem::Graph::Edges(edges)),
            &h,
            &j,
        )),
        ..Job::default()
    }
}

fn hash_job(topology: &Topology) -> Job {
    let h: Vec<i32> = topology.nodes.iter().map(|_| 0).collect();
    let j: Vec<i32> = topology.edges.0.iter().map(|_| 0).collect();
    Job {
        job_id: topology.hash.clone(),
        kind: JobKind::IsingSample as i32,
        ising: Some(crate::types::problem::milli_problem(
            Some(ising_problem::Graph::TopologyHash(topology.hash.clone())),
            &h,
            &j,
        )),
        ..Job::default()
    }
}

/// A topology over `nodes` and `edges` with the fixed coefficient sets.
fn topo(nodes: Vec<u32>, edges: Vec<(u32, u32)>) -> Topology {
    Topology::from_nodes_edges(nodes, edges, &[0], &[1000], &[-1000, 1000])
}

#[test]
fn degree_boundary_routes_and_stages_before_dispatch() {
    let mut r = Router::new();
    r.register_miner(
        "a-msa",
        MinerCaps {
            max_degree: Some(20),
            ..caps_ising()
        },
    );
    r.register_miner("z-cpu", caps_ising());
    assert_eq!(r.route(degree_job(20)).as_deref(), Some("a-msa"));
    assert_eq!(r.route(degree_job(21)).as_deref(), Some("z-cpu"));
    assert!(!r.stage_on("a-msa", degree_job(21)));
    assert!(r.stage_on("a-msa", degree_job(20)));
}

#[test]
fn cached_sparse_graph_bounds_hash_jobs_and_leases() {
    let topology = topo(
        (0..=21).map(|n| 10 + n * 10).collect(),
        (1..=21).map(|n| (10, 10 + n * 10)).collect(),
    );
    let mut r = Router::new();
    r.set_topology(Some(&topology));
    r.register_miner(
        "msa",
        MinerCaps {
            max_degree: Some(20),
            ..caps_lease()
        },
    );
    assert!(!r.stage_on("msa", hash_job(&topology)));
    let mut lease = lease_job(100);
    if let Some(generator) = lease.generator.as_mut() {
        generator.topology_hash.clone_from(&topology.hash);
    }
    assert!(!r.stage_on("msa", lease.clone()));
    assert!(r.update_capabilities(
        "msa",
        MinerCaps {
            max_degree: Some(21),
            max_nodes: 21,
            ..caps_lease()
        }
    ));
    assert!(!r.stage_on("msa", lease.clone()));
    assert!(r.update_capabilities(
        "msa",
        MinerCaps {
            max_degree: Some(21),
            max_edges: 20,
            ..caps_lease()
        }
    ));
    assert!(!r.stage_on("msa", lease.clone()));
    assert!(r.update_capabilities(
        "msa",
        MinerCaps {
            max_degree: Some(21),
            ..caps_lease()
        }
    ));
    assert!(r.stage_on("msa", lease));
    assert!(r.stage_on("msa", hash_job(&topology)));
}

#[test]
fn degree_snapshot_rechecks_staged_jobs_without_spending_credits() {
    let mut r = Router::new();
    r.register_miner("a", caps_ising());
    r.register_miner("b", caps_ising());
    r.grant_credits("a", 2);
    r.grant_credits("b", 3);
    for degree in [21, 20, 22, 19, 23, 18] {
        assert!(r.stage_on("a", degree_job(degree)));
    }
    assert!(r.update_capabilities(
        "a",
        MinerCaps {
            max_degree: Some(20),
            ..caps_ising()
        }
    ));
    let staged_degrees = |id: &str| {
        r.miners.get(id).map(|q| {
            q.staged
                .iter()
                .map(|j| j.job_id.clone())
                .collect::<Vec<_>>()
        })
    };
    let ids = |degrees: [u32; 3]| degrees.map(|d| d.to_le_bytes().to_vec()).to_vec();
    assert_eq!(staged_degrees("a"), Some(ids([20, 19, 18])));
    assert_eq!(staged_degrees("b"), Some(ids([21, 22, 23])));
    assert_eq!(r.miners.get("a").map(|q| q.granted_credits), Some(2));
    assert_eq!(r.miners.get("b").map(|q| q.granted_credits), Some(3));
    assert_eq!(r.take_consumed("a"), 0);
    assert_eq!(r.take_consumed("b"), 0);
    assert_eq!(
        r.next_job("a").map(|j| j.job_id),
        Some(20_u32.to_le_bytes().to_vec())
    );
}

#[test]
fn unspecified_and_zero_degree_keep_the_fallback() {
    let mut r = Router::new();
    r.register_miner("m", caps_ising());
    assert!(r.stage_on("m", degree_job(21)));
    assert!(r.update_capabilities(
        "m",
        MinerCaps {
            max_degree: Some(0),
            ..caps_ising()
        }
    ));
    assert!(r.stage_on("m", degree_job(21)));
    assert!(r.update_capabilities(
        "m",
        MinerCaps {
            max_degree: Some(20),
            ..caps_ising()
        }
    ));
    let topology = topo(vec![0, 1], vec![(0, 1)]);
    assert!(r.stage_on("m", hash_job(&topology)));
    r.set_topology(Some(&topology));
    assert!(r.stage_on("m", hash_job(&topology)));
    r.set_topology(None);
    assert!(r.stage_on("m", hash_job(&topology)));
}

#[test]
fn degree_counts_duplicate_and_zero_coupling_edges() {
    let mut r = Router::new();
    r.register_miner(
        "m",
        MinerCaps {
            max_degree: Some(1),
            ..caps_ising()
        },
    );
    let duplicate = Job {
        kind: JobKind::IsingSample as i32,
        ising: Some(crate::types::problem::milli_problem(
            Some(ising_problem::Graph::Edges(quip_proto::v1::EdgeList {
                u: vec![0, 0],
                v: vec![1, 1],
            })),
            &[0, 0],
            &[0, 0],
        )),
        ..Job::default()
    };
    assert!(!r.stage_on("m", duplicate));
    assert!(r.stage_on("m", degree_job(1)));
    assert!(r.stage_on("m", degree_job(0)));
}

fn assert_graph_job_staging(r: &mut Router, topology: &Topology, expected: bool, label: &str) {
    assert_eq!(
        r.stage_on("m", hash_job(topology)),
        expected,
        "{label}: hash job"
    );
    let mut lease = lease_job(100);
    if let Some(generator) = lease.generator.as_mut() {
        generator.topology_hash.clone_from(&topology.hash);
    }
    assert_eq!(r.stage_on("m", lease), expected, "{label}: lease");
}

/// Invalid topologies clear the cached graph metrics, and an unmatched or
/// cleared topology keeps the fallback.
#[test]
fn invalid_unmatched_and_cleared_topologies_keep_the_fallback() {
    let topology = topo(vec![10, 20, 30], vec![(10, 20), (10, 30)]);
    let invalid = [
        (
            "uneven edge lists",
            Topology {
                edges: (vec![10, 10], vec![20]),
                ..topology.clone()
            },
        ),
        (
            "repeated node",
            Topology {
                nodes: vec![10, 20, 30, 10],
                ..topology.clone()
            },
        ),
        (
            "self loop",
            Topology {
                edges: (vec![10], vec![10]),
                ..topology.clone()
            },
        ),
        (
            "endpoint not a node",
            Topology {
                edges: (vec![10], vec![40]),
                ..topology.clone()
            },
        ),
    ];
    let mut r = Router::new();
    r.register_miner(
        "m",
        MinerCaps {
            max_degree: Some(1),
            ..caps_lease()
        },
    );
    for (label, invalid) in invalid {
        r.set_topology(Some(&topology));
        assert_graph_job_staging(&mut r, &topology, false, "valid");
        r.set_topology(Some(&invalid));
        assert_graph_job_staging(&mut r, &topology, true, label);
    }

    r.set_topology(Some(&topology));
    let mut unmatched = topology.clone();
    unmatched.hash = vec![99; 32];
    assert_graph_job_staging(&mut r, &unmatched, true, "unmatched");
    r.set_topology(None);
    assert_graph_job_staging(&mut r, &topology, true, "cleared");
}

fn native_caps(topology: &Topology) -> MinerCaps {
    MinerCaps {
        native_topology_hash: crate::types::topology::native_topology_hash(
            &topology.nodes,
            &topology.edge_pairs(),
        )
        .map(|hash| hash.to_vec()),
        ..caps_ising()
    }
}

fn inline_job(nodes: usize, edges: &[(u32, u32)]) -> Job {
    let (u, v) = edges.iter().copied().unzip();
    Job {
        kind: JobKind::IsingSample as i32,
        ising: Some(crate::types::problem::milli_problem(
            Some(ising_problem::Graph::Edges(quip_proto::v1::EdgeList {
                u,
                v,
            })),
            &vec![0; nodes],
            &vec![0; edges.len()],
        )),
        ..Job::default()
    }
}

#[test]
fn native_router_accepts_hash_jobs_and_only_proven_inline_subgraphs() {
    let topology = topo(vec![0, 1, 2, 3], vec![(0, 1), (1, 2), (2, 3)]);
    let caps = native_caps(&topology);
    assert!(caps.native_topology_hash.is_some());
    assert_ne!(caps.native_topology_hash.as_ref(), Some(&topology.hash));
    let mut r = Router::new();
    r.set_topology(Some(&topology));
    r.register_miner("a-qpu", caps);
    r.register_miner("z-cpu", caps_ising());
    assert_eq!(r.route(hash_job(&topology)).as_deref(), Some("a-qpu"));
    assert_eq!(r.route(inline_job(2, &[(1, 0)])).as_deref(), Some("a-qpu"));
    assert_eq!(r.route(inline_job(3, &[(0, 2)])).as_deref(), Some("z-cpu"));
    assert!(!r.stage_on("a-qpu", inline_job(3, &[(0, 2)])));
    assert!(!r.stage_on("a-qpu", inline_job(5, &[])));
    assert!(!r.stage_on("a-qpu", inline_job(2, &[(1, 2)])));
    assert!(r.stage_on("a-qpu", inline_job(2, &[])));
}

#[test]
fn unknown_native_graph_keeps_hash_fallback_and_skips_inline_work() {
    let topology = topo(vec![0, 1], vec![(0, 1)]);
    let mut r = Router::new();
    r.set_topology(Some(&topology));
    r.register_miner(
        "qpu",
        MinerCaps {
            native_topology_hash: Some(vec![8; 32]),
            ..caps_ising()
        },
    );
    assert!(r.stage_on("qpu", hash_job(&topology)));
    assert!(!r.stage_on("qpu", inline_job(2, &[(0, 1)])));
    let mut wrong_hash_job = hash_job(&topology);
    if let Some(ising) = wrong_hash_job.ising.as_mut() {
        ising.graph = Some(ising_problem::Graph::TopologyHash(vec![8; 32]));
    }
    assert!(!r.stage_on("qpu", wrong_hash_job));
    r.set_topology(None);
    assert!(!r.stage_on("qpu", hash_job(&topology)));
    assert!(!r.stage_on("qpu", inline_job(2, &[(0, 1)])));
}

#[test]
fn inline_positions_are_never_relabelled_through_sparse_native_nodes() {
    let topology = topo(vec![10, 20, 30], vec![(10, 20), (20, 30)]);
    let mut r = Router::new();
    r.set_topology(Some(&topology));
    r.register_miner("qpu", native_caps(&topology));
    assert!(r.stage_on("qpu", hash_job(&topology)));
    assert!(!r.stage_on("qpu", inline_job(2, &[(0, 1)])));
    assert!(!r.stage_on("qpu", inline_job(2, &[])));
}

#[test]
fn native_snapshot_and_topology_changes_recheck_queued_jobs() {
    let topology = topo(vec![0, 1], vec![(0, 1)]);
    let mut r = Router::new();
    r.set_topology(Some(&topology));
    r.register_miner("a", native_caps(&topology));
    r.register_miner("b", caps_ising());
    r.grant_credits("a", 2);
    assert!(r.stage_on("a", inline_job(2, &[(0, 1)])));
    assert!(r.update_capabilities(
        "a",
        MinerCaps {
            native_topology_hash: Some(vec![8; 32]),
            ..caps_ising()
        }
    ));
    assert_eq!(r.staged_len("a"), 0);
    assert_eq!(r.staged_len("b"), 1);
    assert_eq!(r.miners.get("a").map(|q| q.granted_credits), Some(2));
    assert!(r.update_capabilities("a", native_caps(&topology)));
    assert!(r.stage_on("a", inline_job(2, &[(0, 1)])));
    let replacement = topo(vec![0, 1], vec![]);
    r.set_topology(Some(&replacement));
    assert!(r.next_job("a").is_none());
    assert_eq!(r.staged_len("b"), 2);
    assert_eq!(r.miners.get("a").map(|q| q.granted_credits), Some(2));
}

#[test]
fn malformed_native_evidence_never_admits_inline_work() {
    let topology = topo(vec![0, 1], vec![(0, 1)]);
    let mut r = Router::new();
    r.set_topology(Some(&topology));
    r.register_miner(
        "qpu",
        MinerCaps {
            native_topology_hash: Some(vec![0; 31]),
            ..caps_ising()
        },
    );
    assert!(!r.stage_on("qpu", inline_job(2, &[(0, 1)])));
    assert!(!r.stage_on("qpu", hash_job(&topology)));
    assert!(r.update_capabilities("qpu", native_caps(&topology)));
    let mut malformed = inline_job(2, &[(0, 1)]);
    if let Some(ising) = malformed.ising.as_mut() {
        ising.graph = Some(ising_problem::Graph::Edges(quip_proto::v1::EdgeList {
            u: vec![0],
            v: vec![],
        }));
    }
    assert!(!r.stage_on("qpu", malformed));
    let mut invalid_topology = topology;
    invalid_topology.edges.1.clear();
    r.set_topology(Some(&invalid_topology));
    assert!(!r.stage_on("qpu", inline_job(2, &[(0, 1)])));
}

fn assert_native_inline_rejected(r: &mut Router, mutate: impl FnOnce(&mut IsingProblem)) {
    let mut job = inline_job(2, &[(0, 1)]);
    if let Some(ising) = job.ising.as_mut() {
        mutate(ising);
    }
    assert!(!r.stage_on("qpu", job));
}

#[test]
fn native_inline_proof_rejects_invalid_coefficients_and_missing_graphs() {
    let topology = topo(vec![0, 1], vec![(0, 1)]);
    let mut r = Router::new();
    r.set_topology(Some(&topology));
    r.register_miner("qpu", native_caps(&topology));
    assert!(r.stage_on("qpu", inline_job(2, &[(0, 1)])));
    assert_native_inline_rejected(&mut r, |ising| {
        ising.encoding = quip_proto::v1::CoefficientEncoding::I8 as i32;
    });
    assert_native_inline_rejected(&mut r, |ising| ising.scale = 1);
    assert_native_inline_rejected(&mut r, |ising| ising.h.push(0));
    assert_native_inline_rejected(&mut r, |ising| ising.j.clear());
    assert_native_inline_rejected(&mut r, |ising| ising.j.push(0));
    assert_native_inline_rejected(&mut r, |ising| ising.graph = None);
    assert!(!r.stage_on("qpu", inline_job(2, &[(0, 0)])));
    assert!(!r.stage_on(
        "qpu",
        Job {
            kind: JobKind::IsingSample as i32,
            ..Job::default()
        }
    ));
}

#[test]
fn native_hash_jobs_and_leases_use_only_active_chain_hash() {
    let topology = topo(vec![0, 1], vec![(0, 1)]);
    let mut r = Router::new();
    r.register_miner(
        "m",
        MinerCaps {
            native_topology_hash: Some(vec![8; 32]),
            ..caps_lease()
        },
    );
    r.set_topology(Some(&topology));
    assert_graph_job_staging(&mut r, &topology, true, "active chain hash");
    let mut wrong = topology.clone();
    wrong.hash = vec![8; 32];
    assert_graph_job_staging(&mut r, &wrong, false, "native hash as job hash");
    r.set_topology(None);
    assert_graph_job_staging(&mut r, &topology, false, "no chain topology");
    r.set_topology(Some(&topology));
    assert!(r.update_capabilities(
        "m",
        MinerCaps {
            native_topology_hash: Some(vec![0; 31]),
            ..caps_lease()
        }
    ));
    assert_graph_job_staging(&mut r, &topology, false, "malformed native hash");
}

/// F6: with one capable miner, a deterministic reject must NOT re-stage
/// onto the rejecting miner (which would loop forever); it drops instead.
#[test]
fn refusal_fallback_still_excludes_the_rejecting_miner_and_drops_without_alternative() {
    for reason in [
        RejectReason::TopologyMismatch,
        RejectReason::TooLarge,
        RejectReason::Malformed,
    ] {
        let mut r = Router::new();
        r.register_miner("a", caps_ising());
        r.register_miner("b", caps_ising());
        r.on_reject("a", make_job(1, JobKind::IsingSample), reason as i32);
        assert_eq!(r.staged_len("a"), 0, "{reason:?}");
        assert_eq!(r.staged_len("b"), 1, "{reason:?}");
        let mut single = Router::new();
        single.register_miner("a", caps_ising());
        single.on_reject("a", make_job(1, JobKind::IsingSample), reason as i32);
        assert_eq!(single.staged_len("a"), 0, "{reason:?}");
        assert_eq!(single.unroutable.len(), 1, "{reason:?}");
    }
}
