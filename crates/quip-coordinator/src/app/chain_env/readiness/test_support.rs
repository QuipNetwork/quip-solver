//! Fixtures shared by the readiness step tests.

use crate::config::DescriptorParams;
use crate::types::miner::{MinerKind, MinerSpecScale};
use crate::types::snapshot::MiningSnapshot;

pub(super) fn snap() -> MiningSnapshot {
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

pub(super) fn account() -> [u8; 32] {
    [0xab; 32]
}

pub(super) fn named_descriptor() -> DescriptorParams {
    DescriptorParams {
        node_name: Some("Tesla".into()),
        public_host: Some("96.233.112.201".into()),
        rpc_endpoints: vec!["ws://127.0.0.1:9944".into()],
        miners: vec![
            MinerSpecScale {
                kind: MinerKind::Cpu,
                label: Some(b"cpu-0".to_vec()),
                backend: Some(b"cpu".to_vec()),
                device_id: None,
            },
            MinerSpecScale {
                kind: MinerKind::Metal,
                label: Some(b"metal-0".to_vec()),
                backend: Some(b"metal".to_vec()),
                device_id: None,
            },
        ],
        ..DescriptorParams::default()
    }
}
