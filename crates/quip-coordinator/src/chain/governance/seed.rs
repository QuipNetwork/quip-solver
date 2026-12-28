//! Seeding a fresh chain: the topology and difficulty that `seed-chain`
//! registers, and the command itself.
//!
//! A chain with no `QuantumPow.DefaultTopology` accepts no proofs. `seed-chain`
//! seeds a fresh chain with the dimer1200 family topology: solver-core's live
//! recipe `x-w62-p1200` of `quip/twisted-ice-dimer` revision 1. The activation
//! calls are built in [`super::set_family`], and the Foundation motion that
//! carries them is in [`super::foundation`]. Runtimes before 120 are refused.

use crate::chain::codec::scale_types::{DifficultyConfig, EnergyBandScale};
pub use crate::chain::governance::common::{
    register_topology_call, ss58, SeedParams, SeedTopology, MIN_SEED_SPEC_VERSION,
    RUNTIME_MAX_EDGES, RUNTIME_MAX_NODES,
};
use crate::chain::governance::common::{ExistingDefault, FamilyOutcome};
use crate::chain::governance::set_family::apply_family;
use crate::chain::ChainError;

/// The energy band a fresh chain starts on. `quip-cpu-otsuka` reaches
/// -4,917,712 to -4,946,962 milli on dimer1200 in about two seconds per
/// four-salt lease, on both the live graph and the older Advantage2 graph. The
/// easy end sits above that so the first proof lands, and the hard end below
/// it so the controller has room to tighten.
pub const DEFAULT_ENERGY_BAND: EnergyBandScale = EnergyBandScale {
    hard_milli: -5_100_000,
    easy_milli: -4_800_000,
};

/// The difficulty a fresh chain starts at: a ceiling inside the band about
/// 80,000 milli above the measured solves, and one solution with no diversity
/// gate so a single CPU miner lands the first qblock. Raise the gates with
/// `set_difficulty` once more miners join.
pub const DEFAULT_SEED_DIFFICULTY: DifficultyConfig = DifficultyConfig {
    min_solutions: 1,
    max_energy_milli: -4_850_000,
    min_diversity_milli: 0,
};

// The band is ordered and the first ceiling sits inside it.
const _: () = {
    assert!(DEFAULT_ENERGY_BAND.hard_milli < DEFAULT_ENERGY_BAND.easy_milli);
    assert!(DEFAULT_SEED_DIFFICULTY.max_energy_milli > DEFAULT_ENERGY_BAND.hard_milli);
    assert!(DEFAULT_SEED_DIFFICULTY.max_energy_milli < DEFAULT_ENERGY_BAND.easy_milli);
};

/// `seed-chain`: seed a fresh chain, refusing one that already has a default.
///
/// # Errors
/// As [`apply_family`] with [`ExistingDefault::Refuse`].
pub async fn seed_chain(params: SeedParams) -> Result<FamilyOutcome, ChainError> {
    apply_family(&params, ExistingDefault::Refuse).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `parse_topology_spec` builds `Topology::hash` through the same canonical
    /// hash function as `legacy_hash`, and the hash ignores node and edge order.
    #[test]
    fn a_topology_spec_converts_to_a_seed_topology_with_the_same_hash() {
        for preset in crate::types::topology_spec::PRESET_NAMES {
            let text = crate::types::topology_spec::preset_spec(preset).unwrap();
            let spec = crate::types::topology_spec::parse_topology_spec(text).unwrap();
            let seed = SeedTopology::from_spec(&spec);
            assert_eq!(seed.nodes, spec.topology.nodes, "{preset}");
            assert_eq!(seed.edges, spec.topology.edge_pairs(), "{preset}");
            assert_eq!(seed.legacy_hash().to_vec(), spec.topology.hash, "{preset}");
        }
        let tiny = SeedTopology {
            nodes: vec![0, 1, 2],
            edges: vec![(0, 1), (1, 2)],
            allowed_h_milli: vec![0],
            allowed_j_milli: vec![-1000, 1000],
            allowed_spin_milli: vec![-1000, 1000],
        };
        let mut reordered = tiny.clone();
        reordered.nodes = vec![2, 0, 1];
        reordered.edges = vec![(1, 2), (0, 1)];
        assert_eq!(tiny.legacy_hash(), reordered.legacy_hash());
    }
}
