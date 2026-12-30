//! Capability, shape, family-binding, and native-topology eligibility checks.

use super::queue::MinerQueue;
use super::{family_case, job_family, Ineligible, MinerCaps};
use crate::types::topology::Topology;
use ising_generators::Code;
use quip_proto::v1::{
    ising_problem, GeneratorAlgorithm, IsingProblem, IsingProblemGenerator, Job, JobKind,
};
use quip_protocol::family::support_code;
use std::collections::{HashMap, HashSet};

/// Feature name of a solver that refuses a coefficient it cannot represent.
const EXACT_COEFFICIENTS_FEATURE: &str = "exact-coefficients";

#[derive(Debug)]
pub(super) struct RoutingTopology {
    hash: Vec<u8>,
    n_nodes: u32,
    n_edges: u32,
    max_degree: u32,
    native_hash: [u8; 32],
    nodes: HashSet<u32>,
    edges: HashSet<(u32, u32)>,
}

impl RoutingTopology {
    pub(super) fn new(topology: &Topology) -> Option<Self> {
        if topology.edges.0.len() != topology.edges.1.len() {
            return None;
        }
        let nodes: HashSet<u32> = topology.nodes.iter().copied().collect();
        if nodes.len() != topology.nodes.len()
            || topology
                .edges
                .0
                .iter()
                .zip(&topology.edges.1)
                .any(|(u, v)| u == v || !nodes.contains(u) || !nodes.contains(v))
        {
            return None;
        }
        let pairs = topology.edge_pairs();
        Some(Self {
            hash: topology.hash.clone(),
            n_nodes: u32::try_from(topology.nodes.len()).ok()?,
            n_edges: u32::try_from(pairs.len()).ok()?,
            max_degree: maximum_degree(pairs.iter().copied()),
            native_hash: crate::types::topology::native_topology_hash(&topology.nodes, &pairs)?,
            nodes,
            edges: pairs
                .into_iter()
                .map(|(u, v)| (u.min(v), u.max(v)))
                .collect(),
        })
    }
}

fn maximum_degree(edges: impl Iterator<Item = (u32, u32)>) -> u32 {
    let mut degrees: HashMap<u32, u32> = HashMap::new();
    for (u, v) in edges {
        for node in [u, v] {
            let degree = degrees.entry(node).or_default();
            *degree = degree.saturating_add(1);
        }
    }
    degrees.values().copied().max().unwrap_or(0)
}

pub(super) fn check_capable(
    q: &MinerQueue,
    job: &Job,
    topology: Option<&RoutingTopology>,
) -> Result<(), Ineligible> {
    let kind = job.kind;
    if q.unsupported_kinds.contains(&kind)
        || (!q.caps.supported_kinds.is_empty() && !q.caps.supported_kinds.contains(&kind))
    {
        return Err(Ineligible::KindUnsupported);
    }
    if job_family(job).is_some_and(|d| q.rejected_families.contains(&family_case(d))) {
        return Err(Ineligible::FamilyRejected);
    }
    let is_lease = kind == JobKind::IsingGenerate as i32;
    if is_lease {
        check_lease_generator(&q.caps, job.generator.as_ref())?;
    }
    // A family lease is bounded by its revision's declared sizes, which the
    // solver checks at admission. The base topology does not bound it.
    if !(is_lease && job_family(job).is_some()) {
        check_shape(&q.caps, job, topology)?;
    }
    if !is_lease {
        if let Some(ising) = job.ising.as_ref().filter(|i| job_family_bound(i)) {
            check_bound_job(&q.caps, ising)?;
        }
    }
    if native_compatible(&q.caps, job, topology) {
        Ok(())
    } else {
        Err(Ineligible::NativeTopology)
    }
}

fn job_family_bound(ising: &IsingProblem) -> bool {
    ising.family.as_ref().is_some_and(|b| b.family.is_some())
}

fn check_shape(
    caps: &MinerCaps,
    job: &Job,
    topology: Option<&RoutingTopology>,
) -> Result<(), Ineligible> {
    if caps.max_nodes > 0 && job_node_count(job, topology) > caps.max_nodes {
        return Err(Ineligible::Nodes);
    }
    if caps.max_edges > 0 && job_edge_count(job, topology) > caps.max_edges {
        return Err(Ineligible::Edges);
    }
    if let Some(limit) = caps.max_degree.filter(|&limit| limit > 0) {
        if job_max_degree(job, topology).is_some_and(|degree| degree > limit) {
            return Err(Ineligible::Degree);
        }
    }
    Ok(())
}

/// The lease's own generator must be advertised, and a family lease needs a
/// matching `generated_families` entry.
fn check_lease_generator(
    caps: &MinerCaps,
    generator: Option<&IsingProblemGenerator>,
) -> Result<(), Ineligible> {
    let Some(generator) = generator else {
        return Err(Ineligible::GeneratorUnsupported);
    };
    if !caps.generators.contains(&generator.algorithm) {
        return Err(Ineligible::GeneratorUnsupported);
    }
    if generator.algorithm != GeneratorAlgorithm::FamilyChacha8V1 as i32 {
        return Ok(());
    }
    let Some(descriptor) = generator.family.as_ref() else {
        return Err(Ineligible::Family(Code::DescriptorMissing));
    };
    match support_code(
        &caps.generated_families,
        &descriptor.family_id,
        descriptor.revision,
        &descriptor.params_digest,
    ) {
        Some(code) => Err(Ineligible::Family(code)),
        None => Ok(()),
    }
}

/// An explicit job with a family binding. Codes 5 and 6 mean the solver is a
/// generic solver for this job and solves the plain model (FAM-65).
fn check_bound_job(caps: &MinerCaps, ising: &IsingProblem) -> Result<(), Ineligible> {
    let descriptor = ising.family.as_ref().and_then(|b| b.family.as_ref());
    if let Some(descriptor) = descriptor {
        let code = support_code(
            &caps.accepted_families,
            &descriptor.family_id,
            descriptor.revision,
            &descriptor.params_digest,
        );
        if let Some(code @ Code::ParamsRestricted) = code {
            return Err(Ineligible::Family(code));
        }
    }
    if !caps.encodings.is_empty() && !caps.encodings.contains(&ising.encoding) {
        return Err(Ineligible::Encoding);
    }
    let field_limit = caps.max_local_field_milli.filter(|&limit| limit > 0);
    let step = caps
        .exact_resolution_milli
        .filter(|&step| step > 0)
        .filter(|_| {
            caps.features
                .iter()
                .any(|f| f == EXACT_COEFFICIENTS_FEATURE)
        });
    if field_limit.is_none() && step.is_none() {
        return Ok(());
    }
    let Some((h, j, edges)) = milli_coefficients(ising) else {
        return Err(Ineligible::UnprovableLimit);
    };
    if let Some(step) = step.map(i64::from) {
        for value in h.iter().chain(&j) {
            if i64::from(*value) % step != 0 {
                return Err(Ineligible::ExactResolution);
            }
        }
    }
    if let Some(limit) = field_limit {
        if largest_local_field(&h, &j, edges) > u64::from(limit) {
            return Err(Ineligible::LocalField);
        }
    }
    Ok(())
}

/// Coefficients of an inline-graph `I32` problem at milli scale.
fn milli_coefficients(
    ising: &IsingProblem,
) -> Option<(Vec<i32>, Vec<i32>, &quip_proto::v1::EdgeList)> {
    let Some(ising_problem::Graph::Edges(edges)) = ising.graph.as_ref() else {
        return None;
    };
    let (h, j) = crate::types::problem::problem_milli(ising).ok()?;
    (edges.u.len() == edges.v.len() && j.len() == edges.u.len()).then_some((h, j, edges))
}

/// The maximum over nodes of `|h_i| + sum_j |J_ij|`, in milli. A node outside
/// `h` still collects its couplings, so a malformed job cannot hide field.
fn largest_local_field(h: &[i32], j: &[i32], edges: &quip_proto::v1::EdgeList) -> u64 {
    let mut field: HashMap<u32, u64> = HashMap::new();
    for (node, value) in (0u32..).zip(h) {
        let _ = field.insert(node, u64::from(value.unsigned_abs()));
    }
    for ((u, v), value) in edges.u.iter().zip(&edges.v).zip(j) {
        for node in [*u, *v] {
            let entry = field.entry(node).or_default();
            *entry = entry.saturating_add(u64::from(value.unsigned_abs()));
        }
    }
    field.into_values().max().unwrap_or(0)
}

fn native_compatible(caps: &MinerCaps, job: &Job, topology: Option<&RoutingTopology>) -> bool {
    let Some(native_hash) = caps.native_topology_hash.as_ref() else {
        return true;
    };
    if native_hash.len() != 32 {
        return false;
    }
    if job.kind == JobKind::IsingGenerate as i32 {
        return job_topology(job, topology).is_some();
    }
    let Some(ising) = job.ising.as_ref() else {
        return false;
    };
    match ising.graph.as_ref() {
        Some(ising_problem::Graph::TopologyHash(hash)) => topology.is_some_and(|t| t.hash == *hash),
        Some(ising_problem::Graph::Edges(edges)) => {
            inline_edges_native_compatible(native_hash, job, ising, edges, topology)
        }
        None => false,
    }
}

fn inline_edges_native_compatible(
    native_hash: &[u8],
    job: &Job,
    ising: &IsingProblem,
    edges: &quip_proto::v1::EdgeList,
    topology: Option<&RoutingTopology>,
) -> bool {
    let Some(topology) = topology else {
        return false;
    };
    if native_hash != topology.native_hash.as_slice() {
        return false;
    }
    if edges.u.len() != edges.v.len() {
        return false;
    }
    if ising.encoding != quip_proto::v1::CoefficientEncoding::I32 as i32
        || ising.scale != crate::types::problem::MILLI_SCALE
    {
        return false;
    }
    if !ising.h.len().is_multiple_of(4) || ising.j.len() != edges.u.len().saturating_mul(4) {
        return false;
    }
    let n_nodes = job_node_count(job, Some(topology));
    if !(0..n_nodes).all(|node| topology.nodes.contains(&node)) {
        return false;
    }
    edges.u.iter().zip(&edges.v).all(|(&u, &v)| {
        u < n_nodes && v < n_nodes && u != v && topology.edges.contains(&(u.min(v), u.max(v)))
    })
}

/// The topology hash a job names, or `None` when its graph is inline.
pub(crate) fn job_topology_hash(job: &Job) -> Option<&[u8]> {
    if job.kind == JobKind::IsingGenerate as i32 {
        return Some(job.generator.as_ref()?.topology_hash.as_slice());
    }
    match job.ising.as_ref()?.graph.as_ref()? {
        ising_problem::Graph::TopologyHash(hash) => Some(hash.as_slice()),
        ising_problem::Graph::Edges(_) => None,
    }
}

fn job_topology<'a>(
    job: &Job,
    topology: Option<&'a RoutingTopology>,
) -> Option<&'a RoutingTopology> {
    let hash = job_topology_hash(job)?;
    topology.filter(|t| t.hash.as_slice() == hash)
}

fn job_node_count(job: &Job, topology: Option<&RoutingTopology>) -> u32 {
    if job.kind == JobKind::IsingGenerate as i32 {
        return job_topology(job, topology).map_or(0, |t| t.n_nodes);
    }
    job.ising.as_ref().map_or(0, |ising| {
        u32::try_from(ising.h.len() / 4).unwrap_or(u32::MAX)
    })
}

fn job_edge_count(job: &Job, topology: Option<&RoutingTopology>) -> u32 {
    if job.kind == JobKind::IsingGenerate as i32 {
        return job_topology(job, topology).map_or(0, |t| t.n_edges);
    }
    let Some(ising) = job.ising.as_ref() else {
        return 0;
    };
    let count = match ising.graph.as_ref() {
        Some(ising_problem::Graph::Edges(edges)) => edges.u.len(),
        Some(ising_problem::Graph::TopologyHash(_)) | None => ising.j.len() / 4,
    };
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn job_max_degree(job: &Job, topology: Option<&RoutingTopology>) -> Option<u32> {
    if let Some(topology) = job_topology(job, topology) {
        return Some(topology.max_degree);
    }
    let ising = job.ising.as_ref()?;
    match ising.graph.as_ref() {
        Some(ising_problem::Graph::Edges(edges)) => {
            if edges.u.len() != edges.v.len() {
                return None;
            }
            Some(maximum_degree(
                edges.u.iter().copied().zip(edges.v.iter().copied()),
            ))
        }
        Some(ising_problem::Graph::TopologyHash(_)) => None,
        None => ising.j.is_empty().then_some(0),
    }
}
