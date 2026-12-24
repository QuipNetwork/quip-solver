//! Capability index, per-miner staged queue, credit accounting, cancel, reject.

use crate::types::topology::Topology;
use ising_generators::Code;
use quip_proto::v1::{
    Capabilities, FamilyDescriptor, FamilySupport, GeneratorAlgorithm, Job, JobKind, RejectReason,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

mod eligibility;
mod queue;

pub(crate) use eligibility::job_topology_hash;
use eligibility::{check_capable, RoutingTopology};
use queue::{reject_reason_name, DropLog, MinerQueue, DROP_LOG_INTERVAL};

/// Capability envelope from the latest accepted miner advertisement.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MinerCaps {
    /// Backend name.
    pub backend: String,
    /// Sampling algorithm name.
    pub algorithm: String,
    /// Accepted job kinds. Empty means all kinds.
    pub supported_kinds: Vec<i32>,
    /// Maximum nodes. Zero is unbounded.
    pub max_nodes: u32,
    /// Maximum edges. Zero is unbounded.
    pub max_edges: u32,
    /// Maximum degree. None makes no claim. Some(0) is unbounded.
    pub max_degree: Option<u32>,
    /// Fingerprint of the native graph, independent of chain topology hashes.
    pub native_topology_hash: Option<Vec<u8>>,
    /// Feature names advertised by the miner.
    pub features: Vec<String>,
    /// Problem generators supported for leases.
    pub generators: Vec<i32>,
    /// Models kept in flight. Zero means unknown.
    pub stream_width: u32,
    /// Coefficient encodings accepted. Empty makes no claim.
    pub encodings: Vec<i32>,
    /// Largest local field in milli. None makes no claim. Some(0) is unbounded.
    pub max_local_field_milli: Option<u32>,
    /// Exact coefficient step in milli. None or Some(0) makes no claim.
    pub exact_resolution_milli: Option<u32>,
    /// Stable solver name across releases. Empty is not a pin target.
    pub solver_id: String,
    /// Families this solver generates from a lease.
    pub generated_families: Vec<FamilySupport>,
    /// Families this solver checks on an explicit job.
    pub accepted_families: Vec<FamilySupport>,
}

/// Why one miner cannot take one job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligible {
    /// A solver pin is set and this miner does not match it.
    NotPinned,
    /// The miner does not take this job kind.
    KindUnsupported,
    /// The miner does not advertise the lease generator.
    GeneratorUnsupported,
    /// The family support lists refuse the job with this code.
    Family(Code),
    /// The miner already rejected this family, revision, and parameter set.
    FamilyRejected,
    /// The job has more nodes than the miner allows.
    Nodes,
    /// The job has more edges than the miner allows.
    Edges,
    /// The job has a higher degree than the miner allows.
    Degree,
    /// The job does not fit the miner's native graph.
    NativeTopology,
    /// The job's coefficient encoding is not advertised.
    Encoding,
    /// The job's largest local field is above the miner's limit.
    LocalField,
    /// A coefficient is off the step of a solver that refuses to quantize.
    ExactResolution,
    /// A limit applies, but the job's form does not let the router check it.
    UnprovableLimit,
}

impl std::fmt::Display for Ineligible {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPinned => write!(f, "does not match the solver pin"),
            Self::KindUnsupported => write!(f, "job kind unsupported"),
            Self::GeneratorUnsupported => write!(f, "lease generator unsupported"),
            Self::Family(code) => write!(f, "family support refused: {code}"),
            Self::FamilyRejected => write!(f, "miner already rejected this family case"),
            Self::Nodes => write!(f, "too many nodes"),
            Self::Edges => write!(f, "too many edges"),
            Self::Degree => write!(f, "degree too high"),
            Self::NativeTopology => write!(f, "does not fit the native graph"),
            Self::Encoding => write!(f, "coefficient encoding unsupported"),
            Self::LocalField => write!(f, "local field too large"),
            Self::ExactResolution => write!(f, "coefficient off the exact resolution"),
            Self::UnprovableLimit => write!(f, "limit cannot be checked for this job form"),
        }
    }
}

/// One family, revision, and parameter set a miner rejected.
type FamilyCase = (String, u32, Vec<u8>);

fn family_case(descriptor: &FamilyDescriptor) -> FamilyCase {
    (
        descriptor.family_id.clone(),
        descriptor.revision,
        descriptor.params_digest.clone(),
    )
}

/// The descriptor a job carries: a lease's, or an explicit job's binding.
fn job_family(job: &Job) -> Option<&FamilyDescriptor> {
    if job.kind == JobKind::IsingGenerate as i32 {
        return job.generator.as_ref()?.family.as_ref();
    }
    job.ising.as_ref()?.family.as_ref()?.family.as_ref()
}

impl MinerCaps {
    /// Whether this miner takes `ISING_GENERATE` leases with the generator
    /// this coordinator issues. The upgrade guide sends leases only to a peer
    /// that advertises both.
    #[must_use]
    pub fn accepts_leases(&self) -> bool {
        self.supported_kinds
            .contains(&(JobKind::IsingGenerate as i32))
            && self
                .generators
                .contains(&(GeneratorAlgorithm::Blake3Chacha8V1 as i32))
    }

    /// Index a protocol-2 capability snapshot.
    #[must_use]
    pub fn from_capabilities(c: &Capabilities) -> Self {
        use quip_protocol::session::{algorithm_name, backend_name};
        Self {
            backend: backend_name(c.backend()).to_owned(),
            algorithm: algorithm_name(c.algorithm()).to_owned(),
            supported_kinds: c.supported_kinds.clone(),
            max_nodes: c.max_nodes,
            max_edges: c.max_edges,
            max_degree: c.max_degree,
            native_topology_hash: c.native_topology_hash.clone(),
            features: c.features.clone(),
            generators: c.generators.clone(),
            stream_width: c.stream_width,
            encodings: c.encodings.clone(),
            max_local_field_milli: c.max_local_field_milli,
            exact_resolution_milli: c.exact_resolution_milli,
            solver_id: c.solver_id.clone(),
            generated_families: c.generated_families.clone(),
            accepted_families: c.accepted_families.clone(),
        }
    }
}

/// Most mempool orders one miner may hold at once, staged or dispatched.
pub(crate) const MEMPOOL_SLOTS_PER_MINER: usize = 1;

/// Routes jobs to miners by capability, stages them, and gates dispatch on credits.
#[derive(Debug, Default)]
pub struct Router {
    miners: HashMap<String, MinerQueue>,
    topology: Option<RoutingTopology>,
    /// Jobs that could not be routed (no capable miner).
    pub unroutable: Vec<Job>,
    /// Per-miner warning drop counters behind [`DROP_LOG_INTERVAL`].
    drops: HashMap<String, DropLog>,
    /// Separate Overloaded totals so INFO windows cannot suppress real warnings.
    sit_outs: HashMap<String, DropLog>,
    /// Operator pin for family work: a miner id or a `solver_id`.
    solver_pin: Option<String>,
    /// Miners calibrating now. They get no job until calibration ends, and
    /// the credits they grant meanwhile keep counting.
    calibrating: HashSet<String>,
    /// Moves when a miner registers, retires, or its capabilities change.
    caps_epoch: u64,
    /// Mempool job id to the miner that holds it. The job is staged or
    /// dispatched. This map is the only count of mempool load.
    pub mempool_in_flight: HashMap<Vec<u8>, String>,
    /// Mempool jobs that left a miner and found no miner under the cap.
    mempool_cap_drops: Vec<Vec<u8>>,
}

impl Router {
    /// Empty router with no registered miners.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cache the active session graph for hash-job and lease routing.
    pub fn set_topology(&mut self, topology: Option<&Topology>) {
        self.topology = topology.and_then(RoutingTopology::new);
    }

    /// Limit family work to the miner with this id or `solver_id`. The pin
    /// narrows the candidates. It never admits a miner that cannot take the job.
    pub fn set_solver_pin(&mut self, pin: Option<String>) {
        self.solver_pin = pin;
    }

    /// Register (or re-register) a miner with the given capability envelope.
    pub fn register_miner(&mut self, miner_id: impl Into<String>, caps: MinerCaps) {
        let id = miner_id.into();
        match self.miners.get_mut(&id) {
            // Re-registration (e.g. a supervised restart of the same id): keep
            // any jobs re-staged onto this id while it was down — otherwise the
            // reclaim→re-route→re-handshake path silently drops them. Reset only
            // the volatile per-connection state and refresh caps.
            Some(q) => {
                q.caps = caps;
                q.granted_credits = 0;
                q.consumed_since_poll = 0;
                q.salts_since_poll = 0;
                q.unsupported_kinds.clear();
                q.rejected_families.clear();
            }
            None => {
                let _ = self.miners.insert(
                    id,
                    MinerQueue {
                        caps,
                        staged: VecDeque::new(),
                        granted_credits: 0,
                        consumed_since_poll: 0,
                        salts_since_poll: 0,
                        round_salts: 0,
                        completed: 0,
                        rejected: 0,
                        unsupported_kinds: HashSet::new(),
                        rejected_families: HashSet::new(),
                    },
                );
            }
        }
        self.caps_epoch = self.caps_epoch.saturating_add(1);
    }

    /// Miner-set generation. The feeder retries unfit orders when this moves.
    #[must_use]
    pub fn caps_epoch(&self) -> u64 {
        self.caps_epoch
    }

    /// Registered miners that are not calibrating.
    #[must_use]
    pub fn ready_miner_count(&self) -> usize {
        self.ready_miner_ids().len()
    }

    /// Registered miners that are not calibrating, in id order.
    #[must_use]
    pub fn ready_miner_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .miners
            .keys()
            .filter(|id| !self.calibrating.contains(id.as_str()))
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    /// Hold every job back from `miner_id` while it calibrates. Its staged
    /// jobs and granted credits stay, so dispatch resumes without a new grant
    /// once [`Router::end_calibration`] runs.
    pub fn begin_calibration(&mut self, miner_id: &str) {
        let _ = self.calibrating.insert(miner_id.to_owned());
    }

    /// Let `miner_id` take jobs again after its calibration.
    pub fn end_calibration(&mut self, miner_id: &str) {
        let _ = self.calibrating.remove(miner_id);
    }

    /// Stage `job` on a capable miner; returns the chosen `miner_id`, or `None`.
    pub fn route(&mut self, job: Job) -> Option<String> {
        self.route_excluding(job, None, true)
    }

    fn is_capable(&self, miner_id: &str, job: &Job) -> bool {
        self.miners
            .get(miner_id)
            .is_some_and(|q| self.check_miner(miner_id, q, job).is_ok())
    }

    /// Admission runs first, so an incompatible pinned miner reports why it
    /// cannot take the job instead of only reporting the pin.
    fn check_miner(&self, miner_id: &str, q: &MinerQueue, job: &Job) -> Result<(), Ineligible> {
        check_capable(q, job, self.topology.as_ref())?;
        let pinned_out = job_family(job).is_some()
            && self
                .solver_pin
                .as_deref()
                .is_some_and(|pin| pin != miner_id && pin != q.caps.solver_id);
        if pinned_out {
            return Err(Ineligible::NotPinned);
        }
        Ok(())
    }

    /// Each registered miner that cannot take `job`, with the reason, sorted
    /// by miner id.
    #[must_use]
    pub fn ineligible_reasons(&self, job: &Job) -> Vec<(String, Ineligible)> {
        let mut reasons = Vec::new();
        for (id, q) in &self.miners {
            if let Err(reason) = self.check_miner(id, q, job) {
                reasons.push((id.clone(), reason));
            }
        }
        reasons.sort_by(|a, b| a.0.cmp(&b.0));
        reasons
    }

    /// Mempool jobs `miner` holds, staged or dispatched.
    #[must_use]
    pub fn mempool_held(&self, miner: &str) -> usize {
        self.mempool_in_flight
            .values()
            .filter(|holder| holder.as_str() == miner)
            .count()
    }

    /// Whether a mempool move is waiting to clear its read.
    #[must_use]
    pub(crate) fn mempool_cap_drop_pending(&self, job_id: &[u8]) -> bool {
        self.mempool_cap_drops.iter().any(|id| id == job_id)
    }

    /// Mempool job ids that found no miner under the cap since the last take.
    pub(crate) fn take_mempool_cap_drops(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.mempool_cap_drops)
    }

    /// Shrink one miner's node cap without the reroute `update_capabilities`
    /// performs. Tests use this to reach [`Router::next_job`]'s reroute.
    #[cfg(test)]
    pub(crate) fn testing_set_max_nodes(&mut self, miner_id: &str, max_nodes: u32) {
        if let Some(queue) = self.miners.get_mut(miner_id) {
            queue.caps.max_nodes = max_nodes;
        }
    }

    /// Stage `job` on a capable miner other than `exclude`.
    ///
    /// A job in [`Self::mempool_in_flight`] lands only on a miner under
    /// [`MEMPOOL_SLOTS_PER_MINER`]. When no miner takes it, because no miner is
    /// capable or every capable miner is at that cap, the id is recorded for
    /// [`Self::take_mempool_cap_drops`] and the job is not parked. The feeder
    /// can read the order from the chain again.
    fn route_excluding(
        &mut self,
        job: Job,
        exclude: Option<&str>,
        warn_unroutable: bool,
    ) -> Option<String> {
        let job_id = job.job_id.clone();
        let tracked = self.mempool_in_flight.remove(&job_id).is_some();
        let mut capable: Vec<String> = self
            .miners
            .keys()
            .filter(|id| exclude != Some(id.as_str()) && self.is_capable(id, &job))
            .cloned()
            .collect();
        // A calibrating miner is the last choice: the job would wait for its
        // calibration to end.
        capable.sort_by(|a, b| {
            (self.calibrating.contains(a), a).cmp(&(self.calibrating.contains(b), b))
        });
        let chosen = if tracked {
            capable
                .into_iter()
                .find(|id| self.mempool_held(id) < MEMPOOL_SLOTS_PER_MINER)
        } else {
            capable.into_iter().next()
        };
        let mut pending = Some(job);
        if let Some(id) = chosen {
            if let Some(queue) = self.miners.get_mut(&id) {
                if let Some(staged) = pending.take() {
                    queue.staged.push_back(staged);
                }
            }
            if pending.is_none() {
                if tracked {
                    let _ = self.mempool_in_flight.insert(job_id, id.clone());
                }
                return Some(id);
            }
        }
        let job = pending?;
        if tracked {
            // No miner takes the mempool job. The caller clears the read.
            // The job is not parked.
            self.mempool_cap_drops.push(job_id);
            return None;
        }
        if warn_unroutable && job_family(&job).is_some() {
            tracing::warn!(
                reasons = ?self.ineligible_reasons(&job),
                pin = ?self.solver_pin,
                "no miner can take this family job"
            );
        }
        self.unroutable.push(job);
        None
    }

    /// Replace a live envelope and re-route queued jobs that no longer fit.
    /// Credits, counters, and jobs already dispatched stay intact.
    pub fn update_capabilities(&mut self, miner_id: &str, caps: MinerCaps) -> bool {
        let Some(q) = self.miners.get_mut(miner_id) else {
            return false;
        };
        let changed = q.caps != caps;
        q.caps = caps;
        q.unsupported_kinds.clear();
        q.rejected_families.clear();
        let staged = std::mem::take(&mut q.staged);
        for job in staged {
            if self.is_capable(miner_id, &job) {
                if let Some(q) = self.miners.get_mut(miner_id) {
                    q.staged.push_back(job);
                }
            } else {
                let _ = self.route_excluding(job, Some(miner_id), true);
            }
        }
        if changed {
            self.caps_epoch = self.caps_epoch.saturating_add(1);
        }
        true
    }

    /// Add `credits` to the miner's consumable credit pool.
    pub fn grant_credits(&mut self, miner_id: &str, credits: u32) {
        if let Some(q) = self.miners.get_mut(miner_id) {
            q.granted_credits = q.granted_credits.saturating_add(credits);
        }
    }

    /// Add salts a miner reported finished in a `LeaseDone`.
    pub fn record_lease_salts(&mut self, miner_id: &str, salts: u64) {
        if let Some(q) = self.miners.get_mut(miner_id) {
            q.salts_since_poll = q.salts_since_poll.saturating_add(salts);
        }
    }

    /// Add salts a miner finished for the current round.
    pub fn record_round_salts(&mut self, miner_id: &str, salts: u64) {
        if let Some(q) = self.miners.get_mut(miner_id) {
            q.round_salts = q.round_salts.saturating_add(salts);
        }
    }

    /// Salts `miner_id` finished for the current round. 0 if unknown.
    #[must_use]
    pub fn round_salts(&self, miner_id: &str) -> u64 {
        self.miners.get(miner_id).map_or(0, |q| q.round_salts)
    }

    /// Start every miner's round salt count from zero.
    pub fn reset_round_salts(&mut self) {
        for q in self.miners.values_mut() {
            q.round_salts = 0;
        }
    }

    /// Read and reset the finished-salt count since the last call.
    pub fn take_lease_salts(&mut self, miner_id: &str) -> u64 {
        self.miners
            .get_mut(miner_id)
            .map_or(0, |q| std::mem::take(&mut q.salts_since_poll))
    }

    /// Dispatch a compatible staged job, spending one credit only on dispatch.
    /// A calibrating miner gets none, and keeps its credits.
    pub fn next_job(&mut self, miner_id: &str) -> Option<Job> {
        if self.calibrating.contains(miner_id) {
            return None;
        }
        loop {
            let job = {
                let q = self.miners.get_mut(miner_id)?;
                if q.granted_credits == 0 {
                    return None;
                }
                q.staged.pop_front()?
            };
            if !self.is_capable(miner_id, &job) {
                let _ = self.route_excluding(job, Some(miner_id), true);
                continue;
            }
            let q = self.miners.get_mut(miner_id)?;
            q.granted_credits -= 1;
            q.consumed_since_poll = q.consumed_since_poll.saturating_add(1);
            return Some(job);
        }
    }

    /// Read and reset the jobs-consumed counter for `miner_id` — the feeder's
    /// per-poll drain sample. Returns 0 for an unknown miner or an idle poll.
    pub fn take_consumed(&mut self, miner_id: &str) -> u32 {
        self.miners
            .get_mut(miner_id)
            .map_or(0, |q| std::mem::take(&mut q.consumed_since_poll))
    }

    /// Record that `miner_id` finished a job with a `Result` or `LeaseDone`.
    pub fn record_completion(&mut self, miner_id: &str) {
        if let Some(q) = self.miners.get_mut(miner_id) {
            q.completed = q.completed.saturating_add(1);
        }
    }

    /// Record that `miner_id` answered a job with a `Reject`.
    pub fn record_reject(&mut self, miner_id: &str) {
        if let Some(q) = self.miners.get_mut(miner_id) {
            q.rejected = q.rejected.saturating_add(1);
        }
    }

    /// Jobs `miner_id` has rejected since it registered. 0 if unknown.
    #[must_use]
    pub fn jobs_rejected(&self, miner_id: &str) -> u64 {
        self.miners.get(miner_id).map_or(0, |q| q.rejected)
    }

    /// Jobs `miner_id` has finished since it registered. 0 if unknown.
    ///
    /// The heartbeat prints this total and the delta since the last
    /// heartbeat. Feeder polls do not reset it.
    #[must_use]
    pub fn jobs_completed(&self, miner_id: &str) -> u64 {
        self.miners.get(miner_id).map_or(0, |q| q.completed)
    }

    /// Handle a miner reject: mark unsupported kinds, re-route to a *different*
    /// capable miner.
    ///
    /// Re-routing excludes the rejecting miner: for a deterministic reject
    /// (`Malformed`, `Expired`, `TopologyMissing`/`Mismatch`) the same job on the
    /// same miner fails again, and since the rejection grants its own replacement
    /// credit it would loop forever with a single miner. If no other miner can
    /// take it, the job lands in `unroutable` (dropped) rather than spinning.
    /// A mempool job is not parked: its slot frees. When only the rejecting
    /// miner could take it, the read is forgotten for an
    /// [`RejectReason::Overloaded`] reject and kept for any other reason.
    pub fn on_reject(&mut self, miner_id: &str, job: Job, reason: i32) {
        if let Some(q) = self.miners.get_mut(miner_id) {
            // A family refusal covers that case only, so the miner keeps its
            // legacy work and every other family.
            match job_family(&job) {
                Some(descriptor) => {
                    if reason == RejectReason::UnsupportedKind as i32
                        || reason == RejectReason::FamilyUnsupported as i32
                        || reason == RejectReason::TooLarge as i32
                    {
                        let _ = q.rejected_families.insert(family_case(descriptor));
                    }
                }
                None => {
                    if reason == RejectReason::UnsupportedKind as i32 {
                        let _ = q.unsupported_kinds.insert(job.kind);
                    }
                }
            }
        }
        let overloaded = reason == RejectReason::Overloaded as i32;
        let job_id = job.job_id.clone();
        let alternative = self
            .miners
            .keys()
            .any(|id| id != miner_id && self.is_capable(id, &job));
        if self
            .route_excluding(job, Some(miner_id), !overloaded)
            .is_none()
        {
            if !overloaded && !alternative {
                // Only the rejecting miner could take this mempool job, and
                // the reject is deterministic. The read stays recorded.
                self.mempool_cap_drops.retain(|id| id != &job_id);
            }
            tracing::debug!(
                miner = %miner_id,
                reason = %reject_reason_name(reason),
                "rejected job has no alternative capable miner; dropping"
            );
            self.note_drop(miner_id, reason);
        }
    }

    /// Count one dropped job, and log the total no more than once per
    /// [`DROP_LOG_INTERVAL`] per miner. Deliberate sit-outs use INFO.
    ///
    /// The first drop after a quiet period reports immediately, so a one-off
    /// still surfaces; a flood collapses into one line carrying the count.
    fn note_drop(&mut self, miner_id: &str, reason: i32) {
        let now = Instant::now();
        let logs = if reason == RejectReason::Overloaded as i32 {
            &mut self.sit_outs
        } else {
            &mut self.drops
        };
        let dropped = match logs.get_mut(miner_id) {
            Some(log) if now.duration_since(log.last_log) < DROP_LOG_INTERVAL => {
                log.since_log += 1;
                return;
            }
            Some(log) => {
                let dropped = log.since_log + 1;
                log.since_log = 0;
                log.last_log = now;
                dropped
            }
            None => {
                let _ = logs.insert(
                    miner_id.to_string(),
                    DropLog {
                        since_log: 0,
                        last_log: now,
                    },
                );
                1
            }
        };
        if reason == RejectReason::Overloaded as i32 {
            tracing::info!(
                miner = %miner_id,
                reason = %reject_reason_name(reason),
                jobs_not_mined = dropped,
                window_s = DROP_LOG_INTERVAL.as_secs(),
                "miner declined jobs as overloaded (sitting the round out or busy); not mined"
            );
        } else {
            tracing::warn!(
                miner = %miner_id,
                reason = %reject_reason_name(reason),
                dropped,
                window_s = DROP_LOG_INTERVAL.as_secs(),
                "rejected jobs have no alternative capable miner; dropping"
            );
        }
    }

    /// Drop staged `PoW` jobs where `0 < generation <= max_generation`.
    /// Mempool jobs (`generation == 0`) are preserved. Returns how many jobs
    /// were dropped.
    pub fn cancel(&mut self, max_generation: u64) -> usize {
        let mut dropped = 0;
        for q in self.miners.values_mut() {
            let before = q.staged.len();
            q.staged
                .retain(|j| j.generation == 0 || j.generation > max_generation);
            dropped += before.saturating_sub(q.staged.len());
        }
        dropped
    }

    /// Return all outstanding + staged jobs for a miner (e.g. on crash re-queue).
    pub fn reclaim(&mut self, miner_id: &str) -> Vec<Job> {
        if let Some(q) = self.miners.get_mut(miner_id) {
            q.granted_credits = 0;
            return q.staged.drain(..).collect();
        }
        Vec::new()
    }

    /// Remove a miner the supervisor has given up on, and return its staged
    /// queue. An unknown id returns an empty list.
    pub fn remove_miner(&mut self, miner_id: &str) -> Vec<Job> {
        let _ = self.calibrating.remove(miner_id);
        let Some(queue) = self.miners.remove(miner_id) else {
            return Vec::new();
        };
        self.caps_epoch = self.caps_epoch.saturating_add(1);
        queue.staged.into_iter().collect()
    }

    /// Capability envelope for a registered miner, if any.
    #[must_use]
    pub fn caps(&self, miner_id: &str) -> Option<&MinerCaps> {
        self.miners.get(miner_id).map(|q| &q.caps)
    }

    /// Number of jobs currently staged for `miner_id` (0 if unknown).
    #[must_use]
    pub fn staged_len(&self, miner_id: &str) -> usize {
        self.miners.get(miner_id).map_or(0, |q| q.staged.len())
    }

    /// Registered miner ids, sorted for deterministic iteration (the feeder
    /// walks them to top each up to buffer depth).
    #[must_use]
    pub fn miner_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.miners.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Miner whose staged queue holds `job_id`, if any.
    #[must_use]
    pub fn staged_miner(&self, job_id: &[u8]) -> Option<String> {
        self.miners.iter().find_map(|(id, queue)| {
            queue
                .staged
                .iter()
                .any(|job| job.job_id == job_id)
                .then(|| id.clone())
        })
    }

    /// Stage a job on a specific capable miner.
    pub fn stage_on(&mut self, miner_id: &str, job: Job) -> bool {
        if !self.is_capable(miner_id, &job) {
            return false;
        }
        if let Some(q) = self.miners.get_mut(miner_id) {
            q.staged.push_back(job);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests;
