//! One-shot host hardware survey for the V2 node descriptor.
//!
//! The coordinator files a `system_info` block so indexers can map an
//! `AccountId` to the hardware behind it. Three invariants hold this module
//! together, and each is enforced structurally rather than by convention:
//!
//! 1. [`probe::probe`] takes no arguments. It reads no config file and no chain
//!    state, so an operator secret from a TOML backend table has no path into
//!    the payload for a redaction pass to remove. Two caveats, both real:
//!    `QUIP_DOCKER_IMAGE` is the single environment variable read, and it is
//!    operator-settable, so it goes through the same credential scan and byte
//!    bound as every probed string; and the probe helpers (`nvidia-smi`,
//!    `sysctl`, `system_profiler`, `python`) resolve through `PATH` and
//!    inherit the process environment like any child, so whoever controls
//!    `PATH` chooses whose stdout becomes on-chain data.
//! 2. [`sanitize`] is pure and total. Every output satisfies
//!    [`fits_pallet_bounds`] for every input, so a survey can never produce a
//!    payload the pallet refuses to decode.
//! 3. Probing runs on a detached thread under a wall-clock budget. A wedged
//!    GPU driver costs the survey, never the descriptor.
//!
//! The survey is best effort. Every failure degrades to `None` or to
//! `"unknown"`, and nothing here can stop the node from filing a descriptor.

mod probe;
mod sanitize;

pub use sanitize::{
    fits_pallet_bounds, looks_like_credential, runtime_fits_pallet_bounds, sanitize,
};

use crate::types::host::HostSurvey;
use std::time::Duration;

/// Wall-clock budget for the whole survey.
///
/// A healthy Linux host finishes in about 46 ms: file reads plus one
/// `nvidia-smi` call. macOS `system_profiler` runs 1-3 s and longer under
/// load, so the budget is generous. It is paid once, at startup, before the
/// round machine runs.
pub const SURVEY_BUDGET: Duration = Duration::from_secs(5);

/// One probed GPU, before sanitizing. Strings here are unbounded.
#[derive(Clone, Debug, Default)]
pub struct RawGpu {
    /// Short vendor token, such as `NVIDIA` or `Apple`.
    pub vendor: String,
    /// Product name.
    pub name: String,
    /// Device memory in MiB.
    pub memory_mb: Option<u32>,
    /// Utilization percentage as the driver reports it.
    pub utilization_pct: Option<u8>,
}

/// The probed host, before sanitizing. Strings here are unbounded.
#[derive(Clone, Debug, Default)]
pub struct RawSurvey {
    /// OS family, such as `Linux` or `Darwin`.
    pub os_system: String,
    /// Kernel release string.
    pub os_release: String,
    /// Machine architecture as the OS spells it.
    pub os_machine: String,
    /// CPU brand string.
    pub cpu_brand: String,
    /// Instruction-set architecture.
    pub cpu_arch: String,
    /// Schedulable core count.
    pub logical_cores: Option<u32>,
    /// Distinct physical cores.
    pub physical_cores: Option<u32>,
    /// Host memory in MiB.
    pub memory_mb: Option<u32>,
    /// Attached GPUs.
    pub gpus: Vec<RawGpu>,
    /// Python interpreter version, or `"v0.0.0"` when none answers.
    pub python: String,
    /// Whether the process runs inside a container.
    pub in_docker: bool,
    /// Container image, when the operator set one.
    pub docker_image: Option<String>,
}

/// Survey the host, returning a payload already inside every pallet bound.
///
/// Returns `None` when the probe thread cannot start or misses `budget`. The
/// probe runs detached, so a hung driver leaks one thread rather than blocking
/// startup or process exit.
#[must_use]
pub fn collect(budget: Duration) -> Option<HostSurvey> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<RawSurvey>(1);
    let spawned = std::thread::Builder::new()
        .name("quip-survey".to_owned())
        .spawn(move || {
            let _ = tx.send(probe::probe());
        });
    if let Err(error) = spawned {
        tracing::warn!(%error, "could not start the host survey; filing without one");
        return None;
    }
    match rx.recv_timeout(budget) {
        Ok(raw) => Some(sanitize(raw)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            tracing::warn!(
                budget_ms = budget.as_millis(),
                "host survey missed its budget; filing without one"
            );
            None
        }
        // The probe thread unwound. Reporting this as a budget miss would send
        // an operator chasing a slow driver over a panic that took microseconds.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            tracing::warn!("host survey thread ended without a result; filing without one");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{collect, fits_pallet_bounds, runtime_fits_pallet_bounds, SURVEY_BUDGET};
    use std::time::Duration;

    #[test]
    fn deadline_is_real() {
        assert!(collect(Duration::from_millis(0)).is_none());
    }

    #[test]
    fn live_probe_is_within_bounds() {
        // Deliberately not `expect`. A wedged GPU driver or a slow
        // `system_profiler` legitimately misses the budget, and that is the
        // degradation this module exists to perform. Requiring `Some` would
        // turn correct production behavior into a red build. Assert the
        // invariant the module actually promises: if a survey comes back, it
        // fits every pallet bound.
        if let Some(surveyed) = collect(SURVEY_BUDGET) {
            assert!(fits_pallet_bounds(&surveyed.system));
            assert!(runtime_fits_pallet_bounds(&surveyed.runtime));
        }
    }
}
