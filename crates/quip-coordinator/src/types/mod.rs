//! Plain data shared across the crate. This module imports nothing from the
//! rest of the crate, so every other module may depend on it.

pub mod calibration;
pub mod family;
pub mod hex;
pub mod host;
pub mod keystore;
pub mod log;
pub mod miner;
pub mod order;
pub mod problem;
pub mod proof;
pub mod snapshot;
pub mod topology;
pub mod topology_spec;

/// Unix epoch milliseconds. A clock before the epoch reads as 0. A value past
/// `u64::MAX` saturates.
#[must_use]
pub(crate) fn now_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
