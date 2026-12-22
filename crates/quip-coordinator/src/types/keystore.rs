//! The name of the signer keystore passphrase variable.
//!
//! It lives here, not in `chain::codec::keystore`, because the miner spawn
//! code removes the variable from each miner environment, and `miner` may not
//! import `chain`.

/// The environment variable that holds the keystore passphrase.
pub const PASSPHRASE_ENV: &str = "QUIP_KEYSTORE_PASSPHRASE";
