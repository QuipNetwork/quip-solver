//! `quip-coordinator keygen` — create a signer keystore.
//!
//! The keystore holds a 32-byte master seed, plain or encrypted (see
//! `chain::codec::keystore`). `chain::codec::extrinsic::load_hybrid_pair`
//! reads that seed and derives the hybrid sr25519 plus FN-DSA-512 pair from
//! it, so the seed is the only secret on disk.

use crate::chain::codec::keystore::{
    encode_keystore_with_cost, KdfCost, DEFAULT_COST, PASSPHRASE_ENV,
};
use quip_protocol::session::ExitCode;
use std::fmt;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode as StdExitCode;

#[derive(clap::Args, Debug)]
pub(crate) struct KeygenArgs {
    /// Destination path for the keystore JSON.
    #[arg(long)]
    pub(crate) out: PathBuf,
    /// Encrypt the keystore with the passphrase in `QUIP_KEYSTORE_PASSPHRASE`.
    #[arg(long)]
    pub(crate) encrypt: bool,
}

#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "CLI binary reports keystore path to stdout and errors to stderr"
)]
pub(crate) fn run_keygen_cli(args: &KeygenArgs) -> StdExitCode {
    let passphrase = if args.encrypt {
        match std::env::var(PASSPHRASE_ENV) {
            Ok(p) if !p.is_empty() => Some(p),
            _ => {
                eprintln!("error: --encrypt needs {PASSPHRASE_ENV}");
                return StdExitCode::from(ExitCode::ConfigInvalid as u8);
            }
        }
    } else {
        None
    };
    match write_keystore(&args.out, passphrase.as_deref()) {
        Ok(()) => {
            println!("wrote keystore to {}", args.out.display());
            StdExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            StdExitCode::from(ExitCode::ConfigInvalid as u8)
        }
    }
}

/// Why [`write_keystore`] could not produce a keystore.
#[derive(Debug)]
pub enum KeygenError {
    /// The target file already exists. Never overwrite a key.
    Exists(PathBuf),
    /// The keystore could not be created or written.
    Io(std::io::Error),
    /// The system randomness source failed.
    Random(getrandom::Error),
    /// The seed could not be encoded as an encrypted keystore.
    Encrypt(String),
}

impl fmt::Display for KeygenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exists(p) => write!(
                f,
                "{} already exists; refusing to overwrite an existing keystore",
                p.display()
            ),
            Self::Io(e) => write!(f, "cannot write keystore: {e}"),
            Self::Random(e) => write!(f, "cannot read system randomness: {e}"),
            Self::Encrypt(e) => write!(f, "cannot encrypt keystore: {e}"),
        }
    }
}

impl std::error::Error for KeygenError {}

/// Write a fresh keystore to `out`.
///
/// `None` writes the plain format. `Some(passphrase)` writes the encrypted
/// format. Fails if `out` exists. On unix the file is created with mode 0600,
/// set at creation time rather than afterwards so the seed is never briefly
/// readable by other users.
///
/// # Errors
///
/// Returns [`KeygenError::Exists`] if `out` is already present,
/// [`KeygenError::Random`] if the system randomness source fails,
/// [`KeygenError::Encrypt`] if the encrypted format cannot be produced, and
/// [`KeygenError::Io`] for any other filesystem failure.
pub fn write_keystore(out: &Path, passphrase: Option<&str>) -> Result<(), KeygenError> {
    write_keystore_with_cost(out, passphrase, &DEFAULT_COST)
}

pub(crate) fn write_keystore_with_cost(
    out: &Path,
    passphrase: Option<&str>,
    cost: &KdfCost,
) -> Result<(), KeygenError> {
    if out.exists() {
        return Err(KeygenError::Exists(out.to_path_buf()));
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(KeygenError::Io)?;
        }
    }

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(KeygenError::Random)?;
    // Encode before the file exists, so a failed encryption leaves no file.
    let body = encode_keystore_with_cost(&seed, passphrase, cost).map_err(KeygenError::Encrypt)?;

    let mut opts = std::fs::OpenOptions::new();
    let _ = opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = opts.mode(0o600);
    }

    let mut file = opts.open(out).map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            KeygenError::Exists(out.to_path_buf())
        } else {
            KeygenError::Io(e)
        }
    })?;

    file.write_all(body.as_bytes()).map_err(KeygenError::Io)?;
    file.sync_all().map_err(KeygenError::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    fn temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("quip-keygen-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn read_seed_hex(path: &Path) -> String {
        let mut text = String::new();
        let mut f = std::fs::File::open(path).expect("keystore should exist");
        let _ = f
            .read_to_string(&mut text)
            .expect("keystore should be text");
        let v: serde_json::Value = serde_json::from_str(&text).expect("keystore should be json");
        v.get("master_seed_hex")
            .and_then(serde_json::Value::as_str)
            .expect("master_seed_hex should be a string")
            .to_string()
    }

    #[test]
    fn writes_a_random_owner_only_loadable_seed_and_never_overwrites() {
        let a = temp_path("a");
        let b = temp_path("b");
        write_keystore(&a, None).expect("first keygen should succeed");
        write_keystore(&b, None).expect("second keygen should succeed");

        let hex = read_seed_hex(&a);
        assert_eq!(hex.len(), 64, "32 bytes is 64 hex characters");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!hex.starts_with("0x"), "keystore hex carries no 0x prefix");
        assert_ne!(hex, read_seed_hex(&b), "successive runs must differ");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&a)
                .expect("keystore should exist")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "keystore must not be group/world readable"
            );
        }

        let path = a.to_string_lossy().to_string();
        let _pair = crate::chain::codec::extrinsic::load_hybrid_pair(&path)
            .expect("the coordinator must be able to load what keygen writes");

        let err = write_keystore(&a, None).expect_err("must refuse to overwrite");
        assert!(matches!(err, KeygenError::Exists(_)));
        assert_eq!(read_seed_hex(&a), hex, "refused write must not clobber");

        let _ = std::fs::remove_file(&a);
        let _ = std::fs::remove_file(&b);
    }

    #[test]
    fn keygen_with_encrypt_writes_an_encrypted_file() {
        let path = temp_path("encrypted");
        write_keystore_with_cost(&path, Some("pw"), &crate::chain::codec::keystore::CHEAP)
            .expect("encrypted keygen should succeed");
        let text = std::fs::read_to_string(&path).expect("keystore should be text");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("keystore should exist")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "keystore must stay owner-only");
        }
        let _ = std::fs::remove_file(&path);

        assert!(text.contains("\"version\":2"), "{text}");
        assert!(!text.contains("master_seed_hex"));
        let _seed = crate::chain::codec::keystore::decode_keystore(&text, Some("pw"))
            .expect("the passphrase opens what keygen writes");
    }
}
