//! The signer keystore file format.
//!
//! A keystore holds the 32-byte master seed that
//! [`load_hybrid_pair`](super::extrinsic::load_hybrid_pair) derives the
//! signing pair from. A keystore has one of two formats:
//!
//! - Plain, the default: `{"master_seed_hex":"<64 hex>"}`. File mode 0600
//!   protects it.
//! - Encrypted, version 2: XChaCha20-Poly1305 seals the seed under a key that
//!   Argon2id derives from a passphrase. The file records the Argon2id costs,
//!   so a later file can use other costs.
//!
//! No error text contains the seed, the derived key, or the passphrase.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::Aead as _;
use chacha20poly1305::{KeyInit as _, XChaCha20Poly1305, XNonce};
use serde_json::Value;

use crate::types::hex::hex_decode;

/// The environment variable that holds the keystore passphrase.
pub const PASSPHRASE_ENV: &str = "QUIP_KEYSTORE_PASSPHRASE";

const ENCRYPTED_VERSION: u64 = 2;
const KDF_NAME: &str = "argon2id";
const CIPHER_NAME: &str = "xchacha20poly1305";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

const NO_PASSPHRASE: &str = "keystore is encrypted; set QUIP_KEYSTORE_PASSPHRASE";
const BAD_TAG: &str = "cannot decrypt keystore: wrong passphrase or damaged file";

/// Argon2id costs: memory in KiB, passes, and lanes.
struct KdfCost {
    m_kib: u32,
    t: u32,
    p: u32,
}

/// The costs of a new encrypted keystore: 64 MiB, 3 passes, 1 lane.
const DEFAULT_COST: KdfCost = KdfCost {
    m_kib: 65_536,
    t: 3,
    p: 1,
};

/// Encode `seed` as keystore file text.
///
/// `None` writes the plain format. `Some(passphrase)` writes the encrypted
/// format, version 2, with a fresh random salt and nonce.
///
/// # Errors
/// Returns an error when the passphrase is empty, when the system randomness
/// source fails, or when the key derivation fails.
pub fn encode_keystore(seed: &[u8; 32], passphrase: Option<&str>) -> Result<String, String> {
    match passphrase {
        None => Ok(format!("{{\"master_seed_hex\":\"{}\"}}\n", hex_lower(seed))),
        Some(passphrase) => encrypt_seed(seed, passphrase, &DEFAULT_COST),
    }
}

/// Decode keystore file text in either format and return the master seed.
///
/// A plain keystore ignores `passphrase`. An encrypted keystore needs a
/// passphrase that is not empty.
///
/// # Errors
/// Returns an error when the text is not a keystore, when the format version
/// or an algorithm is unknown, when an encrypted keystore has no passphrase,
/// when the passphrase is wrong or the file is damaged, and when the seed is
/// not 32 bytes or is all zeros.
pub fn decode_keystore(text: &str, passphrase: Option<&str>) -> Result<[u8; 32], String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("keystore json: {e}"))?;
    let Some(version) = v.get("version") else {
        let seed_hex = v
            .get("master_seed_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| "keystore missing master_seed_hex".to_string())?;
        return seed_from_hex(seed_hex, "the keystore master_seed");
    };
    if version.as_u64() != Some(ENCRYPTED_VERSION) {
        return Err(format!("unsupported keystore format: version {version}"));
    }
    let kdf_name = text_field(&v, "/kdf/name")?;
    if kdf_name != KDF_NAME {
        return Err(format!("unsupported keystore format: kdf {kdf_name}"));
    }
    let cipher_name = text_field(&v, "/cipher/name")?;
    if cipher_name != CIPHER_NAME {
        return Err(format!("unsupported keystore format: cipher {cipher_name}"));
    }
    let Some(passphrase) = passphrase.filter(|p| !p.is_empty()) else {
        return Err(NO_PASSPHRASE.to_string());
    };

    let cost = KdfCost {
        m_kib: u32_field(&v, "/kdf/m_kib")?,
        t: u32_field(&v, "/kdf/t")?,
        p: u32_field(&v, "/kdf/p")?,
    };
    let salt = hex_field(&v, "/kdf/salt_hex")?;
    let nonce: [u8; NONCE_LEN] = hex_field(&v, "/cipher/nonce_hex")?
        .as_slice()
        .try_into()
        .map_err(|_| format!("keystore field /cipher/nonce_hex must be {NONCE_LEN} bytes"))?;
    let ciphertext = hex_field(&v, "/ciphertext_hex")?;

    let cipher = cipher_for(passphrase, &salt, &cost)?;
    let mut plaintext = cipher
        .decrypt(&XNonce::from(nonce), ciphertext.as_slice())
        .map_err(|_| BAD_TAG.to_string())?;
    let seed = <[u8; 32]>::try_from(plaintext.as_slice())
        .map_err(|_| "the decrypted keystore master_seed must be 32 bytes".to_string());
    wipe(&mut plaintext);
    refuse_zero_seed(seed?, "the keystore master_seed")
}

/// A 32-byte seed from hex digits, refusing the all-zero seed.
pub(crate) fn seed_from_hex(hex: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(hex).map_err(|_| format!("{what} is not valid hex"))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{what} must be 32 bytes, got {}", bytes.len()))?;
    refuse_zero_seed(seed, what)
}

fn refuse_zero_seed(seed: [u8; 32], what: &str) -> Result<[u8; 32], String> {
    if seed == [0u8; 32] {
        return Err(format!("{what} is all zeros"));
    }
    Ok(seed)
}

/// Seal `seed` under `passphrase` with the given Argon2id costs.
fn encrypt_seed(seed: &[u8; 32], passphrase: &str, cost: &KdfCost) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("the keystore passphrase is empty".to_string());
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt)
        .and_then(|()| getrandom::getrandom(&mut nonce))
        .map_err(|e| format!("cannot read system randomness: {e}"))?;
    let cipher = cipher_for(passphrase, &salt, cost)?;
    let ciphertext = cipher
        .encrypt(&XNonce::from(nonce), seed.as_slice())
        .map_err(|_| "cannot encrypt keystore".to_string())?;
    Ok(format!(
        "{{\"version\":{ENCRYPTED_VERSION},\
         \"kdf\":{{\"name\":\"{KDF_NAME}\",\"m_kib\":{},\"t\":{},\"p\":{},\"salt_hex\":\"{}\"}},\
         \"cipher\":{{\"name\":\"{CIPHER_NAME}\",\"nonce_hex\":\"{}\"}},\
         \"ciphertext_hex\":\"{}\"}}\n",
        cost.m_kib,
        cost.t,
        cost.p,
        hex_lower(&salt),
        hex_lower(&nonce),
        hex_lower(&ciphertext),
    ))
}

/// The XChaCha20-Poly1305 cipher keyed by Argon2id over `passphrase`.
///
/// The `zeroize` feature of `chacha20poly1305` clears the cipher's copy of
/// the key on drop. This function wipes its own copy.
fn cipher_for(passphrase: &str, salt: &[u8], cost: &KdfCost) -> Result<XChaCha20Poly1305, String> {
    let params = Params::new(cost.m_kib, cost.t, cost.p, Some(KEY_LEN))
        .map_err(|e| format!("unsupported keystore format: kdf parameters ({e})"))?;
    let mut key = [0u8; KEY_LEN];
    let derived = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("cannot derive the keystore key: {e}"))
        .and_then(|()| {
            XChaCha20Poly1305::new_from_slice(&key)
                .map_err(|_| "cannot key the keystore cipher".to_string())
        });
    wipe(&mut key);
    derived
}

fn text_field<'a>(v: &'a Value, pointer: &str) -> Result<&'a str, String> {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("keystore field {pointer} is missing or not a string"))
}

fn u32_field(v: &Value, pointer: &str) -> Result<u32, String> {
    v.pointer(pointer)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("keystore field {pointer} is missing or not a 32-bit integer"))
}

fn hex_field(v: &Value, pointer: &str) -> Result<Vec<u8>, String> {
    hex_decode(text_field(v, pointer)?)
        .map_err(|_| format!("keystore field {pointer} is not valid hex"))
}

/// Lower-case hex, no `0x` prefix: the keystore field shape.
fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Overwrite a secret buffer with zeros.
///
/// `black_box` stops the compiler from removing the writes as dead stores.
/// This is best effort: earlier copies of the secret can stay in memory.
fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    let _ = std::hint::black_box(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [0x5a; 32];
    const HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    const BAD_TAG: &str = "cannot decrypt keystore: wrong passphrase or damaged file";

    /// Low Argon2 costs, so the encrypted tests run fast.
    const CHEAP: KdfCost = KdfCost {
        m_kib: 64,
        t: 1,
        p: 1,
    };

    fn encode_cheap(passphrase: &str) -> String {
        encrypt_seed(&SEED, passphrase, &CHEAP).expect("cheap encryption succeeds")
    }

    #[test]
    fn a_plain_keystore_round_trips() {
        let text = encode_keystore(&SEED, None).unwrap();
        assert_eq!(decode_keystore(&text, None).unwrap(), SEED);
    }

    #[test]
    fn the_plain_format_is_unchanged() {
        assert_eq!(
            encode_keystore(&SEED, None).unwrap(),
            format!("{{\"master_seed_hex\":\"{HEX}\"}}\n")
        );
    }

    #[test]
    fn an_encrypted_keystore_round_trips() {
        let text = encode_cheap("pw");
        assert_eq!(decode_keystore(&text, Some("pw")).unwrap(), SEED);
    }

    #[test]
    fn an_encrypted_keystore_holds_no_plaintext_seed() {
        let text = encode_cheap("pw");
        assert!(!text.contains(HEX) && !text.contains("master_seed_hex"));
        assert!(text.contains("\"version\":2"), "{text}");
    }

    #[test]
    fn an_encrypted_keystore_without_a_passphrase_is_refused() {
        let text = encode_cheap("pw");
        assert_eq!(
            decode_keystore(&text, None).unwrap_err(),
            "keystore is encrypted; set QUIP_KEYSTORE_PASSPHRASE"
        );
        assert_eq!(
            decode_keystore(&text, Some("")).unwrap_err(),
            "keystore is encrypted; set QUIP_KEYSTORE_PASSPHRASE"
        );
    }

    #[test]
    fn a_wrong_passphrase_is_refused() {
        let text = encode_cheap("pw");
        let err = decode_keystore(&text, Some("other")).unwrap_err();
        assert_eq!(err, BAD_TAG);
        assert!(!err.contains("other") && !err.contains(HEX));
    }

    #[test]
    fn a_flipped_ciphertext_byte_is_refused() {
        let text = encode_cheap("pw");
        let mut v: Value = serde_json::from_str(&text).unwrap();
        let ct = v
            .get("ciphertext_hex")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let (first, rest) = ct.split_at(1);
        let flipped = if first == "0" { "1" } else { "0" };
        *v.pointer_mut("/ciphertext_hex").unwrap() = Value::String(format!("{flipped}{rest}"));
        assert_eq!(
            decode_keystore(&v.to_string(), Some("pw")).unwrap_err(),
            BAD_TAG
        );
    }

    #[test]
    fn an_empty_passphrase_is_refused_at_encode() {
        assert!(encode_keystore(&SEED, Some("")).is_err());
    }

    #[test]
    fn a_plain_keystore_ignores_a_set_passphrase() {
        let text = encode_keystore(&SEED, None).unwrap();
        assert_eq!(decode_keystore(&text, Some("pw")).unwrap(), SEED);
    }

    #[test]
    fn the_kdf_costs_come_from_the_file() {
        let text = encode_cheap("pw");
        assert!(text.contains("\"m_kib\":64,\"t\":1,\"p\":1"), "{text}");
    }

    #[test]
    fn an_unknown_version_or_algorithm_is_refused() {
        let text = encode_cheap("pw");
        let v: Value = serde_json::from_str(&text).unwrap();
        for (pointer, value, what) in [
            ("/version", serde_json::json!(3), "version 3"),
            ("/kdf/name", serde_json::json!("scrypt"), "kdf scrypt"),
            ("/cipher/name", serde_json::json!("aes"), "cipher aes"),
        ] {
            let mut changed = v.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_eq!(
                decode_keystore(&changed.to_string(), Some("pw")).unwrap_err(),
                format!("unsupported keystore format: {what}")
            );
        }
    }

    #[test]
    fn an_all_zero_seed_is_refused_in_either_format() {
        let zeros = [0u8; 32];
        let plain = encode_keystore(&zeros, None).unwrap();
        assert!(decode_keystore(&plain, None)
            .unwrap_err()
            .contains("all zeros"));
        let sealed = encrypt_seed(&zeros, "pw", &CHEAP).unwrap();
        assert!(decode_keystore(&sealed, Some("pw"))
            .unwrap_err()
            .contains("all zeros"));
    }
}
