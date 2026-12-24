//! The signer keystore file format.
//!
//! A keystore holds the 32-byte master seed that
//! [`load_hybrid_pair`](super::extrinsic::load_hybrid_pair) derives the
//! signing pair from. A keystore has one of two formats:
//!
//! - Plain, the default: `{"master_seed_hex":"<64 hex>"}`. File mode 0600
//!   protects it. The plain format also reads the version 1 files that the
//!   v0.2 entrypoint wrote: their seed hex has a `0x` prefix, and the decoder
//!   ignores their other keys.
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

pub use crate::types::keystore::PASSPHRASE_ENV;

/// The plain format of the v0.2 entrypoint. It records a version.
const V02_PLAIN_VERSION: u64 = 1;
const ENCRYPTED_VERSION: u64 = 2;
const KDF_NAME: &str = "argon2id";
const CIPHER_NAME: &str = "xchacha20poly1305";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

const NO_PASSPHRASE: &str = "keystore is encrypted; set QUIP_KEYSTORE_PASSPHRASE";
const BAD_TAG: &str = "cannot decrypt keystore: wrong passphrase or damaged file";

/// Argon2id costs: memory in KiB, passes, and lanes.
pub(crate) struct KdfCost {
    m_kib: u32,
    t: u32,
    p: u32,
}

/// The highest costs that the decoder accepts from a file: 4 GiB of memory,
/// 16 passes, and 16 lanes. A damaged digit in a file must not make Argon2id
/// ask for terabytes of memory.
const MAX_COST: KdfCost = KdfCost {
    m_kib: 4 * 1024 * 1024,
    t: 16,
    p: 16,
};

/// The costs of a new encrypted keystore: 64 MiB, 3 passes, 1 lane.
pub(crate) const DEFAULT_COST: KdfCost = KdfCost {
    m_kib: 65_536,
    t: 3,
    p: 1,
};

/// Low Argon2id costs for fast encrypted-keystore tests.
#[cfg(test)]
pub(crate) const CHEAP: KdfCost = KdfCost {
    m_kib: 64,
    t: 1,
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
    encode_keystore_with_cost(seed, passphrase, &DEFAULT_COST)
}

/// Encode `seed` as keystore file text using explicit Argon2id `cost` when
/// `passphrase` is `Some`.
pub(crate) fn encode_keystore_with_cost(
    seed: &[u8; 32],
    passphrase: Option<&str>,
    cost: &KdfCost,
) -> Result<String, String> {
    match passphrase {
        None => Ok(format!("{{\"master_seed_hex\":\"{}\"}}\n", hex_lower(seed))),
        Some(passphrase) => encrypt_seed(seed, passphrase, cost),
    }
}

/// Decode keystore file text in either format and return the master seed.
///
/// The `version` key picks the format. A file without it, or with version 1
/// (the v0.2 plain file), is plain and ignores `passphrase`. Version 2 is
/// encrypted and needs a passphrase that is not empty.
///
/// # Errors
/// Returns an error when the text is not a keystore, when the format version,
/// an algorithm, or a KDF cost is not supported, when an encrypted keystore
/// has no passphrase, when the passphrase is wrong or the file is damaged, and
/// when the seed is not 32 bytes or is all zeros.
pub fn decode_keystore(text: &str, passphrase: Option<&str>) -> Result<[u8; 32], String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("keystore json: {e}"))?;
    let Some(version) = v.get("version") else {
        return decode_plain(&v);
    };
    match version.as_u64() {
        Some(V02_PLAIN_VERSION) => match v.get("encrypted") {
            None | Some(Value::Null | Value::Bool(false)) => decode_plain(&v),
            Some(encrypted) => Err(format!(
                "unsupported keystore format: version {V02_PLAIN_VERSION} with encrypted {encrypted}"
            )),
        },
        Some(ENCRYPTED_VERSION) => decode_encrypted(&v, passphrase),
        _ => Err(format!("unsupported keystore format: version {version}")),
    }
}

/// The seed of a plain keystore. Keys other than `master_seed_hex` are ignored.
fn decode_plain(v: &Value) -> Result<[u8; 32], String> {
    let seed_hex = v
        .get("master_seed_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "keystore missing master_seed_hex".to_string())?;
    seed_from_hex(seed_hex, "the keystore master_seed")
}

/// The seed of an encrypted keystore, version 2.
fn decode_encrypted(v: &Value, passphrase: Option<&str>) -> Result<[u8; 32], String> {
    check_algorithms(v)?;
    let cost = read_cost(v)?;
    let Some(passphrase) = passphrase.filter(|p| !p.is_empty()) else {
        return Err(NO_PASSPHRASE.to_string());
    };

    let salt = hex_field(v, "/kdf/salt_hex")?;
    let nonce: [u8; NONCE_LEN] = hex_field(v, "/cipher/nonce_hex")?
        .as_slice()
        .try_into()
        .map_err(|_| format!("keystore field /cipher/nonce_hex must be {NONCE_LEN} bytes"))?;
    let ciphertext = hex_field(v, "/ciphertext_hex")?;

    let cipher = cipher_for(passphrase, &salt, &cost)?;
    decrypt_seed(&cipher, &nonce, &ciphertext)
}

/// Refuse a KDF or cipher other than the ones this decoder implements.
fn check_algorithms(v: &Value) -> Result<(), String> {
    let kdf_name = text_field(v, "/kdf/name")?;
    if kdf_name != KDF_NAME {
        return Err(format!("unsupported keystore format: kdf {kdf_name}"));
    }
    let cipher_name = text_field(v, "/cipher/name")?;
    if cipher_name != CIPHER_NAME {
        return Err(format!("unsupported keystore format: cipher {cipher_name}"));
    }
    Ok(())
}

/// The Argon2id costs a file records, refused when above [`MAX_COST`].
fn read_cost(v: &Value) -> Result<KdfCost, String> {
    let cost = KdfCost {
        m_kib: u32_field(v, "/kdf/m_kib")?,
        t: u32_field(v, "/kdf/t")?,
        p: u32_field(v, "/kdf/p")?,
    };
    check_cost(&cost)?;
    Ok(cost)
}

/// Open the sealed seed, wiping the plaintext buffer before returning.
fn decrypt_seed(
    cipher: &XChaCha20Poly1305,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<[u8; 32], String> {
    let mut plaintext = cipher
        .decrypt(&XNonce::from(*nonce), ciphertext)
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

/// Refuse costs of zero or above [`MAX_COST`] before Argon2id allocates.
fn check_cost(cost: &KdfCost) -> Result<(), String> {
    let within = |n: u32, max: u32| (1..=max).contains(&n);
    if within(cost.m_kib, MAX_COST.m_kib)
        && within(cost.t, MAX_COST.t)
        && within(cost.p, MAX_COST.p)
    {
        return Ok(());
    }
    Err(format!(
        "unsupported keystore format: kdf parameters (m_kib {}, t {}, p {}; \
         the limits are m_kib 1 to {}, t 1 to {}, p 1 to {})",
        cost.m_kib, cost.t, cost.p, MAX_COST.m_kib, MAX_COST.t, MAX_COST.p,
    ))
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
        assert_eq!(
            encode_keystore(&SEED, Some("")).unwrap_err(),
            "the keystore passphrase is empty"
        );
    }

    #[test]
    fn default_kdf_cost_is_valid_and_within_limits() {
        check_cost(&DEFAULT_COST).expect("DEFAULT_COST must stay within MAX_COST");
        let params = Params::new(
            DEFAULT_COST.m_kib,
            DEFAULT_COST.t,
            DEFAULT_COST.p,
            Some(KEY_LEN),
        )
        .expect("DEFAULT_COST must build valid Argon2id Params");
        assert_eq!(params.m_cost(), DEFAULT_COST.m_kib);
        assert_eq!(params.t_cost(), DEFAULT_COST.t);
        assert_eq!(params.p_cost(), DEFAULT_COST.p);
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

    /// The plain keystore that the v0.2 Python entrypoint wrote
    /// (`shared/keystore_hybrid.py`, `_write`): version 1, extra keys, and a
    /// `0x` prefix on the seed.
    fn v02_keystore(encrypted: bool) -> String {
        format!(
            "{{\n  \"version\": 1,\n  \"scheme\": \"hybrid\",\n  \"encrypted\": {encrypted},\n  \
             \"master_seed_hex\": \"0x{HEX}\",\n  \"ss58\": \"5PlaceholderAddress\"\n}}\n"
        )
    }

    #[test]
    fn a_v02_plain_keystore_loads() {
        let text = v02_keystore(false);
        assert_eq!(decode_keystore(&text, None).unwrap(), SEED);
        assert_eq!(decode_keystore(&text, Some("pw")).unwrap(), SEED);
    }

    #[test]
    fn a_v02_encrypted_keystore_is_refused() {
        assert_eq!(
            decode_keystore(&v02_keystore(true), Some("pw")).unwrap_err(),
            "unsupported keystore format: version 1 with encrypted true"
        );
    }

    #[test]
    fn an_unknown_version_value_is_refused() {
        for (version, what) in [("0", "0"), ("3", "3"), ("\"2\"", "\"2\""), ("null", "null")] {
            let text = format!("{{\"version\":{version},\"master_seed_hex\":\"{HEX}\"}}");
            assert_eq!(
                decode_keystore(&text, Some("pw")).unwrap_err(),
                format!("unsupported keystore format: version {what}")
            );
        }
    }

    #[test]
    fn kdf_costs_beyond_the_limits_are_refused() {
        let v: Value = serde_json::from_str(&encode_cheap("pw")).unwrap();
        for (m_kib, t, p) in [
            (4_194_305, 1, 1),
            (u32::MAX, 1, 1),
            (0, 1, 1),
            (64, 17, 1),
            (64, 0, 1),
            (512, 1, 17),
            (64, 1, 0),
        ] {
            let mut changed = v.clone();
            *changed.pointer_mut("/kdf/m_kib").unwrap() = m_kib.into();
            *changed.pointer_mut("/kdf/t").unwrap() = t.into();
            *changed.pointer_mut("/kdf/p").unwrap() = p.into();
            let err = decode_keystore(&changed.to_string(), Some("pw")).unwrap_err();
            assert!(
                err.starts_with("unsupported keystore format: kdf parameters ("),
                "m_kib {m_kib}, t {t}, p {p}: {err}"
            );
        }
    }

    #[test]
    fn kdf_costs_at_the_pass_and_lane_limits_are_accepted() {
        // 16 passes and 16 lanes are inside the limits, so the decoder runs
        // Argon2id. The changed costs change the key, so the tag check fails.
        let mut v: Value = serde_json::from_str(&encode_cheap("pw")).unwrap();
        *v.pointer_mut("/kdf/m_kib").unwrap() = 128.into();
        *v.pointer_mut("/kdf/t").unwrap() = 16.into();
        *v.pointer_mut("/kdf/p").unwrap() = 16.into();
        assert_eq!(
            decode_keystore(&v.to_string(), Some("pw")).unwrap_err(),
            BAD_TAG
        );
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
