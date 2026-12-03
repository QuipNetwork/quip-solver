//! H4 hybrid-signed extrinsic assembly for the Quip runtime transaction format.

use parity_scale_codec::{Compact, Encode};
use quip_transaction_crypto::{account_id_from_public, HybridPair, HybridTxSignature};
use sp_core::crypto::SecretStringError;
use sp_core::Pair as _;
use sp_crypto_hashing::blake2_256;

use crate::types::hex::hex_decode;

/// Chain state required to build signed-extension extras / additional.
#[derive(Clone, Debug)]
pub struct SignedExtensionContext {
    /// Account nonce for `CheckNonce`.
    pub account_nonce: u32,
    /// Genesis block hash (also used for immortal era).
    pub genesis_hash: [u8; 32],
    /// Runtime `spec_version`.
    pub spec_version: u32,
    /// Runtime `transaction_version`.
    pub transaction_version: u32,
    /// Tip in plancks (`Compact<u128>` on the wire).
    pub tip: u128,
}

/// Chain facts a signer commits to without writing them into the extrinsic:
/// the `additional_signed` inputs of `CheckSpecVersion`, `CheckTxVersion`,
/// `CheckGenesis`, and an immortal `CheckMortality`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeTxContext {
    /// Hash of block 0.
    pub genesis_hash: [u8; 32],
    /// Runtime `specVersion`.
    pub spec_version: u32,
    /// Runtime `transactionVersion`.
    pub transaction_version: u32,
}

/// Build a signed v4 extrinsic for the given call bytes.
///
/// Layout:
/// ```text
/// compact_len(body) || body
/// body = 0x84 || MultiAddress::Id || AccountId32 || HybridTxSignature
///        || extra || call
/// ```
///
/// Signing payload = `call || extra || additional`, blake2_256-hashed when
/// longer than 256 bytes. The hybrid pair applies its own domain prefix
/// inside `HybridTxSignature::sign`.
#[must_use]
pub fn build_hybrid_signed_extrinsic(
    pair: &HybridPair,
    call_bytes: &[u8],
    ctx: &SignedExtensionContext,
) -> Vec<u8> {
    let extra = encode_extra(ctx.account_nonce, ctx.tip);
    let additional =
        encode_additional(ctx.spec_version, ctx.transaction_version, &ctx.genesis_hash);
    let sig = HybridTxSignature::sign(pair, &signing_payload(call_bytes, &extra, &additional));
    assemble_signed_extrinsic(&signer_account_bytes(pair), &sig, &extra, call_bytes)
}

/// The bytes a signer signs: `call || extra || additional`, replaced by its
/// `blake2_256` when longer than 256 bytes (Substrate `SignedPayload`).
pub(crate) fn signing_payload(call: &[u8], extra: &[u8], additional: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(call.len() + extra.len() + additional.len());
    payload.extend_from_slice(call);
    payload.extend_from_slice(extra);
    payload.extend_from_slice(additional);
    if payload.len() > 256 {
        blake2_256(&payload).to_vec()
    } else {
        payload
    }
}

/// Wrap a signed call in the v4 envelope with its compact length prefix.
pub(crate) fn assemble_signed_extrinsic(
    account: &[u8; 32],
    signature: &HybridTxSignature,
    extra: &[u8],
    call: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0x84); // v4 | signed
    body.push(0x00); // MultiAddress::Id
    body.extend_from_slice(account);
    body.extend_from_slice(&signature.encode()); // public || signature
    body.extend_from_slice(extra);
    body.extend_from_slice(call);

    #[expect(
        clippy::cast_possible_truncation,
        reason = "signed extrinsic body length is far below u32::MAX"
    )]
    let mut full = Compact(body.len() as u32).encode();
    full.extend_from_slice(&body);
    full
}

/// Signed-extension extras in metadata order (immortal era, tip).
fn encode_extra(nonce: u32, tip: u128) -> Vec<u8> {
    let mut out = Vec::new();
    // AuthorizeCall, CheckNonZeroSender, CheckSpecVersion, CheckTxVersion,
    // CheckGenesis, CheckWeight, WeightReclaim → empty
    out.push(0x00); // CheckMortality: Era::Immortal
    out.extend(Compact(nonce).encode()); // CheckNonce
    out.extend(Compact(tip).encode()); // ChargeTransactionPayment
    out.push(0x00); // CheckMetadataHash: Mode::Disabled
    out
}

/// Signed-extension `additional_signed` in metadata order.
pub(crate) fn encode_additional(
    spec_version: u32,
    transaction_version: u32,
    genesis_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&spec_version.to_le_bytes());
    out.extend_from_slice(&transaction_version.to_le_bytes());
    out.extend_from_slice(genesis_hash); // CheckGenesis
    out.extend_from_slice(genesis_hash); // CheckMortality (immortal → genesis)
    out.push(0x00); // CheckMetadataHash: Option::None
    out
}

fn secret_uri_error_kind(error: &SecretStringError) -> &'static str {
    // Never format parser errors: InvalidFormat stores the original URI.
    match error {
        SecretStringError::InvalidFormat(_) => "invalid format",
        SecretStringError::InvalidPhrase => "invalid phrase",
        SecretStringError::InvalidPassword => "invalid password",
        SecretStringError::InvalidSeed => "invalid seed",
        SecretStringError::InvalidSeedLength => "invalid seed length",
        SecretStringError::InvalidPath => "invalid path",
    }
}

/// The form a `signer_key` value takes, decided from its syntax alone.
///
/// The form is fixed before any key loads, so a value that names a missing
/// file or a malformed seed fails as that form. It never falls through to the
/// secret-URI parser, which substitutes the public `DEV_PHRASE` for an absent
/// phrase and would turn `""` or `/data/keystore.json` into a dev account.
enum SignerSource<'a> {
    /// A keystore JSON file that holds `master_seed_hex`.
    Keystore(&'a std::path::Path),
    /// A raw 32-byte seed given as hex.
    HexSeed([u8; 32]),
    /// A substrate secret URI: a BIP39 phrase, or a `//Dev` path.
    SecretUri(&'a str),
}

/// Whether `signer_key` names a file rather than a secret URI.
///
/// A `//` prefix is a hard derivation path, so only a single leading `/`
/// reads as an absolute path. A soft-derived dev URI such as `/foo` is legal
/// substrate syntax, but it always derives from the public `DEV_PHRASE`, so
/// reading it as a path loses nothing.
fn names_a_file(signer_key: &str) -> bool {
    std::path::Path::new(signer_key).exists()
        || (signer_key.starts_with('/') && !signer_key.starts_with("//"))
        || signer_key.starts_with("./")
        || signer_key.starts_with("../")
        || signer_key.starts_with('~')
        || signer_key.contains('\\')
        || std::path::Path::new(signer_key)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

/// A 32-byte seed from hex digits, refusing the all-zero seed.
fn seed_from_hex(hex: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(hex).map_err(|_| format!("{what} is not valid hex"))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{what} must be 32 bytes, got {}", bytes.len()))?;
    if seed == [0u8; 32] {
        return Err(format!("{what} is all zeros"));
    }
    Ok(seed)
}

fn classify_signer_key(signer_key: &str) -> Result<SignerSource<'_>, String> {
    if signer_key.trim().is_empty() {
        return Err(
            "signer_key is empty; set it to a keystore path, a 32-byte hex \
                    seed, or a BIP39 mnemonic"
                .to_string(),
        );
    }
    if names_a_file(signer_key) {
        return Ok(SignerSource::Keystore(std::path::Path::new(signer_key)));
    }
    // A hex string is also a legal secret URI and would derive a different
    // key through the phrase path, so hex is decided first. A `0x` value that
    // carries a derivation path (`0x…//hard`) is a secret URI.
    let (prefixed, hex_body) = match signer_key.strip_prefix("0x") {
        Some(body) => (true, body),
        None => (false, signer_key),
    };
    let all_hex = !hex_body.is_empty() && hex_body.chars().all(|c| c.is_ascii_hexdigit());
    if all_hex && (prefixed || hex_body.len() == 64) {
        return seed_from_hex(hex_body, "the hex seed").map(SignerSource::HexSeed);
    }
    Ok(SignerSource::SecretUri(signer_key))
}

fn load_keystore(path: &std::path::Path) -> Result<[u8; 32], String> {
    if !path.exists() {
        return Err(format!(
            "keystore file {} does not exist; run `quip-coordinator keygen --out {}` \
             or point signer_key at an existing keystore",
            path.display(),
            path.display()
        ));
    }
    if !path.is_file() {
        return Err(format!("keystore path {} is not a file", path.display()));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read keystore {}: {e}", path.display()))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("keystore json: {e}"))?;
    let seed_hex = v
        .get("master_seed_hex")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "keystore missing master_seed_hex".to_string())?;
    seed_from_hex(seed_hex, "the keystore master_seed")
}

/// Load a hybrid pair from signer material.
///
/// The form is decided from the syntax first, then the value must load as
/// that form:
/// - a keystore JSON path: an existing path, or any value that looks like
///   one (`/abs`, `./rel`, `~`, `*.json`). The file must exist and hold a
///   32-byte `master_seed_hex`.
/// - a 32-byte hex seed: 64 hex digits, or `0x` and hex digits.
/// - a substrate secret URI: a BIP39 mnemonic with an optional derivation
///   path and password, or a `//DevUri` such as `//Alice`.
///
/// An empty value and the all-zero seed are refused. This loader accepts the
/// public dev keys; [`is_public_dev_signer`] identifies them for callers that
/// must refuse them.
///
/// # Errors
/// Returns an error when the value is empty, names a keystore that cannot be
/// read or parsed, holds a seed that is not 32 nonzero bytes, or is a secret
/// URI that fails to derive a pair.
/// The error text never contains the key material.
/// Secret URI errors name only a fixed error kind and omit parser payloads.
pub fn load_hybrid_pair(signer_key: &str) -> Result<HybridPair, String> {
    match classify_signer_key(signer_key)? {
        SignerSource::Keystore(path) => {
            load_keystore(path).map(|seed| HybridPair::from_seed(&seed))
        }
        SignerSource::HexSeed(seed) => Ok(HybridPair::from_seed(&seed)),
        SignerSource::SecretUri(uri) => HybridPair::from_string(uri, None).map_err(|error| {
            let kind = secret_uri_error_kind(&error);
            format!(
                "signer_key is not an existing keystore file, a 32-byte hex seed, \
                 or a valid secret URI: {kind}"
            )
        }),
    }
}

/// The well-known substrate dev accounts.
const DEV_ACCOUNT_URIS: [&str; 13] = [
    "",
    "//Alice",
    "//Bob",
    "//Charlie",
    "//Dave",
    "//Eve",
    "//Ferdie",
    "//Alice//stash",
    "//Bob//stash",
    "//Charlie//stash",
    "//Dave//stash",
    "//Eve//stash",
    "//Ferdie//stash",
];

/// Whether this signer is a public dev key that anyone can reproduce.
///
/// True when `signer_key` is a secret URI built on the public `DEV_PHRASE`
/// (`//Alice`, `//Anything`, the phrase itself, with any path or password),
/// or when `pair` signs as one of the well-known dev accounts, which also
/// catches a dev seed given as hex or in a keystore.
#[must_use]
pub fn is_public_dev_signer(signer_key: &str, pair: &HybridPair) -> bool {
    use sp_core::crypto::{ExposeSecret as _, SecretUri, DEV_PHRASE};
    use std::str::FromStr as _;

    if let Ok(SignerSource::SecretUri(uri)) = classify_signer_key(signer_key) {
        if let Ok(parsed) = SecretUri::from_str(uri) {
            let words: Vec<&str> = parsed.phrase.expose_secret().split_whitespace().collect();
            if words.join(" ") == DEV_PHRASE {
                return true;
            }
        }
    }
    let account = signer_account_bytes(pair);
    DEV_ACCOUNT_URIS.iter().any(|uri| {
        HybridPair::from_string(uri, None).is_ok_and(|dev| signer_account_bytes(&dev) == account)
    })
}

/// The 32-byte `AccountId32` this pair signs and pays with.
///
/// This is the address the chain debits for fees, reserves deposits from, and
/// keys every per-signer storage map by. It is **not** [`miner_identity_bytes`].
#[must_use]
pub fn signer_account_bytes(pair: &HybridPair) -> [u8; 32] {
    *AsRef::<[u8; 32]>::as_ref(&account_id_from_public(&pair.public()))
}

/// The pallet's `account_to_bytes` for any signing account: `blake2_256` of
/// the SCALE-encoded `AccountId32`, which is the raw 32 bytes.
#[must_use]
pub fn account_identity_bytes(account: &[u8; 32]) -> [u8; 32] {
    blake2_256(account)
}

/// Derive the 32-byte miner identity used in `derive_nonce`.
///
/// Matches the pallet: `blake2_256(account.encode())` where account is the
/// SCALE-encoded `AccountId32` (32 raw bytes, no length prefix beyond the
/// fixed array encoding). This is a `PoW` input only — it is not an address,
/// holds no balance, and nothing on chain is keyed by it.
#[must_use]
pub fn miner_identity_bytes(pair: &HybridPair) -> [u8; 32] {
    let account = account_id_from_public(&pair.public());
    account_identity_bytes(AsRef::<[u8; 32]>::as_ref(&account))
}

/// Substrate storage key for `QuantumComputeMempool.JobOrders(order_id)`.
#[must_use]
pub fn job_orders_storage_key(order_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(16 + 16 + 16 + 8);
    key.extend_from_slice(&twox128(b"QuantumComputeMempool"));
    key.extend_from_slice(&twox128(b"JobOrders"));
    // Blake2_128Concat(u64)
    let encoded_id = order_id.encode();
    key.extend_from_slice(&blake2_128(&encoded_id));
    key.extend_from_slice(&encoded_id);
    key
}

/// `QuantumComputeMempool::Solvers[account]` — the account's solver
/// registration. `submit_solution` rejects any account without one.
#[must_use]
pub fn solvers_storage_key(account: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(16 + 16 + 16 + 32);
    key.extend_from_slice(&twox128(b"QuantumComputeMempool"));
    key.extend_from_slice(&twox128(b"Solvers"));
    key.extend_from_slice(&blake2_128(account));
    key.extend_from_slice(account);
    key
}

/// `QuantumComputeMempool::OrderSolutions[order_id][account]` — the account's
/// latest accepted submission for one order. Both hashers are
/// `Blake2_128Concat`.
#[must_use]
pub fn order_solutions_storage_key(order_id: u64, account: &[u8; 32]) -> Vec<u8> {
    let encoded_id = order_id.encode();
    let mut key = Vec::with_capacity(16 + 16 + 16 + 8 + 16 + 32);
    key.extend_from_slice(&twox128(b"QuantumComputeMempool"));
    key.extend_from_slice(&twox128(b"OrderSolutions"));
    key.extend_from_slice(&blake2_128(&encoded_id));
    key.extend_from_slice(&encoded_id);
    key.extend_from_slice(&blake2_128(account));
    key.extend_from_slice(account);
    key
}

/// `QuantumPow` `Blake2_128Concat` storage-map key for any 32-byte map key.
/// Both `H256` and `AccountId32` encode as their raw 32 bytes, with no length
/// prefix.
fn quantum_pow_map_key(item: &[u8], map_key: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(16 + 16 + 16 + 32);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(item));
    key.extend_from_slice(&blake2_128(map_key));
    key.extend_from_slice(map_key);
    key
}

/// `QuantumPow::Miners[account]` — presence proves the account registered and
/// its deposit is reserved. `submit_proof` rejects any other account.
#[must_use]
pub fn miners_storage_key(account: &[u8; 32]) -> Vec<u8> {
    quantum_pow_map_key(b"Miners", account)
}

/// `QuantumPow::Difficulties[topology_hash]` — base (un-decayed) `DifficultyConfig`.
#[must_use]
pub fn difficulties_storage_key(topology_hash: &[u8; 32]) -> Vec<u8> {
    quantum_pow_map_key(b"Difficulties", topology_hash)
}

/// `QuantumPow::TopologyEnergyBand[topology_hash]` — the root-set band a
/// family topology's difficulty runs on.
#[must_use]
pub fn topology_energy_band_storage_key(topology_hash: &[u8; 32]) -> Vec<u8> {
    quantum_pow_map_key(b"TopologyEnergyBand", topology_hash)
}

/// `QuantumPow::TopologyCurveC[topology_hash]` — per-topology c-triple override.
#[must_use]
pub fn topology_curve_c_storage_key(topology_hash: &[u8; 32]) -> Vec<u8> {
    quantum_pow_map_key(b"TopologyCurveC", topology_hash)
}

/// `QuantumPow::TargetProofBlocksOverride` — the council-set round-length
/// target (`u32`, `OptionQuery`). Runtime 120 added it; on runtime 119 the key
/// holds nothing.
#[must_use]
pub fn target_proof_blocks_override_storage_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(b"TargetProofBlocksOverride"));
    key
}

/// `QuantumPow::LastProofBlock` — plain `StorageValue` (block number of the last
/// winning proof).
#[must_use]
pub fn last_proof_block_storage_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(b"LastProofBlock"));
    key
}

/// `QuantumPow::LastProofBlockHash` — plain `StorageValue` (hash of the last
/// winning block, written one block after the win).
#[must_use]
pub fn last_proof_block_hash_storage_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(b"LastProofBlockHash"));
    key
}

/// Substrate storage key for the `QuantumPow.DefaultTopology` storage value.
///
/// A `StorageValue` has no key hasher, so the key is the two twox128 name
/// hashes concatenated.
#[must_use]
pub fn default_topology_storage_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(b"DefaultTopology"));
    key
}

/// Prefix of the `QuantumPow.MineableTopologies` map. Each key continues with
/// `blake2_128(hash) ++ hash`.
#[must_use]
pub fn mineable_topologies_prefix() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(b"MineableTopologies"));
    key
}

/// `QuantumPow.RegisteredTopologies[hash]`, a `Blake2_128Concat` map.
#[must_use]
pub fn registered_topologies_storage_key(hash: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(16 + 16 + 16 + 32);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(b"RegisteredTopologies"));
    key.extend_from_slice(&blake2_128(hash));
    key.extend_from_slice(hash);
    key
}

/// `Foundation.Members`, the sorted member accounts.
#[must_use]
pub fn foundation_members_storage_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(b"Foundation"));
    key.extend_from_slice(&twox128(b"Members"));
    key
}

/// `Foundation.Voting[proposal_hash]`, an `Identity` map.
#[must_use]
pub fn foundation_voting_storage_key(proposal_hash: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + 32);
    key.extend_from_slice(&twox128(b"Foundation"));
    key.extend_from_slice(&twox128(b"Voting"));
    key.extend_from_slice(proposal_hash);
    key
}

/// `QuantumPow::QBlocks[block_number]` — the accepted proof for one block.
///
/// The map is `Blake2_128Concat` over `BlockNumberFor<T>`, which is `u32` on
/// this runtime. The value begins with the winning account.
#[must_use]
pub fn qblocks_storage_key(block_number: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(16 + 16 + 16 + 4);
    key.extend_from_slice(&twox128(b"QuantumPow"));
    key.extend_from_slice(&twox128(b"QBlocks"));
    let encoded = block_number.encode();
    key.extend_from_slice(&blake2_128(&encoded));
    key.extend_from_slice(&encoded);
    key
}

/// `MinerRegistry::NodeDescriptors[account]` — presence proves the descriptor.
#[must_use]
pub fn node_descriptors_storage_key(account: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(16 + 16 + 16 + 32);
    key.extend_from_slice(&twox128(b"MinerRegistry"));
    key.extend_from_slice(&twox128(b"NodeDescriptors"));
    key.extend_from_slice(&blake2_128(account));
    key.extend_from_slice(account);
    key
}

/// `MinerRegistry::ParticipantsByQBlock[qblock_id][account]`.
///
/// A double map key is `twox128(pallet) ++ twox128(item) ++ blake2_128(k1) ++
/// k1 ++ blake2_128(k2) ++ k2`. Presence proves participation.
#[must_use]
pub fn participants_by_qblock_storage_key(qblock_id: u64, account: &[u8; 32]) -> Vec<u8> {
    let encoded_id = qblock_id.encode();
    let mut key = Vec::with_capacity(16 + 16 + 16 + 8 + 16 + 32);
    key.extend_from_slice(&twox128(b"MinerRegistry"));
    key.extend_from_slice(&twox128(b"ParticipantsByQBlock"));
    key.extend_from_slice(&blake2_128(&encoded_id));
    key.extend_from_slice(&encoded_id);
    key.extend_from_slice(&blake2_128(account));
    key.extend_from_slice(account);
    key
}

/// Substrate `Twox128` of `data`: two `XxHash64` digests, seeds 0 and 1,
/// concatenated little-endian.
#[must_use]
pub fn twox128(data: &[u8]) -> [u8; 16] {
    use std::hash::Hasher;
    use twox_hash::XxHash64;
    let mut h0 = XxHash64::with_seed(0);
    h0.write(data);
    let mut h1 = XxHash64::with_seed(1);
    h1.write(data);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&h0.finish().to_le_bytes());
    out[8..].copy_from_slice(&h1.finish().to_le_bytes());
    out
}

/// Substrate `Blake2_128` of `data`.
///
/// # Panics
/// Panics only if the blake2 crate rejects a 16-byte digest, which it does not.
#[must_use]
pub fn blake2_128(data: &[u8]) -> [u8; 16] {
    use blake2::digest::{Update, VariableOutput};
    use blake2::Blake2bVar;
    #[expect(
        clippy::expect_used,
        reason = "Blake2bVar::new(16) is infallible for a fixed 16-byte digest"
    )]
    let mut hasher = Blake2bVar::new(16).expect("16-byte blake2b");
    hasher.update(data);
    let mut out = [0u8; 16];
    #[expect(
        clippy::expect_used,
        reason = "finalize into a 16-byte buffer matching the hasher size"
    )]
    {
        hasher.finalize_variable(&mut out).expect("finalize");
    }
    out
}

/// Hash of a submitted extrinsic, as the node reports it in a block body.
///
/// Substrate hashes the full SCALE-encoded extrinsic, length prefix included,
/// with Blake2-256. Inclusion is confirmed by matching this against the
/// extrinsics in the block the status stream named.
#[must_use]
pub fn extrinsic_hash(ext: &[u8]) -> [u8; 32] {
    blake2_256(ext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::codec::scale_types::encode_submit_proof_call;
    use crate::types::hex::hex_encode;
    use crate::types::proof::QuantumProof;
    use quip_transaction_crypto_core::{HYBRID_PUBLIC_LEN, HYBRID_SIGNATURE_LEN};

    use sp_core::{H256, U256};

    #[test]
    fn hybrid_extrinsic_has_signed_v4_prefix_and_compact_len() {
        let pair = HybridPair::from_string("//Alice", None).expect("alice");
        let proof = QuantumProof {
            topology_hash: H256::repeat_byte(1),
            nonce: U256::from(42u64),
            salt: [7u8; 32],
            solutions: vec![vec![0b01]],
            device_access_time_us: 0,
        };
        let call = encode_submit_proof_call(&proof);
        let ctx = SignedExtensionContext {
            account_nonce: 0,
            genesis_hash: [0x11; 32],
            spec_version: 100,
            transaction_version: 1,
            tip: 0,
        };
        let ext = build_hybrid_signed_extrinsic(&pair, &call, &ctx);
        // Compact length for a large body uses multi-byte encoding; body
        // still starts with 0x84 after the compact prefix.
        assert!(ext.len() > 100, "extrinsic too short: {}", ext.len());
        // Find signed version byte: after compact length.
        #[expect(
            clippy::indexing_slicing,
            reason = "extrinsic is asserted >100 bytes; compact prefix is 1–5 bytes"
        )]
        {
            let body_start = compact_len_bytes(ext[0]);
            assert_eq!(ext[body_start], 0x84);
            assert_eq!(ext[body_start + 1], 0x00); // MultiAddress::Id
        }
    }

    #[test]
    fn hybrid_sign_is_deterministic_for_same_payload() {
        let pair = HybridPair::from_string("//Alice", None).expect("alice");
        let msg = b"test-payload-for-hybrid-sign";
        let a = HybridTxSignature::sign(&pair, msg);
        let b = HybridTxSignature::sign(&pair, msg);
        assert_eq!(a.encode(), b.encode());
        // The envelope SCALE-encodes as the pinned suite's public key followed
        // by its fixed-size signature buffer.
        assert_eq!(a.encode().len(), HYBRID_PUBLIC_LEN + HYBRID_SIGNATURE_LEN);
    }

    #[test]
    fn job_orders_key_is_stable() {
        assert_ne!(job_orders_storage_key(7), job_orders_storage_key(8));
        // prefix (32) + blake2_128 (16) + u64 (8) = 56
        assert_eq!(job_orders_storage_key(7).len(), 56);
    }

    #[test]
    fn the_signing_account_is_never_the_miner_identity() {
        let pair = HybridPair::from_string("//Alice", None).expect("alice");
        let account = signer_account_bytes(&pair);
        let identity = miner_identity_bytes(&pair);
        // The identity is a hash *of* the account, so the two addresses can
        // never coincide. Paying fees from one while funding the other is the
        // shape of the bug this asserts against.
        assert_ne!(account, identity);
        assert_eq!(identity, blake2_256(account.as_slice()));
    }

    /// Pins the identity to the pallet expression it mirrors, character for
    /// character: `pallet_quantum_pow::Pallet::account_to_bytes` is
    /// `blake2_256(&account.encode())`, and `submit_proof` feeds its result to
    /// `derive_nonce` before rejecting a mismatch with `InvalidNonce`. Drift
    /// here is silent — every proof simply stops verifying — so assert against
    /// the SCALE encoding rather than against the raw account bytes.
    #[test]
    fn the_miner_identity_mirrors_the_pallet_account_to_bytes() {
        let pair = HybridPair::from_string("//Alice", None).expect("alice");
        let account_id = account_id_from_public(&pair.public());

        // The pallet expression, spelled out.
        let pallet_account_to_bytes = blake2_256(&account_id.encode());
        assert_eq!(miner_identity_bytes(&pair), pallet_account_to_bytes);

        // The two agree only because AccountId32 SCALE-encodes as its 32 raw
        // bytes with no length prefix. Pin that, so a codec change surfaces
        // here instead of as InvalidNonce on a live chain.
        let raw: [u8; 32] = *AsRef::<[u8; 32]>::as_ref(&account_id);
        assert_eq!(account_id.encode(), raw.to_vec());
    }

    /// The coordinator derives job nonces with `ising_generators::random`, while
    /// the pallet validates them with `quantum_validation`. These are separate
    /// implementations of the same BLAKE3 composition, so a change to either
    /// one alone invalidates every proof. Cross-check them over the identity.
    #[test]
    fn both_derive_nonce_implementations_agree_over_the_identity() {
        let pair = HybridPair::from_string("//Alice", None).expect("alice");
        let identity = miner_identity_bytes(&pair);
        let head = [0x33u8; 32];
        let salt = [0x44u8; 32];

        let coordinator = ising_generators::random::derive_nonce(head, identity, salt);
        let pallet: U256 = quantum_validation::derive_nonce(&head, &identity, &salt);
        assert_eq!(pallet, U256::from_big_endian(&coordinator));

        // The account is not an accepted substitute for the identity anywhere
        // on this path.
        let from_account =
            ising_generators::random::derive_nonce(head, signer_account_bytes(&pair), salt);
        assert_ne!(coordinator, from_account);
    }

    #[test]
    fn the_miners_key_ends_with_the_account() {
        let account = [5u8; 32];
        let key = miners_storage_key(&account);
        assert_eq!(key.len(), 16 + 16 + 16 + 32);
        assert_eq!(key.get(key.len() - 32..), Some(account.as_slice()));
        #[expect(
            clippy::indexing_slicing,
            reason = "length is asserted to 80 bytes above"
        )]
        {
            assert_eq!(&key[..16], &twox128(b"QuantumPow")[..]);
            assert_eq!(&key[16..32], &twox128(b"Miners")[..]);
            assert_eq!(&key[32..48], &blake2_128(&account)[..]);
        }
        assert_ne!(
            miners_storage_key(&[1u8; 32]),
            miners_storage_key(&[2u8; 32])
        );
        // Same hasher shape, different item: the two must not collide.
        assert_ne!(
            miners_storage_key(&account),
            difficulties_storage_key(&account)
        );
    }

    fn compact_len_bytes(first: u8) -> usize {
        match first & 0b11 {
            0b00 => 1,
            0b01 => 2,
            0b10 => 4,
            _ => 1 + ((first >> 2) as usize + 4),
        }
    }

    #[test]
    fn dev_phrase_with_a_derivation_path_matches_the_bare_dev_uri() {
        // sp_core substitutes DEV_PHRASE for an empty phrase, so the full
        // phrase plus //Alice must derive the same pair as //Alice alone.
        // This exercises the mnemonic branch against a value we can check.
        let uri = format!("{}//Alice", sp_core::crypto::DEV_PHRASE);
        let from_phrase = load_hybrid_pair(&uri).expect("mnemonic URI derives");
        let from_dev_uri = load_hybrid_pair("//Alice").expect("dev URI derives");
        assert_eq!(
            from_phrase.public().encode(),
            from_dev_uri.public().encode()
        );
    }

    #[test]
    fn bare_dev_phrase_derives_a_pair() {
        let pair = load_hybrid_pair(sp_core::crypto::DEV_PHRASE).expect("bare phrase derives");
        // The root account differs from //Alice; only assert it is not that.
        let alice = load_hybrid_pair("//Alice").expect("dev URI derives");
        assert_ne!(pair.public().encode(), alice.public().encode());
    }

    #[test]
    fn a_bad_secret_uri_is_rejected_without_echoing_it() {
        for (label, secret, fragments) in [
            // A mistyped mnemonic with a derivation path and password. Not a real key.
            (
                "bad phrase",
                "bottom drive obey lake curtain smoke basket hold race lonely fit wolk//hard///pw",
                &["lake", "wolk", "hard", "pw"][..],
            ),
            // An empty hard-derivation path triggers a grammar error with the
            // original URI.
            (
                "malformed URI",
                "review sentinel//",
                &["review sentinel//", "review", "sentinel", "//"][..],
            ),
        ] {
            // HybridPair is not Debug, so Result::expect_err does not compile.
            let err = load_hybrid_pair(secret)
                .err()
                .unwrap_or_else(|| panic!("{label}: the secret is rejected"));
            for fragment in fragments {
                assert!(
                    !err.contains(fragment),
                    "{label}: error echoes {fragment:?}: {err}"
                );
            }
            assert!(
                err.contains("keystore") && err.contains("secret URI"),
                "{label}: error names the accepted forms: {err}"
            );
        }
    }

    /// `load_hybrid_pair` for a value that must be refused.
    fn refusal(signer_key: &str) -> String {
        load_hybrid_pair(signer_key)
            .err()
            .unwrap_or_else(|| panic!("{signer_key:?} must be refused"))
    }

    #[test]
    fn an_empty_signer_key_is_refused_not_read_as_the_dev_phrase() {
        for key in ["", "   ", "\n"] {
            assert!(refusal(key).contains("empty"), "{key:?}");
        }
    }

    #[test]
    fn a_missing_keystore_path_is_refused_not_read_as_a_dev_derivation() {
        for key in [
            "/nonexistent-quip-dir/keystore.json",
            "/nonexistent-quip-dir/keystore",
            "./nonexistent-quip-keystore",
            "../nonexistent-quip-keystore",
            "~/nonexistent-quip-keystore",
            "nonexistent-quip-keystore.json",
        ] {
            assert!(refusal(key).contains("does not exist"), "{key:?}");
        }
    }

    #[test]
    fn a_keystore_path_that_is_a_directory_is_refused() {
        let dir = std::env::temp_dir();
        assert!(refusal(dir.to_str().expect("utf-8 path")).contains("not a file"));
    }

    #[test]
    fn an_all_zero_seed_is_refused_as_hex_and_in_a_keystore() {
        let zeros = "00".repeat(32);
        assert!(refusal(&zeros).contains("all zeros"));
        assert!(refusal(&format!("0x{zeros}")).contains("all zeros"));

        let path = std::env::temp_dir().join(format!("quip-ks-zero-{}.json", std::process::id()));
        std::fs::write(&path, format!(r#"{{"master_seed_hex":"{zeros}"}}"#))
            .expect("write keystore");
        let err = refusal(path.to_str().expect("utf-8 path"));
        let _ = std::fs::remove_file(&path);
        assert!(err.contains("all zeros"), "{err}");
    }

    #[test]
    fn a_short_prefixed_hex_seed_is_refused_as_a_seed() {
        assert!(refusal("0xabcdef").contains("32 bytes"));
    }

    #[test]
    fn the_public_dev_keys_are_identified_in_every_form() {
        use sp_core::crypto::DEV_PHRASE;
        let (_, alice_seed) =
            HybridPair::from_string_with_seed("//Alice", None).expect("dev URI derives");
        let alice_seed = alice_seed.expect("a dev URI has a seed");
        let prefixed = hex_encode(AsRef::<[u8]>::as_ref(&alice_seed));
        let alice_hex = prefixed.trim_start_matches("0x").to_string();
        for key in [
            "//Alice".to_string(),
            "//Ferdie//stash".to_string(),
            "//SomeOperator".to_string(),
            "///password".to_string(),
            DEV_PHRASE.to_string(),
            format!("{DEV_PHRASE}//Alice"),
            format!("{DEV_PHRASE}//x///pw"),
            alice_hex,
            prefixed,
        ] {
            let pair = load_hybrid_pair(&key).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(is_public_dev_signer(&key, &pair), "{key} is a dev key");
        }
    }

    #[test]
    fn a_private_key_is_not_a_dev_key() {
        let (_, phrase, _) = HybridPair::generate_with_phrase(None);
        let prefixed = hex_encode(&[0x5a; 32]);
        let bare = prefixed.trim_start_matches("0x").to_string();
        for key in [phrase.clone(), format!("{phrase}//miner"), prefixed, bare] {
            let pair = load_hybrid_pair(&key).expect("private key loads");
            assert!(!is_public_dev_signer(&key, &pair));
        }
    }

    #[test]
    fn a_bad_keystore_seed_is_rejected_without_echoing_it() {
        for (label, seed, fragments) in [
            ("odd-length seed", "0xabcdef123", &["abcdef123"][..]),
            ("Unicode seed", "00€0", &["00€0", "€"][..]),
        ] {
            let path = std::env::temp_dir().join(format!(
                "quip-ks-{}-{}.json",
                label.replace(' ', "-"),
                std::process::id()
            ));
            std::fs::write(&path, format!(r#"{{"master_seed_hex":"{seed}"}}"#))
                .expect("write keystore");
            let result = load_hybrid_pair(path.to_str().expect("utf-8 path"));
            let _ = std::fs::remove_file(&path);
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{label}: the seed is rejected"));
            for fragment in fragments {
                assert!(
                    !err.contains(fragment),
                    "{label}: error echoes {fragment:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn default_topology_key_is_the_two_storage_hashes() {
        let key = default_topology_storage_key();
        assert_eq!(key.len(), 32);
        #[expect(
            clippy::indexing_slicing,
            reason = "length is asserted to 32 bytes above"
        )]
        {
            assert_eq!(&key[..16], &twox128(b"QuantumPow")[..]);
            assert_eq!(&key[16..], &twox128(b"DefaultTopology")[..]);
        }
    }

    #[test]
    fn the_qblocks_key_is_a_blake2_128_concat_map_key() {
        let key = qblocks_storage_key(1_121_300);
        assert_eq!(key.len(), 16 + 16 + 16 + 4);
        // Blake2_128Concat appends the SCALE-encoded key after its hash.
        assert_eq!(
            key.get(key.len() - 4..),
            Some(1_121_300u32.encode().as_slice())
        );
        assert_ne!(qblocks_storage_key(1), qblocks_storage_key(2));
    }

    #[test]
    fn the_node_descriptors_key_ends_with_the_account() {
        let account = [7u8; 32];
        let key = node_descriptors_storage_key(&account);
        assert_eq!(key.len(), 16 + 16 + 16 + 32);
        assert_eq!(key.get(key.len() - 32..), Some(account.as_slice()));
        assert_ne!(
            node_descriptors_storage_key(&[1u8; 32]),
            node_descriptors_storage_key(&[2u8; 32])
        );
    }

    #[test]
    fn the_participants_key_is_a_blake2_128_concat_double_map() {
        let account = [9u8; 32];
        let key = participants_by_qblock_storage_key(42, &account);
        assert_eq!(key.len(), 16 + 16 + 16 + 8 + 16 + 32);
        assert_eq!(key.get(key.len() - 32..), Some(account.as_slice()));
        let encoded = 42u64.encode();
        assert_eq!(key.get(32 + 16..32 + 16 + 8), Some(encoded.as_slice()));
        assert_ne!(
            participants_by_qblock_storage_key(1, &account),
            participants_by_qblock_storage_key(2, &account)
        );
    }
}
