//! The node descriptor: build the V2 payload and file it once per process.

use super::SUBMIT_ATTEMPTS;
use crate::chain::codec::scale_types::{
    MAX_NODE_ID_BYTES, MAX_NODE_NAME_BYTES, MAX_PUBLIC_HOST_BYTES, MAX_RPC_ENDPOINTS,
    MAX_RPC_ENDPOINT_BYTES,
};
use crate::chain::{ChainClient, DescriptorOutcome, NodeDescriptorV2Input};
use crate::config::DescriptorParams;
use sp_core::crypto::{AccountId32, Ss58Codec};
use std::sync::atomic::{AtomicBool, Ordering};

/// Default `node_id`: 64-char lowercase hex of the miner account, with no
/// `0x` prefix. Fits `MaxNodeIdBytes`.
#[must_use]
pub fn node_id_from_account(account: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in account {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Build a V2 descriptor, defaulting a missing or blank name to the SS58 address.
///
/// Returns `None` and warns if a field exceeds its bound or the miner plan is empty.
/// Does not fail the walk.
pub(crate) fn build_descriptor_payload(
    params: &DescriptorParams,
    account: [u8; 32],
) -> Option<NodeDescriptorV2Input> {
    let name = resolve_node_name(params.node_name.as_deref(), account)?;
    let node_id = resolve_node_id(params.node_id.as_deref(), &account)?;
    if params.miners.is_empty() {
        tracing::warn!("launch plan has no miners; not filing a node descriptor");
        return None;
    }
    let public_host = resolve_public_host(params.public_host.as_deref()).ok()?;
    let rpc_endpoints = collect_rpc_endpoints(&params.rpc_endpoints);
    let system_info = checked_system_info(params.system_info.as_ref());
    let runtime = checked_runtime_info(params.runtime.as_ref());

    Some(NodeDescriptorV2Input {
        node_id: node_id.into_bytes(),
        node_name: name.as_bytes().to_vec(),
        public_host,
        public_port: params.public_port.filter(|&p| p > 0),
        rpc_endpoints,
        auto_mine: params.auto_mine,
        log_level: params.log_level,
        miners: params.miners.clone(),
        system_info,
        runtime,
    })
}

fn resolve_node_name(raw: Option<&str>, account: [u8; 32]) -> Option<String> {
    let name = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| AccountId32::from(account).to_ss58check(), str::to_string);
    if name.len() > MAX_NODE_NAME_BYTES {
        tracing::warn!(
            key = "node_name",
            section = "miner",
            max = MAX_NODE_NAME_BYTES,
            "[miner].node_name is longer than the pallet bound; not filing a node descriptor"
        );
        return None;
    }
    Some(name)
}

fn resolve_node_id(raw: Option<&str>, account: &[u8; 32]) -> Option<String> {
    let node_id = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| node_id_from_account(account), str::to_string);
    if node_id.is_empty() || node_id.len() > MAX_NODE_ID_BYTES {
        tracing::warn!(
            key = "node_id",
            section = "miner",
            "[miner].node_id is empty or longer than the pallet bound; not filing a node descriptor"
        );
        return None;
    }
    Some(node_id)
}

fn resolve_public_host(raw: Option<&str>) -> Result<Option<Vec<u8>>, ()> {
    let Some(host) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if host.len() > MAX_PUBLIC_HOST_BYTES {
        tracing::warn!(
            key = "public_host",
            section = "miner",
            "[miner].public_host is longer than the pallet bound; not filing a node descriptor"
        );
        return Err(());
    }
    Ok(Some(host.as_bytes().to_vec()))
}

fn collect_rpc_endpoints(endpoints: &[String]) -> Vec<Vec<u8>> {
    endpoints
        .iter()
        .take(MAX_RPC_ENDPOINTS)
        .map(|endpoint| endpoint.trim())
        .filter(|trimmed| !trimmed.is_empty() && trimmed.len() <= MAX_RPC_ENDPOINT_BYTES)
        .map(|trimmed| trimmed.as_bytes().to_vec())
        .collect()
}

/// Last gate before the wire for `system_info`. The sanitizer already
/// guarantees the bounds, so this only fires if a future edit to the probe or
/// the sanitizer breaks one. Dropping the survey degrades to a descriptor
/// without hardware instead of to an invisible node.
fn checked_system_info(
    info: Option<&crate::types::host::SystemInfoScale>,
) -> Option<crate::types::host::SystemInfoScale> {
    let info = info?;
    if !crate::host::survey::fits_pallet_bounds(info) {
        tracing::warn!("host survey exceeds a pallet bound; filing the descriptor without it");
        return None;
    }
    Some(info.clone())
}

/// Last gate before the wire for `runtime`.
fn checked_runtime_info(
    info: Option<&crate::types::host::RuntimeInfoScale>,
) -> Option<crate::types::host::RuntimeInfoScale> {
    let info = info?;
    if !crate::host::survey::runtime_fits_pallet_bounds(info) {
        tracing::warn!("runtime block exceeds a pallet bound; filing the descriptor without it");
        return None;
    }
    Some(info.clone())
}

/// File a node descriptor on the first walk after process start.
///
/// Later calls are a no-op. A missing required value, a pallet rejection, or
/// three transient failures still mark the step done so mining continues.
pub(crate) async fn file_round_descriptor<C: ChainClient>(
    chain: &C,
    descriptor_filed: &AtomicBool,
    params: &DescriptorParams,
    account: [u8; 32],
) {
    if descriptor_filed.load(Ordering::Relaxed) {
        tracing::trace!("node descriptor already filed this process");
        return;
    }
    let Some(payload) = build_descriptor_payload(params, account) else {
        descriptor_filed.store(true, Ordering::Relaxed);
        return;
    };
    for attempt in 1..=SUBMIT_ATTEMPTS {
        match chain.file_descriptor(&payload).await {
            Ok(outcome) => log_descriptor_outcome(outcome),
            Err(_) if attempt < SUBMIT_ATTEMPTS => continue,
            Err(e) => tracing::warn!(
                error = %e,
                attempts = SUBMIT_ATTEMPTS,
                "descriptor submit failed; mining continues without one"
            ),
        }
        descriptor_filed.store(true, Ordering::Relaxed);
        return;
    }
}

fn log_descriptor_outcome(outcome: DescriptorOutcome) {
    match outcome {
        DescriptorOutcome::Filed => tracing::info!("filed node descriptor"),
        DescriptorOutcome::Rejected => {
            tracing::warn!("pallet rejected the node descriptor; mining continues without one");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{account, named_descriptor, snap};
    use super::{build_descriptor_payload, file_round_descriptor};
    use crate::chain::{ChainError, DescriptorOutcome};
    use crate::config::DescriptorParams;
    use crate::host::survey::{sanitize, RawGpu, RawSurvey};
    use crate::testing::fake_chain::FakeChain;
    use sp_core::crypto::{AccountId32, Ss58Codec};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn default_node_id_is_account_hex_without_prefix() {
        let id = super::node_id_from_account(&account());
        assert_eq!(id.len(), 64);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!id.starts_with("0x"));
        assert_eq!(id, "ab".repeat(32));
    }

    fn surveyed_host() -> RawSurvey {
        RawSurvey {
            os_system: "Linux".into(),
            os_release: "6.1.0-52-amd64".into(),
            os_machine: "x86_64".into(),
            cpu_brand: "AMD Ryzen 9 5950X 16-Core Processor".into(),
            cpu_arch: "x86_64".into(),
            logical_cores: Some(32),
            physical_cores: Some(16),
            memory_mb: Some(128_693),
            gpus: vec![RawGpu {
                vendor: "NVIDIA".into(),
                name: "NVIDIA RTX A4000".into(),
                memory_mb: Some(16_376),
                utilization_pct: Some(0),
            }],
            python: "3.12.7".into(),
            in_docker: true,
            docker_image: Some("registry.example/quip-solver:beta".into()),
        }
    }

    #[test]
    fn survey_reaches_the_wire() {
        let expected = sanitize(surveyed_host());
        let params = DescriptorParams {
            system_info: Some(expected.system.clone()),
            runtime: Some(expected.runtime.clone()),
            ..named_descriptor()
        };
        let payload = build_descriptor_payload(&params, account()).expect("payload");
        assert_eq!(payload.system_info, Some(expected.system));
        assert_eq!(payload.runtime, Some(expected.runtime));
    }

    #[test]
    fn oversize_survey_is_dropped_not_fatal() {
        // Hand-built to bypass the sanitizer: a 200-byte brand against the
        // 96-byte pallet bound. On the wire this is a SCALE decode failure the
        // coordinator would misread as transient, so the gate must catch it.
        let surveyed = sanitize(surveyed_host());
        let mut info = surveyed.system;
        info.cpu.brand = vec![b'x'; 200];
        let params = DescriptorParams {
            system_info: Some(info),
            runtime: Some(surveyed.runtime),
            ..named_descriptor()
        };
        let payload = build_descriptor_payload(&params, account()).expect("payload");
        assert!(
            payload.system_info.is_none(),
            "an over-length survey must be dropped, not filed"
        );
        // The two blocks are gated independently, so a bad survey must not
        // take the runtime block down with it.
        assert!(payload.runtime.is_some());
    }

    #[test]
    fn toml_token_does_not_reach_the_wire() {
        const SENTINEL: &str = "QUIPSENTINEL0123456789";
        let toml = format!(
            r#"
[miner]
validators = ["ws://127.0.0.1:9944"]
signer_key = "//Alice"
public_host = "203.0.113.10"
public_port = 20050
node_name = "Tesla"

[cpu]
binary = "quip-cpu-gibbs"
num_cpus = 8
token = "{SENTINEL}"

[cuda.0]
device_index = 0
api_key = "{SENTINEL}"

[dwave]
budget = "30s"
budget_reset_day = 1
token = "{SENTINEL}"
"#
        );
        let cfg = crate::config::parse_config(&toml).expect("config parses");
        let params = DescriptorParams {
            system_info: Some(sanitize(surveyed_host()).system),
            runtime: Some(sanitize(surveyed_host()).runtime),
            ..DescriptorParams::from_config(&cfg)
        };
        let payload = build_descriptor_payload(&params, account()).expect("payload");
        let bytes = crate::chain::codec::scale_types::encode_set_descriptor_call(&payload);
        assert!(
            !bytes
                .windows(SENTINEL.len())
                .any(|window| window == SENTINEL.as_bytes()),
            "an operator token from config.toml reached the descriptor payload"
        );
    }

    #[tokio::test]
    async fn missing_or_blank_node_name_files_ss58_address_once() {
        let account = [0xab; 32];
        for node_name in [None, Some(String::new()), Some(" \t\n".into())] {
            let params = DescriptorParams {
                node_name,
                node_id: Some("custom-node-id".into()),
                ..named_descriptor()
            };
            let chain = FakeChain::new(snap(), None);
            let filed = AtomicBool::new(false);
            file_round_descriptor(&chain, &filed, &params, account).await;
            file_round_descriptor(&chain, &filed, &params, account).await;
            assert!(filed.load(Ordering::Relaxed));
            let descriptors = chain.take_descriptors();
            assert_eq!(descriptors.len(), 1);
            let descriptor = descriptors.first().expect("one descriptor");
            let name = std::str::from_utf8(&descriptor.node_name).expect("UTF-8 name");
            assert_eq!(
                AccountId32::from_ss58check(name).expect("SS58 address"),
                AccountId32::from(account)
            );
            assert_eq!(descriptor.node_id, b"custom-node-id");
        }
    }

    #[test]
    fn explicit_node_name_is_trimmed_and_keeps_the_length_bound() {
        let mut params = named_descriptor();
        params.node_name = Some("  Tesla  ".into());
        let payload = build_descriptor_payload(&params, account()).expect("payload");
        assert_eq!(payload.node_name, b"Tesla");
        params.node_name = Some("x".repeat(super::MAX_NODE_NAME_BYTES));
        assert!(build_descriptor_payload(&params, account()).is_some());
        params.node_name = Some("x".repeat(super::MAX_NODE_NAME_BYTES + 1));
        assert!(build_descriptor_payload(&params, account()).is_none());
    }

    #[tokio::test]
    async fn descriptor_outcomes_latch_and_retry_only_when_transient() {
        let cases = [
            (
                "transient error retries then marks done",
                Err(ChainError::Unavailable("rpc down".into())),
                3,
            ),
            (
                "pallet rejection does not retry",
                Ok(DescriptorOutcome::Rejected),
                1,
            ),
        ];
        for (label, result, calls) in cases {
            let chain = FakeChain::new(snap(), None);
            chain.set_descriptor_result(result);
            let filed = AtomicBool::new(false);
            file_round_descriptor(&chain, &filed, &named_descriptor(), account()).await;
            assert_eq!(chain.descriptor_calls(), calls, "{label}");
            assert!(filed.load(Ordering::Relaxed), "{label}");
            file_round_descriptor(&chain, &filed, &named_descriptor(), account()).await;
            assert_eq!(chain.descriptor_calls(), calls, "{label}: latched");
        }
    }
}
