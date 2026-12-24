//! Parse `config.toml` into a per-miner launch plan.

use crate::types::host::{RuntimeInfoScale, SystemInfoScale};
use crate::types::miner::{MinerSpecScale, NodeLogLevel};

pub mod launch;

use launch::{parse_launch, LaunchEntry};

/// Errors raised while parsing a coordinator TOML config.
#[derive(Debug, PartialEq)]
pub enum ConfigError {
    /// No `[miner]` section present.
    MissingMiner,
    /// TOML parse failure (message from the parser).
    BadToml(String),
    /// No backend section, so there is nothing to launch. A coordinator with an
    /// empty launch plan binds its socket, follows the chain, and mines nothing
    /// — the failure this variant exists to make loud instead of silent.
    NoBackends {
        /// True when the config carries `[miner]` keys that only ever existed
        /// in the v0.2 `quip-miner` format, which is the usual reason a v0.3
        /// coordinator finds no backends.
        looks_like_v0_2: bool,
    },
    /// A required `[miner]` key is missing or unusable (blank host, port 0).
    MissingMinerKey {
        /// Key name, e.g. `public_host`.
        key: &'static str,
    },
    /// A single-device backend section was written in the indexed
    /// `[backend.N]` form. Only `[cuda]` takes an ordinal; elsewhere the
    /// nested table is not a section at all — it lands in the miner's
    /// `backend_toml` verbatim while the entry silently keeps device 0 and
    /// ignores the `binary` key underneath it.
    IndexedSingleDeviceSection {
        /// Backend name, e.g. `metal`.
        backend: &'static str,
        /// The offending sub-table key, as written in the config.
        key: String,
    },
    /// A `[cuda.N]` section key is not a device ordinal. N is passed to the
    /// miner as `--device N`, so a non-numeric key names no GPU.
    CudaSectionNotIndexed {
        /// The offending section key, as written in the config.
        key: String,
    },
    /// Two `[cuda.N]` sections normalize to the same ordinal (`[cuda.1]` and
    /// `[cuda.01]`), which would spawn two miners contending on one GPU.
    DuplicateCudaDevice {
        /// The ordinal both sections resolve to.
        device: usize,
    },
    /// `[miner].solver_pin` is neither a configured miner id nor a valid
    /// `solver_id`, so it could never match a miner.
    InvalidSolverPin {
        /// The pin, as written in the config.
        pin: String,
    },
    /// A `[calibration]` key has the wrong type, is out of range, or names
    /// an unknown hardware kind.
    InvalidCalibration {
        /// Key name, e.g. `qblocks`.
        key: &'static str,
        /// What is wrong with the value.
        reason: String,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingMiner => write!(f, "missing [miner] section"),
            Self::BadToml(e) => write!(f, "bad toml: {e}"),
            Self::MissingMinerKey { key } => write!(f, "missing [miner].{key}"),
            Self::IndexedSingleDeviceSection { backend, key } => write!(
                f,
                "bad [{backend}.{key}] section: only [cuda.N] is indexed by device;                  write [{backend}] and select the device with the miner's --device flag"
            ),
            Self::CudaSectionNotIndexed { key } => write!(
                f,
                "bad [cuda.{key}] section: the key must be a CUDA device index \
                 (a non-negative integer)"
            ),
            Self::InvalidSolverPin { pin } => write!(
                f,
                "[miner].solver_pin {pin:?} is neither a configured miner id nor a valid solver_id"
            ),
            Self::InvalidCalibration { key, reason } => {
                write!(f, "bad [calibration].{key}: {reason}")
            }
            Self::DuplicateCudaDevice { device } => {
                write!(f, "two [cuda] sections resolve to device {device}")
            }
            Self::NoBackends { looks_like_v0_2 } => {
                write!(
                    f,
                    "no miner backend section: add at least one of [cpu], [cuda.N], \
                     [metal], [dwave]/[qpu]"
                )?;
                if *looks_like_v0_2 {
                    write!(
                        f,
                        ". This config carries v0.2 quip-miner keys (faucet_url / \
                         rest_host / rest_port); the v0.3 coordinator uses a different \
                         format, where each backend gets its own section (see \
                         docker/config.toml)"
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Fully parsed coordinator config: chain endpoints, signer, and launch plan.
pub struct CoordinatorConfig {
    /// Validator WebSocket endpoints.
    pub validators: Vec<String>,
    /// Signer key URI or keystore path.
    pub signer_key: String,
    /// Faucet base URL for auto-funding the miner account. `None` disables it,
    /// and an underfunded account then fails startup with no way to recover.
    pub faucet_url: Option<String>,
    /// Balance floor in plancks, below which the coordinator funds or refuses.
    pub min_balance_plancks: u128,
    /// Amount requested per faucet attempt, in plancks.
    pub faucet_top_up_plancks: u128,
    /// How long to keep trying the faucet before giving up.
    pub funding_timeout_s: u64,
    /// Consecutive failed submissions of one proof, inside one quantum block,
    /// before the coordinator stops retrying it.
    pub max_submit_attempts: u32,
    /// One entry per supervised miner subprocess.
    pub launch: Vec<LaunchEntry>,
    /// Optional mining-attempt dashboard (`[dashboard]` section). `None`
    /// disables recording + the REST endpoint.
    pub dashboard: Option<DashboardConfig>,
    /// Optional node id for `set_descriptor`. When absent the coordinator
    /// derives one from the miner account.
    pub node_id: Option<String>,
    /// Display name for `set_descriptor`. Missing or blank uses the SS58 address.
    pub node_name: Option<String>,
    /// Public host advertised in the descriptor. Required at parse.
    pub public_host: String,
    /// Public port advertised in the descriptor. Required at parse. Non-zero.
    pub public_port: u16,
    /// Whether the node advertises auto-mine. Defaults to `true`.
    pub auto_mine: bool,
    /// Log level advertised in the descriptor. Defaults to `Info`.
    pub node_log_level: NodeLogLevel,
    /// Limits family work to this miner id or `solver_id`. `None` keeps every
    /// compatible miner.
    pub solver_pin: Option<String>,
    /// `[calibration]`: what a solver tunes on before its first job.
    pub calibration: CalibrationConfig,
    /// `[mempool]`: whether to stage open mempool orders on capable miners.
    pub mempool: MempoolConfig,
}

/// `[mempool]` config: the `QuantumComputeMempool` order feeder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolConfig {
    /// Whether to register as a solver and read open orders. Defaults to
    /// `true`. `false` mines qblocks only.
    pub enabled: bool,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

fn parse_mempool(root: &toml::Table) -> Result<MempoolConfig, ConfigError> {
    let mut cfg = MempoolConfig::default();
    let Some(section) = root.get("mempool") else {
        return Ok(cfg);
    };
    let table = section
        .as_table()
        .ok_or_else(|| ConfigError::BadToml("[mempool] must be a table".into()))?;
    if let Some(v) = table.get("enabled") {
        cfg.enabled = v.as_bool().ok_or_else(|| {
            ConfigError::BadToml("[mempool].enabled: expected true or false".into())
        })?;
    }
    Ok(cfg)
}

/// Largest `[calibration].qblocks` value.
pub const MAX_CALIBRATION_QBLOCKS: u32 = 1000;

/// `[calibration]` config: the recent winners a solver that lists the
/// `calibrate` feature tunes on before it takes jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrationConfig {
    /// Whether to calibrate at all. Defaults to `true`.
    pub enabled: bool,
    /// How many recent winning qblocks to send, `1..=1000`. Defaults to 40.
    pub qblocks: u32,
    /// Hardware classes the winners must come from: `cpu`, `gpu`, `qpu`.
    /// Empty admits every winner. Checked at load.
    pub kinds: Vec<String>,
    /// Seconds a solver has to calibrate. Greater than zero. Defaults to 1800.
    pub deadline_s: u64,
}

impl Default for CalibrationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            qblocks: 40,
            kinds: Vec::new(),
            deadline_s: 1800,
        }
    }
}

fn calibration_error(key: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidCalibration {
        key,
        reason: reason.into(),
    }
}

fn parse_calibration(root: &toml::Table) -> Result<CalibrationConfig, ConfigError> {
    let mut cfg = CalibrationConfig::default();
    let Some(section) = root.get("calibration") else {
        return Ok(cfg);
    };
    let table = section
        .as_table()
        .ok_or_else(|| ConfigError::BadToml("[calibration] must be a table".into()))?;
    if let Some(v) = table.get("enabled") {
        cfg.enabled = v
            .as_bool()
            .ok_or_else(|| calibration_error("enabled", "expected true or false"))?;
    }
    if let Some(v) = table.get("qblocks") {
        cfg.qblocks = v
            .as_integer()
            .and_then(|i| u32::try_from(i).ok())
            .filter(|n| (1..=MAX_CALIBRATION_QBLOCKS).contains(n))
            .ok_or_else(|| {
                calibration_error(
                    "qblocks",
                    format!("expected an integer from 1 to {MAX_CALIBRATION_QBLOCKS}"),
                )
            })?;
    }
    if let Some(v) = table.get("kinds") {
        cfg.kinds = v
            .as_array()
            .and_then(|a| {
                a.iter()
                    .map(|k| k.as_str().map(String::from))
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| calibration_error("kinds", "expected an array of strings"))?;
        let _ = crate::types::calibration::HardwareFilter::parse(&cfg.kinds)
            .map_err(|e| calibration_error("kinds", e))?;
    }
    if let Some(v) = table.get("deadline_s") {
        cfg.deadline_s = v
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .filter(|&n| n > 0)
            .ok_or_else(|| calibration_error("deadline_s", "expected an integer above 0"))?;
    }
    Ok(cfg)
}

/// `[dashboard]` config: where to serve the attempt logs and where they live.
pub struct DashboardConfig {
    /// HTTP listen address, e.g. `0.0.0.0:20100` (Caddy `/api/v1/*` proxy).
    pub listen: String,
    /// Root directory for `<qblock_id>/attempts.jsonl` files.
    pub data_dir: String,
}

/// Values the round machine needs to file a node descriptor.
#[derive(Clone, Debug)]
pub struct DescriptorParams {
    /// Optional configured node id. When absent the account hex is used.
    pub node_id: Option<String>,
    /// Display name. Missing or blank uses the SS58 address.
    pub node_name: Option<String>,
    /// Optional public host.
    pub public_host: Option<String>,
    /// Optional public port.
    pub public_port: Option<u16>,
    /// Advertised auto-mine flag.
    pub auto_mine: bool,
    /// Advertised log level.
    pub log_level: NodeLogLevel,
    /// RPC endpoints, from `[miner].validators`.
    pub rpc_endpoints: Vec<String>,
    /// Miner specs derived from the launch plan.
    pub miners: Vec<MinerSpecScale>,
    /// Host hardware survey, collected once at startup by
    /// [`crate::host::survey::collect`]. Already inside every pallet bound. `None`
    /// when the probe missed its budget or could not run.
    pub system_info: Option<SystemInfoScale>,
    /// Node-software block, collected alongside [`Self::system_info`].
    pub runtime: Option<RuntimeInfoScale>,
}

impl Default for DescriptorParams {
    fn default() -> Self {
        Self {
            node_id: None,
            node_name: None,
            public_host: None,
            public_port: None,
            auto_mine: true,
            log_level: NodeLogLevel::Info,
            rpc_endpoints: Vec::new(),
            miners: Vec::new(),
            system_info: None,
            runtime: None,
        }
    }
}

impl DescriptorParams {
    /// Build descriptor inputs from a parsed config.
    #[must_use]
    pub fn from_config(cfg: &CoordinatorConfig) -> Self {
        Self {
            node_id: cfg.node_id.clone(),
            node_name: cfg.node_name.clone(),
            public_host: Some(cfg.public_host.clone()),
            public_port: Some(cfg.public_port),
            auto_mine: cfg.auto_mine,
            log_level: cfg.node_log_level,
            rpc_endpoints: cfg.validators.clone(),
            miners: cfg.launch.iter().map(LaunchEntry::miner_spec).collect(),
            // Stays `None`, and stays free of I/O. This is the one function
            // that sees a `CoordinatorConfig`, so leaving the survey out of it
            // is what makes a TOML value structurally unable to reach
            // `SystemInfoScale`. `main` fills the field in afterwards.
            system_info: None,
            runtime: None,
        }
    }
}

/// Validators used when `[miner].validators` is absent: the container-network
/// name first, then a node on this host.
///
/// The v0.2 `quip-miner` applied exactly this fallback, and its shipped config
/// template ships the key commented out on the strength of it. Without the
/// fallback such a config yields an empty validator list, and every chain read
/// fails with "no validators configured" — a coordinator that runs and never
/// mines. An explicit empty list is still honored as an explicit choice.
pub const DEFAULT_VALIDATORS: [&str; 2] = ["ws://quip-validator:9944", "ws://127.0.0.1:9944"];

/// Identity keys from `[miner]` that feed `set_descriptor`.
struct MinerIdentity {
    node_id: Option<String>,
    node_name: Option<String>,
    public_host: String,
    public_port: u16,
    auto_mine: bool,
    node_log_level: NodeLogLevel,
}

fn optional_str(table: &toml::Table, key: &str) -> Option<String> {
    table
        .get(key)
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn parse_node_log_level(raw: Option<&str>) -> NodeLogLevel {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("debug" | "trace") => NodeLogLevel::Debug,
        Some("warn" | "warning") => NodeLogLevel::Warning,
        Some("error") => NodeLogLevel::Error,
        _ => NodeLogLevel::Info,
    }
}

fn parse_dashboard(root: &toml::Table) -> Option<DashboardConfig> {
    let table = root.get("dashboard").and_then(|v| v.as_table())?;
    let listen = table.get("listen").and_then(|v| v.as_str());
    let data_dir = table.get("data_dir").and_then(|v| v.as_str());
    // A partial section still boots, but silently: the operator wrote a
    // [dashboard] block, got no server, and the only symptom was whatever sits
    // in front of the port refusing the connection. Name the missing key here
    // so the config, not the reverse proxy, reports the fault.
    let (Some(listen), Some(data_dir)) = (listen, data_dir) else {
        tracing::warn!(
            missing = missing_dashboard_keys(listen, data_dir),
            "[dashboard] is incomplete and the dashboard server will not start; \
             it needs both `listen` and `data_dir`"
        );
        return None;
    };
    Some(DashboardConfig {
        listen: listen.to_string(),
        data_dir: data_dir.to_string(),
    })
}

/// Names the `[dashboard]` keys absent from a section that has at least one of
/// them missing. Split out from `parse_dashboard` so the naming is testable
/// without capturing log output.
fn missing_dashboard_keys(listen: Option<&str>, data_dir: Option<&str>) -> &'static str {
    match (listen.is_some(), data_dir.is_some()) {
        (false, false) => "listen, data_dir",
        (false, true) => "listen",
        (true, false) => "data_dir",
        (true, true) => "",
    }
}

fn parse_miner_identity(miner: &toml::Table) -> Result<MinerIdentity, ConfigError> {
    let public_host = optional_str(miner, "public_host")
        .ok_or(ConfigError::MissingMinerKey { key: "public_host" })?;
    let public_port = miner
        .get("public_port")
        .and_then(toml::Value::as_integer)
        .and_then(|i| u16::try_from(i).ok().filter(|&p| p > 0))
        .ok_or(ConfigError::MissingMinerKey { key: "public_port" })?;
    let auto_mine = miner
        .get("auto_mine")
        .and_then(toml::Value::as_bool)
        .unwrap_or(true);
    Ok(MinerIdentity {
        node_id: optional_str(miner, "node_id"),
        node_name: optional_str(miner, "node_name"),
        public_host,
        public_port,
        auto_mine,
        node_log_level: parse_node_log_level(miner.get("log_level").and_then(toml::Value::as_str)),
    })
}

/// Parse a coordinator TOML config into validators, signer, and launch plan.
///
/// Section mapping: `[cpu]`→`cpu-0`, `[cuda.N]`→`cuda-N`, `[metal]`→`metal-0`,
/// `[dwave]`/`[qpu]`→`qpu-0`.
///
/// # Errors
/// Returns [`ConfigError::MissingMiner`] when the `[miner]` section is absent,
/// [`ConfigError::MissingMinerKey`] when a required `[miner]` identity key is
/// missing or unusable, or [`ConfigError::BadToml`] when the input is not
/// valid TOML. Returns [`ConfigError::CudaSectionNotIndexed`] when a `[cuda.N]`
/// key is not a device ordinal, and [`ConfigError::DuplicateCudaDevice`] when
/// two such sections resolve to the same ordinal. Returns
/// [`ConfigError::IndexedSingleDeviceSection`] when a backend that launches one
/// miner (`[cpu]`, `[metal]`) is written in the indexed `[backend.N]` form.
///
/// # Examples
/// ```
/// use quip_coordinator::config::{parse_config, ConfigError};
///
/// let cfg = parse_config(
///     r#"
///     [miner]
///     validators = ["ws://127.0.0.1:9944"]
///     signer_key = "0x1111111111111111111111111111111111111111111111111111111111111111"
///     public_host = "miner.example.org"
///     public_port = 30333
///
///     [cpu]
///     binary = "quip-cpu-sa"
///     "#,
/// )?;
/// assert_eq!(cfg.validators, vec!["ws://127.0.0.1:9944"]);
/// assert_eq!(cfg.launch.len(), 1);
/// assert_eq!(cfg.launch[0].miner_id, "cpu-0");
/// # Ok::<(), ConfigError>(())
/// ```
pub fn parse_config(toml_text: &str) -> Result<CoordinatorConfig, ConfigError> {
    let root: toml::Table =
        toml::from_str(toml_text).map_err(|e| ConfigError::BadToml(e.to_string()))?;
    let miner = root
        .get("miner")
        .and_then(|v| v.as_table())
        .ok_or(ConfigError::MissingMiner)?;
    // Absent key → the v0.2 fallback pair. A present-but-empty array is an
    // explicit "no validators" and is left alone.
    let validators: Vec<String> = miner
        .get("validators")
        .and_then(|v| v.as_array())
        .map_or_else(
            || {
                DEFAULT_VALIDATORS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            },
            |a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            },
        );
    let signer_key = miner
        .get("signer_key")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // Auto-funding. A blank `faucet_url` reads as "disabled" so an operator can
    // switch it off by emptying the value instead of deleting the line.
    let faucet_url = optional_str(miner, "faucet_url");
    let plancks_of = |key: &str, default: u128| -> u128 {
        miner
            .get(key)
            .and_then(toml::Value::as_integer)
            .and_then(|i| u128::try_from(i).ok())
            .unwrap_or(default)
    };
    let min_balance_plancks = plancks_of(
        "min_balance_plancks",
        crate::chain::registration::funding::DEFAULT_MIN_BALANCE_PLANCKS,
    );
    let faucet_top_up_plancks = plancks_of(
        "faucet_top_up_plancks",
        crate::chain::registration::funding::DEFAULT_TOP_UP_PLANCKS,
    );
    let funding_timeout_s = miner
        .get("funding_timeout_s")
        .and_then(toml::Value::as_integer)
        .and_then(|i| u64::try_from(i).ok())
        .unwrap_or(crate::chain::registration::funding::DEFAULT_FUNDING_TIMEOUT.as_secs());
    let max_submit_attempts = miner
        .get("max_submit_attempts")
        .and_then(toml::Value::as_integer)
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(5);

    let launch = parse_launch(&root)?;
    let dashboard = parse_dashboard(&root);
    let calibration = parse_calibration(&root)?;
    let mempool = parse_mempool(&root)?;

    if launch.is_empty() {
        // Keys that only ever existed in the v0.2 `quip-miner` config. The v0.3
        // coordinator reads a different file, and silently ignoring the rest of
        // it would leave an operator with a running process that never mines.
        let looks_like_v0_2 = ["faucet_url", "rest_host", "rest_port"]
            .iter()
            .any(|k| miner.contains_key(*k));
        return Err(ConfigError::NoBackends { looks_like_v0_2 });
    }

    let identity = parse_miner_identity(miner)?;
    let solver_pin = optional_str(miner, "solver_pin");
    if let Some(pin) = &solver_pin {
        let names_miner = launch.iter().any(|entry| entry.miner_id == *pin);
        let valid_id = quip_protocol::family::solver_id_class(pin.as_bytes())
            == quip_protocol::family::SolverIdClass::Valid;
        if !names_miner && !valid_id {
            return Err(ConfigError::InvalidSolverPin { pin: pin.clone() });
        }
    }

    Ok(CoordinatorConfig {
        validators,
        signer_key,
        faucet_url,
        min_balance_plancks,
        faucet_top_up_plancks,
        funding_timeout_s,
        max_submit_attempts,
        launch,
        dashboard,
        node_id: identity.node_id,
        node_name: identity.node_name,
        public_host: identity.public_host,
        public_port: identity.public_port,
        auto_mine: identity.auto_mine,
        node_log_level: identity.node_log_level,
        solver_pin,
        calibration,
        mempool,
    })
}

#[cfg(test)]
mod tests {
    use super::launch::participate_kind;
    use super::*;
    use crate::types::miner::MinerKind;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const SAMPLE: &str = r#"
[miner]
validators = ["ws://127.0.0.1:9944"]
signer_key = "//Alice"
public_host = "203.0.113.10"
public_port = 20050

[cpu]
binary = "quip-cpu-gibbs"
num_cpus = 8
queue_depth = 4
idle_timeout_s = 120

[cuda.0]

[cuda.1]

[dwave]
budget = "30s"
budget_reset_day = 1
"#;

    /// A `[miner]` section holding `miner_keys` followed by an empty `[cpu]`.
    fn cpu_config(miner_keys: &str) -> String {
        format!("[miner]\nsigner_key = \"//Alice\"\n{miner_keys}\n[cpu]\n")
    }

    const IDENTITY: &str = "public_host = \"h\"\npublic_port = 1\n";

    #[test]
    fn calibration_defaults_without_a_section() {
        let c = parse_config(&cpu_config(IDENTITY)).unwrap();
        assert_eq!(
            c.calibration,
            CalibrationConfig {
                enabled: true,
                qblocks: 40,
                kinds: vec![],
                deadline_s: 1800,
            }
        );
    }

    #[test]
    fn calibration_section_parses_every_key() {
        let toml = format!(
            "{}\n[calibration]\nenabled = false\nqblocks = 1000\n\
             kinds = [\"gpu\", \"qpu\"]\ndeadline_s = 1\n",
            cpu_config(IDENTITY)
        );
        let c = parse_config(&toml).unwrap();
        assert_eq!(
            c.calibration,
            CalibrationConfig {
                enabled: false,
                qblocks: 1000,
                kinds: vec!["gpu".into(), "qpu".into()],
                deadline_s: 1,
            }
        );
    }

    #[test]
    fn the_mempool_feeder_is_on_by_default() {
        assert!(
            parse_config(&cpu_config(IDENTITY))
                .expect("parse")
                .mempool
                .enabled
        );
    }

    #[test]
    fn mempool_enabled_false_turns_the_feeder_off() {
        let cfg = parse_config(&format!(
            "{}\n[mempool]\nenabled = false\n",
            cpu_config(IDENTITY)
        ))
        .expect("parse");
        assert!(!cfg.mempool.enabled);
    }

    #[test]
    fn a_non_bool_mempool_enabled_is_refused() {
        let err = parse_config(&format!(
            "{}\n[mempool]\nenabled = \"no\"\n",
            cpu_config(IDENTITY)
        ))
        .err()
        .expect("error");
        assert!(err.to_string().contains("[mempool].enabled"), "{err}");
    }

    #[test]
    fn calibration_rejects_bad_values() {
        for (body, key) in [
            ("qblocks = 0", "qblocks"),
            ("qblocks = 1001", "qblocks"),
            ("qblocks = \"40\"", "qblocks"),
            ("kinds = [\"tpu\"]", "kinds"),
            ("kinds = \"gpu\"", "kinds"),
            ("deadline_s = 0", "deadline_s"),
            ("enabled = 1", "enabled"),
        ] {
            let toml = format!("{}\n[calibration]\n{body}\n", cpu_config(IDENTITY));
            assert!(
                matches!(
                    parse_config(&toml),
                    Err(ConfigError::InvalidCalibration { key: k, .. }) if k == key
                ),
                "{body}"
            );
        }
    }

    /// The D-Wave launch entry and its parsed `backend_toml`.
    fn dwave_entry(
        config: &CoordinatorConfig,
    ) -> Result<(&LaunchEntry, toml::Table), Box<dyn std::error::Error>> {
        let dwave = config
            .launch
            .iter()
            .find(|entry| entry.miner_id == "qpu-0")
            .ok_or("config must launch D-Wave")?;
        let backend: toml::Table = toml::from_str(&dwave.configure.backend_toml)?;
        Ok((dwave, backend))
    }

    fn assert_dwave_period_budget(backend: &toml::Table) {
        assert_eq!(
            backend.get("budget").and_then(toml::Value::as_str),
            Some("30s")
        );
        assert_eq!(
            backend
                .get("budget_reset_day")
                .and_then(toml::Value::as_integer),
            Some(1)
        );
    }

    /// The descriptor is the only place an operator can see, remotely, which
    /// GPU a miner holds. Before the ordinal was forwarded, `cuda-1` was a
    /// label with nothing behind it.
    #[test]
    fn sample_config_maps_sections_to_launch_entries() {
        let c = parse_config(SAMPLE).unwrap();
        assert_eq!(c.validators, vec!["ws://127.0.0.1:9944"]);
        let ids: Vec<&str> = c.launch.iter().map(|e| e.miner_id.as_str()).collect();
        assert_eq!(ids, vec!["cpu-0", "cuda-0", "cuda-1", "qpu-0"]);
        let entry = |id: &str| {
            c.launch
                .iter()
                .find(|e| e.miner_id == id)
                .unwrap_or_else(|| panic!("no {id}"))
        };

        // The section key is what binds the GPU: it reaches the miner as
        // `--device N`, so it must survive parsing as a number.
        assert_eq!(entry("cuda-0").device, Some(0));
        assert_eq!(entry("cuda-1").device, Some(1));
        assert_eq!(
            entry("cuda-0").miner_spec().device_id.as_deref(),
            Some(b"0".as_slice())
        );
        assert_eq!(
            entry("cuda-1").miner_spec().device_id.as_deref(),
            Some(b"1".as_slice())
        );
        // `--device` is never sprayed at a binary whose CLI rejects it, and a
        // backend that names no device must not invent one.
        for id in ["cpu-0", "qpu-0"] {
            assert_eq!(
                entry(id).device,
                None,
                "{id} must not carry a device ordinal"
            );
            assert_eq!(entry(id).miner_spec().device_id, None, "{id}");
        }

        let cpu = entry("cpu-0");
        assert_eq!(cpu.binary, "quip-cpu-gibbs");
        assert_eq!(cpu.configure.queue_depth, 4);
        assert_eq!(cpu.configure.idle_timeout_s, 120);
        assert_eq!(entry("cuda-0").binary, "quip-cuda-sa");
        assert_eq!(entry("qpu-0").binary, "quip-dwave-qa");

        let backend: toml::Table = toml::from_str(&entry("qpu-0").configure.backend_toml).unwrap();
        assert_dwave_period_budget(&backend);
        assert_eq!(backend.len(), 2);
    }

    #[test]
    fn cuda_sections_order_numerically_and_normalize_ordinals() {
        // Id and flag come from one number, so they cannot disagree: `01`
        // normalizes to `cuda-1`, and `10` sorts after `2`.
        let cfg = "\n[miner]\npublic_host = \"h\"\npublic_port = 1\n\n\
                   [cuda.10]\n\n[cuda.2]\n\n[cuda.01]\n";
        let c = parse_config(cfg).unwrap();
        let ids: Vec<&str> = c.launch.iter().map(|e| e.miner_id.as_str()).collect();
        assert_eq!(ids, vec!["cuda-1", "cuda-2", "cuda-10"]);
        let devs: Vec<Option<usize>> = c.launch.iter().map(|e| e.device).collect();
        assert_eq!(devs, vec![Some(1), Some(2), Some(10)]);
    }

    #[test]
    fn malformed_backend_sections_are_rejected() {
        let head = "[miner]\npublic_host = \"h\"\npublic_port = 1\n\n";
        let cases = [
            // `[metal.1]` used to parse as `metal-0` on device 0, with the
            // nested table leaking into the miner's `backend_toml` as a stray
            // `[1]` block and the `binary` key under it ignored.
            (
                "indexed metal",
                "[metal.1]\nbinary = \"quip-metal-sa\"\n",
                ConfigError::IndexedSingleDeviceSection {
                    backend: "metal",
                    key: "1".to_string(),
                },
            ),
            // Same shape under `[cpu]`, which is likewise a single-miner backend.
            (
                "indexed cpu",
                "[cpu.0]\n",
                ConfigError::IndexedSingleDeviceSection {
                    backend: "cpu",
                    key: "0".to_string(),
                },
            ),
            (
                "non-numeric cuda",
                "[cuda.gpu0]\n",
                ConfigError::CudaSectionNotIndexed {
                    key: "gpu0".to_string(),
                },
            ),
            (
                "duplicate cuda ordinal",
                "[cuda.1]\n\n[cuda.01]\n",
                ConfigError::DuplicateCudaDevice { device: 1 },
            ),
        ];
        for (label, body, expected) in cases {
            assert_eq!(
                parse_config(&format!("{head}{body}")).err(),
                Some(expected),
                "{label}"
            );
        }
    }

    /// The ordinary unindexed form must keep parsing, scalar keys and all.
    #[test]
    fn plain_metal_section_still_launches() {
        let toml = "[miner]\npublic_host = \"h\"\npublic_port = 1\n\n\
                    [metal]\nbinary = \"quip-metal-sa\"\nutilization = 50\n";
        let c = parse_config(toml).unwrap();
        let e = c.launch.iter().find(|e| e.miner_id == "metal-0").unwrap();
        assert_eq!(e.binary, "quip-metal-sa");
        assert_eq!(e.device, None);
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions report mismatches while Result propagates setup errors."
    )]
    fn example_dwave_config_is_metered() -> TestResult {
        let config = parse_config(include_str!("../../config.toml.example"))?;
        let (dwave, backend) = dwave_entry(&config)?;

        assert_eq!(dwave.binary, "quip-dwave-qa");
        assert_dwave_period_budget(&backend);
        assert_eq!(backend.len(), 2);
        Ok(())
    }

    /// The shipped v0.3 template must survive its own parser, and its
    /// commented-out D-Wave section must be metered once enabled.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions report mismatches while Result propagates setup errors."
    )]
    fn shipped_docker_template_parses_and_enables_metered_dwave() -> TestResult {
        let template = include_str!("../../../../docker/config.toml");
        let config = parse_config(template)?;
        assert!(
            !config.launch.is_empty(),
            "shipped template must declare a backend"
        );
        // The image must self-fund out of the box: a bare `docker run` has no
        // way to hand the account money otherwise.
        assert!(
            config.faucet_url.is_some(),
            "shipped template must configure a faucet"
        );
        assert!(
            !config.signer_key.is_empty(),
            "shipped template must point at a keystore path"
        );
        assert!(!config.launch.iter().any(|entry| entry.backend == "dwave"));

        let mut enabled = String::new();
        let mut in_dwave = false;
        for line in template.lines() {
            if line.trim() == "# [dwave]" {
                in_dwave = true;
            } else if in_dwave && line.trim().is_empty() {
                in_dwave = false;
            }
            let line = if in_dwave {
                line.strip_prefix("# ").unwrap_or(line)
            } else {
                line
            };
            enabled.push_str(line);
            enabled.push('\n');
        }

        let config = parse_config(&enabled)?;
        let (dwave, backend) = dwave_entry(&config)?;

        assert_eq!(dwave.binary, "quip-dwave-qa");
        assert_dwave_period_budget(&backend);
        assert_eq!(
            backend
                .get("min_throughput_advantage")
                .and_then(toml::Value::as_float),
            Some(0.25)
        );
        assert_eq!(
            backend
                .get("participation_chance")
                .and_then(toml::Value::as_float),
            Some(0.10)
        );
        assert_eq!(backend.len(), 4);
        Ok(())
    }

    /// An entry without `queue_depth` sends 0, "not set", so the miner picks
    /// its own depth instead of a coordinator default it cannot tell apart from
    /// an operator choice.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions report mismatches while Result propagates setup errors."
    )]
    fn entry_without_queue_depth_sends_zero() -> TestResult {
        let config = parse_config(SAMPLE)?;
        let cuda = config
            .launch
            .iter()
            .find(|entry| entry.miner_id == "cuda-0")
            .ok_or("config must launch cuda-0")?;
        assert_eq!(cuda.configure.queue_depth, 0);
        Ok(())
    }

    /// The D-Wave miner answers a 0 with its own QPU pipeline depth, so its
    /// entry must send 0 too, and must not slip a depth in via `backend_toml`.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions report mismatches while Result propagates setup errors."
    )]
    fn dwave_entry_without_queue_depth_sends_zero() -> TestResult {
        let config = parse_config(SAMPLE)?;
        let (dwave, backend) = dwave_entry(&config)?;
        assert_eq!(dwave.configure.queue_depth, 0);
        assert!(!backend.contains_key("queue_depth"));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions report mismatches while Result propagates setup errors."
    )]
    fn qpu_alias_keeps_budget_separate_from_session_settings() -> TestResult {
        let config = parse_config(
            r#"
[miner]
public_host = "203.0.113.10"
public_port = 20050

[qpu]
binary = "/opt/miners/quip-dwave-qa"
queue_depth = 7
idle_timeout_s = 90
heartbeat_s = 5
reconnect_window_s = 30
budget = "2h"
budget_reset_day = 17
"#,
        )?;
        let (dwave, backend) = dwave_entry(&config)?;

        assert_eq!(dwave.backend, "dwave");
        assert_eq!(dwave.binary, "/opt/miners/quip-dwave-qa");
        assert_eq!(dwave.device, None);
        assert_eq!(dwave.configure.queue_depth, 7);
        assert_eq!(dwave.configure.idle_timeout_s, 90);
        assert_eq!(dwave.configure.heartbeat_s, 5);
        assert_eq!(dwave.configure.reconnect_window_s, 30);
        assert_eq!(
            backend.get("budget").and_then(toml::Value::as_str),
            Some("2h")
        );
        assert_eq!(
            backend
                .get("budget_reset_day")
                .and_then(toml::Value::as_integer),
            Some(17)
        );
        assert_eq!(backend.len(), 2);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions report mismatches while Result propagates setup errors."
    )]
    fn dwave_budget_formats_and_reset_days_pass_through() -> TestResult {
        for (budget, expected, reset_day) in [
            ("900", toml::Value::Integer(900), 1_i64),
            ("900.5", toml::Value::Float(900.5), 31),
            ("\"0.5m\"", toml::Value::String("0.5m".into()), 31),
            ("\"900\"", toml::Value::String("900".into()), 17),
        ] {
            let text = format!(
                r#"
[miner]
public_host = "203.0.113.10"
public_port = 20050

[dwave]
budget = {budget}
budget_reset_day = {reset_day}
"#
            );
            let config = parse_config(&text)?;
            let (_, backend) = dwave_entry(&config)?;

            assert_eq!(backend.get("budget"), Some(&expected), "{budget}");
            assert_eq!(
                backend
                    .get("budget_reset_day")
                    .and_then(toml::Value::as_integer),
                Some(reset_day),
                "{budget}"
            );
            assert_eq!(backend.len(), 2, "{budget}");
        }
        Ok(())
    }

    #[test]
    fn dashboard_section_requires_both_keys() {
        let c = parse_config(SAMPLE).unwrap();
        assert!(c.dashboard.is_none());

        let with = format!(
            "{SAMPLE}\n[dashboard]\nlisten = \"127.0.0.1:9090\"\ndata_dir = \"/data/attempts\"\n"
        );
        let d = parse_config(&with).unwrap().dashboard.unwrap();
        assert_eq!(d.listen, "127.0.0.1:9090");
        assert_eq!(d.data_dir, "/data/attempts");

        // A [dashboard] section missing a required key disables it rather than
        // erroring, so a partial config still boots.
        let partial = format!("{SAMPLE}\n[dashboard]\nlisten = \"127.0.0.1:9090\"\n");
        assert!(parse_config(&partial).unwrap().dashboard.is_none());

        let no_listen = format!("{SAMPLE}\n[dashboard]\ndata_dir = \"/data/attempts\"\n");
        assert!(parse_config(&no_listen).unwrap().dashboard.is_none());

        let empty = format!("{SAMPLE}\n[dashboard]\n");
        assert!(parse_config(&empty).unwrap().dashboard.is_none());
    }

    #[test]
    fn incomplete_dashboard_names_the_missing_keys() {
        // The warning is only useful if it names the key the operator left
        // out, so the naming is checked directly rather than through the log.
        assert_eq!(missing_dashboard_keys(None, None), "listen, data_dir");
        assert_eq!(missing_dashboard_keys(None, Some("/data")), "listen");
        assert_eq!(
            missing_dashboard_keys(Some("127.0.0.1:9090"), None),
            "data_dir"
        );
    }

    /// The v0.2 case is the exact failure seen on a live node-manager stack: a
    /// v0.2.1 `quip-miner` config handed to the v0.3 coordinator. It parses as
    /// valid TOML and has a `[miner]` section, so nothing rejected it — it just
    /// launched no miners.
    #[test]
    fn config_without_any_backend_is_rejected() {
        let no_backend =
            "[miner]\nvalidators = [\"ws://127.0.0.1:9944\"]\nsigner_key = \"//Alice\"\n";
        assert!(matches!(
            parse_config(no_backend),
            Err(ConfigError::NoBackends {
                looks_like_v0_2: false
            })
        ));

        let v0_2 = r#"
[miner]
signer_key = "/data/keystore.json"
faucet_url = "https://faucet.testnet.quip.network"
rest_host = "0.0.0.0"
rest_port = 8086
"#;
        let Err(err) = parse_config(v0_2) else {
            panic!("a v0.2 miner config must not parse as a v0.3 coordinator config");
        };
        assert!(matches!(
            err,
            ConfigError::NoBackends {
                looks_like_v0_2: true
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("[cpu]"), "{msg}");
        assert!(msg.contains("v0.2"), "{msg}");
    }

    /// v0.2 parity: a config that omits `validators` must still reach a chain.
    /// The node-manager template ships the key commented out, so without the
    /// fallback the coordinator starts with nowhere to connect and never mines.
    /// An explicit `[]` is a deliberate choice, not an omission.
    #[test]
    fn validators_fall_back_only_when_omitted() {
        let cases = [
            ("omitted", "", DEFAULT_VALIDATORS.to_vec()),
            (
                "explicit",
                "validators = [\"ws://example:9944\"]\n",
                vec!["ws://example:9944"],
            ),
            ("explicit empty", "validators = []\n", Vec::new()),
        ];
        for (label, key, expected) in cases {
            let cfg = parse_config(&cpu_config(&format!(
                "{key}public_host = \"203.0.113.10\"\npublic_port = 20050\n"
            )))
            .unwrap();
            assert_eq!(cfg.validators, expected, "{label}");
        }
    }

    #[test]
    fn sample_config_applies_defaults() {
        let cfg = parse_config(SAMPLE).unwrap();
        assert_eq!(cfg.faucet_url, None);
        assert_eq!(
            cfg.min_balance_plancks,
            crate::chain::registration::funding::DEFAULT_MIN_BALANCE_PLANCKS
        );
        assert_eq!(
            cfg.faucet_top_up_plancks,
            crate::chain::registration::funding::DEFAULT_TOP_UP_PLANCKS
        );
        assert_eq!(cfg.funding_timeout_s, 600);
        assert_eq!(cfg.max_submit_attempts, 5);
        assert_eq!(cfg.node_id, None);
        assert_eq!(cfg.node_name, None);
        assert_eq!(cfg.public_host, "203.0.113.10");
        assert_eq!(cfg.public_port, 20050);
        assert!(cfg.auto_mine);
        assert_eq!(cfg.node_log_level, NodeLogLevel::Info);
    }

    #[test]
    fn miner_keys_override_defaults() {
        let text = "[miner]\nsigner_key = \"//Alice\"\n\
                    node_id = \"tesla-1\"\nnode_name = \"Tesla\"\n\
                    public_host = \"203.0.113.10\"\npublic_port = 20050\n\
                    auto_mine = false\nlog_level = \"debug\"\n\
                    faucet_url = \"https://f.example\"\n\
                    min_balance_plancks = 5\nfaucet_top_up_plancks = 50\n\
                    funding_timeout_s = 30\nmax_submit_attempts = 2\n\n[cpu]\n";
        let c = parse_config(text).unwrap();
        assert_eq!(c.node_id.as_deref(), Some("tesla-1"));
        assert_eq!(c.node_name.as_deref(), Some("Tesla"));
        assert_eq!(c.public_host, "203.0.113.10");
        assert_eq!(c.public_port, 20050);
        assert!(!c.auto_mine);
        assert_eq!(c.node_log_level, NodeLogLevel::Debug);
        assert_eq!(c.faucet_url.as_deref(), Some("https://f.example"));
        assert_eq!(c.min_balance_plancks, 5);
        assert_eq!(c.faucet_top_up_plancks, 50);
        assert_eq!(c.funding_timeout_s, 30);
        assert_eq!(c.max_submit_attempts, 2);
    }

    /// Emptying the value is how an operator opts out without deleting the key.
    #[test]
    fn blank_faucet_url_disables_auto_funding() {
        for blank in ["\"\"", "\"   \""] {
            let text = format!(
                "[miner]\nsigner_key = \"//Alice\"\n\
                 public_host = \"203.0.113.10\"\npublic_port = 20050\n\
                 faucet_url = {blank}\n\n[cpu]\n"
            );
            assert_eq!(parse_config(&text).unwrap().faucet_url, None, "{blank}");
        }
    }

    /// The operator's live config: descriptor keys live under `[miner]`.
    const LIVE: &str = r#"
[miner]
validators = ["ws://127.0.0.1:9944"]
signer_key = "/Users/carback1/quip-data-3/keystore.json"
faucet_url = "https://faucet.testnet.quip.network"
rest_host = "127.0.0.1"
rest_port = 20100
node_name = "Tesla"
public_host = "96.233.112.201"
public_port = 20050
log_level = "info"

[cpu]
binary = "/Users/carback1/quip-data-3/bin/quip-cpu-sa"
num_cpus = 6

[metal]
binary = "/Users/carback1/quip-data-3/bin/quip-metal-sa"
utilization = 80
yielding = false
active_util = 50
idle_after_s = 600
"#;

    #[test]
    fn live_config_reads_descriptor_keys_from_miner() {
        let c = parse_config(LIVE).unwrap();
        assert_eq!(c.node_name.as_deref(), Some("Tesla"));
        assert_eq!(c.public_host, "96.233.112.201");
        assert_eq!(c.node_log_level, NodeLogLevel::Info);
        assert_eq!(c.node_id, None);
        // `rest_port` (20100) is not the descriptor's `public_port`.
        assert_eq!(c.public_port, 20050);
        assert!(c.auto_mine);
        let ids: Vec<&str> = c.launch.iter().map(|e| e.miner_id.as_str()).collect();
        assert_eq!(ids, vec!["cpu-0", "metal-0"]);
        let backends: Vec<&str> = c.launch.iter().map(|e| e.backend.as_str()).collect();
        assert_eq!(backends, vec!["cpu", "metal"]);
        // A mixed cpu+metal host declares metal on participate.
        assert_eq!(
            c.launch
                .iter()
                .map(LaunchEntry::miner_kind)
                .collect::<Vec<_>>(),
            vec![MinerKind::Cpu, MinerKind::Metal]
        );
        assert_eq!(participate_kind(&c.launch), MinerKind::Metal);
    }

    #[test]
    fn solver_pin_is_optional_and_validated() {
        let unset = parse_config(&cpu_config(IDENTITY)).unwrap();
        assert_eq!(unset.solver_pin, None);
        let set = parse_config(&cpu_config(&format!(
            "{IDENTITY}solver_pin = \"quip-cpu-sa/1\"\n"
        )))
        .unwrap();
        assert_eq!(set.solver_pin.as_deref(), Some("quip-cpu-sa/1"));

        // A pin that can never match is refused.
        let err = parse_config(&cpu_config(&format!(
            "{IDENTITY}solver_pin = \"Bad Pin\"\n"
        )))
        .err();
        assert_eq!(
            err,
            Some(ConfigError::InvalidSolverPin {
                pin: "Bad Pin".to_owned()
            })
        );
    }

    #[test]
    fn missing_or_invalid_public_identity_names_the_key() {
        let cases = [
            ("missing host", "public_port = 20050\n", "public_host"),
            (
                "missing port",
                "public_host = \"203.0.113.10\"\n",
                "public_port",
            ),
            (
                "empty host",
                "public_host = \"\"\npublic_port = 20050\n",
                "public_host",
            ),
            (
                "blank host",
                "public_host = \"   \"\npublic_port = 20050\n",
                "public_host",
            ),
            (
                "zero port",
                "public_host = \"203.0.113.10\"\npublic_port = 0\n",
                "public_port",
            ),
        ];
        for (label, keys, key) in cases {
            let Err(err) = parse_config(&cpu_config(keys)) else {
                panic!("{label}: must not parse");
            };
            assert_eq!(err, ConfigError::MissingMinerKey { key }, "{label}");
            let msg = err.to_string();
            assert!(msg.contains(key), "{label}: {msg}");
            assert!(msg.contains("[miner]"), "{label}: {msg}");
        }
    }
}
