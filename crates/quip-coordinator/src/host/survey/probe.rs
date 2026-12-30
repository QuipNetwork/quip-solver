//! Host hardware and runtime probing (OS, CPU, memory, GPUs, Python, container).

use super::{RawGpu, RawSurvey};
use crate::types::host::MAX_GPUS;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Reported `python` when no interpreter answers.
///
/// The pallet rejects an empty `python`, so the field needs a value even on a
/// host with no Python at all. A version-shaped sentinel keeps the field
/// parseable by anything that reads it as a version.
const PYTHON_UNKNOWN: &str = "v0.0.0";

/// Read the host. Takes no arguments by design; see the module docs.
pub(super) fn probe() -> RawSurvey {
    let sysctl = if cfg!(target_os = "macos") {
        sysctl_values()
    } else {
        Vec::new()
    };
    let cpu_brand = cpu_brand(&sysctl).unwrap_or_default();
    let mut gpus = nvidia_gpus();
    gpus.extend(macos_gpus(&cpu_brand));
    gpus.truncate(MAX_GPUS);
    RawSurvey {
        os_system: uname_system().to_owned(),
        os_release: os_release(&sysctl).unwrap_or_default(),
        os_machine: os_machine(&sysctl),
        cpu_brand,
        cpu_arch: std::env::consts::ARCH.to_owned(),
        logical_cores: logical_cores(),
        physical_cores: physical_cores(&sysctl),
        memory_mb: memory_mb(&sysctl),
        gpus,
        python: python_version(),
        in_docker: Path::new("/.dockerenv").exists(),
        docker_image: docker_image(),
    }
}

/// Python interpreter version, as `X.Y.Z`.
///
/// The D-Wave miner runs on the `quip-solver-core` wheel, so the interpreter
/// behind it is worth reporting. The bundled virtualenv comes first because a
/// containerized node has one, and a bare `python3` on `PATH` may be a
/// different interpreter than the one the miner uses. Returns
/// [`PYTHON_UNKNOWN`] when nothing answers, which is the common case on a
/// CPU-only or Metal host.
fn python_version() -> String {
    for program in ["/opt/venv/bin/python", "python3", "python"] {
        // Python 3.4 and newer print the version to stdout; older releases
        // used stderr, which `run_probe` discards. Those are long unsupported.
        let probed = run_probe(program, &["--version"]);
        if let Some(version) = probed.as_deref().and_then(parse_python_version) {
            return version;
        }
    }
    PYTHON_UNKNOWN.to_owned()
}

/// Pull `3.12.7` out of `Python 3.12.7`.
fn parse_python_version(text: &str) -> Option<String> {
    text.split_whitespace()
        .nth(1)
        .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))
        .map(str::to_owned)
}

/// Container image, when the operator set one.
///
/// The single environment read in this module. Trimmed and emptied-to-`None`
/// because both shipped images default the variable to the empty string.
fn docker_image() -> Option<String> {
    std::env::var("QUIP_DOCKER_IMAGE")
        .ok()
        .map(|image| image.trim().to_owned())
        .filter(|image| !image.is_empty())
}

/// The OS family token, matching what v0.2 descriptors carried.
fn uname_system() -> &'static str {
    match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Darwin",
        "windows" => "Windows",
        other => other,
    }
}

/// Look one key up in the parsed `sysctl` output.
fn sysctl_get<'a>(values: &'a [(String, String)], key: &str) -> Option<&'a str> {
    values
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// Read the macOS values in one spawn.
///
/// Deliberately without `-n`, so the output is self-describing `key: value`
/// and a missing key cannot shift the parse.
fn sysctl_values() -> Vec<(String, String)> {
    let Some(text) = run_probe(
        "sysctl",
        &[
            "kern.osrelease",
            "hw.machine",
            "hw.physicalcpu",
            "hw.memsize",
            "machdep.cpu.brand_string",
        ],
    ) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect()
}

/// Kernel release string.
fn os_release(sysctl: &[(String, String)]) -> Option<String> {
    if cfg!(target_os = "macos") {
        return sysctl_get(sysctl, "kern.osrelease").map(str::to_owned);
    }
    read_trimmed(Path::new("/proc/sys/kernel/osrelease"))
}

/// Machine architecture as the OS spells it.
///
/// macOS says `arm64` where Rust says `aarch64`. The OS spelling is what the
/// v0.2 descriptors carried, so existing indexers keep matching.
fn os_machine(sysctl: &[(String, String)]) -> String {
    if cfg!(target_os = "macos") {
        if let Some(machine) = sysctl_get(sysctl, "hw.machine") {
            return machine.to_owned();
        }
    }
    std::env::consts::ARCH.to_owned()
}

/// Cores the process can actually schedule on.
///
/// Honors cgroup quota and CPU affinity, so a container advertises the
/// capacity it can use rather than the host's.
fn logical_cores() -> Option<u32> {
    if let Ok(count) = std::thread::available_parallelism() {
        return u32::try_from(count.get()).ok();
    }
    u32::try_from(cpu_dirs().len()).ok().filter(|n| *n > 0)
}

/// Distinct physical cores.
fn physical_cores(sysctl: &[(String, String)]) -> Option<u32> {
    if cfg!(target_os = "macos") {
        return sysctl_get(sysctl, "hw.physicalcpu").and_then(|value| value.parse().ok());
    }
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for dir in cpu_dirs() {
        let siblings = read_trimmed(&dir.join("topology/core_cpus_list"))
            .or_else(|| read_trimmed(&dir.join("topology/thread_siblings_list")));
        if let Some(group) = siblings {
            let _ = groups.insert(group);
        }
    }
    u32::try_from(groups.len()).ok().filter(|n| *n > 0)
}

/// Per-CPU directories under `/sys/devices/system/cpu`.
fn cpu_dirs() -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                name.strip_prefix("cpu").is_some_and(|rest| {
                    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
                })
            })
        })
        .map(|entry| entry.path())
        .collect()
}

/// CPU brand string.
fn cpu_brand(sysctl: &[(String, String)]) -> Option<String> {
    if cfg!(target_os = "macos") {
        return sysctl_get(sysctl, "machdep.cpu.brand_string").map(str::to_owned);
    }
    let cpuinfo = read_trimmed(Path::new("/proc/cpuinfo"));
    let from_proc = cpuinfo.as_deref().and_then(|text| {
        proc_key(
            text,
            &["model name", "Model Name", "Hardware", "Model", "cpu model"],
        )
    });
    from_proc.or_else(device_tree_model)
}

/// Board model from the device tree.
///
/// `aarch64` hosts have no `model name` line in `/proc/cpuinfo`, so this is
/// the only brand source on the shipped `linux/arm64` image.
fn device_tree_model() -> Option<String> {
    read_trimmed(Path::new("/sys/firmware/devicetree/base/model"))
        .map(|model| model.trim_end_matches('\0').to_owned())
}

/// Host memory in MiB.
fn memory_mb(sysctl: &[(String, String)]) -> Option<u32> {
    if cfg!(target_os = "macos") {
        let bytes: u64 = sysctl_get(sysctl, "hw.memsize")?.parse().ok()?;
        return u32::try_from(bytes / (1024 * 1024)).ok();
    }
    let text = read_trimmed(Path::new("/proc/meminfo"))?;
    let line = text.lines().find(|line| line.starts_with("MemTotal:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    u32::try_from(kb / 1024).ok()
}

/// Read a file and trim it, returning `None` when it is missing or empty.
fn read_trimmed(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

/// First non-empty `key : value` match, tried in key order.
fn proc_key(text: &str, keys: &[&str]) -> Option<String> {
    for key in keys {
        for line in text.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim() != *key {
                continue;
            }
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

/// Run a probe binary and capture stdout.
///
/// `output` drains both pipes, so a chatty child cannot deadlock the probe
/// thread. There is no inner timeout: [`super::collect`] already bounds the
/// whole survey, and a timeout per probe would multiply the leaked threads.
fn run_probe(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        tracing::debug!(program, "host survey probe exited non-zero");
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Enumerate NVIDIA GPUs.
///
/// An absent `nvidia-smi` is the normal case on the CPU image, so a failure
/// here is a debug line rather than a warning.
fn nvidia_gpus() -> Vec<RawGpu> {
    let Some(text) = run_probe(
        "nvidia-smi",
        &[
            "--query-gpu=index,name,memory.total,utilization.gpu",
            "--format=csv,noheader,nounits",
        ],
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let mut fields = line.split(',').map(str::trim);
        let _reported_index = fields.next();
        let Some(name) = fields.next().filter(|name| !name.is_empty()) else {
            continue;
        };
        out.push(RawGpu {
            // The short token, never the PCI string "NVIDIA Corporation",
            // which is 18 bytes against a 16-byte vendor bound.
            vendor: "NVIDIA".to_owned(),
            name: name.to_owned(),
            // `nounits` yields MiB and a plain 0..=100 percentage. Parsing per
            // field means an `[N/A]` on MIG or vGPU gives None, never a wrong
            // number.
            memory_mb: fields.next().and_then(|value| value.parse().ok()),
            utilization_pct: fields.next().and_then(|value| value.parse().ok()),
        });
    }
    out
}

/// Enumerate Apple GPUs.
///
/// Falls back to the CPU brand on Apple Silicon, where CPU and GPU share a
/// die. On an Intel Mac with a failed probe this reports nothing rather than
/// inventing a device.
fn macos_gpus(cpu_brand: &str) -> Vec<RawGpu> {
    if !cfg!(target_os = "macos") {
        return Vec::new();
    }
    let parsed = run_probe("system_profiler", &["-json", "SPDisplaysDataType"])
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
    let entries = parsed
        .as_ref()
        .and_then(|value| value.get("SPDisplaysDataType"))
        .and_then(serde_json::Value::as_array);
    if let Some(entries) = entries {
        let out: Vec<RawGpu> = entries
            .iter()
            .filter_map(|entry| {
                let name = entry
                    .get("sppci_model")
                    .or_else(|| entry.get("_name"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if name.is_empty() {
                    return None;
                }
                let vendor = entry
                    .get("spdisplays_vendor")
                    .and_then(serde_json::Value::as_str)
                    .map_or_else(
                        || "Apple".to_owned(),
                        |value| value.trim_start_matches("sppci_vendor_").to_owned(),
                    );
                Some(RawGpu {
                    vendor,
                    name: name.to_owned(),
                    memory_mb: None,
                    utilization_pct: None,
                })
            })
            .collect();
        if !out.is_empty() {
            return out;
        }
    }
    if cpu_brand.starts_with("Apple") {
        return vec![RawGpu {
            vendor: "Apple".to_owned(),
            name: format!("{cpu_brand} GPU"),
            memory_mb: None,
            utilization_pct: None,
        }];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::parse_python_version;

    #[test]
    fn python_version_is_parsed_from_the_banner() {
        assert_eq!(
            parse_python_version("Python 3.12.7\n").as_deref(),
            Some("3.12.7")
        );
        assert_eq!(parse_python_version("Python").as_deref(), None);
        // A wrapper that prints something else must not become a version.
        assert_eq!(parse_python_version("bash: no python").as_deref(), None);
    }
}
