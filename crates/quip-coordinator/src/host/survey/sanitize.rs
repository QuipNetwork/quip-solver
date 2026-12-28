//! Pure sanitizing, redaction, and pallet-bound validation for host surveys.

use super::{RawGpu, RawSurvey};
use crate::types::host::{
    CpuInfoScale, GpuInfoScale, HostSurvey, OsInfoScale, RuntimeInfoScale, SystemInfoScale,
    MAX_ARCH_BYTES, MAX_CPU_BRAND_BYTES, MAX_DOCKER_IMAGE_BYTES, MAX_GPUS, MAX_GPU_NAME_BYTES,
    MAX_GPU_VENDOR_BYTES, MAX_OS_STRING_BYTES, MAX_RUNTIME_VERSION_BYTES,
};

/// Stand-in for a string the pallet requires to be non-empty.
const UNKNOWN: &str = "unknown";

/// Stand-in for a field whose probed value looked like a credential.
const REDACTED: &str = "redacted";

/// Clamp a raw survey into the pallet's shape. Pure, total, and free of I/O.
#[must_use]
pub fn sanitize(raw: RawSurvey) -> HostSurvey {
    let runtime = RuntimeInfoScale {
        python: bounded_nonempty(&raw.python, MAX_RUNTIME_VERSION_BYTES, "runtime.python"),
        // Compile-time, so this is structurally non-empty and the pallet's
        // `EmptyQuipVersion` is unreachable.
        quip_version: bounded_nonempty(
            env!("CARGO_PKG_VERSION"),
            MAX_RUNTIME_VERSION_BYTES,
            "runtime.quip_version",
        ),
        protocol_version: quip_protocol::session::PROTOCOL_VERSION,
        in_docker: raw.in_docker,
        // Dropping an empty value is load-bearing, not tidiness: both shipped
        // images declare `ARG QUIP_DOCKER_IMAGE=""`, so an image built without
        // `--build-arg` sets the variable to the empty string. Sending
        // `Some("")` trips `EmptyDockerImage`, and one rejection latches the
        // descriptor off for the whole process.
        docker_image: raw
            .docker_image
            .as_deref()
            .map(|image| bounded(image, MAX_DOCKER_IMAGE_BYTES, "runtime.docker_image"))
            .filter(|image| !image.is_empty()),
    };
    let system = SystemInfoScale {
        os: OsInfoScale {
            system: bounded_nonempty(&raw.os_system, MAX_OS_STRING_BYTES, "os.system"),
            release: bounded(&raw.os_release, MAX_OS_STRING_BYTES, "os.release"),
            machine: bounded(&raw.os_machine, MAX_OS_STRING_BYTES, "os.machine"),
        },
        cpu: CpuInfoScale {
            logical_cores: raw.logical_cores,
            // `logical_cores` honors cgroup quota and CPU affinity; the `/sys`
            // walk behind `physical_cores` sees the whole host regardless. A
            // 4-CPU container on a 16-core host would otherwise file the
            // self-contradictory pair 4 logical / 16 physical, and an indexer
            // computing threads-per-core would read 0.25.
            physical_cores: match (raw.physical_cores, raw.logical_cores) {
                (Some(physical), Some(logical)) => Some(physical.min(logical)),
                (physical, _) => physical,
            },
            brand: bounded_nonempty(&raw.cpu_brand, MAX_CPU_BRAND_BYTES, "cpu.brand"),
            arch: bounded_nonempty(&raw.cpu_arch, MAX_ARCH_BYTES, "cpu.arch"),
        },
        memory_mb: raw.memory_mb,
        gpus: raw
            .gpus
            .into_iter()
            .take(MAX_GPUS)
            .enumerate()
            .map(|(index, gpu)| sanitize_gpu(index, &gpu))
            .collect(),
    };
    HostSurvey { system, runtime }
}

/// Whether every field satisfies the pallet's `BoundedVec` limits.
///
/// An over-length field is a SCALE decode failure at the node rather than a
/// pallet error, so it is misclassified as transient and burns the
/// descriptor's only filing attempt. This is the last gate before the wire.
#[must_use]
pub fn fits_pallet_bounds(info: &SystemInfoScale) -> bool {
    let os_ok = !info.os.system.is_empty()
        && info.os.system.len() <= MAX_OS_STRING_BYTES
        && info.os.release.len() <= MAX_OS_STRING_BYTES
        && info.os.machine.len() <= MAX_OS_STRING_BYTES;
    let cpu_ok = !info.cpu.brand.is_empty()
        && info.cpu.brand.len() <= MAX_CPU_BRAND_BYTES
        && !info.cpu.arch.is_empty()
        && info.cpu.arch.len() <= MAX_ARCH_BYTES;
    let gpus_ok = info.gpus.len() <= MAX_GPUS
        && info.gpus.iter().all(|gpu| {
            !gpu.vendor.is_empty()
                && gpu.vendor.len() <= MAX_GPU_VENDOR_BYTES
                && !gpu.name.is_empty()
                && gpu.name.len() <= MAX_GPU_NAME_BYTES
                && gpu.utilization_pct.is_none_or(|pct| pct <= 100)
        });
    os_ok && cpu_ok && gpus_ok
}

/// Whether the runtime block satisfies the pallet's limits.
///
/// Checked separately from [`fits_pallet_bounds`] so a bad runtime block drops
/// only itself, rather than taking the hardware survey off the descriptor with
/// it.
#[must_use]
pub fn runtime_fits_pallet_bounds(info: &RuntimeInfoScale) -> bool {
    !info.python.is_empty()
        && info.python.len() <= MAX_RUNTIME_VERSION_BYTES
        && !info.quip_version.is_empty()
        && info.quip_version.len() <= MAX_RUNTIME_VERSION_BYTES
        && info
            .docker_image
            .as_ref()
            .is_none_or(|image| !image.is_empty() && image.len() <= MAX_DOCKER_IMAGE_BYTES)
}

/// Whether a probed value carries the shape of a credential.
///
/// Nothing the probes read should ever match. This guards values the host
/// hands back; it is not a filter on operator config, which cannot reach here.
#[must_use]
pub fn looks_like_credential(value: &str) -> bool {
    /// Secret names, with separators removed so `api_key` and `api-key` match.
    const NEEDLES: [&str; 5] = [
        "dwaveapikey",
        "dwaveapitoken",
        "awsaccesskey",
        "awssecretkey",
        "privatekey",
    ];
    /// Names that carry a secret when they are assigned a value.
    const KEYS: [&str; 4] = ["apikey", "token", "secret", "password"];

    let lowered = value.to_lowercase();
    let squashed: String = lowered.chars().filter(|c| *c != '-' && *c != '_').collect();
    if NEEDLES.iter().any(|needle| squashed.contains(needle)) {
        return true;
    }
    if KEYS.iter().any(|key| assigns_value(&lowered, key)) {
        return true;
    }
    has_prefixed_run(value, "AKIA", 16, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    }) || has_prefixed_run(&lowered, "sk-", 20, is_token_char)
        || has_prefixed_run(&lowered, "bearer ", 20, is_token_char)
        || has_prefixed_run(value, "eyJ", 20, is_token_char)
}

/// Characters that make up an opaque token body.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'
}

/// Whether `prefix` is followed by at least `run` characters passing `ok`.
fn has_prefixed_run(value: &str, prefix: &str, run: usize, ok: fn(char) -> bool) -> bool {
    value.match_indices(prefix).any(|(idx, _)| {
        value
            .get(idx + prefix.len()..)
            .is_some_and(|rest| rest.chars().take_while(|c| ok(*c)).count() >= run)
    })
}

/// Whether `haystack` assigns a non-trivial value to `key`, as in `token=...`.
fn assigns_value(haystack: &str, key: &str) -> bool {
    haystack.match_indices(key).any(|(idx, _)| {
        let Some(rest) = haystack.get(idx + key.len()..) else {
            return false;
        };
        let after_key = rest.trim_start();
        let Some(sep) = after_key.chars().next() else {
            return false;
        };
        if sep != ':' && sep != '=' {
            return false;
        }
        after_key.get(sep.len_utf8()..).is_some_and(|tail| {
            tail.split_whitespace()
                .next()
                .is_some_and(|assigned| assigned.len() >= 8)
        })
    })
}

/// Truncate to at most `max` bytes without splitting a UTF-8 code point.
///
/// A `BoundedVec<u8>` accepts a mid-code-point split without complaint, so a
/// naive byte truncation would store mojibake on chain forever.
fn clamp_utf8(value: &str, max: usize) -> &str {
    let trimmed = value.trim();
    if trimmed.len() <= max {
        return trimmed;
    }
    let mut end = max;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed.get(..end).unwrap_or_default()
}

/// Drop control characters and collapse whitespace runs.
///
/// `/proc` and `nvidia-smi` hand back NUL- and tab-padded strings. A raw NUL
/// renders as a hole in every dashboard, and an embedded newline would let a
/// probed value forge a log line.
fn scrub(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut gap = false;
    for ch in value.chars() {
        if ch.is_control() || ch.is_whitespace() || is_invisible(ch) {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() {
            out.push(' ');
        }
        gap = false;
        out.push(ch);
    }
    out
}

/// Format and bidi code points that render invisibly or reorder text.
///
/// `char::is_control` covers only the Cc category, so these survive it. That
/// matters here because the payload is permanent public storage that
/// dashboards render beside the node name: an unfiltered `U+202E` reverses
/// everything after it, and the zero-width members let two on-chain-distinct
/// nodes display identically. A probe source an operator controls, such as a
/// bind-mounted `/proc/cpuinfo`, is enough to plant one.
fn is_invisible(ch: char) -> bool {
    matches!(ch,
        '\u{00ad}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}')
}

/// Scrub, redact, and clamp a field the pallet allows to be empty.
fn bounded(value: &str, max: usize, field: &'static str) -> Vec<u8> {
    let scrubbed = scrub(value);
    if looks_like_credential(&scrubbed) {
        tracing::warn!(
            field,
            "host survey field looks like a credential; redacting it"
        );
        return REDACTED.as_bytes().to_vec();
    }
    let clamped = clamp_utf8(&scrubbed, max);
    if clamped.len() < scrubbed.len() {
        tracing::warn!(
            field,
            max,
            "host survey field truncated to its pallet bound"
        );
    }
    clamped.as_bytes().to_vec()
}

/// As [`bounded`], substituting `unknown` when the result would be empty.
///
/// Use for the five fields the pallet rejects when empty: `os.system`,
/// `cpu.brand`, `cpu.arch`, `gpu.vendor`, and `gpu.name`.
fn bounded_nonempty(value: &str, max: usize, field: &'static str) -> Vec<u8> {
    let out = bounded(value, max, field);
    if out.is_empty() {
        return UNKNOWN.as_bytes().to_vec();
    }
    out
}

/// Clamp one GPU, re-indexing it by position in the capped list.
fn sanitize_gpu(index: usize, raw: &RawGpu) -> GpuInfoScale {
    GpuInfoScale {
        index: u8::try_from(index).unwrap_or(u8::MAX),
        vendor: bounded_nonempty(&raw.vendor, MAX_GPU_VENDOR_BYTES, "gpu.vendor"),
        name: bounded_nonempty(&raw.name, MAX_GPU_NAME_BYTES, "gpu.name"),
        memory_mb: raw.memory_mb,
        utilization_pct: raw.utilization_pct.map(|pct| pct.min(100)),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        clamp_utf8, fits_pallet_bounds, is_invisible, looks_like_credential,
        runtime_fits_pallet_bounds, sanitize, RawGpu, RawSurvey,
    };

    /// Sanitize and keep the hardware block. Most tests assert on that half.
    fn sys(raw: RawSurvey) -> crate::types::host::SystemInfoScale {
        sanitize(raw).system
    }

    fn gpu(vendor: &str, name: &str) -> RawGpu {
        RawGpu {
            vendor: vendor.to_owned(),
            name: name.to_owned(),
            memory_mb: None,
            utilization_pct: None,
        }
    }

    #[test]
    fn bounds_hold_under_adversarial_input() {
        let cases = vec![
            RawSurvey {
                cpu_brand: "x".repeat(4096),
                ..RawSurvey::default()
            },
            RawSurvey {
                os_release: "\u{1f600}".repeat(200),
                ..RawSurvey::default()
            },
            RawSurvey::default(),
            RawSurvey {
                python: "9".repeat(400),
                docker_image: Some("i".repeat(4096)),
                ..RawSurvey::default()
            },
            RawSurvey {
                gpus: vec![RawGpu {
                    vendor: "Advanced Micro Devices, Inc. [AMD/ATI]".to_owned(),
                    name: "y".repeat(500),
                    memory_mb: Some(16376),
                    utilization_pct: Some(250),
                }],
                ..RawSurvey::default()
            },
            RawSurvey {
                os_system: " ".repeat(80),
                os_machine: "z".repeat(300),
                cpu_arch: "x86_64-unknown-linux-gnu".to_owned(),
                ..RawSurvey::default()
            },
        ];
        for raw in cases {
            let surveyed = sanitize(raw);
            assert!(
                fits_pallet_bounds(&surveyed.system),
                "sanitize left a bound violated"
            );
            let runtime = surveyed.runtime;
            assert!(runtime_fits_pallet_bounds(&runtime));
            assert!(runtime.python.len() <= 48);
            assert!(runtime.docker_image.is_none_or(|image| image.len() <= 256));
        }
    }

    #[test]
    fn truncation_never_splits_a_codepoint() {
        assert_eq!(clamp_utf8("日本語", 4), "日");
        assert_eq!(clamp_utf8("héllo", 2), "h");
        let value = "日本語エミュ";
        for max in 0..value.len() + 2 {
            let clamped = clamp_utf8(value, max);
            assert_eq!(std::str::from_utf8(clamped.as_bytes()), Ok(clamped));
        }
    }

    #[test]
    fn guarded_fields_are_never_empty() {
        let out = sys(RawSurvey {
            gpus: vec![RawGpu::default()],
            ..RawSurvey::default()
        });
        assert_eq!(out.os.system, b"unknown");
        assert_eq!(out.cpu.brand, b"unknown");
        assert_eq!(out.cpu.arch, b"unknown");
        let first = out.gpus.first().expect("one gpu");
        assert_eq!(first.vendor, b"unknown");
        assert_eq!(first.name, b"unknown");
        // The pallet does not check these two, so empty stays empty.
        assert!(out.os.release.is_empty());
        assert!(out.os.machine.is_empty());
    }

    #[test]
    fn gpu_list_is_capped_and_reindexed() {
        let out = sys(RawSurvey {
            gpus: (0..40)
                .map(|i| gpu("NVIDIA", &format!("card {i}")))
                .collect(),
            ..RawSurvey::default()
        });
        assert_eq!(out.gpus.len(), 16);
        let indices: Vec<u8> = out.gpus.iter().map(|g| g.index).collect();
        assert_eq!(indices, (0..16).collect::<Vec<u8>>());
    }

    #[test]
    fn utilization_is_clamped_never_dropped() {
        let out = sys(RawSurvey {
            gpus: vec![RawGpu {
                utilization_pct: Some(250),
                ..gpu("NVIDIA", "RTX A4000")
            }],
            ..RawSurvey::default()
        });
        assert_eq!(out.gpus.first().and_then(|g| g.utilization_pct), Some(100));
    }

    #[test]
    fn scrub_strips_control_and_invisible_characters() {
        let out = sys(RawSurvey {
            cpu_brand: "AMD Ryzen\t9\u{0}  5950X\nrogue".to_owned(),
            ..RawSurvey::default()
        });
        assert_eq!(out.cpu.brand, b"AMD Ryzen 9 5950X rogue");

        // U+202E reverses rendering from that point on; the zero-width members
        // let two distinct nodes render identically. Both land in permanent
        // public storage, so they must not survive scrubbing.
        let out = sys(RawSurvey {
            cpu_brand: "AMD EPYC 9654\u{202e}dexednu\u{200b} 96-Core".to_owned(),
            os_release: "6.1.0\u{feff}-52\u{00ad}-amd64".to_owned(),
            ..RawSurvey::default()
        });
        let brand = std::str::from_utf8(&out.cpu.brand).expect("utf8");
        let release = std::str::from_utf8(&out.os.release).expect("utf8");
        for field in [brand, release] {
            assert!(
                !field.chars().any(is_invisible),
                "an invisible code point survived: {field:?}"
            );
        }
        assert!(fits_pallet_bounds(&out));
    }

    #[test]
    fn credential_shapes_match_and_real_probe_output_does_not() {
        let positive = [
            "DWAVE_API_TOKEN",
            "dwave-api-key",
            "AWS_SECRET_KEY",
            "AKIAIOSFODNN7EXAMPLE",
            "sk-abcdefghijklmnopqrstuvwxyz",
            "Bearer abcdefghijklmnopqrstuvwx",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "token = hunter2hunter2",
        ];
        for value in positive {
            assert!(looks_like_credential(value), "missed: {value}");
        }
        let negative = [
            "AMD Ryzen 9 5950X 16-Core Processor",
            "NVIDIA RTX A4000",
            "Apple M2 Max",
            "6.1.0-52-amd64",
            "x86_64",
            "aarch64",
            "Linux",
            "Darwin",
            "unknown",
        ];
        for value in negative {
            assert!(!looks_like_credential(value), "false positive: {value}");
        }
    }

    #[test]
    fn redaction_replaces_the_field_not_the_survey() {
        let out = sys(RawSurvey {
            cpu_brand: "DWAVE_API_KEY".to_owned(),
            os_system: "Linux".to_owned(),
            cpu_arch: "x86_64".to_owned(),
            ..RawSurvey::default()
        });
        assert_eq!(out.cpu.brand, b"redacted");
        assert_eq!(out.os.system, b"Linux");
        assert!(fits_pallet_bounds(&out));
    }

    #[test]
    fn runtime_block_is_always_fileable() {
        // The pallet rejects an empty python, an empty quip_version, and
        // Some("") for docker_image. None of the three can be produced here.
        let bare = sanitize(RawSurvey::default()).runtime;
        assert_eq!(bare.python, b"unknown");
        assert!(!bare.quip_version.is_empty());
        assert_eq!(
            bare.protocol_version,
            quip_protocol::session::PROTOCOL_VERSION
        );
        assert!(bare.docker_image.is_none());
        assert!(runtime_fits_pallet_bounds(&bare));

        // The shipped images default QUIP_DOCKER_IMAGE to "", which must not
        // reach the wire as Some("") — that trips EmptyDockerImage and latches
        // the descriptor off for the whole process.
        let empty_image = sanitize(RawSurvey {
            docker_image: Some("   ".to_owned()),
            ..RawSurvey::default()
        })
        .runtime;
        assert!(empty_image.docker_image.is_none());
        assert!(runtime_fits_pallet_bounds(&empty_image));

        // A probed interpreter survives; the sentinel stands in when none does.
        let probed = sanitize(RawSurvey {
            python: "3.12.7".to_owned(),
            docker_image: Some("registry.example/quip-solver:beta".to_owned()),
            in_docker: true,
            ..RawSurvey::default()
        })
        .runtime;
        assert_eq!(probed.python, b"3.12.7");
        assert!(probed.in_docker);
        assert_eq!(
            probed.docker_image.as_deref(),
            Some(b"registry.example/quip-solver:beta".as_slice())
        );
        assert!(runtime_fits_pallet_bounds(&probed));
    }

    #[test]
    fn physical_cores_never_exceed_logical_cores() {
        // The container case: `available_parallelism` sees the cgroup quota,
        // the /sys walk sees the whole host.
        let out = sys(RawSurvey {
            logical_cores: Some(4),
            physical_cores: Some(16),
            ..RawSurvey::default()
        });
        assert_eq!(out.cpu.logical_cores, Some(4));
        assert_eq!(out.cpu.physical_cores, Some(4));

        // Bare metal stays untouched.
        let bare = sys(RawSurvey {
            logical_cores: Some(32),
            physical_cores: Some(16),
            ..RawSurvey::default()
        });
        assert_eq!(bare.cpu.physical_cores, Some(16));
    }

    #[test]
    fn every_bound_condition_is_enforced() {
        use crate::types::host::{
            GpuInfoScale, SystemInfoScale, MAX_ARCH_BYTES, MAX_CPU_BRAND_BYTES, MAX_GPUS,
            MAX_GPU_NAME_BYTES, MAX_GPU_VENDOR_BYTES, MAX_OS_STRING_BYTES,
        };
        // One mutation that violates a single pallet bound. Declared before any
        // statement: clippy::items_after_statements.
        type Mutate = fn(&mut SystemInfoScale);

        let base = sys(RawSurvey {
            os_system: "Linux".into(),
            os_release: "6.1.0-52-amd64".into(),
            os_machine: "x86_64".into(),
            cpu_brand: "AMD Ryzen 9 5950X".into(),
            cpu_arch: "x86_64".into(),
            gpus: vec![RawGpu {
                vendor: "NVIDIA".into(),
                name: "RTX A4000".into(),
                memory_mb: Some(16_376),
                utilization_pct: Some(50),
            }],
            ..RawSurvey::default()
        });
        assert!(fits_pallet_bounds(&base), "the fixture must start valid");

        // Each mutation violates exactly one condition. Every one must be
        // rejected, or the gate that stops a SCALE decode failure has a hole.
        let cases: Vec<(&str, Mutate)> = vec![
            ("os.system over", |i| {
                i.os.system = vec![b'x'; MAX_OS_STRING_BYTES + 1];
            }),
            ("os.system empty", |i| i.os.system.clear()),
            ("os.release over", |i| {
                i.os.release = vec![b'x'; MAX_OS_STRING_BYTES + 1];
            }),
            ("os.machine over", |i| {
                i.os.machine = vec![b'x'; MAX_OS_STRING_BYTES + 1];
            }),
            ("cpu.brand over", |i| {
                i.cpu.brand = vec![b'x'; MAX_CPU_BRAND_BYTES + 1];
            }),
            ("cpu.brand empty", |i| i.cpu.brand.clear()),
            ("cpu.arch over", |i| {
                i.cpu.arch = vec![b'x'; MAX_ARCH_BYTES + 1];
            }),
            ("cpu.arch empty", |i| i.cpu.arch.clear()),
            ("too many gpus", |i| {
                i.gpus = (0..=MAX_GPUS)
                    .map(|_| GpuInfoScale {
                        index: 0,
                        vendor: b"NVIDIA".to_vec(),
                        name: b"card".to_vec(),
                        memory_mb: None,
                        utilization_pct: None,
                    })
                    .collect();
            }),
            ("gpu.vendor over", |i| {
                if let Some(gpu) = i.gpus.first_mut() {
                    gpu.vendor = vec![b'x'; MAX_GPU_VENDOR_BYTES + 1];
                }
            }),
            ("gpu.vendor empty", |i| {
                if let Some(gpu) = i.gpus.first_mut() {
                    gpu.vendor.clear();
                }
            }),
            ("gpu.name over", |i| {
                if let Some(gpu) = i.gpus.first_mut() {
                    gpu.name = vec![b'x'; MAX_GPU_NAME_BYTES + 1];
                }
            }),
            ("gpu.name empty", |i| {
                if let Some(gpu) = i.gpus.first_mut() {
                    gpu.name.clear();
                }
            }),
            ("utilization over 100", |i| {
                if let Some(gpu) = i.gpus.first_mut() {
                    gpu.utilization_pct = Some(101);
                }
            }),
        ];
        for (label, mutate) in cases {
            let mut info = base.clone();
            mutate(&mut info);
            assert!(
                !fits_pallet_bounds(&info),
                "fits_pallet_bounds accepted an invalid payload: {label}"
            );
        }
    }
}
