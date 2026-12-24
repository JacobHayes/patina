//! Composable Patina environment generator and `Gen<(W, PatinaEnv)>` joint search
//! combinator supporting workload-only, environment-only, and joint mutations.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use ephyra::{Gen, Source};
use patina_batch_proto::BatchRequest;

/// Formatting syntax expected by `patina` for a scalar `--fault` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultFormat {
    /// Bare integer `KEY=V`.
    Scalar,
    /// Millisecond range `KEY=0..V`.
    MsRangeFromZero,
    /// Millisecond range `KEY=1..V`.
    MsRangeFromOne,
}

/// Direction in which `PatinaEnvGen::shrink` simplifies a fault rate value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShrinkDirection {
    /// Smaller values are milder (e.g. `*-permille`, `net-delay-ms`, `down-ms`).
    Min,
    /// Smaller positive values are milder, but `0` means unlimited (e.g. `buggify-max-fires-*`):
    /// shrink toward `max(lo, 1)` rather than `0`, or drop the key.
    PositiveMin,
    /// Smaller nonzero values are harsher / more frequent faults (e.g. `net-chunk-max`, `*-gap-ms`,
    /// `compute-gap`, `mem-limit-mb`): shrink toward the spec upper bound (milder) when `v > 0`
    /// (never turning a disabled `0` on), or drop the key.
    MaxOrDrop,
}

/// Patina's maximum number of named `buggify:LABEL` points per run (`proto::sdk::MAX_POINTS`).
const MAX_BUGGIFY_POINTS: usize = 32;

fn is_valid_buggify_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 255 && !label.contains('=')
}

/// Authoritative domain, syntax, topology, and shrink metadata for a scalar Patina `--fault` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FaultKeySpec {
    min: u32,
    max: u32,
    format: FaultFormat,
    multi_machine: bool,
    shrink: ShrinkDirection,
    /// When `true`, a value of `0` is omitted instead of clamped to `min` (e.g. `net-chunk-max`,
    /// where `1` is the harshest 1-byte fragmentation setting rather than disabled).
    omit_zero: bool,
}

const CRASH_RATE_KEYS: [&str; 3] = ["crash-permille", "crash-at", "crash-gap-ms"];

const VALID_FAULT_CLASSES: [&str; 10] = [
    "disk",
    "net",
    "mem",
    "buggify",
    "crash",
    "kill",
    "partition",
    "pause",
    "clock",
    "all",
];

fn is_multi_machine_class(class: &str) -> bool {
    matches!(class, "partition" | "pause" | "clock")
}

/// Split `SETTING@MACHINE,...` into `(setting, Option<scope>)`, matching `patina-cli/src/faults.rs`.
fn split_scope(s: &str) -> (&str, Option<&str>) {
    let from = s.find('=').map_or(0, |i| i + 1);
    match s[from..].rfind('@') {
        Some(j) => (&s[..from + j], Some(&s[from + j + 1..])),
        None => (s, None),
    }
}

/// Extract the base class name (before any `@scope`) from a single fault class token.
fn base_class_name(token: &str) -> &str {
    split_scope(token).0
}

/// Expand a `--faults` entry (which may be comma-separated and/or `@scope`-qualified, such as
/// `"crash,kill"` or `"disk,crash@a"`) into individual class tokens preserving any `@scope`.
fn expand_fault_class_entry(entry: &str) -> Vec<String> {
    let (body, scope) = split_scope(entry);
    body.split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| match scope {
            Some(sc) => format!("{c}@{sc}"),
            None => c.to_string(),
        })
        .collect()
}

/// Look up the authoritative Patina specification for a scalar `--fault` key.
///
/// Returns `None` for unknown keys and for structured non-scalar keys (`fs-error-at`,
/// `net-blackout`, `fs-model`) that cannot be represented as a single `u32`.
fn lookup_fault_key(key: &str) -> Option<FaultKeySpec> {
    let permille = FaultKeySpec {
        min: 0,
        max: 1000,
        format: FaultFormat::Scalar,
        multi_machine: false,
        shrink: ShrinkDirection::Min,
        omit_zero: false,
    };
    if let Some(label) = key.strip_prefix("buggify:") {
        if is_valid_buggify_label(label) {
            return Some(permille);
        }
        return None;
    }
    match key {
        "fs-error-permille"
        | "fs-short-permille"
        | "fs-delay-permille"
        | "fsync-error-permille"
        | "mem-error-permille"
        | "path-swap-permille"
        | "net-reset-permille"
        | "net-connect-refuse-permille"
        | "net-connect-timeout-permille"
        | "net-drop-permille"
        | "net-dup-permille"
        | "net-reorder-permille"
        | "crash-permille" => Some(permille),

        "buggify-max-fires-per-site" | "buggify-max-fires-per-run" => Some(FaultKeySpec {
            min: 0,
            max: u32::MAX,
            format: FaultFormat::Scalar,
            multi_machine: false,
            shrink: ShrinkDirection::PositiveMin,
            omit_zero: false,
        }),

        "fsync-error-at" | "mem-error-at" => Some(FaultKeySpec {
            min: 0,
            max: u32::MAX,
            format: FaultFormat::Scalar,
            multi_machine: false,
            shrink: ShrinkDirection::Min,
            omit_zero: false,
        }),

        "mem-limit-mb" | "compute-gap" => Some(FaultKeySpec {
            min: 0,
            max: u32::MAX,
            format: FaultFormat::Scalar,
            multi_machine: false,
            shrink: ShrinkDirection::MaxOrDrop,
            omit_zero: false,
        }),

        "max-boots" | "crash-at" => Some(FaultKeySpec {
            min: 1,
            max: u32::MAX,
            format: FaultFormat::Scalar,
            multi_machine: false,
            shrink: ShrinkDirection::Min,
            omit_zero: false,
        }),

        "net-chunk-max" => Some(FaultKeySpec {
            min: 1,
            max: u32::MAX,
            format: FaultFormat::Scalar,
            multi_machine: false,
            shrink: ShrinkDirection::MaxOrDrop,
            omit_zero: true,
        }),

        "net-delay-ms" => Some(FaultKeySpec {
            min: 0,
            max: u32::MAX,
            format: FaultFormat::MsRangeFromZero,
            multi_machine: false,
            shrink: ShrinkDirection::Min,
            omit_zero: false,
        }),

        "down-ms" => Some(FaultKeySpec {
            min: 1,
            max: u32::MAX,
            format: FaultFormat::MsRangeFromZero,
            multi_machine: false,
            shrink: ShrinkDirection::Min,
            omit_zero: false,
        }),

        "clock-skew-ms" => Some(FaultKeySpec {
            min: 0,
            max: u32::MAX,
            format: FaultFormat::MsRangeFromZero,
            multi_machine: true,
            shrink: ShrinkDirection::Min,
            omit_zero: false,
        }),

        "crash-gap-ms" => Some(FaultKeySpec {
            min: 0,
            max: u32::MAX,
            format: FaultFormat::MsRangeFromZero,
            multi_machine: true,
            shrink: ShrinkDirection::MaxOrDrop,
            omit_zero: false,
        }),

        "partition-gap-ms" | "pause-gap-ms" => Some(FaultKeySpec {
            min: 1,
            max: u32::MAX,
            format: FaultFormat::MsRangeFromOne,
            multi_machine: true,
            shrink: ShrinkDirection::MaxOrDrop,
            omit_zero: false,
        }),

        "partition-ms" | "pause-ms" => Some(FaultKeySpec {
            min: 1,
            max: u32::MAX,
            format: FaultFormat::MsRangeFromOne,
            multi_machine: true,
            shrink: ShrinkDirection::Min,
            omit_zero: false,
        }),

        // Structured non-scalar keys (`fs-error-at`, `net-blackout`, `fs-model`) and unknown keys
        // fail closed.
        _ => None,
    }
}

fn normalize_rate_bounds(spec: FaultKeySpec, min: u32, max: u32) -> (u32, u32) {
    let lo = min.clamp(spec.min, spec.max);
    let hi = max.max(min).clamp(lo, spec.max);
    (lo, hi)
}

/// Format a numeric `(key, val)` pair from [`PatinaEnv::fault_rates`] into the exact `--fault`
/// `KEY=VALUE` syntax expected by `patina batch` (including `A..B` millisecond ranges for `*-ms`
/// keys and domain clamping). Returns `None` if `key` is unsupported or `val` should be omitted.
fn format_fault_setting(key: &str, val: u32) -> Option<String> {
    let spec = lookup_fault_key(key)?;
    if spec.omit_zero && val == 0 {
        return None;
    }
    let v = val.clamp(spec.min, spec.max);
    Some(match spec.format {
        FaultFormat::Scalar => format!("{key}={v}"),
        FaultFormat::MsRangeFromZero => format!("{key}=0..{v}"),
        FaultFormat::MsRangeFromOne => format!("{key}=1..{v}"),
    })
}

/// Parsed base fault configuration and topology extracted from `patina batch` CLI arguments
/// (such as [`patina_batch_proto::BatchPoolConfig::batch_args`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseFaultConfig {
    /// Whether `--machine` was passed on the command line.
    pub multi_machine: bool,
    /// Whether `--config` / `-c` was passed (topology or base faults may come from a config file).
    pub has_config_file: bool,
    /// Base fault class names (base name without `@scope`, expanded across commas).
    pub fault_classes: Vec<String>,
    /// Base fault keys (key before `=`).
    pub fault_keys: Vec<String>,
}

impl BaseFaultConfig {
    /// Parse base `--faults`, `--fault`, `--machine`, and `--config` flags from `batch_args`
    /// (stopping at `--`, matching Patina CLI argument parsing).
    pub fn from_batch_args(args: &[String]) -> Self {
        let mut cfg = Self::default();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if arg == "--machine" {
                cfg.multi_machine = true;
                i += 2;
                continue;
            }
            if arg.starts_with("--machine=") {
                cfg.multi_machine = true;
                i += 1;
                continue;
            }
            if arg == "--config" {
                cfg.has_config_file = true;
                i += 2;
                continue;
            }
            if arg.starts_with("--config=") {
                cfg.has_config_file = true;
                i += 1;
                continue;
            }
            let faults_val = if arg == "--faults" {
                i += 1;
                args.get(i).map(String::as_str)
            } else {
                arg.strip_prefix("--faults=")
            };
            if let Some(val) = faults_val {
                for tok in expand_fault_class_entry(val) {
                    let cls = base_class_name(&tok).to_string();
                    if !cfg.fault_classes.contains(&cls) {
                        cfg.fault_classes.push(cls);
                    }
                }
                i += 1;
                continue;
            }
            let fault_val = if arg == "--fault" {
                i += 1;
                args.get(i).map(String::as_str)
            } else {
                arg.strip_prefix("--fault=")
            };
            if let Some(val) = fault_val {
                let (body, _) = split_scope(val);
                let key = body.split_once('=').map_or(body, |(k, _)| k).to_string();
                if !key.is_empty() && !cfg.fault_keys.contains(&key) {
                    cfg.fault_keys.push(key);
                }
                i += 1;
                continue;
            }
            i += 1;
        }
        cfg
    }

    /// Returns `true` if base `--faults` enables `class`.
    pub fn has_class(&self, class: &str) -> bool {
        self.fault_classes.iter().any(|c| c == class)
    }

    /// Returns `true` if base `--fault` sets `key`.
    pub fn has_fault_key(&self, key: &str) -> bool {
        self.fault_keys.iter().any(|k| k == key)
    }

    /// Check whether adding per-request fault class `token` conflicts with this base config.
    pub fn conflicts_with_class(&self, token: &str) -> Option<String> {
        let cls = base_class_name(token);
        if cls == "crash" && self.has_class("kill") {
            return Some(format!(
                "fault class `{token}` conflicts with base `--faults kill`"
            ));
        }
        if cls == "kill" && self.has_class("crash") {
            return Some(format!(
                "fault class `{token}` conflicts with base `--faults crash`"
            ));
        }
        if is_multi_machine_class(cls) && !self.multi_machine && !self.has_config_file {
            return Some(format!(
                "fault class `{token}` requires multi-machine topology (`--machine`)"
            ));
        }
        None
    }

    /// Check whether adding per-request fault rate `key` conflicts with this base config.
    pub fn conflicts_with_fault_key(&self, key: &str) -> Option<String> {
        if CRASH_RATE_KEYS.contains(&key) {
            for &other in &CRASH_RATE_KEYS {
                if other != key && self.has_fault_key(other) {
                    return Some(format!(
                        "fault key `{key}` conflicts with base `--fault {other}=...`"
                    ));
                }
            }
        }
        if let Some(spec) = lookup_fault_key(key)
            && spec.multi_machine
            && !self.multi_machine
            && !self.has_config_file
        {
            return Some(format!(
                "fault key `{key}` requires multi-machine topology (`--machine`)"
            ));
        }
        None
    }
}

/// Shared normalizer enforcing all Patina fault validity invariants in one place:
/// - expands comma-separated fault classes, deduplicates, drops unknown classes, enforces
///   topology and base-config constraints, and resolves `crash`/`kill` mutual exclusion across
///   both unscoped (`"crash"`, `"kill"`, `"crash,kill"`) and scoped (`"crash@a"`, `"kill@b"`) forms
/// - drops unknown/non-scalar fault keys, topology/base-config conflicts, and `net-chunk-max == 0`
/// - enforces `crash-permille` / `crash-at` / `crash-gap-ms` mutual exclusion
/// - clamps all remaining `fault_rates` to Patina domains (and optional spec bounds)
/// - clamps all `buggify` permilles to `0..=1000`
fn normalize_env(
    env: &mut PatinaEnv,
    spec: Option<&PatinaEnvSpec>,
    base: Option<&BaseFaultConfig>,
    mut g: Option<&mut Source>,
) {
    let allow_multi = spec.is_none_or(|s| s.multi_machine);

    // 1. Expand, deduplicate, and filter fault classes.
    let mut classes = Vec::with_capacity(env.fault_classes.len());
    for entry in env.fault_classes.drain(..) {
        for tok in expand_fault_class_entry(&entry) {
            let cls = base_class_name(&tok);
            if !VALID_FAULT_CLASSES.contains(&cls) {
                continue;
            }
            if !allow_multi && is_multi_machine_class(cls) {
                continue;
            }
            if let Some(b) = base
                && b.conflicts_with_class(&tok).is_some()
            {
                continue;
            }
            if !classes.contains(&tok) {
                classes.push(tok);
            }
        }
    }

    // Enforce `crash` vs `kill` mutual exclusion across scoped and unscoped entries.
    let first_crash = classes.iter().position(|c| base_class_name(c) == "crash");
    let first_kill = classes.iter().position(|c| base_class_name(c) == "kill");
    if let (Some(ic), Some(ik)) = (first_crash, first_kill) {
        let keep_crash = match g {
            Some(ref mut src) => src.bool_with(0.5),
            None => ic < ik,
        };
        let drop_cls = if keep_crash { "kill" } else { "crash" };
        classes.retain(|c| base_class_name(c) != drop_cls);
    }
    env.fault_classes = classes;

    // 2. Filter unknown/non-scalar, omitted-zero, topology-incompatible, and base-conflicting rates.
    env.fault_rates.retain(|k, &mut v| {
        let Some(k_spec) = lookup_fault_key(k) else {
            return false;
        };
        if k_spec.omit_zero && v == 0 {
            return false;
        }
        if !allow_multi && k_spec.multi_machine {
            return false;
        }
        if let Some(b) = base
            && b.conflicts_with_fault_key(k).is_some()
        {
            return false;
        }
        true
    });

    // 3. Enforce mutual exclusion among `crash-permille`, `crash-at`, and `crash-gap-ms`.
    let present_crash_keys: Vec<&str> = CRASH_RATE_KEYS
        .into_iter()
        .filter(|k| env.fault_rates.contains_key(*k))
        .collect();
    if present_crash_keys.len() > 1 {
        let keep = match g {
            Some(src) => present_crash_keys[src.index(present_crash_keys.len())],
            None => present_crash_keys[0],
        };
        for k in present_crash_keys {
            if k != keep {
                env.fault_rates.remove(k);
            }
        }
    }

    // 4. Clamp fault rates to Patina domains and optional spec bounds.
    for (k, v) in &mut env.fault_rates {
        let k_spec = lookup_fault_key(k).expect("filtered above");
        let (lo, hi) = spec
            .and_then(|s| s.fault_rate_bounds.get(k))
            .map_or((k_spec.min, k_spec.max), |&(smin, smax)| {
                normalize_rate_bounds(k_spec, smin, smax)
            });
        *v = (*v).clamp(lo, hi);
    }

    // 5. Filter invalid buggify labels, clamp permilles to 0..=1000, and enforce Patina's
    //    32-point limit across base `buggify:*`, `fault_rates`, and `buggify` (overrides of
    //    existing base labels reuse their slot and do not consume an additional point).
    let mut kept_buggify_labels: Vec<String> = Vec::new();
    if let Some(b) = base {
        for k in &b.fault_keys {
            if let Some(label) = k.strip_prefix("buggify:")
                && !kept_buggify_labels.iter().any(|l| l == label)
            {
                kept_buggify_labels.push(label.to_string());
            }
        }
    }
    env.fault_rates.retain(|k, _| {
        if let Some(label) = k.strip_prefix("buggify:")
            && !kept_buggify_labels.iter().any(|l| l == label)
        {
            if kept_buggify_labels.len() >= MAX_BUGGIFY_POINTS {
                return false;
            }
            kept_buggify_labels.push(label.to_string());
        }
        true
    });
    env.buggify.retain(|label, v| {
        if !is_valid_buggify_label(label) {
            return false;
        }
        if !kept_buggify_labels.iter().any(|l| l == label) {
            if kept_buggify_labels.len() >= MAX_BUGGIFY_POINTS {
                return false;
            }
            kept_buggify_labels.push(label.clone());
        }
        *v = (*v).min(1000);
        true
    });
}

/// Deterministic Patina execution environment searched jointly alongside a workload `W`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatinaEnv {
    /// Patina deterministic execution seed (`--seed` / `BatchRequest::seed`).
    pub env_seed: u64,
    /// Enabled fault classes (`--faults`, e.g. `["disk", "net", "buggify"]`).
    pub fault_classes: Vec<String>,
    /// Per-request numeric fault rate overrides (`KEY=VAL`, e.g. `"fs-error-permille" => 50`).
    ///
    /// Millisecond range keys (such as `"net-delay-ms"`, `"down-ms"`, `"pause-ms"`) are
    /// automatically formatted as valid `A..B` ranges when converted into a [`BatchRequest`].
    pub fault_rates: BTreeMap<String, u32>,
    /// Per-request named `buggify:LABEL=PERMILLE` overrides (`0..=1000`).
    pub buggify: BTreeMap<String, u32>,
    /// Optional per-request lean-log override.
    pub lean_log: Option<bool>,
}

impl PatinaEnv {
    /// Convert this environment + workload CLI `args` into a `BatchRequest`.
    ///
    /// Valid entries are normalized (e.g., millisecond range keys formatted as `A..B`,
    /// `net-chunk-max=0` omitted, domains clamped). Unknown/misspelled fault classes,
    /// unknown/non-scalar fault keys, and invalid buggify labels are passed through rather
    /// than silently dropped so `patina batch` fails closed on misconfigured manual inputs.
    pub fn to_batch_request(&self, args: Vec<String>) -> BatchRequest {
        let mut invalid_classes: Vec<String> = Vec::new();
        for entry in &self.fault_classes {
            for tok in expand_fault_class_entry(entry) {
                let cls = base_class_name(&tok);
                if !VALID_FAULT_CLASSES.contains(&cls) && !invalid_classes.contains(&tok) {
                    invalid_classes.push(tok);
                }
            }
        }
        let invalid_faults: Vec<String> = self
            .fault_rates
            .iter()
            .filter(|(k, _)| lookup_fault_key(k).is_none())
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let invalid_buggify: Vec<(String, u32)> = self
            .buggify
            .iter()
            .filter(|(label, _)| !is_valid_buggify_label(label))
            .map(|(label, &v)| (label.clone(), v))
            .collect();

        let mut normalized = self.clone();
        normalize_env(&mut normalized, None, None, None);

        let mut fault_classes = normalized.fault_classes;
        fault_classes.extend(invalid_classes);

        let mut faults: Vec<String> = normalized
            .fault_rates
            .iter()
            .filter_map(|(k, &v)| format_fault_setting(k, v))
            .collect();
        faults.extend(invalid_faults);

        let mut buggify = normalized.buggify;
        for (label, v) in invalid_buggify {
            buggify.insert(label, v);
        }

        BatchRequest {
            id: None,
            seed: Some(normalized.env_seed),
            args,
            out: None,
            coverage: None,
            fault_classes,
            faults,
            buggify,
            lean_log: normalized.lean_log,
            no_mark_virgin: false,
        }
    }

    /// Convert this environment + workload CLI `args` into a `BatchRequest` with an explicit `id`.
    pub fn to_batch_request_with_id(&self, id: u64, args: Vec<String>) -> BatchRequest {
        let mut req = self.to_batch_request(args);
        req.id = Some(id);
        req
    }
}

/// Configuration describing the space of valid [`PatinaEnv`] values to search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatinaEnvSpec {
    /// Candidate fault classes that may be toggled on/off per execution.
    pub fault_classes: Vec<String>,
    /// Candidate fault rate keys and their inclusive `[min, max]` ranges.
    pub fault_rate_bounds: BTreeMap<String, (u32, u32)>,
    /// Candidate named `buggify` labels that may be activated with permille probabilities.
    pub buggify_labels: Vec<String>,
    /// Maximum permille probability drawn for any `buggify` label (clamped to `1000`).
    pub max_buggify_permille: u32,
    /// Optional fixed `lean_log` override attached to generated environments.
    pub lean_log: Option<bool>,
    /// Whether the target Patina run uses multi-machine topology (`--machine`).
    ///
    /// Multi-machine-only fault classes (`partition`, `pause`, `clock`) and keys (`pause-ms`,
    /// `pause-gap-ms`, `partition-ms`, `partition-gap-ms`, `clock-skew-ms`, `crash-gap-ms`)
    /// require `multi_machine == true`.
    pub multi_machine: bool,
    /// Optional base fault configuration parsed from `patina batch` pool arguments.
    pub base_config: Option<BaseFaultConfig>,
}

impl Default for PatinaEnvSpec {
    fn default() -> Self {
        Self {
            fault_classes: Vec::new(),
            fault_rate_bounds: BTreeMap::new(),
            buggify_labels: Vec::new(),
            max_buggify_permille: 500,
            lean_log: None,
            multi_machine: false,
            base_config: None,
        }
    }
}

impl PatinaEnvSpec {
    /// Allow toggling `class` (e.g. `"disk"`, `"net"`, `"buggify"`, or scoped `"disk@a"`).
    ///
    /// Comma-separated entries (such as `"disk,net"`) are expanded into individual tokens.
    ///
    /// # Panics
    ///
    /// Panics if any class token is not a recognized Patina fault class.
    pub fn with_fault_class(mut self, class: impl Into<String>) -> Self {
        let entry = class.into();
        for tok in expand_fault_class_entry(&entry) {
            let base = base_class_name(&tok);
            assert!(
                VALID_FAULT_CLASSES.contains(&base),
                "unknown Patina fault class `{base}` in `{entry}`"
            );
            if !self.fault_classes.contains(&tok) {
                self.fault_classes.push(tok);
            }
        }
        self
    }

    /// Allow varying fault rate `key` across `min..=max` (e.g. `"fs-error-permille"`, `0`, `100`).
    ///
    /// Bounds are clamped to Patina's valid domain for `key` (for example `0..=1000` for
    /// `*-permille` keys and `>= 1` for `max-boots`, `down-ms`, `pause-*`, `partition-*`, and
    /// `crash-at`).
    ///
    /// # Panics
    ///
    /// Panics if:
    /// - `key` is unknown or requires structured non-scalar syntax (`fs-error-at`, `net-blackout`,
    ///   `fs-model`), or
    /// - `key == "net-chunk-max"` and `min == 0` (`0` is not a disabled state; omit the key to
    ///   disable chunking, or pass `min >= 1`).
    pub fn with_fault_rate(mut self, key: impl Into<String>, min: u32, max: u32) -> Self {
        let key = key.into();
        let Some(k_spec) = lookup_fault_key(&key) else {
            panic!(
                "unsupported or non-scalar Patina fault key `{key}` cannot be varied as a scalar u32"
            );
        };
        assert!(
            !(k_spec.omit_zero && min == 0),
            "fault key `{key}` requires min >= 1 (0 is not a disabled state; omit the key to disable)"
        );
        let bounds = normalize_rate_bounds(k_spec, min, max);
        self.fault_rate_bounds.insert(key, bounds);
        self
    }

    /// Allow toggling/varying a named `buggify` label (`buggify:LABEL=P`).
    ///
    /// # Panics
    ///
    /// Panics if `label` is empty, longer than 255 bytes, or contains `'='`.
    pub fn with_buggify_label(mut self, label: impl Into<String>) -> Self {
        let l = label.into();
        assert!(
            is_valid_buggify_label(&l),
            "invalid buggify label `{l}`: must be 1..=255 bytes and must not contain `=`"
        );
        if !self.buggify_labels.contains(&l) {
            self.buggify_labels.push(l);
        }
        self
    }

    /// Set the upper permille bound for generated `buggify` probabilities.
    pub fn with_max_buggify_permille(mut self, max_permille: u32) -> Self {
        self.max_buggify_permille = max_permille.min(1000);
        self
    }

    /// Set the `lean_log` override applied to generated environments.
    pub fn with_lean_log(mut self, lean_log: Option<bool>) -> Self {
        self.lean_log = lean_log;
        self
    }

    /// Enable or disable multi-machine fault classes and keys (`partition`, `pause`, `clock`,
    /// `pause-*`, `partition-*`, `clock-skew-ms`, `crash-gap-ms`).
    pub fn with_multi_machine(mut self, enabled: bool) -> Self {
        self.multi_machine = enabled;
        self
    }

    /// Attach the base `patina batch` pool CLI arguments so [`PatinaEnvGen`] automatically
    /// resolves conflicts against base `--faults` / `--fault` settings and detects `--machine`.
    pub fn with_base_batch_args(mut self, batch_args: &[String]) -> Self {
        let base = BaseFaultConfig::from_batch_args(batch_args);
        if base.multi_machine {
            self.multi_machine = true;
        }
        self.base_config = Some(base);
        self
    }

    /// Validate that every class and fault rate in this spec is compatible with `base`.
    pub fn validate_against_base(&self, base: &BaseFaultConfig) -> Result<(), String> {
        if self.multi_machine && !base.multi_machine && !base.has_config_file {
            return Err(
                "PatinaEnvSpec has multi_machine=true, but batch pool has no `--machine` flag"
                    .into(),
            );
        }
        for entry in &self.fault_classes {
            for tok in expand_fault_class_entry(entry) {
                if let Some(err) = base.conflicts_with_class(&tok) {
                    return Err(err);
                }
            }
        }
        for k in self.fault_rate_bounds.keys() {
            if let Some(err) = base.conflicts_with_fault_key(k) {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Validate that every class and fault rate in this spec is compatible with `batch_args`.
    pub fn validate_against_batch_args(&self, batch_args: &[String]) -> Result<(), String> {
        self.validate_against_base(&BaseFaultConfig::from_batch_args(batch_args))
    }

    /// Build a [`PatinaEnvGen`] from this specification.
    pub fn into_gen(self) -> PatinaEnvGen {
        PatinaEnvGen::new(self)
    }
}

/// Ephyra [`Gen`] for [`PatinaEnv`] with localized mutation, structural splicing, and shrinking.
#[derive(Clone, Debug)]
pub struct PatinaEnvGen {
    spec: PatinaEnvSpec,
}

impl PatinaEnvGen {
    /// Create a generator for the environment space described by `spec`.
    ///
    /// If `spec.base_config` is set (via [`PatinaEnvSpec::with_base_batch_args`]), any fault
    /// classes or rates that conflict with the base pool configuration are resolved out of the
    /// search space automatically.
    ///
    /// # Panics
    ///
    /// Panics if `spec` contains an unknown/non-scalar fault key, `net-chunk-max` with `min == 0`,
    /// an unknown fault class, or (when `base_config` is unset) a multi-machine-only class/key
    /// while `spec.multi_machine == false`.
    pub fn new(mut spec: PatinaEnvSpec) -> Self {
        let base = spec.base_config.clone();

        let mut dedup_classes = Vec::with_capacity(spec.fault_classes.len());
        for entry in spec.fault_classes.drain(..) {
            for tok in expand_fault_class_entry(&entry) {
                let cls = base_class_name(&tok);
                assert!(
                    VALID_FAULT_CLASSES.contains(&cls),
                    "unknown Patina fault class `{cls}` in `{entry}`"
                );
                if let Some(ref b) = base {
                    if b.conflicts_with_class(&tok).is_some() {
                        continue;
                    }
                } else {
                    assert!(
                        spec.multi_machine || !is_multi_machine_class(cls),
                        "fault class `{tok}` requires multi-machine topology; call .with_multi_machine(true) on PatinaEnvSpec"
                    );
                }
                if !dedup_classes.contains(&tok) {
                    dedup_classes.push(tok);
                }
            }
        }
        spec.fault_classes = dedup_classes;

        let mut dedup_labels = Vec::with_capacity(spec.buggify_labels.len());
        for l in spec.buggify_labels.drain(..) {
            if !dedup_labels.contains(&l) {
                dedup_labels.push(l);
            }
        }
        spec.buggify_labels = dedup_labels;

        let mut normalized_rates = BTreeMap::new();
        for (k, (min, max)) in std::mem::take(&mut spec.fault_rate_bounds) {
            let Some(k_spec) = lookup_fault_key(&k) else {
                panic!(
                    "unsupported or non-scalar Patina fault key `{k}` cannot be varied as a scalar u32"
                );
            };
            assert!(
                !(k_spec.omit_zero && min == 0),
                "fault key `{k}` requires min >= 1 (0 is not a disabled state; omit the key to disable)"
            );
            if let Some(ref b) = base {
                if b.conflicts_with_fault_key(&k).is_some() {
                    continue;
                }
            } else {
                assert!(
                    spec.multi_machine || !k_spec.multi_machine,
                    "fault key `{k}` requires multi-machine topology; call .with_multi_machine(true) on PatinaEnvSpec"
                );
            }
            normalized_rates.insert(k, normalize_rate_bounds(k_spec, min, max));
        }
        spec.fault_rate_bounds = normalized_rates;
        spec.max_buggify_permille = spec.max_buggify_permille.min(1000);
        Self { spec }
    }

    /// Access the underlying specification.
    pub fn spec(&self) -> &PatinaEnvSpec {
        &self.spec
    }

    fn draw_seed(g: &mut Source) -> u64 {
        // Favor small readable seeds half the time, full 64-bit seeds the rest.
        if g.bool_with(0.5) {
            g.int(1u64..=10_000)
        } else {
            g.int(1u64..=u64::MAX)
        }
    }

    fn draw_buggify_rate(&self, g: &mut Source) -> u32 {
        let hi = self.spec.max_buggify_permille.min(1000);
        if hi == 0 {
            return 0;
        }
        g.int(1u32..=hi)
    }

    fn sanitize(&self, env: &mut PatinaEnv, g: Option<&mut Source>) {
        normalize_env(env, Some(&self.spec), self.spec.base_config.as_ref(), g);
    }
}

impl Gen for PatinaEnvGen {
    type Value = PatinaEnv;

    fn generate(&self, g: &mut Source) -> PatinaEnv {
        let env_seed = Self::draw_seed(g);
        let mut fault_classes = Vec::new();
        for c in &self.spec.fault_classes {
            if g.bool_with(0.4) {
                fault_classes.push(c.clone());
            }
        }
        let mut fault_rates = BTreeMap::new();
        for (k, &(lo, hi)) in &self.spec.fault_rate_bounds {
            if g.bool_with(0.5) {
                let v = if lo == hi { lo } else { g.int(lo..=hi) };
                fault_rates.insert(k.clone(), v);
            }
        }
        let mut buggify = BTreeMap::new();
        for label in &self.spec.buggify_labels {
            if g.bool_with(0.4) {
                buggify.insert(label.clone(), self.draw_buggify_rate(g));
            }
        }
        let mut env = PatinaEnv {
            env_seed,
            fault_classes,
            fault_rates,
            buggify,
            lean_log: self.spec.lean_log,
        };
        self.sanitize(&mut env, Some(g));
        env
    }

    fn mutate(&self, value: &PatinaEnv, g: &mut Source) -> PatinaEnv {
        let mut out = value.clone();
        // Build list of applicable mutation arms so we only touch configured knobs.
        let mut arms = vec![0u8]; // 0 = perturb env_seed
        if !self.spec.fault_classes.is_empty() {
            arms.push(1);
        }
        if !self.spec.fault_rate_bounds.is_empty() {
            arms.push(2);
        }
        if !self.spec.buggify_labels.is_empty() {
            arms.push(3);
        }
        let choice = arms[g.index(arms.len())];
        match choice {
            0 => {
                // Local seed step or fresh seed draw.
                if g.bool_with(0.5) {
                    let delta = g.int(1u64..=16);
                    out.env_seed = out.env_seed.wrapping_add(delta).max(1);
                } else {
                    out.env_seed = Self::draw_seed(g);
                }
            }
            1 => {
                let idx = g.index(self.spec.fault_classes.len());
                let cls = &self.spec.fault_classes[idx];
                if let Some(pos) = out.fault_classes.iter().position(|x| x == cls) {
                    out.fault_classes.remove(pos);
                } else {
                    // Prefer the newly added crash/kill class over the opposite one.
                    let base = base_class_name(cls);
                    if base == "crash" {
                        out.fault_classes.retain(|x| base_class_name(x) != "kill");
                    } else if base == "kill" {
                        out.fault_classes.retain(|x| base_class_name(x) != "crash");
                    }
                    out.fault_classes.push(cls.clone());
                }
            }
            2 => {
                let idx = g.index(self.spec.fault_rate_bounds.len());
                let (k, &(lo, hi)) = self.spec.fault_rate_bounds.iter().nth(idx).unwrap();
                if out.fault_rates.contains_key(k) && g.bool_with(0.3) {
                    out.fault_rates.remove(k);
                } else {
                    let v = if lo == hi {
                        lo
                    } else if let Some(&cur) = out.fault_rates.get(k) {
                        let cur = cur.clamp(lo, hi);
                        let span = ((hi - lo) / 4).max(1);
                        let low = cur.saturating_sub(span).max(lo);
                        let high = cur.saturating_add(span).min(hi);
                        g.int(low..=high)
                    } else {
                        g.int(lo..=hi)
                    };
                    // Prefer the newly mutated crash rate key over mutually exclusive ones.
                    if CRASH_RATE_KEYS.contains(&k.as_str()) {
                        for other in CRASH_RATE_KEYS {
                            if other != k {
                                out.fault_rates.remove(other);
                            }
                        }
                    }
                    out.fault_rates.insert(k.clone(), v);
                }
            }
            3 => {
                let idx = g.index(self.spec.buggify_labels.len());
                let label = &self.spec.buggify_labels[idx];
                if out.buggify.contains_key(label) && g.bool_with(0.35) {
                    out.buggify.remove(label);
                } else {
                    out.buggify.insert(label.clone(), self.draw_buggify_rate(g));
                }
            }
            _ => unreachable!(),
        }
        self.sanitize(&mut out, Some(g));
        out
    }

    fn splice(&self, a: &PatinaEnv, b: &PatinaEnv, g: &mut Source) -> Option<PatinaEnv> {
        let env_seed = if g.bool_with(0.5) {
            a.env_seed
        } else {
            b.env_seed
        };
        let mut fault_classes = Vec::new();
        for c in &self.spec.fault_classes {
            let in_a = a.fault_classes.contains(c);
            let in_b = b.fault_classes.contains(c);
            let take = match (in_a, in_b) {
                (true, true) => true,
                (false, false) => false,
                _ => g.bool_with(0.5),
            };
            if take {
                fault_classes.push(c.clone());
            }
        }
        let mut fault_rates = BTreeMap::new();
        for k in self.spec.fault_rate_bounds.keys() {
            let pick = if g.bool_with(0.5) {
                a.fault_rates.get(k)
            } else {
                b.fault_rates.get(k)
            };
            if let Some(&v) = pick {
                fault_rates.insert(k.clone(), v);
            }
        }
        let mut buggify = BTreeMap::new();
        for label in &self.spec.buggify_labels {
            let pick = if g.bool_with(0.5) {
                a.buggify.get(label)
            } else {
                b.buggify.get(label)
            };
            if let Some(&v) = pick {
                buggify.insert(label.clone(), v);
            }
        }
        let mut out = PatinaEnv {
            env_seed,
            fault_classes,
            fault_rates,
            buggify,
            lean_log: self.spec.lean_log,
        };
        self.sanitize(&mut out, Some(g));
        Some(out)
    }

    fn shrink(
        &self,
        value: &PatinaEnv,
        visitor: &mut dyn FnMut(PatinaEnv) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        let mut emit = |mut cand: PatinaEnv| -> ControlFlow<()> {
            self.sanitize(&mut cand, None);
            visitor(cand)
        };
        // 1. Try dropping all faults first (clean environment).
        if !value.fault_classes.is_empty()
            || !value.fault_rates.is_empty()
            || !value.buggify.is_empty()
        {
            emit(PatinaEnv {
                env_seed: value.env_seed,
                fault_classes: Vec::new(),
                fault_rates: BTreeMap::new(),
                buggify: BTreeMap::new(),
                lean_log: value.lean_log,
            })?;
        }
        // 2. Drop one fault class at a time.
        for i in 0..value.fault_classes.len() {
            let mut next = value.clone();
            next.fault_classes.remove(i);
            emit(next)?;
        }
        // 3. Drop or move individual fault rates toward milder values.
        for (k, &v) in &value.fault_rates {
            let mut dropped = value.clone();
            dropped.fault_rates.remove(k);
            emit(dropped)?;

            let Some(k_spec) = lookup_fault_key(k) else {
                continue;
            };
            match k_spec.shrink {
                ShrinkDirection::Min => {
                    let lo = self
                        .spec
                        .fault_rate_bounds
                        .get(k)
                        .map_or(k_spec.min, |b| b.0);
                    if v > lo {
                        let mut milder = value.clone();
                        milder.fault_rates.insert(k.clone(), lo + (v - lo) / 2);
                        emit(milder)?;
                    }
                }
                ShrinkDirection::PositiveMin => {
                    // `0` means unlimited for fire caps; never halve a positive cap down to `0`.
                    let lo = self
                        .spec
                        .fault_rate_bounds
                        .get(k)
                        .map_or(k_spec.min, |b| b.0)
                        .max(1);
                    if v > lo {
                        let mut milder = value.clone();
                        milder.fault_rates.insert(k.clone(), lo + (v - lo) / 2);
                        emit(milder)?;
                    }
                }
                ShrinkDirection::MaxOrDrop => {
                    // Smaller nonzero values are harsher (e.g. `net-chunk-max`, `*-gap-ms`,
                    // `mem-limit-mb`, `compute-gap`): move toward the spec upper bound (milder)
                    // only when `v > 0` (never turning a disabled `0` on).
                    if v > 0
                        && let Some(&(_, hi)) = self.spec.fault_rate_bounds.get(k)
                        && v < hi
                    {
                        let mut milder = value.clone();
                        milder
                            .fault_rates
                            .insert(k.clone(), v + (hi - v).div_ceil(2));
                        emit(milder)?;
                    }
                }
            }
        }
        // 4. Drop individual buggify overrides.
        for k in value.buggify.keys() {
            let mut dropped = value.clone();
            dropped.buggify.remove(k);
            emit(dropped)?;
        }
        // 5. Shrink seed toward 1.
        if value.env_seed > 1 {
            let mut s1 = value.clone();
            s1.env_seed = 1;
            emit(s1)?;
            if value.env_seed > 2 {
                let mut half = value.clone();
                half.env_seed = (value.env_seed / 2).max(1);
                emit(half)?;
            }
        }
        ControlFlow::Continue(())
    }
}

/// Relative weights for workload-only, environment-only, and joint mutations in [`JointGen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MutationMix {
    /// Weight for mutating only the workload `W` (preserving `PatinaEnv`).
    pub workload_only: u32,
    /// Weight for mutating only `PatinaEnv` (preserving workload `W`).
    pub env_only: u32,
    /// Weight for mutating both `W` and `PatinaEnv` together.
    pub joint: u32,
}

impl Default for MutationMix {
    fn default() -> Self {
        Self {
            workload_only: 45,
            env_only: 35,
            joint: 20,
        }
    }
}

/// Composable joint generator `Gen<(W, PatinaEnv)>`.
///
/// Supports explicit workload-only, environment-only, and joint mutations, 2-parent structural
/// splicing (including cross-pairing `(w_a, env_b)`), and environment-first shrinking.
#[derive(Clone, Debug)]
pub struct JointGen<WG> {
    workload: WG,
    env: PatinaEnvGen,
    mix: MutationMix,
}

impl<WG> JointGen<WG> {
    /// Compose a workload generator `workload` with a [`PatinaEnvGen`].
    pub fn new(workload: WG, env: PatinaEnvGen) -> Self {
        Self {
            workload,
            env,
            mix: MutationMix::default(),
        }
    }

    /// Override the relative probabilities of workload-only, env-only, and joint mutations.
    pub fn with_mutation_mix(mut self, mix: MutationMix) -> Self {
        self.mix = mix;
        self
    }

    /// Access the inner workload generator.
    pub fn workload(&self) -> &WG {
        &self.workload
    }

    /// Access the inner environment generator.
    pub fn env(&self) -> &PatinaEnvGen {
        &self.env
    }
}

impl<WG> Gen for JointGen<WG>
where
    WG: Gen,
    WG::Value: Clone,
{
    type Value = (WG::Value, PatinaEnv);

    fn generate(&self, g: &mut Source) -> Self::Value {
        let w = self.workload.generate(g);
        let env = self.env.generate(g);
        (w, env)
    }

    fn mutate(&self, value: &Self::Value, g: &mut Source) -> Self::Value {
        let (w, env) = value;
        let total = self
            .mix
            .workload_only
            .saturating_add(self.mix.env_only)
            .saturating_add(self.mix.joint);
        if total == 0 {
            return (self.workload.mutate(w, g), self.env.mutate(env, g));
        }
        let roll = g.int(0u32..=(total - 1));
        if roll < self.mix.workload_only {
            (self.workload.mutate(w, g), env.clone())
        } else if roll < self.mix.workload_only + self.mix.env_only {
            (w.clone(), self.env.mutate(env, g))
        } else {
            (self.workload.mutate(w, g), self.env.mutate(env, g))
        }
    }

    fn splice(&self, a: &Self::Value, b: &Self::Value, g: &mut Source) -> Option<Self::Value> {
        let mode = g.int(0u8..=3);
        match mode {
            // Cross-pair workload A with environment B.
            0 => Some((a.0.clone(), b.1.clone())),
            // Cross-pair workload B with environment A.
            1 => Some((b.0.clone(), a.1.clone())),
            // Splice workloads, inherit/splice environment.
            2 => {
                let w = self
                    .workload
                    .splice(&a.0, &b.0, g)
                    .unwrap_or_else(|| a.0.clone());
                let env = self
                    .env
                    .splice(&a.1, &b.1, g)
                    .unwrap_or_else(|| b.1.clone());
                Some((w, env))
            }
            // Keep one workload, splice environments.
            _ => {
                let w = if g.bool_with(0.5) {
                    a.0.clone()
                } else {
                    b.0.clone()
                };
                let env = self
                    .env
                    .splice(&a.1, &b.1, g)
                    .unwrap_or_else(|| a.1.clone());
                Some((w, env))
            }
        }
    }

    fn shrink(
        &self,
        value: &Self::Value,
        visitor: &mut dyn FnMut(Self::Value) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        let (w, env) = value;
        // Shrink environment first so unnecessary faults disappear before shrinking workload.
        self.env
            .shrink(env, &mut |smaller_env| visitor((w.clone(), smaller_env)))?;
        self.workload
            .shrink(w, &mut |smaller_w| visitor((smaller_w, env.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_valid_env(env: &PatinaEnv) {
        let has_crash = env
            .fault_classes
            .iter()
            .any(|c| base_class_name(c) == "crash");
        let has_kill = env
            .fault_classes
            .iter()
            .any(|c| base_class_name(c) == "kill");
        assert!(
            !(has_crash && has_kill),
            "crash and kill are mutually exclusive: {:?}",
            env.fault_classes
        );
        let crash_rate_count = CRASH_RATE_KEYS
            .iter()
            .filter(|k| env.fault_rates.contains_key(**k))
            .count();
        assert!(
            crash_rate_count <= 1,
            "crash rate keys are mutually exclusive: {:?}",
            env.fault_rates
        );
        let req = env.to_batch_request(vec![]);
        assert_eq!(req.seed, Some(env.env_seed));
        for kv in &req.faults {
            let (k, v) = kv.split_once('=').expect("KEY=VALUE format");
            let spec = lookup_fault_key(k).unwrap_or_else(|| panic!("unknown key emitted: {kv}"));
            match spec.format {
                FaultFormat::MsRangeFromZero => {
                    let (a, b) = v
                        .split_once("..")
                        .unwrap_or_else(|| panic!("{kv}: expected A..B"));
                    let a: u32 = a.parse().unwrap();
                    let b: u32 = b.parse().unwrap();
                    assert!(a <= b && b >= spec.min, "{kv}: invalid 0..B range");
                }
                FaultFormat::MsRangeFromOne => {
                    let (a, b) = v
                        .split_once("..")
                        .unwrap_or_else(|| panic!("{kv}: expected A..B"));
                    let a: u32 = a.parse().unwrap();
                    let b: u32 = b.parse().unwrap();
                    assert!(a >= 1 && a <= b, "{kv}: expected 1 <= A <= B");
                }
                FaultFormat::Scalar => {
                    let n: u32 = v.parse().unwrap();
                    assert!(
                        n >= spec.min && n <= spec.max,
                        "{kv}: expected {}..={}",
                        spec.min,
                        spec.max
                    );
                }
            }
        }
        for (&_, &p) in &req.buggify {
            assert!(p <= 1000, "buggify permille must be <= 1000");
        }
    }

    #[test]
    fn to_batch_request_formats_ms_ranges_omits_chunk_zero_and_clamps_domains() {
        let mut rates = BTreeMap::new();
        rates.insert("net-delay-ms".into(), 0);
        rates.insert("down-ms".into(), 0);
        rates.insert("pause-ms".into(), 0);
        rates.insert("net-chunk-max".into(), 0);
        rates.insert("max-boots".into(), 0);
        rates.insert("fs-error-permille".into(), 2500);
        rates.insert("crash-permille".into(), 50);
        rates.insert("crash-at".into(), 3);
        rates.insert("unknown-key".into(), 99);

        let mut buggify = BTreeMap::new();
        buggify.insert("label-a".into(), 1500);

        let env = PatinaEnv {
            env_seed: 0,
            fault_classes: vec![
                "crash@a".into(),
                "kill@b".into(),
                "crash,kill".into(),
                "dsk".into(),
            ],
            fault_rates: rates,
            buggify,
            lean_log: Some(true),
        };
        let req = env.to_batch_request(vec!["arg".into()]);
        assert_eq!(req.seed, Some(0));
        assert_eq!(req.fault_classes, vec!["crash@a", "crash", "dsk"]);
        assert!(req.faults.contains(&"net-delay-ms=0..0".to_string()));
        assert!(req.faults.contains(&"down-ms=0..1".to_string()));
        assert!(req.faults.contains(&"pause-ms=1..1".to_string()));
        assert!(
            !req.faults.iter().any(|f| f.starts_with("net-chunk-max=")),
            "net-chunk-max=0 must be omitted rather than clamped to 1: {:?}",
            req.faults
        );
        assert!(req.faults.contains(&"max-boots=1".to_string()));
        assert!(req.faults.contains(&"fs-error-permille=1000".to_string()));
        assert!(req.faults.contains(&"crash-permille=50".to_string()));
        assert!(!req.faults.iter().any(|f| f.starts_with("crash-at=")));
        assert!(req.faults.contains(&"unknown-key=99".to_string()));
        assert_eq!(req.buggify.get("label-a"), Some(&1000));
    }

    #[test]
    #[should_panic(expected = "unsupported or non-scalar")]
    fn with_fault_rate_rejects_unknown_key() {
        let _ = PatinaEnvSpec::default().with_fault_rate("totally-bogus-key", 0, 10);
    }

    #[test]
    #[should_panic(expected = "unsupported or non-scalar")]
    fn with_fault_rate_rejects_non_scalar_keys() {
        let _ = PatinaEnvSpec::default().with_fault_rate("fs-error-at", 1, 5);
    }

    #[test]
    #[should_panic(expected = "requires min >= 1")]
    fn with_fault_rate_rejects_net_chunk_max_zero() {
        let _ = PatinaEnvSpec::default().with_fault_rate("net-chunk-max", 0, 512);
    }

    #[test]
    #[should_panic(expected = "requires multi-machine topology")]
    fn single_machine_spec_rejects_multi_machine_key() {
        let _ = PatinaEnvSpec::default()
            .with_fault_rate("pause-ms", 10, 100)
            .into_gen();
    }

    #[test]
    #[should_panic(expected = "requires multi-machine topology")]
    fn single_machine_spec_rejects_multi_machine_class() {
        let _ = PatinaEnvSpec::default()
            .with_fault_class("partition")
            .into_gen();
    }

    #[test]
    fn shrink_moves_chunk_and_gap_keys_toward_milder_larger_values_or_drops() {
        let env_gen = PatinaEnvSpec::default()
            .with_multi_machine(true)
            .with_fault_rate("net-chunk-max", 1, 512)
            .with_fault_rate("pause-gap-ms", 10, 1000)
            .with_fault_rate("fs-error-permille", 0, 500)
            .into_gen();

        let mut rates = BTreeMap::new();
        rates.insert("net-chunk-max".into(), 16);
        rates.insert("pause-gap-ms".into(), 50);
        rates.insert("fs-error-permille".into(), 200);
        let env = PatinaEnv {
            env_seed: 7,
            fault_classes: vec![],
            fault_rates: rates,
            buggify: BTreeMap::new(),
            lean_log: None,
        };

        let candidates = env_gen.shrink_candidates(&env);
        for cand in &candidates {
            if let Some(&v) = cand.fault_rates.get("net-chunk-max") {
                assert!(
                    v >= 16,
                    "net-chunk-max must never shrink toward harsher smaller values; got {v}"
                );
            }
            if let Some(&v) = cand.fault_rates.get("pause-gap-ms") {
                assert!(
                    v >= 50,
                    "pause-gap-ms must never shrink toward harsher smaller values; got {v}"
                );
            }
        }
        assert!(
            candidates
                .iter()
                .any(|c| c.fault_rates.get("net-chunk-max").is_some_and(|&v| v > 16)),
            "expected a milder (larger) net-chunk-max shrink candidate"
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.fault_rates.get("pause-gap-ms").is_some_and(|&v| v > 50)),
            "expected a milder (larger) pause-gap-ms shrink candidate"
        );
        assert!(
            candidates.iter().any(|c| c
                .fault_rates
                .get("fs-error-permille")
                .is_some_and(|&v| v < 200)),
            "expected a milder (smaller) fs-error-permille shrink candidate"
        );
    }

    #[test]
    fn base_config_validation_and_resolution() {
        let base_args = vec![
            "--faults".into(),
            "kill".into(),
            "--fault".into(),
            "crash-at=3".into(),
        ];
        let spec = PatinaEnvSpec::default()
            .with_fault_class("disk")
            .with_fault_class("crash")
            .with_fault_rate("fs-error-permille", 0, 50)
            .with_fault_rate("crash-permille", 0, 50);

        // Without base resolution, validation flags the conflict.
        let err = spec
            .validate_against_batch_args(&base_args)
            .expect_err("expected conflict");
        assert!(
            err.contains("crash") && err.contains("kill"),
            "unexpected error: {err}"
        );

        // With base resolution, conflicting classes/rates are stripped cleanly.
        let resolved_gen = spec.with_base_batch_args(&base_args).into_gen();
        assert!(
            resolved_gen
                .spec()
                .validate_against_batch_args(&base_args)
                .is_ok()
        );
        assert_eq!(resolved_gen.spec().fault_classes, vec!["disk"]);
        assert!(
            !resolved_gen
                .spec()
                .fault_rate_bounds
                .contains_key("crash-permille")
        );
        assert!(
            resolved_gen
                .spec()
                .fault_rate_bounds
                .contains_key("fs-error-permille")
        );

        // Stop parsing at `--` and do not treat `-c` as `--config`.
        let args_with_sep = vec![
            "-c".into(),
            "guest-flag".into(),
            "--".into(),
            "--faults".into(),
            "kill".into(),
            "--machine".into(),
            "a=/bin/true".into(),
        ];
        let parsed = BaseFaultConfig::from_batch_args(&args_with_sep);
        assert!(!parsed.has_config_file);
        assert!(!parsed.multi_machine);
        assert!(parsed.fault_classes.is_empty());

        // Comma-separated class entries in a manually constructed spec are still validated.
        let manual_spec = PatinaEnvSpec {
            fault_classes: vec!["disk,crash@a".into()],
            ..Default::default()
        };
        assert!(manual_spec.validate_against_batch_args(&base_args).is_err());
    }

    #[test]
    fn buggify_labels_are_validated_and_capped_at_32_points() {
        let mut buggify = BTreeMap::new();
        buggify.insert("".into(), 100);
        buggify.insert("bad=label".into(), 100);
        for i in 0..40 {
            buggify.insert(format!("site-{i:02}"), 50);
        }
        let env = PatinaEnv {
            env_seed: 1,
            fault_classes: vec![],
            fault_rates: [("buggify:a=b".into(), 10)].into_iter().collect(),
            buggify,
            lean_log: None,
        };
        // `normalize_env` (used by `PatinaEnvGen`) filters invalid labels and caps at 32 points.
        let mut norm = env.clone();
        normalize_env(&mut norm, None, None, None);
        assert!(norm.fault_rates.is_empty());
        assert!(!norm.buggify.contains_key(""));
        assert!(!norm.buggify.contains_key("bad=label"));
        assert_eq!(norm.buggify.len(), MAX_BUGGIFY_POINTS);

        // `to_batch_request` passes invalid manual labels through so `patina batch` fails closed.
        let req = env.to_batch_request(vec![]);
        assert!(req.faults.contains(&"buggify:a=b=10".to_string()));
        assert!(req.buggify.contains_key(""));
        assert!(req.buggify.contains_key("bad=label"));
    }

    #[test]
    fn shrink_does_not_enable_zero_limits_or_remove_fire_caps() {
        let env_gen = PatinaEnvSpec::default()
            .with_fault_rate("mem-limit-mb", 0, 512)
            .with_fault_rate("compute-gap", 0, 1000)
            .with_fault_rate("buggify-max-fires-per-site", 0, 100)
            .into_gen();
        let mut rates = BTreeMap::new();
        rates.insert("mem-limit-mb".into(), 0);
        rates.insert("compute-gap".into(), 0);
        rates.insert("buggify-max-fires-per-site".into(), 1);
        let env = PatinaEnv {
            env_seed: 5,
            fault_classes: vec![],
            fault_rates: rates,
            buggify: BTreeMap::new(),
            lean_log: None,
        };
        let candidates = env_gen.shrink_candidates(&env);
        for cand in &candidates {
            assert_ne!(cand.fault_rates.get("mem-limit-mb"), Some(&256));
            if let Some(&v) = cand.fault_rates.get("mem-limit-mb") {
                assert_eq!(v, 0, "mem-limit-mb=0 must not shrink into nonzero limit");
            }
            if let Some(&v) = cand.fault_rates.get("compute-gap") {
                assert_eq!(v, 0, "compute-gap=0 must not shrink into nonzero gap");
            }
            if let Some(&v) = cand.fault_rates.get("buggify-max-fires-per-site") {
                assert!(
                    v >= 1,
                    "buggify-max-fires-per-site=1 must not shrink to 0 (unlimited)"
                );
            }
        }
    }

    #[test]
    fn env_gen_generate_mutate_splice_and_shrink_always_valid() {
        let env_gen = PatinaEnvSpec::default()
            .with_fault_class("net")
            .with_fault_class("disk")
            .with_fault_class("buggify")
            .with_fault_class("crash")
            .with_fault_class("kill")
            .with_fault_rate("net-delay-ms", 0, 20)
            .with_fault_rate("net-chunk-max", 1, 512)
            .with_fault_rate("net-reset-permille", 0, 1500)
            .with_fault_rate("down-ms", 0, 500)
            .with_fault_rate("max-boots", 0, 4)
            .with_fault_rate("crash-permille", 0, 200)
            .with_fault_rate("crash-at", 0, 10)
            .with_buggify_label("site-a")
            .with_max_buggify_permille(2000)
            .into_gen();

        let mut samples = Vec::new();
        for seed in 1u64..=100 {
            let mut src = Source::new(seed, 64);
            let env = env_gen.generate(&mut src);
            assert_valid_env(&env);
            let mutated = env_gen.mutate(&env, &mut src);
            assert_valid_env(&mutated);
            samples.push(env);
            samples.push(mutated);
        }

        for i in 0..samples.len().saturating_sub(1) {
            let mut src = Source::new(1000 + i as u64, 64);
            if let Some(spliced) = env_gen.splice(&samples[i], &samples[i + 1], &mut src) {
                assert_valid_env(&spliced);
                let _ = env_gen.shrink(&spliced, &mut |shrunk| {
                    assert_valid_env(&shrunk);
                    ControlFlow::Continue(())
                });
            }
        }
    }

    #[test]
    fn mutate_clamps_out_of_spec_rate_without_panicking() {
        let env_gen = PatinaEnvSpec::default()
            .with_fault_rate("net-reset-permille", 0, 10)
            .into_gen();
        let mut rates = BTreeMap::new();
        rates.insert("net-reset-permille".into(), 900);
        let env = PatinaEnv {
            env_seed: 0,
            fault_classes: vec![],
            fault_rates: rates,
            buggify: BTreeMap::new(),
            lean_log: None,
        };
        for seed in 1u64..=32 {
            let mut src = Source::new(seed, 32);
            let mutated = env_gen.mutate(&env, &mut src);
            assert_valid_env(&mutated);
            if let Some(&v) = mutated.fault_rates.get("net-reset-permille") {
                assert!(v <= 10, "expected mutated rate <= 10, got {v}");
            }
        }
    }
}
