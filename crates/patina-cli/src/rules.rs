//! Host-side driver feeding Patina's recorded `boundary.log` traces into `patina-rules`.
//!
//! Supports both persisted run directories (`boot-*/boundary.log`, multi-boot and multi-machine)
//! and zero-copy in-memory `BatchWorker::boundary_log()` slices in `patina batch`.

use patina_rules::{
    CompiledRuleSet, Event, InlineKind, Monitor, MonitorReport, RuleOutcome, RuleViolation, Value,
};
use proto::faults::{INJ_ERROR, INJ_FSYNC_EIO, INJ_FSYNC_REPORT};
use proto::rec::{Rec, RecKind, STR_BYTES, STR_LABEL, STR_MORE, STR_TEXT, STR_WHICH};
use proto::sdk::{OP_EVENT, OP_REGISTER, SYSCALL as SDK_SYSCALL};
use serde_json::{json, Value as JsonValue};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// Pre-compiled rule manifest reused across `patina batch` executions (`Send + Sync`).
#[derive(Clone, Debug, Default)]
pub struct CompiledRules {
    inner: CompiledRuleSet,
}

impl CompiledRules {
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// Compile an optional manifest (`rules.yaml` / `rules.json`) once.
pub fn compile(manifest: Option<&Path>) -> Result<CompiledRules, String> {
    let Some(path) = manifest else {
        return Ok(CompiledRules::default());
    };
    let inner = CompiledRuleSet::from_file(path).map_err(|e| e.to_string())?;
    Ok(CompiledRules { inner })
}

/// Fast check deciding whether a batch run needs rule evaluation.
pub fn should_evaluate(compiled: &CompiledRules, sdk: &crate::result::SdkReport) -> bool {
    !compiled.is_empty() || !sdk.sites.is_empty()
}

/// Host-side rule evaluation summary stored in `RunEnd`, `result.json`, and `patina batch`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RulesReport {
    pub events_observed: u64,
    pub end_ns: u64,
    pub outcomes: Vec<RuleOutcome>,
    pub violated: Vec<RuleViolation>,
    pub unreached: Vec<String>,
    pub errors: Vec<String>,
    pub schema_counts: BTreeMap<String, u64>,
    pub event_counts: BTreeMap<String, u64>,
    pub novelty_transitions: usize,
    pub novelty_hashes: Vec<u64>,
    pub distances: BTreeMap<String, u64>,
}

impl RulesReport {
    fn from_monitor(rep: MonitorReport) -> Self {
        Self {
            events_observed: rep.events_observed,
            end_ns: rep.end_ns,
            outcomes: rep.outcomes,
            violated: rep.violated,
            unreached: rep.unreached,
            errors: rep.errors,
            schema_counts: rep.schema_counts,
            event_counts: rep.event_counts,
            novelty_transitions: rep.novelty_transitions,
            novelty_hashes: rep.novelty_hashes,
            distances: rep.distances,
        }
    }

    pub fn first_violation(&self) -> Option<&RuleViolation> {
        self.violated.first()
    }

    /// Encode continuous rule distances as `(log2_bucket_hashes, (site_hash, distance))`
    /// for `batch_proto::FeedbackPayload`.
    pub fn distance_feedback(&self) -> (Vec<u64>, Vec<(u64, u64)>) {
        let mut hashes = Vec::with_capacity(self.distances.len());
        let mut values = Vec::with_capacity(self.distances.len());
        for (site, &dist) in &self.distances {
            hashes.push(batch_proto::rule_distance_bucket_hash(site, dist));
            values.push((batch_proto::rule_distance_site_hash(site), dist));
        }
        (hashes, values)
    }

    pub fn json(&self) -> JsonValue {
        let outcomes: Vec<JsonValue> = self
            .outcomes
            .iter()
            .map(|o| {
                let mut v = json!({
                    "id": o.id,
                    "origin": o.origin,
                    "mode": o.mode,
                    "verdict": o.verdict.as_str(),
                });
                if let Some(at) = o.at_ns {
                    v["at_ns"] = json!(at);
                }
                if !o.detail.is_empty() {
                    v["detail"] = json!(o.detail);
                }
                v
            })
            .collect();
        let violated: Vec<JsonValue> = self
            .violated
            .iter()
            .map(|v| {
                json!({
                    "id": v.id,
                    "origin": v.origin,
                    "at_ns": v.at_ns,
                    "detail": v.detail,
                })
            })
            .collect();
        let mut out = json!({
            "events_observed": self.events_observed,
            "end_ns": self.end_ns,
            "outcomes": outcomes,
            "violated": violated,
            "unreached": self.unreached,
            "novelty_transitions": self.novelty_transitions,
            "novelty_hashes": self.novelty_hashes,
        });
        if !self.schema_counts.is_empty() {
            out["schema_counts"] = json!(self.schema_counts);
        }
        if !self.event_counts.is_empty() {
            out["event_counts"] = json!(self.event_counts);
        }
        if !self.distances.is_empty() {
            out["distances"] = json!(self.distances);
        }
        if !self.errors.is_empty() {
            out["errors"] = json!(self.errors);
        }
        out
    }
}

/// Snapshot the manifest file into a run directory so `patina replay` uses the exact rules
/// that were in effect during the recorded run, even if the original file is later edited or deleted.
pub fn snapshot_manifest(manifest: &Path, out_dir: &Path) -> Result<PathBuf, String> {
    let is_json = manifest
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let dst = out_dir.join(if is_json { "rules.json" } else { "rules.yaml" });
    fs::copy(manifest, &dst).map_err(|e| {
        format!(
            "copy rules {} -> {}: {e}",
            manifest.display(),
            dst.display()
        )
    })?;
    Ok(dst)
}

/// Find a snapshotted manifest inside a recorded run directory, if present.
pub fn snapshotted_manifest(run_dir: &Path) -> Option<PathBuf> {
    for name in ["rules.json", "rules.yaml"] {
        let p = run_dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Evaluate rules (optional manifest + any inline guest rules) over a persisted run directory.
pub fn evaluate(
    manifest: Option<&Path>,
    out_dir: &Path,
    dropped_events: u64,
) -> Result<Option<RulesReport>, String> {
    let compiled = compile(manifest)?;
    evaluate_compiled(&compiled, out_dir, dropped_events)
}

/// Evaluate pre-compiled rules over all `boundary.log` files in `out_dir`.
pub fn evaluate_compiled(
    compiled: &CompiledRules,
    out_dir: &Path,
    dropped_events: u64,
) -> Result<Option<RulesReport>, String> {
    let log_paths = collect_boundary_logs(out_dir);
    if log_paths.is_empty() && compiled.is_empty() && dropped_events == 0 {
        return Ok(None);
    }
    let mut mapped = Vec::with_capacity(log_paths.len());
    for p in &log_paths {
        if let Some(m) = MappedFile::open(p)? {
            mapped.push(m);
        }
    }
    let slices: Vec<&[u8]> = mapped.iter().map(MappedFile::as_slice).collect();
    evaluate_compiled_mem(compiled, &slices, dropped_events)
}

/// Evaluate pre-compiled rules over one or more in-memory `boundary.log` slices (ordered by boot).
pub fn evaluate_compiled_mem(
    compiled: &CompiledRules,
    logs: &[&[u8]],
    dropped_events: u64,
) -> Result<Option<RulesReport>, String> {
    let mut monitor = Monitor::new(&compiled.inner);
    let mut boot_offset_ns: u64 = 0;

    for bytes in logs {
        let boot_max = feed_boundary_log(&mut monitor, bytes, boot_offset_ns);
        boot_offset_ns = boot_offset_ns.saturating_add(boot_max);
    }

    if dropped_events > 0 {
        monitor.record_error(format!(
            "{dropped_events} SDK rule event(s) dropped because the boundary log reached its capacity limit"
        ));
    }

    if monitor.rule_count() == 0 {
        let rep = monitor.finish(boot_offset_ns);
        if rep.errors.is_empty() {
            return Ok(None);
        }
        return Ok(Some(RulesReport::from_monitor(rep)));
    }

    let rep = monitor.finish(boot_offset_ns);
    if rep.outcomes.is_empty() && rep.errors.is_empty() {
        return Ok(None);
    }
    Ok(Some(RulesReport::from_monitor(rep)))
}

// ---------------------------------------------------------------------------
// Boundary log discovery, mmap, and record decoding
// ---------------------------------------------------------------------------

struct MappedFile {
    ptr: *mut libc::c_void,
    len: usize,
}

impl MappedFile {
    fn open(path: &Path) -> Result<Option<Self>, String> {
        let f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("open {}: {e}", path.display())),
        };
        let len = f
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?
            .len() as usize;
        if len == 0 {
            return Ok(None);
        }
        // SAFETY: read-only private mapping of an open file descriptor of length `len > 0`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                f.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!(
                "mmap {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Some(Self { ptr, len }))
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.len` readable bytes for the lifetime of `self`.
        unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        if self.len > 0 && !self.ptr.is_null() {
            // SAFETY: matches `mmap` in `MappedFile::open`.
            unsafe {
                libc::munmap(self.ptr, self.len);
            }
        }
    }
}

/// Discover `boot-N/boundary.log` files in boot order.
fn collect_boundary_logs(out_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(out_dir) else {
        return Vec::new();
    };
    let mut boots: Vec<(u64, PathBuf)> = Vec::new();
    for ent in entries.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix("boot-") {
            if let Ok(n) = rest.parse::<u64>() {
                boots.push((n, ent.path()));
            }
        }
    }
    boots.sort_by_key(|(n, _)| *n);

    let mut out = Vec::new();
    for (_, bdir) in boots {
        let direct = bdir.join("boundary.log");
        if direct.is_file() {
            out.push(direct);
        }
    }
    out
}

/// Decode one `boundary.log` byte slice into `monitor`, returning the maximum `vclock_ns` seen.
fn feed_boundary_log(monitor: &mut Monitor, bytes: &[u8], offset_ns: u64) -> u64 {
    let rec_size = std::mem::size_of::<Rec>();
    let nrecs = bytes.len() / rec_size;
    let mut max_vclock: u64 = 0;
    let mut i = 0usize;

    let read_rec = |idx: usize| -> Rec {
        let ptr = unsafe { bytes.as_ptr().add(idx * rec_size) as *const Rec };
        // SAFETY: `idx < nrecs` guarantees `rec_size` bytes are in bounds.
        unsafe { std::ptr::read_unaligned(ptr) }
    };

    while i < nrecs {
        let r = read_rec(i);
        max_vclock = max_vclock.max(r.vclock_ns);
        let ts = offset_ns.saturating_add(r.vclock_ns);

        if r.kind == RecKind::Trap as u8 && u64::from(r.nr) == SDK_SYSCALL {
            let op = r.args[0];
            if op == OP_EVENT || op == OP_REGISTER {
                let mut label_bytes = Vec::new();
                let mut text_bytes = Vec::new();
                let mut j = i + 1;
                while j < nrecs {
                    let sr = read_rec(j);
                    if sr.kind != RecKind::Str as u8 {
                        break;
                    }
                    let which = sr.class & STR_WHICH;
                    let more = sr.class & STR_MORE != 0;
                    let total = sr.nr as usize;
                    let chunk = sr.str_bytes();
                    let dst = match which {
                        STR_LABEL => &mut label_bytes,
                        STR_TEXT => &mut text_bytes,
                        _ => {
                            j += 1;
                            continue;
                        }
                    };
                    if !more {
                        dst.clear();
                    }
                    let rem = total.saturating_sub(dst.len());
                    let take = rem.min(STR_BYTES);
                    dst.extend_from_slice(&chunk[..take]);
                    j += 1;
                }
                let label = String::from_utf8_lossy(&label_bytes).into_owned();
                let text = String::from_utf8_lossy(&text_bytes);
                if r.ret < 0 {
                    monitor.record_error(format!(
                        "SDK `{}` call for `{label}` failed with errno {}",
                        if op == OP_REGISTER {
                            "register"
                        } else {
                            "event"
                        },
                        -r.ret
                    ));
                } else if op == OP_REGISTER {
                    handle_register(monitor, &label, &text);
                } else {
                    handle_event(monitor, ts, &label, &text);
                }
                i = j;
                continue;
            }
        } else if r.kind == RecKind::Injected as u8 {
            let inj = r.args[0];
            if matches!(inj, INJ_ERROR | INJ_FSYNC_EIO | INJ_FSYNC_REPORT) {
                let mut ev = Event::new(ts, "patina.disk.ioerr");
                ev.attrs.insert(
                    "kind".into(),
                    Value::Str(
                        match inj {
                            INJ_FSYNC_EIO => "fsync_eio",
                            INJ_FSYNC_REPORT => "fsync_report",
                            _ => "io_error",
                        }
                        .into(),
                    ),
                );
                ev.attrs
                    .insert("syscall".into(), Value::Int(i64::from(r.nr)));
                if r.ret < 0 {
                    ev.attrs.insert("errno".into(), Value::Int(-r.ret));
                }
                monitor.observe(&ev);
            }
        }

        i += 1;
    }

    max_vclock
}

fn handle_register(monitor: &mut Monitor, label: &str, text: &str) {
    let parsed = match serde_json::from_str::<JsonValue>(text.trim()) {
        Ok(v) => v,
        Err(e) => {
            monitor.record_error(format!(
                "inline rule registration `{label}` has invalid JSON payload: {e}"
            ));
            return;
        }
    };
    let Some(obj) = parsed.as_object() else {
        monitor.record_error(format!(
            "inline rule registration `{label}` payload must be a JSON object"
        ));
        return;
    };
    let id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(label);
    let kind_str = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let Some(kind) = InlineKind::parse(kind_str) else {
        monitor.record_error(format!(
            "unknown inline rule registration kind `{kind_str}` for rule `{id}`"
        ));
        return;
    };
    let deadline_ns = if kind == InlineKind::Deadline {
        obj.get("deadline_ns").and_then(|v| v.as_u64()).unwrap_or(0)
    } else {
        0
    };
    monitor.register_inline(id, kind, deadline_ns);
}

fn handle_event(monitor: &mut Monitor, time_ns: u64, label: &str, text: &str) {
    let attrs = match Event::attrs_from_json_str(text) {
        Ok(a) => a,
        Err(e) => {
            monitor.record_error(format!(
                "event `{label}` at {time_ns}ns has invalid payload: {e}"
            ));
            return;
        }
    };
    let duration_ns = attrs
        .get("duration_ns")
        .and_then(|v| v.as_i64())
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);
    monitor.observe(&Event {
        time_ns,
        duration_ns,
        kind: label.to_string(),
        attrs,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::rec::REC_SIZE;

    fn push_rec(buf: &mut Vec<u8>, r: &Rec) {
        buf.extend_from_slice(r.as_bytes());
    }

    fn push_sdk(buf: &mut Vec<u8>, vclock_ns: u64, op: u64, label: &str, text: &str) {
        let mut r = Rec {
            vclock_ns,
            kind: RecKind::Trap as u8,
            nr: SDK_SYSCALL as u32,
            ..Default::default()
        };
        r.args[0] = op;
        push_rec(buf, &r);
        for sr in Rec::strs(0, vclock_ns, 0, 1, STR_LABEL, label.as_bytes(), false) {
            push_rec(buf, &sr);
        }
        if !text.is_empty() {
            for sr in Rec::strs(0, vclock_ns, 0, 1, STR_TEXT, text.as_bytes(), false) {
                push_rec(buf, &sr);
            }
        }
    }

    #[test]
    fn boundary_log_decodes_events_inline_rules_and_disk_ioerr() {
        let yaml = r#"
events:
  wal.write: { tx: int, note: str }
  patina.disk.ioerr: { kind: str, syscall: int, errno: int }
rules:
  - id: no-disk-err
    never: "patina.disk.ioerr{}"
  - id: long-note-seen
    eventually: "wal.write{@tx:7}"
"#;
        let compiled = CompiledRules {
            inner: CompiledRuleSet::from_yaml_str(yaml).unwrap(),
        };

        let mut bytes = Vec::new();
        // Multi-chunk (>64 bytes) JSON payload on OP_EVENT
        let long_note = "a".repeat(90);
        let payload = format!(r#"{{"tx":7,"note":"{long_note}"}}"#);
        push_sdk(&mut bytes, 1_000_000, OP_EVENT, "wal.write", &payload);

        // Inline rule registered with id omitted (falls back to label, as in C SDK)
        push_sdk(
            &mut bytes,
            2_000_000,
            OP_REGISTER,
            "inline.check",
            r#"{"kind":"always"}"#,
        );
        push_sdk(
            &mut bytes,
            3_000_000,
            OP_EVENT,
            "inline.check",
            r#"{"patina.cond":true}"#,
        );

        // Injected fsync EIO translated to patina.disk.ioerr
        let mut inj = Rec {
            vclock_ns: 4_000_000,
            kind: RecKind::Injected as u8,
            nr: 82,
            ret: -5,
            ..Default::default()
        };
        inj.args[0] = INJ_FSYNC_EIO;
        push_rec(&mut bytes, &inj);

        assert_eq!(bytes.len() % REC_SIZE, 0);
        let report = evaluate_compiled_mem(&compiled, &[bytes.as_slice()], 0)
            .unwrap()
            .unwrap();
        assert_eq!(report.events_observed, 3);
        assert_eq!(report.violated.len(), 1);
        assert_eq!(report.violated[0].id, "no-disk-err");
        assert!(report.unreached.is_empty());
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.id == "inline.check" && o.verdict == patina_rules::Verdict::Passed));
    }

    #[test]
    fn bad_payloads_unknown_register_kind_and_dropped_events_record_errors() {
        let yaml = r#"
events:
  w: { ok: bool, lat: int }
rules:
  - id: no-bad-w
    never: "w{ok: false}"
"#;
        let compiled = CompiledRules {
            inner: CompiledRuleSet::from_yaml_str(yaml).unwrap(),
        };

        let mut bytes = Vec::new();
        // Malformed / truncated JSON
        push_sdk(&mut bytes, 100, OP_EVENT, "w", r#"{"ok":false,"big":"..."#);
        // Float attribute
        push_sdk(&mut bytes, 200, OP_EVENT, "w", r#"{"lat":3.5}"#);
        // Attribute contradicting declared schema (string instead of int)
        push_sdk(&mut bytes, 300, OP_EVENT, "w", r#"{"lat":"oops"}"#);
        // Unknown register kind
        push_sdk(&mut bytes, 400, OP_REGISTER, "bogus.rule", r#"{}"#);

        let report = evaluate_compiled_mem(&compiled, &[bytes.as_slice()], 2)
            .unwrap()
            .unwrap();
        assert_eq!(report.errors.len(), 5, "errors: {:?}", report.errors);
    }
}
