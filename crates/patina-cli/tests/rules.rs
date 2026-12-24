//! End-to-end integration tests for temporal & safety rules (`--rules`) across
//! `patina run` and `patina batch` using the `examples/rules-c` WAL state machine:
//! - passing run emits structured events, inline C `patina_register(..., NULL)`
//!   invariants, and positive continuous temporal `within` slack;
//! - safety violation (`skip-fsync`), temporal deadline violation (`slow-tx`),
//!   and inline C rule violation (`bad-inline`) classify as `outcome: "violation"`,
//!   `stop: "rule"` with the exact rule ID;
//! - `patina batch --rules` reports violations, rule novelty hashes, continuous
//!   distances, and quantized `feedback.rule_distance_{hashes,values}`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn patina_bin() -> &'static str {
    env!("CARGO_BIN_EXE_patina")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "patina-rules-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn compile_wal_example(dir: &Path) -> PathBuf {
    let root = repo_root();
    let src = root.join("examples/rules-c/wal.c");
    let inc = root.join("sdk/c");
    let bin = dir.join("wal");
    let out = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&inc)
        .arg("-o")
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("invoke cc");
    assert!(
        out.status.success(),
        "cc failed compiling examples/rules-c/wal.c:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    bin
}

fn run_patina(
    out_dir: &Path,
    rules_path: &Path,
    wal_bin: &Path,
    mode: &str,
) -> (std::process::ExitStatus, serde_json::Value) {
    let out = Command::new(patina_bin())
        .arg("run")
        .args(["--seed", "7", "--rules"])
        .arg(rules_path)
        .arg("--out")
        .arg(out_dir)
        .arg("--")
        .arg(wal_bin)
        .arg(mode)
        .output()
        .expect("spawn patina run");
    let result_path = out_dir.join("result.json");
    let raw = fs::read(&result_path).unwrap_or_else(|e| {
        panic!(
            "read {}: {e}\nstatus={:?}\nstdout={}\nstderr={}",
            result_path.display(),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        )
    });
    let json = serde_json::from_slice(&raw).expect("parse result.json");
    (out.status, json)
}

#[test]
fn run_rules_passes_and_reports_inline_and_distances() {
    let tmp = TempDir::new("run-ok");
    let wal = compile_wal_example(tmp.path());
    let rules = repo_root().join("examples/rules-c/rules.yaml");

    let (status, res) = run_patina(&tmp.path().join("out-ok"), &rules, &wal, "ok");
    assert!(
        status.success(),
        "expected clean exit, got {status:?}: {res}"
    );
    assert_eq!(res["outcome"], "ok", "unexpected result: {res}");

    let rep = &res["rules"];
    assert!(
        rep.is_object(),
        "expected rules report in result.json: {res}"
    );
    assert!(
        rep["violated"].as_array().is_some_and(|a| a.is_empty()),
        "expected no violations: {rep}"
    );
    assert!(
        rep["unreached"].as_array().is_some_and(|a| a.is_empty()),
        "expected no unreached rules: {rep}"
    );
    assert!(
        rep["events_observed"].as_u64().unwrap_or(0) >= 15,
        "expected >= 15 WAL + inline events: {rep}"
    );

    let outcomes = rep["outcomes"].as_array().expect("outcomes array");
    let has_outcome = |id: &str, verdict: &str| {
        outcomes
            .iter()
            .any(|o| o["id"] == id && o["verdict"] == verdict)
    };
    assert!(has_outcome("commit-requires-fsync", "passed"), "{rep}");
    assert!(
        has_outcome("tx-completes-within-deadline", "passed"),
        "{rep}"
    );
    assert!(has_outcome("saw-commit", "reached"), "{rep}");
    assert!(
        outcomes.iter().any(|o| {
            o["id"] == "wal.tx_monotonic" && o["origin"] == "inline" && o["verdict"] == "passed"
        }),
        "expected inline C rule wal.tx_monotonic to be admitted and pass: {rep}"
    );

    let slack = rep["distances"]["tx-completes-within-deadline:within"]
        .as_i64()
        .expect("continuous within slack distance");
    assert!(
        slack > 0 && slack < 50_000_000,
        "expected positive slack < 50ms for 10ms tx, got {slack}ns"
    );
}

#[test]
fn run_rules_catches_safety_temporal_and_inline_violations() {
    let tmp = TempDir::new("run-fail");
    let wal = compile_wal_example(tmp.path());
    let rules = repo_root().join("examples/rules-c/rules.yaml");

    let cases = [
        ("skip-fsync", "commit-requires-fsync"),
        ("slow-tx", "tx-completes-within-deadline"),
        ("bad-inline", "wal.tx_monotonic"),
    ];
    for (mode, expected_rule) in cases {
        let (status, res) = run_patina(&tmp.path().join(format!("out-{mode}")), &rules, &wal, mode);
        assert!(
            !status.success(),
            "expected non-zero exit for mode={mode}, got {status:?}: {res}"
        );
        assert_eq!(res["outcome"], "violation", "mode={mode}: {res}");
        assert_eq!(res["stop"], "rule", "mode={mode}: {res}");
        let violated = res["rules"]["violated"].as_array().expect("violated array");
        assert!(
            violated.iter().any(|v| v["id"] == expected_rule),
            "mode={mode}: expected violated rule `{expected_rule}`, got {violated:?}"
        );
        if mode == "slow-tx" {
            assert_eq!(
                res["rules"]["distances"]["tx-completes-within-deadline:within"].as_i64(),
                Some(0),
                "violated within deadline should report distance 0: {res}"
            );
        }
    }
}

#[test]
fn batch_rules_reports_violations_novelty_and_distance_feedback() {
    let tmp = TempDir::new("batch");
    let wal = compile_wal_example(tmp.path());
    let rules = repo_root().join("examples/rules-c/rules.yaml");

    let reqs = [
        serde_json::json!({ "id": 1, "seed": 7, "args": ["ok"] }),
        serde_json::json!({ "id": 2, "seed": 7, "args": ["skip-fsync"] }),
        serde_json::json!({ "id": 3, "seed": 7, "args": ["slow-tx"] }),
        serde_json::json!({ "id": 4, "seed": 7, "args": ["bad-inline"] }),
    ];

    let mut child = Command::new(patina_bin())
        .arg("batch")
        .args(["-j", "1", "--rules"])
        .arg(&rules)
        .arg("--")
        .arg(&wal)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn patina batch");

    {
        let stdin = child.stdin.as_mut().expect("batch stdin");
        for r in &reqs {
            writeln!(stdin, "{r}").expect("write batch request");
        }
    }

    let out = child.wait_with_output().expect("wait patina batch");
    assert!(
        out.status.success(),
        "patina batch failed: status={:?}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    let resps: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON response"))
        .collect();
    assert_eq!(resps.len(), 4, "expected 4 batch responses: {resps:?}");

    // 1: ok run — passes rules, emits novelty hashes + continuous distances + feedback hashes/values
    let r1 = &resps[0];
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["outcome"], "ok", "{r1}");
    assert!(
        r1["rules"]["violated"]
            .as_array()
            .is_some_and(|a| a.is_empty()),
        "{r1}"
    );
    assert!(
        !r1["rules"]["novelty_hashes"]
            .as_array()
            .expect("novelty_hashes")
            .is_empty(),
        "expected non-empty rule novelty hashes: {r1}"
    );
    let slack = r1["rules"]["distances"]["tx-completes-within-deadline:within"]
        .as_i64()
        .expect("batch within distance");
    assert!(slack > 0 && slack < 50_000_000, "unexpected slack: {slack}");

    let fb = &r1["feedback"];
    let d_hashes = fb["rule_distance_hashes"]
        .as_array()
        .expect("feedback.rule_distance_hashes");
    let d_values = fb["rule_distance_values"]
        .as_array()
        .expect("feedback.rule_distance_values");
    assert!(
        !d_hashes.is_empty(),
        "expected rule distance feedback: {r1}"
    );
    assert_eq!(
        d_hashes.len(),
        d_values.len(),
        "hashes and values length mismatch: {r1}"
    );

    // 2..4: violations
    let expected_violations = [
        (1usize, 2u64, "commit-requires-fsync"),
        (2usize, 3u64, "tx-completes-within-deadline"),
        (3usize, 4u64, "wal.tx_monotonic"),
    ];
    for (idx, id, rule_id) in expected_violations {
        let r = &resps[idx];
        assert_eq!(r["id"], id, "{r}");
        assert_eq!(r["outcome"], "violation", "{r}");
        assert_eq!(r["stop"], "rule", "{r}");
        let violated = r["rules"]["violated"].as_array().expect("violated array");
        assert!(
            violated.iter().any(|v| v["id"] == rule_id),
            "expected rule `{rule_id}` in violated list: {r}"
        );
    }
}

#[test]
fn sweep_flags_stale_unemitted_schema_as_vacuous_unless_allowed() {
    let tmp = TempDir::new("sweep-stale-schema");
    let wal = compile_wal_example(tmp.path());
    let rules_path = tmp.path().join("stale_rules.yaml");
    fs::write(
        &rules_path,
        r#"
events:
  wal.write: { tx: int }
  wal.fsync: { tx: int }
  wal.commit: { tx: int }
  wal.removed_event: { tx: int }
rules:
  - id: commit-requires-fsync
    always: "wal.commit{@tx:$t} -> once(wal.fsync{@tx:$t})"
  - id: stale-never-rule
    never: "wal.removed_event{@tx:$t}"
"#,
    )
    .expect("write stale_rules.yaml");

    // 1. Without --allow-unmet, sweep detects `wal.removed_event` has 0 emissions -> vacuous.
    let out_vacuous = tmp.path().join("sweep-vacuous");
    let st1 = Command::new(patina_bin())
        .arg("sweep")
        .args(["--seeds", "1..2", "-j", "1", "--rules"])
        .arg(&rules_path)
        .arg("--out")
        .arg(&out_vacuous)
        .arg("--")
        .arg(&wal)
        .arg("ok")
        .output()
        .expect("spawn patina sweep");
    assert!(
        !st1.status.success(),
        "expected vacuous non-zero exit when referenced schema is unemitted"
    );
    let rep1: serde_json::Value = serde_json::from_slice(
        &fs::read(out_vacuous.join("report.json")).expect("read report.json"),
    )
    .expect("parse report.json");
    assert_eq!(rep1["vacuous"], true, "expected vacuous=true: {rep1}");
    assert_eq!(
        rep1["rules"]["unemitted_schemas"],
        serde_json::json!(["wal.removed_event"]),
        "{rep1}"
    );
    assert_eq!(
        rep1["rules"]["schema_counts"]["wal.removed_event"], 0,
        "{rep1}"
    );
    assert!(
        rep1["rules"]["schema_counts"]["wal.commit"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "{rep1}"
    );
    let stdout1 = String::from_utf8_lossy(&st1.stdout);
    assert!(
        stdout1.contains("unemitted schemas (0 hits): wal.removed_event"),
        "expected unemitted schema in sweep summary:\n{stdout1}"
    );

    // 2. `patina inspect summary` and `patina inspect profile` surface zero-hit schemas.
    let insp = Command::new(patina_bin())
        .args(["inspect", "summary"])
        .arg(&out_vacuous)
        .output()
        .expect("spawn patina inspect summary");
    assert_eq!(
        insp.status.code(),
        Some(2),
        "expected vacuous exit code 2 from inspect summary: stderr={}",
        String::from_utf8_lossy(&insp.stderr)
    );
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(
        insp_out.contains("unemitted schemas (0 hits): wal.removed_event"),
        "expected unemitted schema in inspect summary:\n{insp_out}"
    );
    let prof = Command::new(patina_bin())
        .args(["inspect", "profile"])
        .arg(&out_vacuous)
        .output()
        .expect("spawn patina inspect profile");
    assert!(
        prof.status.success(),
        "inspect profile failed: {}",
        String::from_utf8_lossy(&prof.stderr)
    );
    let prof_out = String::from_utf8_lossy(&prof.stdout);
    assert!(
        prof_out.contains("unemitted rule schemas (0 hits): wal.removed_event"),
        "expected unemitted schema in inspect profile:\n{prof_out}"
    );

    // 3. With --allow-unmet wal.removed_event, sweep succeeds and is not vacuous.
    let out_ok = tmp.path().join("sweep-allowed");
    let st2 = Command::new(patina_bin())
        .arg("sweep")
        .args([
            "--seeds",
            "1..2",
            "-j",
            "1",
            "--allow-unmet",
            "wal.removed_event",
            "--rules",
        ])
        .arg(&rules_path)
        .arg("--out")
        .arg(&out_ok)
        .arg("--")
        .arg(&wal)
        .arg("ok")
        .output()
        .expect("spawn patina sweep with allow-unmet");
    assert!(
        st2.status.success(),
        "expected clean exit with --allow-unmet:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&st2.stdout),
        String::from_utf8_lossy(&st2.stderr)
    );
    let rep2: serde_json::Value =
        serde_json::from_slice(&fs::read(out_ok.join("report.json")).expect("read report.json"))
            .expect("parse report.json");
    assert_eq!(rep2["vacuous"], false, "expected vacuous=false: {rep2}");
    assert_eq!(
        rep2["rules"]["unemitted_schemas"],
        serde_json::json!([]),
        "{rep2}"
    );
    assert_eq!(
        rep2["allow_unmet_unmatched"],
        serde_json::json!([]),
        "{rep2}"
    );
}

fn compile_c_guest(dir: &Path, name: &str, src: &str) -> PathBuf {
    let c_path = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    fs::write(&c_path, src).expect("write C guest");
    let st = Command::new("cc")
        .args(["-O2", "-I"])
        .arg(repo_root().join("sdk/c"))
        .arg(&c_path)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("invoke cc");
    assert!(st.success(), "cc failed for {name}");
    bin
}

#[test]
fn e2e_bad_payloads_unknown_register_manifest_typo_and_log_drop_fail_exit_2() {
    let tmp = TempDir::new("rules-edge-errors");
    let guest = compile_c_guest(
        tmp.path(),
        "edge",
        r#"
#include "patina.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "malformed";
    if (strcmp(mode, "malformed") == 0) {
        patina_event("w", "{\"ok\":false,\"cut\":");
    } else if (strcmp(mode, "oversized") == 0) {
        char *buf = malloc(5200);
        strcpy(buf, "{\"ok\":false,\"pad\":\"");
        memset(buf + strlen(buf), 'x', 5000);
        strcpy(buf + 5020, "\"}");
        patina_event("w", buf);
        free(buf);
    } else if (strcmp(mode, "float") == 0) {
        patina_event("w", "{\"lat\":3.5}");
    } else if (strcmp(mode, "schema-mismatch") == 0) {
        patina_event("w", "{\"lat\":\"oops\"}");
    } else if (strcmp(mode, "bad-kind") == 0) {
        patina_register(77, "unknown.kind", NULL);
    } else if (strcmp(mode, "violate") == 0) {
        patina_event("w", "{\"ok\":false}");
    }
    return 0;
}
"#,
    );

    let rules_path = tmp.path().join("rules.yaml");
    fs::write(
        &rules_path,
        r#"
events:
  w: { ok: bool, lat: int }
rules:
  - id: no-bad-w
    never: "w{ok: false}"
  - id: no-high-lat
    never: "w{lat > 3}"
"#,
    )
    .expect("write rules.yaml");

    // 1. Bad payloads & unknown register kind must all fail with exit code 2 + non-empty rules.errors.
    for mode in [
        "malformed",
        "oversized",
        "float",
        "schema-mismatch",
        "bad-kind",
    ] {
        let out_dir = tmp.path().join(format!("run-{mode}"));
        let st = Command::new(patina_bin())
            .arg("run")
            .args(["--seed", "1", "--rules"])
            .arg(&rules_path)
            .arg("--out")
            .arg(&out_dir)
            .arg("--")
            .arg(&guest)
            .arg(mode)
            .output()
            .expect("spawn patina run");
        assert_eq!(
            st.status.code(),
            Some(2),
            "mode `{mode}` expected exit 2, got {:?}\nstdout={}\nstderr={}",
            st.status.code(),
            String::from_utf8_lossy(&st.stdout),
            String::from_utf8_lossy(&st.stderr)
        );
        let res: serde_json::Value = serde_json::from_slice(
            &fs::read(out_dir.join("result.json")).expect("read result.json"),
        )
        .expect("parse result.json");
        assert!(
            !res["rules"]["errors"]
                .as_array()
                .expect("rules.errors")
                .is_empty(),
            "mode `{mode}` expected rules.errors: {res}"
        );
    }

    // 2. Events dropped when log is full (`[run] log-limit = 28672`) must fail with exit 2.
    let cfg_dir = tmp.path().join("full-log-cfg");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(cfg_dir.join("patina.toml"), "[run]\nlog-limit = 28672\n").unwrap();
    let out_drop = tmp.path().join("run-log-drop");
    let st_drop = Command::new(patina_bin())
        .current_dir(&cfg_dir)
        .arg("run")
        .args(["--seed", "1", "--rules"])
        .arg(&rules_path)
        .arg("--out")
        .arg(&out_drop)
        .arg("--")
        .arg(&guest)
        .arg("violate")
        .output()
        .expect("spawn patina run with max log-limit");
    assert_eq!(
        st_drop.status.code(),
        Some(2),
        "log-drop expected exit 2, got {:?}\nstdout={}\nstderr={}",
        st_drop.status.code(),
        String::from_utf8_lossy(&st_drop.stdout),
        String::from_utf8_lossy(&st_drop.stderr)
    );
    let res_drop: serde_json::Value =
        serde_json::from_slice(&fs::read(out_drop.join("result.json")).expect("read result.json"))
            .expect("parse result.json");
    let errs = res_drop["rules"]["errors"]
        .as_array()
        .expect("rules.errors");
    assert!(
        errs.iter()
            .any(|e| e.as_str().unwrap_or("").contains("dropped")),
        "expected dropped-event error: {res_drop}"
    );

    // 3. Manifest typo (`rulez:`) must be rejected with exit 2.
    let bad_manifest = tmp.path().join("typo.yaml");
    fs::write(&bad_manifest, "rulez:\n  - id: a\n    never: \"w{}\"\n").unwrap();
    let out_typo = tmp.path().join("run-typo");
    let st_typo = Command::new(patina_bin())
        .arg("run")
        .args(["--seed", "1", "--rules"])
        .arg(&bad_manifest)
        .arg("--out")
        .arg(&out_typo)
        .arg("--")
        .arg(&guest)
        .arg("violate")
        .output()
        .expect("spawn patina run with typo manifest");
    assert_eq!(
        st_typo.status.code(),
        Some(2),
        "typo manifest expected exit 2, got {:?}\nstderr={}",
        st_typo.status.code(),
        String::from_utf8_lossy(&st_typo.stderr)
    );
}

#[test]
fn e2e_bounded_once_expiry_and_replay_uses_saved_manifest() {
    let tmp = TempDir::new("rules-once-replay");
    let hb_guest = compile_c_guest(
        tmp.path(),
        "hb",
        r#"
#include "patina.h"
#include <unistd.h>

int main(void) {
    patina_event("hb", "{}");
    usleep(2000000);
    patina_event("hb", "{}");
    return 0;
}
"#,
    );

    // Bounded `once(hb{}, <= 1s)` with 2s gap must fail between events (exit 1, at ~1s).
    let hb_rules = tmp.path().join("hb_rules.yaml");
    fs::write(
        &hb_rules,
        "rules:\n  - id: hb-liveness\n    always: \"once(hb{}, <= 1s)\"\n",
    )
    .unwrap();
    let out_hb = tmp.path().join("run-hb");
    let st_hb = Command::new(patina_bin())
        .arg("run")
        .args(["--seed", "1", "--rules"])
        .arg(&hb_rules)
        .arg("--out")
        .arg(&out_hb)
        .arg("--")
        .arg(&hb_guest)
        .output()
        .expect("spawn patina run hb");
    assert_eq!(
        st_hb.status.code(),
        Some(1),
        "expected exit 1 violation for bounded once gap:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&st_hb.stdout),
        String::from_utf8_lossy(&st_hb.stderr)
    );

    // Replay uses the snapshotted manifest even after the original rules file is edited or deleted.
    let wal = compile_wal_example(tmp.path());
    let editable_rules = tmp.path().join("editable.yaml");
    fs::copy(
        repo_root().join("examples/rules-c/rules.yaml"),
        &editable_rules,
    )
    .unwrap();
    let out_wal = tmp.path().join("run-wal");
    let st_run = Command::new(patina_bin())
        .arg("run")
        .args(["--seed", "1", "--rules"])
        .arg(&editable_rules)
        .arg("--out")
        .arg(&out_wal)
        .arg("--")
        .arg(&wal)
        .arg("ok")
        .output()
        .expect("spawn patina run wal");
    assert!(st_run.status.success(), "initial wal run failed");

    // Edit original rules file to contradict the passing run, then replay.
    fs::write(
        &editable_rules,
        "rules:\n  - id: fail-now\n    never: \"wal.commit{}\"\n",
    )
    .unwrap();
    let st_rep1 = Command::new(patina_bin())
        .arg("replay")
        .arg(&out_wal)
        .arg("--out")
        .arg(tmp.path().join("replay-edited"))
        .output()
        .expect("spawn patina replay after edit");
    assert!(
        st_rep1.status.success(),
        "replay after editing rules file failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&st_rep1.stdout),
        String::from_utf8_lossy(&st_rep1.stderr)
    );

    // Delete original rules file completely, then replay again.
    fs::remove_file(&editable_rules).unwrap();
    let st_rep2 = Command::new(patina_bin())
        .arg("replay")
        .arg(&out_wal)
        .arg("--out")
        .arg(tmp.path().join("replay-deleted"))
        .output()
        .expect("spawn patina replay after delete");
    assert!(
        st_rep2.status.success(),
        "replay after deleting rules file failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&st_rep2.stdout),
        String::from_utf8_lossy(&st_rep2.stderr)
    );
}

#[test]
fn e2e_go_sdk_events_through_rules() {
    let tmp = TempDir::new("rules-go-sdk");
    let mod_dir = tmp.path().join("goguest");
    fs::create_dir_all(&mod_dir).unwrap();
    let go_patina = repo_root().join("go/patina");
    fs::write(
        mod_dir.join("go.mod"),
        format!(
            "module goguest\n\ngo 1.22\n\nrequire github.com/JacobHayes/patina/go/patina v0.0.0\n\nreplace github.com/JacobHayes/patina/go/patina => {}\n",
            go_patina.display()
        ),
    )
    .unwrap();
    fs::write(
        mod_dir.join("main.go"),
        r#"package main

import (
	"os"

	"github.com/JacobHayes/patina/go/patina"
)

func main() {
	mode := "ok"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if mode == "ok" {
		patina.Emit("wal.fsync", patina.Attrs{"tx": 1})
	}
	patina.Emit("wal.commit", patina.Attrs{"tx": 1})
}
"#,
    )
    .unwrap();

    let bin = tmp.path().join("go-wal");
    let build = Command::new("go")
        .current_dir(&mod_dir)
        .args(["build", "-buildvcs=false", "-mod=mod", "-o"])
        .arg(&bin)
        .arg(".")
        .output()
        .expect("invoke go build");
    assert!(
        build.status.success(),
        "go build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let rules = tmp.path().join("go_rules.yaml");
    fs::write(
        &rules,
        r#"
events:
  wal.fsync: { tx: int }
  wal.commit: { tx: int }
rules:
  - id: commit-requires-fsync
    always: "wal.commit{@tx: $t} -> once(wal.fsync{@tx: $t})"
"#,
    )
    .unwrap();

    // Passing Go run
    let out_ok = tmp.path().join("go-ok");
    let st_ok = Command::new(patina_bin())
        .arg("run")
        .args(["--seed", "1", "--rules"])
        .arg(&rules)
        .arg("--out")
        .arg(&out_ok)
        .arg("--")
        .arg(&bin)
        .arg("ok")
        .output()
        .expect("spawn patina run go ok");
    assert!(
        st_ok.status.success(),
        "go ok failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&st_ok.stdout),
        String::from_utf8_lossy(&st_ok.stderr)
    );

    // Violating Go run
    let out_fail = tmp.path().join("go-fail");
    let st_fail = Command::new(patina_bin())
        .arg("run")
        .args(["--seed", "1", "--rules"])
        .arg(&rules)
        .arg("--out")
        .arg(&out_fail)
        .arg("--")
        .arg(&bin)
        .arg("skip-fsync")
        .output()
        .expect("spawn patina run go fail");
    assert_eq!(
        st_fail.status.code(),
        Some(1),
        "go fail expected exit 1:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&st_fail.stdout),
        String::from_utf8_lossy(&st_fail.stderr)
    );
}

#[test]
fn e2e_rules_evaluated_across_reboot() {
    let tmp = TempDir::new("rules-reboot");
    let guest = compile_c_guest(
        tmp.path(),
        "reboot_wal",
        r#"
#include "patina.h"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    if (access("boot1.marker", F_OK) != 0) {
        patina_event("wal.fsync", "{\"tx\":42}");
        int fd = open("boot1.marker", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) return 1;
        if (write(fd, "1\n", 2) != 2) return 1;
        fsync(fd);
        close(fd);
        return 0;
    }
    /* Boot 2 (after crash & reboot): commit tx 42 synced in boot 1. */
    patina_event("wal.commit", "{\"tx\":42}");
    return 0;
}
"#,
    );

    let rules = tmp.path().join("reboot_rules.yaml");
    fs::write(
        &rules,
        r#"
events:
  wal.fsync: { tx: int }
  wal.commit: { tx: int }
rules:
  - id: commit-requires-prior-boot-fsync
    always: "wal.commit{@tx: $t} -> once(wal.fsync{@tx: $t})"
  - id: commit-reached
    eventually: "wal.commit{@tx: 42}"
"#,
    )
    .unwrap();

    let out_dir = tmp.path().join("run-reboot");
    let st = Command::new(patina_bin())
        .arg("run")
        .args([
            "--seed",
            "1",
            "--faults",
            "crash",
            "--fault",
            "crash-at=1",
            "--rules",
        ])
        .arg(&rules)
        .arg("--out")
        .arg(&out_dir)
        .arg("--")
        .arg(&guest)
        .output()
        .expect("spawn patina run reboot");
    assert!(
        st.status.success(),
        "reboot rules run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&st.stdout),
        String::from_utf8_lossy(&st.stderr)
    );
    let res: serde_json::Value =
        serde_json::from_slice(&fs::read(out_dir.join("result.json")).expect("read result.json"))
            .expect("parse result.json");
    assert!(
        res["boots"].as_u64().unwrap_or(0) >= 2,
        "expected >= 2 boots: {res}"
    );
    assert!(
        res["rules"]["violated"]
            .as_array()
            .is_some_and(|a| a.is_empty()),
        "expected no violations across reboot: {res}"
    );
    assert!(
        res["rules"]["unreached"]
            .as_array()
            .is_some_and(|a| a.is_empty()),
        "expected commit-reached across reboot: {res}"
    );
}
