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
