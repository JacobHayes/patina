#![cfg(unix)]
//! Live end-to-end integration tests exercising `EphyraPatinaDriver` against a
//! real `patina batch` process and compiled C guest.

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ephyra::{Config, Gen, Source, Status};
use ephyra_patina::{
    BatchPoolConfig, BatchRequest, EphyraPatinaDriver, JointGen, PatinaEnvSpec, WireFormat,
};

fn find_patina_bin() -> PathBuf {
    if let Ok(path) = std::env::var("PATINA_BIN")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        // `<target>/<profile>/deps/end_to_end-<hash>` -> `<target>/{release,debug}/patina`
        if let Some(profile_dir) = exe.parent().and_then(Path::parent) {
            let direct = profile_dir.join("patina");
            if direct.is_file() {
                return direct;
            }
            if let Some(target_dir) = profile_dir.parent() {
                for cand in [
                    target_dir.join("release").join("patina"),
                    target_dir.join("debug").join("patina"),
                ] {
                    if cand.is_file() {
                        return cand;
                    }
                }
            }
        }
    }
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        for cand in [
            PathBuf::from(&target_dir).join("release").join("patina"),
            PathBuf::from(&target_dir).join("debug").join("patina"),
        ] {
            if cand.is_file() {
                return cand;
            }
        }
    }
    panic!(
        "could not locate built `patina` binary; run `cargo build --release -p patina-cli --bin patina` or set PATINA_BIN"
    );
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ephyra-patina-e2e-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn compile_protocol_gate(out_dir: &Path) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("protocol_gate.c");
    let bin = out_dir.join("protocol_gate");
    let status = Command::new("cc")
        .args(["-O1", "-fno-builtin", "-Wall", "-Wextra", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .expect("invoke C compiler `cc`");
    assert!(status.success(), "compiling {} failed", src.display());
    bin
}

#[derive(Clone, Copy, Debug)]
struct FrameGen;

impl FrameGen {
    fn random_word(g: &mut Source) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let len = g.int(2usize..=6);
        (0..len)
            .map(|_| ALPHABET[g.index(ALPHABET.len())] as char)
            .collect()
    }

    fn draw_segment(g: &mut Source) -> String {
        if g.has_dictionary()
            && g.bool_with(0.75)
            && let Some(tok) = g.token()
        {
            let s: String = String::from_utf8_lossy(tok)
                .chars()
                .filter(|c| *c != '/' && !c.is_control())
                .collect();
            if !s.is_empty() {
                return s;
            }
        }
        Self::random_word(g)
    }
}

impl Gen for FrameGen {
    type Value = Vec<String>;

    fn generate(&self, g: &mut Source) -> Vec<String> {
        let len = g.int(1usize..=3);
        (0..len).map(|_| Self::draw_segment(g)).collect()
    }

    fn mutate(&self, value: &Vec<String>, g: &mut Source) -> Vec<String> {
        let mut out = value.clone();
        if out.is_empty() {
            out.push(Self::draw_segment(g));
            return out;
        }
        match g.int(0u8..=3) {
            0 | 1 => {
                let idx = g.index(out.len());
                out[idx] = Self::draw_segment(g);
            }
            2 if out.len() < 3 => out.push(Self::draw_segment(g)),
            3 if out.len() > 1 => {
                let idx = g.index(out.len());
                out.remove(idx);
            }
            _ => {
                let idx = g.index(out.len());
                out[idx] = Self::draw_segment(g);
            }
        }
        out
    }

    fn splice(&self, a: &Vec<String>, b: &Vec<String>, g: &mut Source) -> Option<Vec<String>> {
        if a.is_empty() || b.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(3);
        let split_a = g.int(1usize..=a.len());
        out.extend(a.iter().take(split_a).cloned());
        let start_b = g.index(b.len());
        for seg in &b[start_b..] {
            if out.len() >= 3 {
                break;
            }
            out.push(seg.clone());
        }
        Some(out)
    }

    fn shrink(
        &self,
        value: &Vec<String>,
        visitor: &mut dyn FnMut(Vec<String>) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        for i in (0..value.len()).rev() {
            if value.len() <= 1 {
                break;
            }
            let mut next = value.clone();
            next.remove(i);
            visitor(next)?;
        }
        for i in 0..value.len() {
            if value[i] != "x" {
                let mut next = value.clone();
                next[i] = "x".to_string();
                visitor(next)?;
            }
        }
        ControlFlow::Continue(())
    }
}

#[test]
fn end_to_end_auto_dict_coverage_cmplog_and_joint_fault_bug_hunt() {
    let patina_bin = find_patina_bin();
    let dir = unique_temp_dir("gate");
    let guest_bin = compile_protocol_gate(&dir);

    let cfg_pool = BatchPoolConfig {
        patina_bin,
        jobs: 2,
        format: WireFormat::Binary,
        unix_socket: None,
        shared_virgin: true,
        batch_args: vec![
            "--coverage=new".into(),
            "--cmplog".into(),
            "--lean-log".into(),
        ],
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(cfg_pool).expect("spawn patina batch");

    // 1. Static auto-dictionary must include Stage 1 ("HELLO") and NOT Stage 2 ("SYNC42").
    assert!(
        driver.dictionary().iter().any(|t| t == b"HELLO"),
        "static auto-dictionary should contain HELLO; got {:?}",
        driver
            .dictionary()
            .iter()
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .collect::<Vec<_>>()
    );
    assert!(
        !driver.dictionary().iter().any(|t| t == b"SYNC42"),
        "SYNC42 is XOR-encoded and must not appear in static auto-dictionary"
    );

    // 2. Run guided joint search over (protocol frames, PatinaEnv disk faults).
    let env_gen = PatinaEnvSpec::default()
        .with_fault_class("disk")
        .with_fault_rate("fs-error-permille", 200, 1000)
        .with_fault_rate("fsync-error-permille", 200, 1000)
        .with_lean_log(Some(true))
        .into_gen();
    let joint = JointGen::new(FrameGen, env_gen);

    let mut cfg = Config::default().seed(42).tests(25).no_regressions();
    cfg.target.tests = 400;

    let mut saw_coverage_edges = false;
    let mut saw_cmplog_stage2 = false;

    let report = driver.check_joint(
        &cfg,
        joint,
        |segments, env| env.to_batch_request(vec![segments.join("/")]),
        |resp| {
            if resp.coverage.as_ref().is_some_and(|c| c.edges_hit > 0) {
                saw_coverage_edges = true;
            }
            if resp.cmplog_tokens.iter().any(|t| t == b"SYNC42") {
                saw_cmplog_stage2 = true;
            }
            if resp.outcome == "ok" {
                Ok(())
            } else {
                Err(format!(
                    "outcome={}, stop={}, exit={:?}",
                    resp.outcome, resp.stop, resp.exit
                ))
            }
        },
    );

    driver.shutdown().expect("shutdown patina batch pool");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        saw_coverage_edges,
        "expected ELF edge coverage from patina batch"
    );
    assert!(
        saw_cmplog_stage2,
        "expected runtime CmpLog to discover SYNC42 dynamically"
    );
    assert_eq!(
        report.status,
        Status::Failed,
        "expected guided joint search to crack both gates and trigger the disk-fault bug"
    );

    let failure = report.failure.expect("failure details present");
    let shrunk = &failure.counterexample().debug;
    assert!(
        shrunk.contains("HELLO") && shrunk.contains("SYNC42"),
        "minimized counterexample should retain both cracked protocol gates; got: {shrunk}"
    );
}

#[test]
fn end_to_end_shared_virgin_deduplicates_edges_across_workers_and_unix_ipc() {
    let patina_bin = find_patina_bin();
    let dir = unique_temp_dir("shared-virgin");
    let guest_bin = compile_protocol_gate(&dir);
    let sock = dir.join("batch.sock");

    let cfg_sv = BatchPoolConfig {
        patina_bin,
        jobs: 4,
        format: WireFormat::Binary,
        unix_socket: Some(sock.clone()),
        shared_virgin: true,
        batch_args: vec!["--coverage=new".into(), "--lean-log".into()],
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(cfg_sv).expect("spawn unix shared-virgin pool");

    // Probe without marking the virgin map: two identical runs must report identical novel edges.
    let probe1 = driver
        .run_one(BatchRequest {
            id: Some(1),
            seed: Some(1),
            args: vec!["HELLO/NOPE".into()],
            no_mark_virgin: true,
            ..Default::default()
        })
        .expect("probe 1");
    let probe2 = driver
        .run_one(BatchRequest {
            id: Some(2),
            seed: Some(1),
            args: vec!["HELLO/NOPE".into()],
            no_mark_virgin: true,
            ..Default::default()
        })
        .expect("probe 2");

    let expected_edges = probe1.coverage.as_ref().map_or(0, |c| c.edge_hashes.len());
    assert!(expected_edges > 0, "probe run must report novel ELF edges");
    assert_eq!(
        probe2.coverage.as_ref().map_or(0, |c| c.edge_hashes.len()),
        expected_edges,
        "no_mark_virgin probe must not mutate the shared virgin map"
    );

    // Now fan out 8 identical runs across 4 workers with shared virgin marking enabled:
    // each unique edge hash must be emitted exactly once across the entire pool.
    let reqs: Vec<BatchRequest> = (10..18)
        .map(|id| BatchRequest {
            id: Some(id),
            seed: Some(1),
            args: vec!["HELLO/NOPE".into()],
            ..Default::default()
        })
        .collect();
    let resps = driver.run_batch(reqs).expect("shared-virgin run_batch");
    assert_eq!(resps.len(), 8);

    let mut seen = HashSet::new();
    let mut emitted = 0usize;
    for r in &resps {
        assert_eq!(r.outcome, "ok");
        if let Some(cov) = &r.coverage {
            for &h in &cov.edge_hashes {
                emitted += 1;
                assert!(
                    seen.insert(h),
                    "duplicate edge hash {h:#x} emitted across --shared-virgin workers"
                );
            }
        }
    }
    assert_eq!(
        emitted, expected_edges,
        "each unique edge should be reported exactly once across all workers"
    );

    driver.shutdown().expect("shutdown unix pool");
    assert!(
        !sock.exists(),
        "unix socket should be cleaned up on shutdown"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn end_to_end_triple_stack_ephyra_patina_and_rules() {
    let patina_bin = find_patina_bin();
    let dir = unique_temp_dir("triple-stack");
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let wal_src = workspace_root
        .join("examples")
        .join("rules-c")
        .join("wal.c");
    let rules_yaml = workspace_root
        .join("examples")
        .join("rules-c")
        .join("rules.yaml");
    let sdk_inc = workspace_root.join("sdk").join("c");
    let wal_bin = dir.join("wal");

    let status = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra", "-I"])
        .arg(&sdk_inc)
        .arg("-o")
        .arg(&wal_bin)
        .arg(&wal_src)
        .status()
        .expect("invoke C compiler `cc` for examples/rules-c/wal.c");
    assert!(status.success(), "compiling {} failed", wal_src.display());

    let cfg_pool = BatchPoolConfig {
        patina_bin,
        jobs: 2,
        format: WireFormat::Binary,
        unix_socket: Some(dir.join("rules-batch.sock")),
        shared_virgin: true,
        batch_args: vec![
            "--rules".into(),
            rules_yaml.to_string_lossy().into_owned(),
            "--coverage=new".into(),
            "--lean-log".into(),
        ],
        cmd: vec![wal_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(cfg_pool).expect("spawn patina batch with --rules");

    // 1. Direct clean run exercises rule monitor + novelty + continuous deadline distance.
    let ok_resp = driver
        .run_one(BatchRequest {
            id: Some(1),
            seed: Some(1),
            args: vec!["ok".into()],
            ..Default::default()
        })
        .expect("clean WAL batch run");
    assert_eq!(ok_resp.outcome, "ok");
    let ok_rules = ok_resp
        .rules
        .as_ref()
        .expect("rules payload returned by patina batch --rules");
    assert!(ok_rules.violated.is_empty(), "clean run has no violations");
    assert!(
        ok_rules.events_observed >= 12,
        "expected structured WAL events; got {}",
        ok_rules.events_observed
    );
    assert!(
        !ok_rules.novelty_hashes.is_empty(),
        "expected rule monitor novelty hashes"
    );
    assert!(
        !ok_rules.distances.is_empty(),
        "expected continuous temporal deadline distances"
    );

    // 2. Joint Ephyra search over WAL workload mode + PatinaEnv finds and shrinks a rule violation.
    const MODES: [&str; 4] = ["ok", "skip-fsync", "slow-tx", "bad-inline"];
    let mode_gen = ephyra::gens::int(0usize..MODES.len());
    let env_gen = PatinaEnvSpec::default()
        .with_lean_log(Some(true))
        .into_gen();
    let joint = JointGen::new(mode_gen, env_gen);

    let mut cfg = Config::default().seed(7).tests(30).no_regressions();
    cfg.target.tests = 50;

    let mut saw_rule_novelty = false;
    let mut saw_rule_distance = false;
    let mut violated_rule_id = String::new();

    let report = driver.check_joint(
        &cfg,
        joint,
        |&mode_idx, env| env.to_batch_request(vec![MODES[mode_idx].to_string()]),
        |resp| {
            if let Some(rules) = &resp.rules {
                if !rules.novelty_hashes.is_empty() {
                    saw_rule_novelty = true;
                }
                if !rules.distances.is_empty() {
                    saw_rule_distance = true;
                }
                if let Some(v) = rules.violated.first() {
                    violated_rule_id = v.id.clone();
                    return Err(format!("rule violation: {} ({})", v.id, v.detail));
                }
            }
            if resp.outcome == "ok" {
                Ok(())
            } else {
                Err(format!("unexpected outcome: {}", resp.outcome))
            }
        },
    );

    driver.shutdown().expect("shutdown rules batch pool");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        saw_rule_novelty,
        "expected rule novelty hashes during search"
    );
    assert!(
        saw_rule_distance,
        "expected continuous rule distances during search"
    );
    assert_eq!(
        report.status,
        Status::Failed,
        "expected triple-stack search to uncover a rule violation"
    );
    assert!(
        !violated_rule_id.is_empty(),
        "expected a named rule violation from patina-rules"
    );
}
