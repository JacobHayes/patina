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
    // Runtime --cmplog hooks are currently implemented on aarch64 only; on other
    // architectures run a short campaign to verify auto-dict + ELF edge coverage.
    cfg.target.tests = if cfg!(target_arch = "aarch64") {
        400
    } else {
        16
    };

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
    #[cfg(target_arch = "aarch64")]
    {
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
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (saw_cmplog_stage2, report);
    }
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
fn end_to_end_env_gen_never_produces_patina_batch_config_errors() {
    let patina_bin = find_patina_bin();
    let dir = unique_temp_dir("env-gen-valid");
    let guest_bin = compile_protocol_gate(&dir);

    let cfg_pool = BatchPoolConfig {
        patina_bin,
        jobs: 2,
        format: WireFormat::Binary,
        unix_socket: None,
        shared_virgin: false,
        batch_args: vec!["--lean-log".into()],
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(cfg_pool).expect("spawn patina batch");

    // Exercises a joint-search network/disk/crash spec (`net-delay-ms` 0..=20, `net-chunk-max`,
    // `net-reset-permille`) combined with mutually exclusive classes/rates (`crash`/`kill`,
    // `crash-permille`/`crash-at`) and out-of-domain bounds (`0` for min-1 keys, `>1000` permille).
    let env_gen = PatinaEnvSpec::default()
        .with_fault_class("net")
        .with_fault_class("disk")
        .with_fault_class("buggify")
        .with_fault_class("crash")
        .with_fault_class("kill")
        .with_fault_rate("net-delay-ms", 0, 20)
        .with_fault_rate("net-chunk-max", 1, 512)
        .with_fault_rate("net-reset-permille", 0, 1500)
        .with_fault_rate("down-ms", 0, 100)
        .with_fault_rate("max-boots", 0, 3)
        .with_fault_rate("crash-permille", 0, 50)
        .with_fault_rate("crash-at", 0, 5)
        .with_buggify_label("test-site")
        .with_lean_log(Some(true))
        .into_gen();

    let mut reqs = Vec::new();
    let mut next_id = 1u64;

    // Explicitly include the exact previously-failing minimized case (`net-delay-ms=0`) with
    // `env_seed: 0` to verify both range formatting and explicit seed-0 preservation.
    let mut explicit_rates = std::collections::BTreeMap::new();
    explicit_rates.insert("net-delay-ms".to_string(), 0);
    let explicit_env = ephyra_patina::PatinaEnv {
        env_seed: 0,
        fault_classes: vec![],
        fault_rates: explicit_rates,
        buggify: Default::default(),
        lean_log: Some(true),
    };
    let explicit_id = next_id;
    reqs.push(explicit_env.to_batch_request_with_id(explicit_id, vec!["NOPE".into()]));
    next_id += 1;

    // Exercise generate, mutate, splice, and shrink and submit all resulting requests to real
    // `patina batch`.
    let mut prev = None;
    for seed in 1u64..=20 {
        let mut src = Source::new(seed, 64);
        let env = env_gen.generate(&mut src);
        let mutated = env_gen.mutate(&env, &mut src);
        reqs.push(env.to_batch_request_with_id(next_id, vec!["NOPE".into()]));
        next_id += 1;
        reqs.push(mutated.to_batch_request_with_id(next_id, vec!["NOPE".into()]));
        next_id += 1;

        if let Some(ref p) = prev
            && let Some(spliced) = env_gen.splice(p, &mutated, &mut src)
        {
            reqs.push(spliced.to_batch_request_with_id(next_id, vec!["NOPE".into()]));
            next_id += 1;
            let mut shrunk_count = 0usize;
            let _ = env_gen.shrink(&spliced, &mut |shrunk| {
                reqs.push(shrunk.to_batch_request_with_id(next_id, vec!["NOPE".into()]));
                next_id += 1;
                shrunk_count += 1;
                if shrunk_count >= 3 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            });
        }
        prev = Some(env);
    }

    let resps = driver.run_batch(reqs).expect("run_batch");
    driver.shutdown().expect("shutdown patina batch pool");
    let _ = std::fs::remove_dir_all(&dir);

    for resp in &resps {
        assert_ne!(
            resp.outcome, "error",
            "patina batch rejected generated PatinaEnv: {resp:?}"
        );
        assert_ne!(
            resp.outcome, "internal",
            "patina batch hit internal error on generated PatinaEnv: {resp:?}"
        );
        if resp.id == explicit_id {
            assert_eq!(
                resp.outcome, "ok",
                "explicit seed=0 net-delay-ms=0 request should succeed: {resp:?}"
            );
        }
    }
}

#[test]
fn end_to_end_base_config_conflict_validation_and_resolution() {
    let patina_bin = find_patina_bin();
    let dir = unique_temp_dir("base-conflict");
    let guest_bin = compile_protocol_gate(&dir);

    let batch_args = vec![
        "--lean-log".into(),
        "--faults".into(),
        "kill".into(),
        "--fault".into(),
        "crash-at=3".into(),
    ];
    let cfg_pool = BatchPoolConfig {
        patina_bin,
        jobs: 2,
        format: WireFormat::Binary,
        unix_socket: None,
        shared_virgin: false,
        batch_args: batch_args.clone(),
        cmd: vec![guest_bin.to_string_lossy().into_owned()],
        env: vec![],
    };

    let mut driver = EphyraPatinaDriver::spawn(cfg_pool).expect("spawn patina batch");

    // 1. An unresolved conflicting spec (`crash` vs base `kill`, `crash-permille` vs base
    //    `crash-at=3`) is rejected before generation with Status::Aborted.
    let conflicting_spec = PatinaEnvSpec::default()
        .with_fault_class("disk")
        .with_fault_class("crash")
        .with_fault_rate("fs-error-permille", 0, 50)
        .with_fault_rate("crash-permille", 0, 50)
        .with_lean_log(Some(true));
    let mut cfg = Config::default().seed(1).tests(8).no_regressions();
    cfg.target.tests = 8;
    let aborted = driver.check_joint(
        &cfg,
        JointGen::new(FrameGen, conflicting_spec.clone().into_gen()),
        |_w, env| env.to_batch_request(vec!["NOPE".into()]),
        |resp| resp.outcome == "ok",
    );
    assert_eq!(aborted.status, Status::Aborted);
    assert!(aborted.failure.is_none());
    assert!(aborted.abort.is_some());

    // 2. Resolving the same spec against `batch_args` strips the conflicting knobs and executes
    //    cleanly against the live `patina batch` pool with zero config errors.
    let resolved_gen = conflicting_spec
        .with_base_batch_args(&batch_args)
        .into_gen();
    let passed = driver.check_joint(
        &cfg,
        JointGen::new(FrameGen, resolved_gen),
        |_w, env| env.to_batch_request(vec!["NOPE".into()]),
        |resp| resp.outcome != "error" && resp.outcome != "internal",
    );
    assert_eq!(passed.status, Status::Passed);

    // 3. Even if a custom `to_request` bypasses `PatinaEnv` and injects an invalid fault directly,
    //    `check_joint` treats `outcome == "error"` as Status::Aborted rather than a shrinkable
    //    guest bug counterexample.
    let raw_err = driver.check_joint(
        &cfg,
        JointGen::new(FrameGen, PatinaEnvSpec::default().into_gen()),
        |_w, env| {
            let mut req = env.to_batch_request(vec!["NOPE".into()]);
            req.faults.push("crash-permille=50".into());
            req
        },
        |resp| resp.outcome == "ok",
    );
    assert_eq!(raw_err.status, Status::Aborted);
    assert!(raw_err.failure.is_none());
    assert!(raw_err.abort.is_some());

    driver.shutdown().expect("shutdown patina batch pool");
    let _ = std::fs::remove_dir_all(&dir);
}
