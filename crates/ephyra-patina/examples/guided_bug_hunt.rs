//! Guided bug hunt example: Ephyra + Patina joint workload and fault search.
//!
//! Compiles `examples/protocol_gate.c`, spawns a persistent `patina batch` pool
//! over compact binary IPC with ELF edge coverage + static auto-dictionary +
//! runtime CmpLog enabled, and uses [`EphyraPatinaDriver::check_joint`] to:
//!
//! 1. Automatically crack Stage 1 (`HELLO`) using Patina's static auto-dictionary,
//! 2. Discover Stage 2 (`SYNC42`, XOR-obfuscated and absent from `.rodata`) live
//!    via Patina's runtime `--cmplog` feedback, and
//! 3. Jointly explore `PatinaEnv` disk faults to trigger and shrink the unhandled
//!    persistence crash in Stage 3.
//!
//! Run:
//! ```bash
//! cargo build --release -p patina-cli --bin patina
//! cargo run --release -p ephyra-patina --example guided_bug_hunt
//! ```

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::Command;

use ephyra::{Config, Gen, Source, Status};
use ephyra_patina::{BatchPoolConfig, EphyraPatinaDriver, JointGen, PatinaEnvSpec, WireFormat};

/// Generic slash-delimited protocol frame generator (`Vec<String>` -> `"a/b/c"`).
///
/// Draws tokens from Ephyra's attached dictionary (`Source::token()`) — populated
/// automatically from Patina's static auto-dictionary and live runtime CmpLog
/// feedback — without hardcoding any guest secrets.
#[derive(Clone, Copy, Debug)]
struct ProtocolFrameGen;

impl ProtocolFrameGen {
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

impl Gen for ProtocolFrameGen {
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
            // Replace one segment with a dictionary token or fresh word.
            0 | 1 => {
                let idx = g.index(out.len());
                out[idx] = Self::draw_segment(g);
            }
            // Append a segment (up to 3).
            2 if out.len() < 3 => {
                out.push(Self::draw_segment(g));
            }
            // Drop a segment (down to 1).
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
        // Drop segments from the back first so trailing noise disappears quickly.
        for i in (0..value.len()).rev() {
            if value.len() <= 1 {
                break;
            }
            let mut next = value.clone();
            next.remove(i);
            visitor(next)?;
        }
        // Try simplifying each segment to a single character.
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

fn find_patina_bin() -> PathBuf {
    if let Ok(path) = std::env::var("PATINA_BIN")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        // `<target>/<profile>/examples/guided_bug_hunt` -> `<target>/<profile>/patina`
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
    PathBuf::from("patina")
}

fn compile_guest(out_dir: &Path) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("protocol_gate.c");
    let bin = out_dir.join("protocol_gate");
    let status = Command::new("cc")
        .args(["-O1", "-fno-builtin", "-Wall", "-Wextra", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .expect("failed to invoke C compiler `cc`");
    assert!(status.success(), "compiling {} failed", src.display());
    bin
}

fn main() {
    let patina_bin = find_patina_bin();
    let work_dir =
        std::env::temp_dir().join(format!("ephyra-patina-example-{}", std::process::id()));
    std::fs::create_dir_all(&work_dir).expect("create temp work dir");
    let guest_bin = compile_guest(&work_dir);

    println!("Patina binary : {}", patina_bin.display());
    println!("Guest binary  : {}", guest_bin.display());

    let pool_cfg = BatchPoolConfig {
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

    let mut driver = EphyraPatinaDriver::spawn(pool_cfg).expect(
        "failed to spawn `patina batch` (build it first with `cargo build --release -p patina-cli --bin patina`)",
    );

    let static_preview: Vec<String> = driver
        .dictionary()
        .iter()
        .take(10)
        .map(|t| String::from_utf8_lossy(t).into_owned())
        .collect();
    println!(
        "Static auto-dict ({} tokens): {:?}",
        driver.dictionary().len(),
        static_preview
    );

    let env_gen = PatinaEnvSpec::default()
        .with_fault_class("disk")
        .with_fault_rate("fs-error-permille", 200, 1000)
        .with_fault_rate("fsync-error-permille", 200, 1000)
        .with_lean_log(Some(true))
        .into_gen();
    let joint = JointGen::new(ProtocolFrameGen, env_gen);

    let mut cfg = Config::default().seed(42).tests(25).no_regressions();
    cfg.target.tests = 400;

    let mut total_runs = 0usize;
    let mut cmplog_seen = std::collections::BTreeSet::new();

    let report = driver.check_joint(
        &cfg,
        joint,
        |segments, env| {
            let frame = segments.join("/");
            env.to_batch_request(vec![frame])
        },
        |resp| {
            total_runs += 1;
            for tok in &resp.cmplog_tokens {
                cmplog_seen.insert(String::from_utf8_lossy(tok).into_owned());
            }
            if resp.outcome == "ok" {
                Ok(())
            } else {
                Err(format!(
                    "guest failed: outcome={}, stop={}, exit={:?}, seed={}",
                    resp.outcome, resp.stop, resp.exit, resp.seed
                ))
            }
        },
    );

    driver.shutdown().expect("shutdown patina batch pool");
    let _ = std::fs::remove_dir_all(&work_dir);

    println!("Total executions   : {total_runs}");
    println!("CmpLog tokens seen : {cmplog_seen:?}");
    println!("Search status      : {:?}", report.status);

    assert_eq!(
        report.status,
        Status::Failed,
        "expected guided search to crack both protocol gates and trigger the disk-fault crash"
    );
    if let Some(failure) = &report.failure {
        println!("\n=== Minimized Counterexample ===");
        println!("Original input : {}", failure.original.debug);
        println!("Shrunk input   : {}", failure.counterexample().debug);
        if let Some(msg) = &failure.message {
            println!("Reason         : {msg}");
        }
        if let Some(stats) = &failure.shrink {
            println!(
                "Shrink stats   : {} accepted / {} steps",
                stats.accepted, stats.steps
            );
        }
    }
}
