//! End-to-end tests for Patina's deterministic guest profiling suite:
//! 1. 4-bucket attribution, Perfetto trace JSON, memory timeline, virtual tail latency, and HTML.
//! 2. 100% deterministic compute-point CPU flamegraphs (`--profile-cpu`) with zero perturbation to
//!    `boundary.log` and full ELF symbol resolution (without `perf_event_open`).
//! 3. Black-box ELF-rewriter edge-coverage bitmap (`--coverage`) on `patina run` and `patina batch`.
//! 4. Sweep HTML dashboards and the built-in `--serve` HTTP server.

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const GUEST_C: &str = r#"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile uint64_t sink = 0;

__attribute__((noinline))
static uint64_t hot_compute_mix(uint64_t x, int iters) {
    uint64_t acc = x ^ 0x9e3779b97f4a7c15ULL;
    for (int i = 0; i < iters; i++) {
        acc ^= acc << 13;
        acc ^= acc >> 7;
        acc ^= acc << 17;
        acc += (uint64_t)i * 31ULL;
    }
    sink ^= acc;
    return acc;
}

__attribute__((noinline))
static uint64_t hot_compute_outer(int rounds) {
    uint64_t total = 1;
    for (int r = 0; r < rounds; r++) {
        total += hot_compute_mix(total + (uint64_t)r, 600);
    }
    return total;
}

__attribute__((noinline))
static uint64_t branch_alpha(uint64_t v) {
    uint64_t s = 0;
    for (int i = 0; i < 64; i++) {
        if ((i & 1) == 0) {
            s += (v ^ (uint64_t)i) * 3ULL;
        } else {
            s ^= (v + (uint64_t)i) * 7ULL;
        }
    }
    return s;
}

__attribute__((noinline))
static uint64_t branch_beta(uint64_t v) {
    uint64_t s = 17;
    for (int i = 0; i < 64; i++) {
        if ((i % 3) == 0) {
            s = (s << 2) ^ (v + (uint64_t)i);
        } else if ((i % 3) == 1) {
            s += (v >> 1) + (uint64_t)i;
        } else {
            s ^= (s >> 3) + 11ULL;
        }
    }
    return s;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "alpha";

    // Allocate a 512 KiB mapping so memory timeline & peak bytes are observable.
    size_t map_len = 512 * 1024;
    void *buf = mmap(NULL, map_len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) return 2;
    memset(buf, 0x5a, map_len);

    // Deterministic compute workload across nested named functions.
    uint64_t h = hot_compute_outer(25);
    if (strcmp(mode, "beta") == 0) {
        h ^= branch_beta(h);
    } else {
        h ^= branch_alpha(h);
    }

    // File I/O + fsync workload for logical I/O & tail-latency buckets.
    int fd = open("/work/prof_out.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return 3;
    char block[1024];
    memset(block, (int)(h & 0xff), sizeof(block));
    for (int i = 0; i < 6; i++) {
        if (write(fd, block, sizeof(block)) != (ssize_t)sizeof(block)) return 4;
        if (fsync(fd) != 0) return 5;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) return 6;
    char rbuf[1024];
    if (read(fd, rbuf, sizeof(rbuf)) != (ssize_t)sizeof(rbuf)) return 7;
    close(fd);

    munmap(buf, map_len);
    printf("ok %s %llu\n", mode, (unsigned long long)(h ^ (uint64_t)(unsigned char)rbuf[0]));
    return 0;
}
"#;

fn patina_bin() -> &'static str {
    env!("CARGO_BIN_EXE_patina")
}

fn compile_guest(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir");
    let src = dir.join("guest_prof.c");
    let bin = dir.join("guest_prof");
    std::fs::write(&src, GUEST_C).expect("write guest_prof.c");
    let st = Command::new("cc")
        .args([
            "-O1",
            "-g",
            "-fno-omit-frame-pointer",
            "-Wall",
            "-Wextra",
            "-o",
        ])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("cc");
    assert!(
        st.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    bin
}

fn run_patina(args: &[&str]) -> std::process::Output {
    Command::new(patina_bin())
        .args(args)
        .output()
        .expect("patina")
}

#[test]
fn profiling_suite_end_to_end() {
    let root = std::env::temp_dir().join(format!("patina-prof-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let guest = compile_guest(&root);
    let guest_s = guest.to_str().unwrap();

    // ------------------------------------------------------------------------
    // 1. Baseline run (no profiling / coverage flags) + offline `patina inspect`
    // ------------------------------------------------------------------------
    let base_dir = root.join("run-base");
    let base_s = base_dir.to_str().unwrap();
    let out = run_patina(&[
        "run", "--seed", "11", "--out", base_s, "--", guest_s, "alpha",
    ]);
    assert!(
        out.status.success(),
        "baseline run failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !base_dir.join("boot-1/cpu_profile.bin").exists(),
        "default run must not create cpu_profile.bin"
    );
    let base_res: Value =
        serde_json::from_str(&std::fs::read_to_string(base_dir.join("result.json")).unwrap())
            .unwrap();
    assert!(
        base_res.get("coverage").is_some(),
        "default run must emit coverage in result.json"
    );
    let base_log = std::fs::read(base_dir.join("boot-1/boundary.log")).unwrap();

    // Explicit opt-out (`--no-coverage --no-cmplog`) omits coverage in result.json.
    let nocov_dir = root.join("run-nocov");
    let nocov_s = nocov_dir.to_str().unwrap();
    let nocov_out = run_patina(&[
        "run",
        "--seed",
        "11",
        "--no-coverage",
        "--no-cmplog",
        "--out",
        nocov_s,
        "--",
        guest_s,
        "alpha",
    ]);
    assert!(
        nocov_out.status.success(),
        "--no-coverage run failed: {}{}",
        String::from_utf8_lossy(&nocov_out.stdout),
        String::from_utf8_lossy(&nocov_out.stderr)
    );
    let nocov_res: Value =
        serde_json::from_str(&std::fs::read_to_string(nocov_dir.join("result.json")).unwrap())
            .unwrap();
    assert!(
        nocov_res.get("coverage").is_none(),
        "--no-coverage run must not emit coverage in result.json"
    );

    // Summary format
    let sum = run_patina(&["inspect", "profile", base_s]);
    assert!(
        sum.status.success(),
        "inspect profile failed: {}",
        String::from_utf8_lossy(&sum.stderr)
    );
    let sum_txt = String::from_utf8_lossy(&sum.stdout);
    assert!(sum_txt.contains("1. Guest User Compute"));
    assert!(sum_txt.contains("2. Logical I/O & Syscall Work"));
    assert!(sum_txt.contains("3. Modeled Virtual Latency"));
    assert!(sum_txt.contains("4. Patina Runtime Tax"));

    // JSON format: 4 buckets, memory peak, virtual latency percentiles
    let pj = run_patina(&["inspect", "profile", base_s, "--format", "json"]);
    assert!(pj.status.success());
    let prof: Value = serde_json::from_slice(&pj.stdout).expect("profile json");
    assert!(prof["logical_io"]["write_bytes"].as_u64().unwrap() >= 6 * 1024);
    assert!(prof["logical_io"]["read_bytes"].as_u64().unwrap() >= 1024);
    assert!(prof["logical_io"]["fsync_ops"].as_u64().unwrap() >= 6);
    assert!(
        prof["memory"]["peak_mapped_bytes"].as_u64().unwrap() >= 512 * 1024,
        "memory peak should capture 512 KiB mmap: {}",
        prof["memory"]
    );
    assert!(
        prof["virtual_latency"]["distributions"]["fsync"]["count"]
            .as_u64()
            .unwrap_or(0)
            >= 6
    );
    assert!(
        prof["virtual_latency"]["distributions"]["read_write"]["count"]
            .as_u64()
            .unwrap_or(0)
            >= 6
    );

    // Perfetto / Chrome Trace Event JSON
    let pt = run_patina(&["inspect", "trace", base_s]);
    assert!(pt.status.success());
    let trace: Value = serde_json::from_slice(&pt.stdout).expect("trace json");
    let events = trace["traceEvents"].as_array().expect("traceEvents array");
    assert!(!events.is_empty());
    assert!(events.iter().any(|e| e["ph"] == "X"));
    assert!(
        events
            .iter()
            .any(|e| e["ph"] == "C" && e["name"] == "guest_memory_bytes"),
        "Perfetto trace must include guest_memory_bytes memory counter track"
    );

    // Self-contained zero-CDN HTML
    let html_path = root.join("run.html");
    let ph = run_patina(&[
        "inspect",
        "html",
        base_s,
        "--out",
        html_path.to_str().unwrap(),
    ]);
    assert!(ph.status.success());
    let html = std::fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("patina-profile-data"));
    assert!(html.contains("patina-trace-data"));
    assert!(html.contains("Download Perfetto Trace JSON"));
    assert!(
        !html.contains("https://") && !html.contains("http://"),
        "HTML dashboard must be 100% self-contained with zero CDN links"
    );

    // ------------------------------------------------------------------------
    // 2. 100% Deterministic Compute-Point CPU Flamegraphs (`--profile-cpu`)
    // ------------------------------------------------------------------------
    let cpu1 = root.join("run-cpu-1");
    let cpu2 = root.join("run-cpu-2");
    for d in [&cpu1, &cpu2] {
        let r = run_patina(&[
            "run",
            "--seed",
            "11",
            "--profile-cpu=20",
            "--out",
            d.to_str().unwrap(),
            "--",
            guest_s,
            "alpha",
        ]);
        assert!(
            r.status.success(),
            "profile-cpu run failed: {}{}",
            String::from_utf8_lossy(&r.stdout),
            String::from_utf8_lossy(&r.stderr)
        );
    }

    // boundary.log MUST be bit-for-bit identical with and without --profile-cpu!
    let cpu1_log = std::fs::read(cpu1.join("boot-1/boundary.log")).unwrap();
    let cpu2_log = std::fs::read(cpu2.join("boot-1/boundary.log")).unwrap();
    assert_eq!(
        base_log, cpu1_log,
        "--profile-cpu must never perturb boundary.log"
    );
    assert_eq!(cpu1_log, cpu2_log);

    // cpu_profile.bin MUST be non-empty and 100% bit-for-bit identical across runs!
    let raw1 = std::fs::read(cpu1.join("boot-1/cpu_profile.bin")).expect("cpu_profile.bin");
    let raw2 = std::fs::read(cpu2.join("boot-1/cpu_profile.bin")).expect("cpu_profile.bin");
    assert!(raw1.len() > 16, "cpu_profile.bin should contain samples");
    assert_eq!(
        raw1, raw2,
        "same seed must produce 100% bit-for-bit identical cpu_profile.bin"
    );

    // Folded flamegraph MUST be bit-for-bit identical, symbolized, and free of patina-rt frames
    let f1 = run_patina(&["inspect", "folded", cpu1.to_str().unwrap()]);
    let f2 = run_patina(&["inspect", "folded", cpu2.to_str().unwrap()]);
    assert!(f1.status.success() && f2.status.success());
    assert_eq!(
        f1.stdout, f2.stdout,
        "folded flamegraph must be 100% bit-for-bit identical"
    );
    let folded = String::from_utf8_lossy(&f1.stdout);
    assert!(
        folded.contains("hot_compute_mix") || folded.contains("hot_compute_outer"),
        "folded stacks must resolve guest symbols, got:\n{folded}"
    );
    assert!(
        !folded.contains("0x7f00000"),
        "folded stacks must never leak patina-rt addresses"
    );

    // `patina replay RUNDIR --profile-cpu=20` must succeed and report identical
    let rep = run_patina(&["replay", base_s, "--profile-cpu=20"]);
    assert!(
        rep.status.success(),
        "replay with --profile-cpu failed: {}{}",
        String::from_utf8_lossy(&rep.stdout),
        String::from_utf8_lossy(&rep.stderr)
    );
    assert!(String::from_utf8_lossy(&rep.stdout).contains("identical"));

    // ------------------------------------------------------------------------
    // 3. Black-Box ELF-Rewriter Edge Coverage (`--coverage`) on run & batch
    // ------------------------------------------------------------------------
    let cov_a1 = root.join("run-cov-a1");
    let cov_a2 = root.join("run-cov-a2");
    let cov_b = root.join("run-cov-b");
    for (d, mode) in [(&cov_a1, "alpha"), (&cov_a2, "alpha"), (&cov_b, "beta")] {
        let r = run_patina(&[
            "run",
            "--seed",
            "31",
            "--coverage",
            "--out",
            d.to_str().unwrap(),
            "--",
            guest_s,
            mode,
        ]);
        assert!(
            r.status.success(),
            "coverage run ({mode}) failed: {}{}",
            String::from_utf8_lossy(&r.stdout),
            String::from_utf8_lossy(&r.stderr)
        );
    }
    let ra1: Value =
        serde_json::from_str(&std::fs::read_to_string(cov_a1.join("result.json")).unwrap())
            .unwrap();
    let ra2: Value =
        serde_json::from_str(&std::fs::read_to_string(cov_a2.join("result.json")).unwrap())
            .unwrap();
    let rb: Value =
        serde_json::from_str(&std::fs::read_to_string(cov_b.join("result.json")).unwrap()).unwrap();

    assert!(ra1["coverage"]["edges_hit"].as_u64().unwrap() > 0);
    assert!(ra1["coverage"]["total_hits"].as_u64().unwrap() > 0);
    assert!(!ra1["coverage"]["edge_hashes"]
        .as_array()
        .unwrap()
        .is_empty());
    let inst_sites = ra1["coverage"]["instrumented_sites"].as_u64().unwrap();
    let sites_hit = ra1["coverage"]["sites_hit"].as_u64().unwrap();
    assert!(inst_sites > 0, "instrumented_sites denominator must be > 0");
    assert!(
        sites_hit > 0 && sites_hit <= inst_sites,
        "sites_hit ({sites_hit}) must be in 1..={inst_sites}"
    );
    assert_eq!(ra1["coverage"]["map_size"].as_u64(), Some(1 << 20));
    let cov_imgs = ra1["coverage"]["images"].as_array().unwrap();
    assert!(
        !cov_imgs.is_empty(),
        "per-image coverage array must be non-empty"
    );
    assert!(
        cov_a1.join("coverage.bin").is_file(),
        "coverage.bin sidecar must be written to run dir"
    );
    assert_eq!(
        ra1["coverage"], ra2["coverage"],
        "same seed + input must produce identical edge coverage"
    );
    assert_ne!(
        ra1["coverage"]["edge_hashes"], rb["coverage"]["edge_hashes"],
        "different guest branches must produce different edge coverage hashes"
    );

    // Offline `patina inspect coverage` (JSON + symbol/DWARF + diff-targeted filtering)
    let ic_sym = run_patina(&[
        "inspect",
        "coverage",
        cov_a1.to_str().unwrap(),
        "--by",
        "symbol",
        "--format",
        "json",
    ]);
    assert!(
        ic_sym.status.success(),
        "inspect coverage --by symbol failed: {}",
        String::from_utf8_lossy(&ic_sym.stderr)
    );
    let ic_val: Value = serde_json::from_slice(&ic_sym.stdout).expect("inspect coverage json");
    assert_eq!(ic_val["instrumented_sites"].as_u64(), Some(inst_sites));
    assert_eq!(ic_val["sites_hit"].as_u64(), Some(sites_hit));
    assert_eq!(ic_val["images"][0]["line_info"].as_str(), Some("ok"));
    let syms = ic_val["symbols"].as_array().unwrap();
    let alpha_sym = syms
        .iter()
        .find(|s| s["symbol"].as_str() == Some("branch_alpha"))
        .expect("branch_alpha symbol in coverage breakdown");
    assert!(
        alpha_sym["sites_hit"].as_u64().unwrap() > 0,
        "branch_alpha must have hit sites in alpha mode"
    );
    let beta_sym = syms
        .iter()
        .find(|s| s["symbol"].as_str() == Some("branch_beta"))
        .expect("branch_beta symbol in coverage breakdown");
    assert_eq!(
        beta_sym["sites_hit"].as_u64(),
        Some(0),
        "branch_beta must have 0 hit sites in alpha mode"
    );

    let ic_file = run_patina(&[
        "inspect",
        "coverage",
        cov_a1.to_str().unwrap(),
        "--by",
        "file",
        "--format",
        "json",
    ]);
    assert!(
        ic_file.status.success(),
        "inspect coverage --by file failed: {}",
        String::from_utf8_lossy(&ic_file.stderr)
    );
    let ic_file_val: Value = serde_json::from_slice(&ic_file.stdout).expect("file json");
    let files = ic_file_val["files"].as_array().unwrap();
    assert!(
        files.iter().any(|f| f["file"]
            .as_str()
            .is_some_and(|p| p.ends_with("guest_prof.c"))
            && f["sites_hit"].as_u64().unwrap() > 0),
        "DWARF .debug_line breakdown must attribute hit sites to guest_prof.c"
    );

    // Diff-targeted coverage via `--diff`
    let diff_file = root.join("change.diff");
    std::fs::write(
        &diff_file,
        "diff --git a/guest_prof.c b/guest_prof.c\n--- a/guest_prof.c\n+++ b/guest_prof.c\n@@ -1 +1 @@\n+// change\n",
    )
    .unwrap();
    let ic_diff = run_patina(&[
        "inspect",
        "coverage",
        cov_a1.to_str().unwrap(),
        "--format",
        "json",
        "--diff",
        diff_file.to_str().unwrap(),
    ]);
    assert!(
        ic_diff.status.success(),
        "inspect coverage --diff failed: {}",
        String::from_utf8_lossy(&ic_diff.stderr)
    );
    let ic_diff_val: Value = serde_json::from_slice(&ic_diff.stdout).expect("diff json");
    assert!(
        ic_diff_val["targeted_sites"].as_u64().unwrap() > 0,
        "diff-targeted coverage must match guest_prof.c sites"
    );
    assert!(
        ic_diff_val["targeted_sites_hit"].as_u64().unwrap() > 0,
        "diff-targeted coverage must report hit sites in guest_prof.c"
    );

    // `patina batch --coverage` NDJSON response must include `coverage`
    let mut batch = Command::new(patina_bin())
        .args(["batch", "--coverage", "--", guest_s, "alpha"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn batch");
    {
        let mut stdin = batch.stdin.take().unwrap();
        writeln!(stdin, r#"{{"seed": 31}}"#).unwrap();
    }
    let bout = batch.wait_with_output().expect("batch output");
    assert!(
        bout.status.success(),
        "batch --coverage failed: {}",
        String::from_utf8_lossy(&bout.stderr)
    );
    let b_line = String::from_utf8_lossy(&bout.stdout);
    let b_val: Value = serde_json::from_str(b_line.trim()).expect("batch ndjson");
    assert_eq!(
        b_val["coverage"]["edges_hit"], ra1["coverage"]["edges_hit"],
        "batch --coverage must report the same edge count as patina run --coverage"
    );
    assert_eq!(
        b_val["coverage"]["edge_hashes"], ra1["coverage"]["edge_hashes"],
        "batch --coverage must report identical edge_hashes"
    );
    assert_eq!(
        b_val["coverage"]["instrumented_sites"], ra1["coverage"]["instrumented_sites"],
        "batch --coverage must report the same instrumented_sites denominator"
    );
    assert_eq!(
        b_val["coverage"]["sites_hit"], ra1["coverage"]["sites_hit"],
        "batch --coverage must report the same sites_hit count"
    );

    // `patina batch -j 4` defaults `--shared-virgin` to on when `--coverage=new`:
    // across 12 identical runs, each unique edge hash must be emitted exactly once.
    let expected_unique = b_val["coverage"]["edge_hashes"].as_array().unwrap().len();
    let mut batch_sv = Command::new(patina_bin())
        .args(["batch", "-j", "4", "--", guest_s, "alpha"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn parallel batch");
    {
        let mut stdin = batch_sv.stdin.take().unwrap();
        for id in 1..=12 {
            writeln!(stdin, r#"{{"id": {id}, "seed": 31}}"#).unwrap();
        }
    }
    let bsv_out = batch_sv.wait_with_output().expect("parallel batch output");
    assert!(
        bsv_out.status.success(),
        "batch -j 4 failed: {}",
        String::from_utf8_lossy(&bsv_out.stderr)
    );
    let mut sv_seen = std::collections::HashSet::new();
    let mut sv_emitted = 0usize;
    for line in String::from_utf8_lossy(&bsv_out.stdout).lines() {
        let v: Value = serde_json::from_str(line).expect("parallel batch ndjson");
        assert_eq!(v["outcome"], "ok");
        for h in v["coverage"]["edge_hashes"].as_array().unwrap() {
            sv_emitted += 1;
            assert!(
                sv_seen.insert(h.as_u64().unwrap()),
                "duplicate edge hash emitted with default -j 4 shared virgin"
            );
        }
    }
    assert_eq!(
        sv_emitted, expected_unique,
        "default -j 4 shared virgin must emit each unique edge hash once"
    );

    // `--no-shared-virgin` opts out to per-worker virgin maps.
    let mut batch_nosv = Command::new(patina_bin())
        .args([
            "batch",
            "-j",
            "4",
            "--no-shared-virgin",
            "--",
            guest_s,
            "alpha",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --no-shared-virgin batch");
    {
        let mut stdin = batch_nosv.stdin.take().unwrap();
        for id in 1..=12 {
            writeln!(stdin, r#"{{"id": {id}, "seed": 31}}"#).unwrap();
        }
    }
    let bnosv_out = batch_nosv
        .wait_with_output()
        .expect("--no-shared-virgin batch output");
    assert!(
        bnosv_out.status.success(),
        "batch -j 4 --no-shared-virgin failed: {}",
        String::from_utf8_lossy(&bnosv_out.stderr)
    );
    let mut nosv_emitted = 0usize;
    for line in String::from_utf8_lossy(&bnosv_out.stdout).lines() {
        let v: Value = serde_json::from_str(line).expect("no-shared-virgin batch ndjson");
        assert_eq!(v["outcome"], "ok");
        nosv_emitted += v["coverage"]["edge_hashes"].as_array().unwrap().len();
    }
    assert!(
        nosv_emitted > expected_unique,
        "--no-shared-virgin must opt out of cross-worker dedup (got {nosv_emitted} vs {expected_unique})"
    );

    // ------------------------------------------------------------------------
    // 4. Sweep HTML dashboard & `--serve` local HTTP server
    // ------------------------------------------------------------------------
    let sweep_dir = root.join("sweep-out");
    let sw = run_patina(&[
        "sweep",
        "--seeds",
        "1..4",
        "--out",
        sweep_dir.to_str().unwrap(),
        "--",
        guest_s,
        "alpha",
    ]);
    assert!(
        sw.status.success(),
        "sweep failed: {}{}",
        String::from_utf8_lossy(&sw.stdout),
        String::from_utf8_lossy(&sw.stderr)
    );
    let sw_html_path = root.join("sweep.html");
    let swh = run_patina(&[
        "inspect",
        "html",
        sweep_dir.to_str().unwrap(),
        "--out",
        sw_html_path.to_str().unwrap(),
    ]);
    assert!(
        swh.status.success(),
        "sweep inspect html failed: {}",
        String::from_utf8_lossy(&swh.stderr)
    );
    let sw_html = std::fs::read_to_string(&sw_html_path).unwrap();
    assert!(sw_html.contains("Patina Sweep / Campaign Dashboard"));
    assert!(sw_html.contains("patina-sweep-data"));
    assert!(!sw_html.contains("https://") && !sw_html.contains("http://"));

    // Spawn `patina inspect serve --addr 127.0.0.1:0 <cov_a1>` and verify HTTP routes
    let mut srv = Command::new(patina_bin())
        .args([
            "inspect",
            "serve",
            "--addr",
            "127.0.0.1:0",
            cov_a1.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn inspect serve");
    let mut stderr = BufReader::new(srv.stderr.take().unwrap());
    let mut first_line = String::new();
    stderr.read_line(&mut first_line).expect("read serve URL");
    let addr = first_line
        .trim()
        .split("http://")
        .nth(1)
        .expect("expected http:// URL on stderr")
        .trim_end_matches('/')
        .to_string();

    let http_get = |path: &str| -> String {
        let mut s = TcpStream::connect(&addr).expect("connect --serve");
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    };

    let r_root = http_get("/");
    assert!(r_root.starts_with("HTTP/1.1 200 OK"));
    assert!(r_root.contains("<!DOCTYPE html>"));

    let r_prof = http_get("/profile.json");
    assert!(r_prof.starts_with("HTTP/1.1 200 OK"));
    let body_p = r_prof.split("\r\n\r\n").nth(1).unwrap();
    let _: Value = serde_json::from_str(body_p).expect("/profile.json valid JSON");

    let r_trace = http_get("/trace.json");
    assert!(r_trace.starts_with("HTTP/1.1 200 OK"));
    let body_t = r_trace.split("\r\n\r\n").nth(1).unwrap();
    let tv: Value = serde_json::from_str(body_t).expect("/trace.json valid JSON");
    assert!(tv["traceEvents"].is_array());

    let _ = srv.kill();
    let _ = srv.wait();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn relative_coverage_review_regressions() {
    let root = std::env::temp_dir().join(format!("patina_relcov_reg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let cc = ["cc", "gcc", "clang"]
        .into_iter()
        .find(|c| {
            Command::new(c)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("C compiler required for relative coverage tests");

    // 1. Multi-TU static functions with the same name (`helper` in a.c and b.c) + `-gz=zlib` DWARF
    let a_c = root.join("a.c");
    let b_c = root.join("b.c");
    let main_c = root.join("main.c");
    std::fs::write(
        &a_c,
        r#"
__attribute__((noinline)) static int helper(int x) {
    int s = 0;
    for (int i = 0; i < x; i++) { s += (i & 1) ? i : -i; }
    return s;
}
int call_a(int x) { return helper(x); }
"#,
    )
    .unwrap();
    std::fs::write(
        &b_c,
        r#"
__attribute__((noinline)) static int helper(int x) {
    int s = 1;
    for (int i = 0; i < x; i++) { s ^= (i * 3); }
    return s;
}
int call_b(int x) { return helper(x); }
"#,
    )
    .unwrap();
    std::fs::write(
        &main_c,
        r#"
#include <string.h>
int call_a(int x);
int call_b(int x);
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "b") == 0) return call_b(10) == 0;
    return call_a(10) == 0;
}
"#,
    )
    .unwrap();
    let multi_bin = root.join("multi_bin");
    let st = Command::new(cc)
        .args([
            "-O0",
            "-g",
            "-gz=zlib",
            "-fno-inline",
            a_c.to_str().unwrap(),
            b_c.to_str().unwrap(),
            main_c.to_str().unwrap(),
            "-o",
            multi_bin.to_str().unwrap(),
        ])
        .status()
        .expect("compile multi_bin");
    assert!(st.success(), "compile multi_bin with -gz=zlib failed");

    let run_a = root.join("run_a");
    let out = run_patina(&[
        "run",
        "--seed",
        "1",
        "--coverage",
        "--out",
        run_a.to_str().unwrap(),
        "--",
        multi_bin.to_str().unwrap(),
        "a",
    ]);
    assert!(
        out.status.success(),
        "run multi_bin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify `-gz=zlib` DWARF decompression + same-named static functions stay distinct rows
    let ic_sym = run_patina(&[
        "inspect",
        "coverage",
        run_a.to_str().unwrap(),
        "--by",
        "symbol",
        "--format",
        "json",
    ]);
    assert!(
        ic_sym.status.success(),
        "inspect coverage --by symbol failed: {}",
        String::from_utf8_lossy(&ic_sym.stderr)
    );
    let sym_val: Value = serde_json::from_slice(&ic_sym.stdout).expect("sym json");
    assert_eq!(sym_val["images"][0]["line_info"].as_str(), Some("ok"));
    let helpers: Vec<&Value> = sym_val["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["symbol"].as_str() == Some("helper"))
        .collect();
    assert_eq!(
        helpers.len(),
        2,
        "same-named static `helper` in a.c and b.c must remain two distinct rows: {helpers:?}"
    );
    assert_ne!(helpers[0]["addr"], helpers[1]["addr"]);
    assert!(helpers.iter().any(|h| h["sites_hit"].as_u64().unwrap() > 0));
    assert!(helpers.iter().any(|h| h["sites_hit"].as_u64() == Some(0)));

    // 2. Empty / deletion-only `--diff` must report 0 targeted sites and `n/a` (not whole program)
    let del_diff = root.join("del.diff");
    std::fs::write(
        &del_diff,
        "diff --git a/old.c b/old.c\n--- a/old.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n",
    )
    .unwrap();
    let ic_del = run_patina(&[
        "inspect",
        "coverage",
        run_a.to_str().unwrap(),
        "--diff",
        del_diff.to_str().unwrap(),
    ]);
    assert!(ic_del.status.success());
    let del_txt = String::from_utf8_lossy(&ic_del.stdout);
    assert!(
        del_txt.contains("targeted: 0 / 0 sites hit (n/a)"),
        "deletion-only diff must report 0/0 (n/a), got:\n{del_txt}"
    );

    // 2b. `--diff -` must read unified diff from stdin
    let mut diff_stdin = Command::new(patina_bin())
        .args([
            "inspect",
            "coverage",
            run_a.to_str().unwrap(),
            "--diff",
            "-",
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn inspect coverage --diff -");
    {
        let mut stdin = diff_stdin.stdin.take().unwrap();
        stdin
            .write_all(b"diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-x\n+y\n")
            .unwrap();
    }
    let diff_out = diff_stdin.wait_with_output().expect("diff stdin output");
    assert!(
        diff_out.status.success(),
        "inspect coverage --diff - failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_val: Value = serde_json::from_slice(&diff_out.stdout).expect("diff stdin json");
    assert!(
        diff_val["targeted_sites"].as_u64().unwrap() > 0,
        "--diff - must target sites in a.c: {diff_val}"
    );
    assert!(
        diff_val["targeted_sites_hit"].as_u64().unwrap() > 0,
        "--diff - must report hit sites in a.c: {diff_val}"
    );
    assert!(
        diff_val["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["file"].as_str().unwrap().ends_with("a.c")),
        "--diff - must only include files from stdin diff: {diff_val}"
    );

    // 3. `--keep fail` sweep must prune per-seed coverage.bin and write one unioned SWEEP_DIR/coverage.bin,
    //    and `sweep --cases` must be inspectable directly.
    let sweep_dir = root.join("sweep_keep_fail");
    let sw = run_patina(&[
        "sweep",
        "--seeds",
        "1..4",
        "--keep",
        "fail",
        "--out",
        sweep_dir.to_str().unwrap(),
        "--",
        multi_bin.to_str().unwrap(),
        "a",
    ]);
    assert!(
        sw.status.success(),
        "sweep --keep fail failed: {}",
        String::from_utf8_lossy(&sw.stderr)
    );
    assert!(
        sweep_dir.join("coverage.bin").is_file(),
        "sweep must write one unioned SWEEP_DIR/coverage.bin"
    );
    assert!(
        !sweep_dir.join("seed-1/coverage.bin").exists(),
        "--keep fail must prune per-seed coverage.bin on passing runs"
    );
    let ic_sw = run_patina(&[
        "inspect",
        "coverage",
        sweep_dir.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(ic_sw.status.success());
    let sw_val: Value = serde_json::from_slice(&ic_sw.stdout).expect("sweep cov json");
    assert_eq!(sw_val["runs"].as_u64(), Some(4));
    assert!(sw_val["sites_hit"].as_u64().unwrap() > 0);

    let cases_file = root.join("cases.txt");
    std::fs::write(&cases_file, "a\nb\n").unwrap();
    let cases_sweep = root.join("sweep_cases");
    let swc = run_patina(&[
        "sweep",
        "--seeds",
        "1..2",
        "--cases",
        cases_file.to_str().unwrap(),
        "--out",
        cases_sweep.to_str().unwrap(),
        "--",
        multi_bin.to_str().unwrap(),
        "{}",
    ]);
    assert!(
        swc.status.success(),
        "sweep --cases failed: {}",
        String::from_utf8_lossy(&swc.stderr)
    );
    let ic_swc = run_patina(&[
        "inspect",
        "coverage",
        cases_sweep.to_str().unwrap(),
        "--by",
        "symbol",
        "--format",
        "json",
    ]);
    assert!(
        ic_swc.status.success(),
        "inspect coverage on sweep --cases failed: {}",
        String::from_utf8_lossy(&ic_swc.stderr)
    );
    let swc_val: Value = serde_json::from_slice(&ic_swc.stdout).expect("cases cov json");
    assert_eq!(swc_val["runs"].as_u64(), Some(4));
    // Union of case `a` and case `b` hits BOTH static `helper` functions!
    let both_helpers_hit = swc_val["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["symbol"].as_str() == Some("helper"))
        .all(|s| s["sites_hit"].as_u64().unwrap() > 0);
    assert!(
        both_helpers_hit,
        "sweep --cases union must hit both a.c and b.c static helpers"
    );

    // 4. Stripped binary (no DWARF) must warn clearly on `--by file`
    let stripped_bin = root.join("stripped_bin");
    let st_s = Command::new(cc)
        .args([
            "-O0",
            "-s",
            a_c.to_str().unwrap(),
            b_c.to_str().unwrap(),
            main_c.to_str().unwrap(),
            "-o",
            stripped_bin.to_str().unwrap(),
        ])
        .status()
        .expect("compile stripped_bin");
    assert!(st_s.success());
    let run_s = root.join("run_stripped");
    let os = run_patina(&[
        "run",
        "--seed",
        "1",
        "--coverage",
        "--out",
        run_s.to_str().unwrap(),
        "--",
        stripped_bin.to_str().unwrap(),
        "a",
    ]);
    assert!(os.status.success());
    let ic_s = run_patina(&[
        "inspect",
        "coverage",
        run_s.to_str().unwrap(),
        "--by",
        "file",
        "--format",
        "json",
    ]);
    assert!(ic_s.status.success());
    let s_val: Value = serde_json::from_slice(&ic_s.stdout).expect("stripped json");
    assert_eq!(s_val["images"][0]["line_info"].as_str(), Some("missing"));
    assert!(
        s_val["warnings"].as_array().is_some_and(|w| !w.is_empty()),
        "missing DWARF must emit a warning"
    );

    // 5. Rebuilt / modified binary on disk must be refused via SHA-256 verification
    let mut bytes = std::fs::read(&multi_bin).unwrap();
    bytes.push(0);
    std::fs::write(&multi_bin, bytes).unwrap();
    let ic_mismatch = run_patina(&[
        "inspect",
        "coverage",
        run_a.to_str().unwrap(),
        "--by",
        "symbol",
    ]);
    assert!(
        !ic_mismatch.status.success(),
        "inspect coverage must refuse attribution when binary sha256 mismatches"
    );
    assert!(
        String::from_utf8_lossy(&ic_mismatch.stderr).contains("sha256 mismatch"),
        "error message must mention sha256 mismatch, got: {}",
        String::from_utf8_lossy(&ic_mismatch.stderr)
    );

    // 6. Zygote `batch --coverage -j 1` with >= 2 requests + `dlopen`: main binary must NOT disappear
    //    on request 2, and counts must match `PATINA_NO_ZYGOTE=1`.
    let lib_c = root.join("plug.c");
    let dl_c = root.join("dlguest.c");
    let lib_so = root.join("libplug.so");
    let dl_bin = root.join("dlguest");
    std::fs::write(
        &lib_c,
        r#"
int plug_work(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) { s += (i & 1) ? i : 1; }
    return s;
}
"#,
    )
    .unwrap();
    std::fs::write(
        &dl_c,
        r#"
#include <dlfcn.h>
#include <stdio.h>
__attribute__((noinline)) int main_work(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) { s += (i * 7) ^ i; }
    return s;
}
int main(int argc, char **argv) {
    int x = main_work(12);
    if (argc > 1) {
        void *h = dlopen(argv[1], RTLD_NOW);
        if (!h) return 2;
        int (*fn)(int) = (int (*)(int))dlsym(h, "plug_work");
        if (!fn) return 3;
        x += fn(8);
    }
    return x == 0;
}
"#,
    )
    .unwrap();
    assert!(Command::new(cc)
        .args([
            "-O0",
            "-shared",
            "-fPIC",
            lib_c.to_str().unwrap(),
            "-o",
            lib_so.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(cc)
        .args([
            "-O0",
            dl_c.to_str().unwrap(),
            "-ldl",
            "-o",
            dl_bin.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let run_batch_2 = |no_zygote: bool| -> Vec<Value> {
        let mut cmd = Command::new(patina_bin());
        cmd.args([
            "batch",
            "--coverage=full",
            "--coverage-filter=*",
            "-j",
            "1",
            "--mount",
            &format!("{}:/plug", root.display()),
            "--",
            dl_bin.to_str().unwrap(),
            "/plug/libplug.so",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if no_zygote {
            cmd.env("PATINA_NO_ZYGOTE", "1");
        }
        let mut child = cmd.spawn().expect("spawn batch dlopen");
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(stdin, r#"{{"seed": 1}}"#).unwrap();
            writeln!(stdin, r#"{{"seed": 1}}"#).unwrap();
            writeln!(stdin, r#"{{"seed": 1}}"#).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "batch dlopen failed (no_zygote={no_zygote}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("batch ndjson line"))
            .collect()
    };

    let zyg_resps = run_batch_2(false);
    let cold_resps = run_batch_2(true);
    assert_eq!(zyg_resps.len(), 3);
    assert_eq!(cold_resps.len(), 3);
    for i in 0..3 {
        assert_eq!(
            zyg_resps[i]["coverage"]["instrumented_sites"],
            cold_resps[i]["coverage"]["instrumented_sites"],
            "zygote run {i} instrumented_sites must match cold run"
        );
        assert_eq!(
            zyg_resps[i]["coverage"]["sites_hit"], cold_resps[i]["coverage"]["sites_hit"],
            "zygote run {i} sites_hit must match cold run"
        );
        assert_eq!(
            zyg_resps[i]["coverage"]["images"].as_array().unwrap().len(),
            cold_resps[i]["coverage"]["images"]
                .as_array()
                .unwrap()
                .len(),
            "zygote run {i} image count must match cold run (main binary must not disappear)"
        );
    }

    // 6. SIGKILL mid-sweep + resume must never lose or double-count coverage under `--keep fail`
    let sigkill_sweep = root.join("sweep_sigkill");
    let mut sw_kill = Command::new(patina_bin())
        .args([
            "sweep",
            "--seeds",
            "1..50",
            "--keep",
            "fail",
            "-j",
            "1",
            "--out",
            sigkill_sweep.to_str().unwrap(),
            "--",
            multi_bin.to_str().unwrap(),
            "a",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sweep for SIGKILL test");
    let count_done = |dir: &Path| -> usize {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                e.file_name().to_string_lossy().starts_with("seed-")
                    && e.path().join("result.json").is_file()
            })
            .count()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if count_done(&sigkill_sweep) >= 34 || sw_kill.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = sw_kill.kill();
    let _ = sw_kill.wait();
    let done_before_resume = count_done(&sigkill_sweep);
    assert!(
        done_before_resume >= 1,
        "expected at least 1 completed run before SIGKILL"
    );

    // Inspecting right after SIGKILL (before resume) must see every completed run.
    let ic_mid = run_patina(&[
        "inspect",
        "coverage",
        sigkill_sweep.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        ic_mid.status.success(),
        "inspect coverage after SIGKILL failed: {}",
        String::from_utf8_lossy(&ic_mid.stderr)
    );
    let mid_val: Value = serde_json::from_slice(&ic_mid.stdout).expect("mid cov json");
    assert_eq!(
        mid_val["runs"].as_u64(),
        Some(done_before_resume as u64),
        "post-SIGKILL inspect must not lose any completed runs (done={done_before_resume}, got={mid_val})"
    );

    // Resume the sweep to completion and verify exact total run count with no double-counting.
    let sw_resume = run_patina(&[
        "sweep",
        "--seeds",
        "1..50",
        "--keep",
        "fail",
        "-j",
        "2",
        "--out",
        sigkill_sweep.to_str().unwrap(),
        "--",
        multi_bin.to_str().unwrap(),
        "a",
    ]);
    assert!(
        sw_resume.status.success(),
        "resumed sweep failed: {}",
        String::from_utf8_lossy(&sw_resume.stderr)
    );
    let ic_resumed = run_patina(&[
        "inspect",
        "coverage",
        sigkill_sweep.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        ic_resumed.status.success(),
        "inspect coverage after resume failed: {}",
        String::from_utf8_lossy(&ic_resumed.stderr)
    );
    let resumed_val: Value = serde_json::from_slice(&ic_resumed.stdout).expect("resumed cov json");
    assert_eq!(
        resumed_val["runs"].as_u64(),
        Some(50),
        "resumed sweep must report all 50 runs with zero loss or double-counting: {resumed_val}"
    );
    assert!(
        !sigkill_sweep.join("seed-1/coverage.bin").exists(),
        "resumed --keep fail sweep must prune per-seed coverage.bin after final checkpoint"
    );

    let _ = std::fs::remove_dir_all(&root);
}
