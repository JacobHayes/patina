//! `patina verify`: run the same inputs N times, optionally varying things that
//! must not matter, and require identical digests, outcomes and output.

use crate::cli::Res;
use crate::config::Opts;
use crate::launch::{allowed_cpus, default_cpu, run_one, run_one_with_batch_worker, BatchWorker};
use crate::outcome::{Classified, Outcome};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Up to six distinct CPUs spread over the allowed set (first, last, middle, ...).
fn cpu_choices() -> Vec<usize> {
    let a = allowed_cpus();
    let n = a.len();
    let mut out = vec![];
    for i in [0, n - 1, n / 2, 1.min(n - 1), n / 3, (2 * n) / 3] {
        if !out.contains(&a[i]) {
            out.push(a[i]);
        }
    }
    out
}

/// Move host-global counters: tmpfs files, pipes and processes created and destroyed on the host.
fn churn() {
    for i in 0..1000 {
        let p = format!("/dev/shm/patina-churn-{}-{i}", std::process::id());
        let _ = std::fs::write(&p, b"x");
        let _ = std::fs::remove_file(&p);
        let mut fds = [0; 2];
        unsafe {
            if libc::pipe(fds.as_mut_ptr()) == 0 {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            let pid = libc::fork();
            if pid == 0 {
                libc::_exit(0);
            }
            if pid > 0 {
                let mut st = 0;
                libc::waitpid(pid, &mut st, 0);
            }
        }
    }
}

/// Host load while the runs execute: a few busy loops (threads of this process, stopped
/// when the returned guard is dropped). Four by default (`PATINA_TEST_LOAD_THREADS` overrides):
/// enough to make the scheduler move the runs around, without starving them when
/// several verifies run at once (2x the core count each took the host to load 250).
struct Load {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Load {
    fn start() -> Load {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let n: usize = std::env::var("PATINA_TEST_LOAD_THREADS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4);
        let threads = (0..n)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut x = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        for i in 0..10_000u64 {
                            x = std::hint::black_box(
                                x.wrapping_mul(6364136223846793005).wrapping_add(i),
                            );
                        }
                    }
                })
            })
            .collect();
        Load { stop, threads }
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn read(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_default()
}

/// `env`: the launcher's own process state, changed for odd runs and put back for even
/// ones: working directory, environment variables, umask, ignored and blocked signals,
/// `RLIMIT_STACK`/`RLIMIT_CORE` soft limits and the `RLIMIT_NOFILE` hard limit. None of it may
/// reach the guest. Also the state set in the launcher's child before the sandbox
/// (`launch::PERTURB`): a leaked descriptor, a controlling terminal and session, the persona,
/// nice, IO priority, scheduling policy, timer slack, THP, OOM adjustment, every soft limit
/// and more ignored signals.
struct EnvState {
    cwd: PathBuf,
    rl: Vec<(i32, libc::rlimit)>,
}

const ENV_RLIMITS: [i32; 3] = [
    libc::RLIMIT_STACK as i32,
    libc::RLIMIT_CORE as i32,
    libc::RLIMIT_NOFILE as i32,
];

fn env_perturb() -> EnvState {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut rl = vec![];
    unsafe {
        for r in ENV_RLIMITS {
            let mut v: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(r as _, &mut v);
            rl.push((r, v));
        }
        std::env::set_var("PATINA_ENV_PROBE", "1");
        std::env::set_var("LANG", "de_DE.UTF-8");
        std::env::set_var("TZ", "Pacific/Chatham");
        libc::umask(0o077);
        for s in [
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGHUP,
            libc::SIGUSR1,
            libc::SIGPIPE,
        ] {
            libc::signal(s, libc::SIG_IGN);
        }
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR2);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        for (r, v) in &rl {
            let mut n = *v;
            if *r == libc::RLIMIT_NOFILE as i32 {
                n.rlim_max = n.rlim_max.clamp(4096, 8192);
            } else if *r == libc::RLIMIT_STACK as i32 {
                n.rlim_cur = (n.rlim_cur / 2).max(1 << 20).min(n.rlim_max);
            } else {
                n.rlim_cur = n.rlim_max;
            }
            libc::setrlimit(*r as _, &n);
        }
    }
    let _ = std::env::set_current_dir("/");
    crate::launch::PERTURB.store(true, std::sync::atomic::Ordering::Relaxed);
    EnvState { cwd, rl }
}

fn env_restore(st: EnvState) {
    crate::launch::PERTURB.store(false, std::sync::atomic::Ordering::Relaxed);
    unsafe {
        std::env::remove_var("PATINA_ENV_PROBE");
        std::env::remove_var("LANG");
        std::env::remove_var("TZ");
        libc::umask(0o022);
        for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGUSR1] {
            libc::signal(s, libc::SIG_DFL);
        }
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR2);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        for (r, v) in &st.rl {
            // A lowered hard limit cannot be raised again; the soft limits can.
            let mut cur: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(*r as _, &mut cur);
            let n = libc::rlimit {
                rlim_cur: v.rlim_cur.min(cur.rlim_max),
                rlim_max: cur.rlim_max,
            };
            libc::setrlimit(*r as _, &n);
        }
    }
    let _ = std::env::set_current_dir(&st.cwd);
}

/// `path`: vary the launcher's own host path context (`cwd`, `HOME`, `TMPDIR`, `PATH`) on odd
/// runs using a nested temporary directory, checking that none of those launcher host paths leak
/// into the guest (this does not relocate the guest program binary or `--mount` host paths).
struct PathState {
    cwd: PathBuf,
    home: Option<OsString>,
    tmpdir: Option<OsString>,
    path: Option<OsString>,
    root: PathBuf,
}

fn path_perturb(out: &Path, k: usize) -> PathState {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let home = std::env::var_os("HOME");
    let tmpdir = std::env::var_os("TMPDIR");
    let path = std::env::var_os("PATH");
    let root = out.join(".path-vary");
    let deep = root.join(format!("nested/host-path-variation/run-{k}-dir"));
    let _ = std::fs::create_dir_all(&deep);
    unsafe {
        std::env::set_var("HOME", &deep);
        std::env::set_var("TMPDIR", &deep);
        let mut new_path = OsString::from(&deep);
        if let Some(p) = &path {
            new_path.push(":");
            new_path.push(p);
        }
        std::env::set_var("PATH", &new_path);
    }
    let _ = std::env::set_current_dir(&deep);
    PathState {
        cwd,
        home,
        tmpdir,
        path,
        root,
    }
}

fn path_restore(st: PathState) {
    let _ = std::env::set_current_dir(&st.cwd);
    unsafe {
        match st.home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match st.tmpdir {
            Some(v) => std::env::set_var("TMPDIR", v),
            None => std::env::remove_var("TMPDIR"),
        }
        match st.path {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }
    }
    let _ = std::fs::remove_dir_all(&st.root);
}

struct RunResult {
    oc: crate::result::RunEnd,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    dir: PathBuf,
    used_zygote: bool,
}

pub struct VerifyOutcome {
    pub classified: Classified,
    pub code: ExitCode,
    pub runs: usize,
    /// Requested `--vary` variants that were active across compared runs (`runs >= 2`):
    /// per-run variants (`cpu`, `aslr`, `env`, `path`, `zygote`, `sandbox`, `parallel`, `time`)
    /// are included only if they actually differed between runs; run-level conditions (`load`,
    /// which runs host load across all runs, and `repeat`) are included whenever `runs >= 2`.
    pub varied: Vec<String>,
    /// `Some(true)` if >=2 runs matched, `Some(false)` on divergence, `None` if <2 runs compared.
    pub matched: Option<bool>,
}

fn one(
    o: &Opts,
    dir: PathBuf,
    cpu: usize,
    no_pers: bool,
    bw: Option<&mut BatchWorker>,
) -> Res<RunResult> {
    let (oc, used_zygote) = match bw {
        Some(w) => {
            let (oc, _) = run_one_with_batch_worker(o, &dir, cpu, no_pers, None, w, None, true)?;
            (oc, w.last_used_zygote())
        }
        None => {
            let (oc, _) = run_one(o, &dir, cpu, no_pers)?;
            (oc, false)
        }
    };
    // Every boot's output, in order.
    let bdirs = crate::durability::check::boots(&dir);
    let stdout: Vec<u8> = bdirs.iter().flat_map(|d| read(&d.join("stdout"))).collect();
    let stderr: Vec<u8> = bdirs.iter().flat_map(|d| read(&d.join("stderr"))).collect();
    Ok(RunResult {
        oc,
        stdout,
        stderr,
        dir,
        used_zygote,
    })
}

#[derive(Default)]
struct ObservedVary {
    executed: usize,
    first_cpu: Option<usize>,
    cpu_varied: bool,
    aslr_off: bool,
    aslr_on: bool,
    env_base: bool,
    env_varied: bool,
    path_base: bool,
    path_varied: bool,
    cold_seen: bool,
    zygote_seen: bool,
    sandbox_ran: bool,
    parallel_ran: bool,
    time_ran: bool,
}

impl ObservedVary {
    fn collect(&self, vary_list: &[String]) -> Vec<String> {
        if self.executed < 2 {
            return vec![];
        }
        let mut out = vec![];
        for v in vary_list {
            if out.contains(v) {
                continue;
            }
            let active = match v.as_str() {
                "cpu" => self.cpu_varied,
                "aslr" => self.aslr_off && self.aslr_on,
                "env" => self.env_base && self.env_varied,
                "path" => self.path_base && self.path_varied,
                "zygote" => self.cold_seen && self.zygote_seen,
                "sandbox" => self.sandbox_ran,
                "parallel" => self.parallel_ran,
                "time" => self.time_ran,
                "load" | "repeat" => true,
                _ => false,
            };
            if active {
                out.push(v.clone());
            }
        }
        out
    }
}

/// `patina verify`: `runs` runs of one seed into `out/run-K` (paths in `o` are absolute, so
/// `env` can change the working directory). The outcome is the runs' own when they agree,
/// else `nondeterministic` naming the first differing record.
pub fn verify(o: &Opts, out: &Path, runs: usize, vary_list: &[String]) -> Res<VerifyOutcome> {
    let o = &o.clone();
    let out = std::path::absolute(out).unwrap_or_else(|_| out.to_path_buf());
    let cpus = cpu_choices();
    let all = allowed_cpus();
    let base_cpu = default_cpu();
    // The `cpu` variant's runs start at a CPU chosen by process id (concurrent verifies spread).
    let cpu_off = std::process::id() as usize % cpus.len();
    let vary = |k: &str| vary_list.iter().any(|v| v == k);
    let mut reference: Option<RunResult> = None;
    let mut batch_worker: Option<BatchWorker> = None;
    let _load = if vary("load") {
        Some(Load::start())
    } else {
        None
    };
    let n = runs.max(1);
    // `BatchWorker` disables sandbox/zygote reuse whenever `no_personality` (`aslr`) or
    // `PERTURB` (`env`) is active. Schedule `zygote` on even runs (`k >= 2`) when combined
    // with `aslr` or `env` so both variants actually exercise their distinct code paths.
    let zygote_separate = vary("aslr") || vary("env");
    let mut obs = ObservedVary::default();

    let mut i = 0;
    while i < n {
        // `parallel`: up to 12 runs at once after the reference, each on its own core.
        // PATINA_TEST_PARALLEL lowers the batch (a shared host may cap concurrent sandboxes).
        let width: usize = std::env::var("PATINA_TEST_PARALLEL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(12)
            .max(2);
        let batch = if vary("parallel") && i > 0 {
            (n - i).min(width).min(all.len())
        } else {
            1
        };
        if batch > 1 {
            obs.parallel_ran = true;
        }
        if vary("time") && i == 1 {
            // The host's clock cannot be moved without privilege: the variation is a wait. 61 s
            // crosses a minute boundary, so a leak at second or minute resolution differs.
            let gap: u64 = std::env::var("PATINA_TEST_TIME_GAP_S")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(61);
            println!("time: waiting {gap} s of wall time before run 1");
            std::thread::sleep(std::time::Duration::from_secs(gap));
            obs.time_ran = true;
        }
        if vary("sandbox") && i > 0 {
            churn();
            obs.sandbox_ran = true;
        }
        let env_state = if vary("env") && i % 2 == 1 {
            Some(env_perturb())
        } else {
            None
        };
        let path_state = if vary("path") && i % 2 == 1 {
            Some(path_perturb(&out, i))
        } else {
            None
        };
        let mut jobs = vec![];
        for j in 0..batch {
            let k = i + j;
            let cpu = if batch > 1 {
                all[(all.iter().position(|&c| c == base_cpu).unwrap_or(0) + 1 + j) % all.len()]
            } else if vary("cpu") {
                cpus[(k + cpu_off) % cpus.len()]
            } else {
                base_cpu
            };
            let no_pers = vary("aslr") && k % 2 == 1;
            let use_zygote = vary("zygote")
                && if zygote_separate {
                    k >= 2 && k % 2 == 0
                } else {
                    k % 2 == 1
                };
            jobs.push((k, cpu, no_pers, use_zygote, out.join(format!("run-{k}"))));
        }
        let results: Vec<(usize, usize, bool, Res<RunResult>)> = if batch == 1 {
            let (k, cpu, np, uz, d) = jobs.pop().unwrap();
            let bw = uz.then(|| batch_worker.get_or_insert_with(BatchWorker::new));
            vec![(k, cpu, np, one(o, d, cpu, np, bw))]
        } else {
            std::thread::scope(|sc| {
                let hs: Vec<_> = jobs
                    .into_iter()
                    .map(|(k, cpu, np, uz, d)| {
                        (
                            k,
                            cpu,
                            np,
                            sc.spawn(move || {
                                let mut local_bw = uz.then(BatchWorker::new);
                                one(o, d, cpu, np, local_bw.as_mut())
                            }),
                        )
                    })
                    .collect();
                hs.into_iter()
                    .map(|(k, cpu, np, h)| {
                        (
                            k,
                            cpu,
                            np,
                            h.join().unwrap_or_else(|_| Err("run panicked".into())),
                        )
                    })
                    .collect()
            })
        };
        let path_changed = path_state.is_some();
        if let Some(st) = path_state {
            path_restore(st);
        }
        let env_changed = env_state.is_some();
        if let Some(st) = env_state {
            env_restore(st);
        }
        for (k, cpu, no_pers, res) in results {
            let rr = res?;
            obs.executed += 1;
            match obs.first_cpu {
                None => obs.first_cpu = Some(cpu),
                Some(c0) if c0 != cpu => obs.cpu_varied = true,
                _ => {}
            }
            if no_pers {
                obs.aslr_on = true;
            } else {
                obs.aslr_off = true;
            }
            if env_changed {
                obs.env_varied = true;
            } else {
                obs.env_base = true;
            }
            if path_changed {
                obs.path_varied = true;
            } else {
                obs.path_base = true;
            }
            if rr.used_zygote {
                obs.zygote_seen = true;
            } else {
                obs.cold_seen = true;
            }
            let mut extra = String::new();
            if vary("zygote") {
                extra.push_str(if rr.used_zygote { " zygote" } else { " cold" });
            }
            if vary("path") {
                extra.push_str(if path_changed {
                    " path varied"
                } else {
                    " path base"
                });
            }
            println!(
                "run {k}: cpu {cpu} aslr {} load {} env {}{extra} {} {} switches {}",
                if no_pers { "on" } else { "off" },
                if vary("load") { "on" } else { "off" },
                if env_changed { "changed" } else { "base" },
                rr.oc.verdict.class,
                rr.oc.digest,
                rr.oc.switches
            );
            match &reference {
                None => reference = Some(rr),
                Some(r) => {
                    let same = r.oc.digest == rr.oc.digest
                        && r.oc.verdict == rr.oc.verdict
                        && r.oc.traps == rr.oc.traps
                        && r.oc.boots == rr.oc.boots
                        && r.oc.crashes == rr.oc.crashes
                        && r.stdout == rr.stdout
                        && r.stderr == rr.stderr;
                    if !same {
                        println!("divergence: run {k} differs from run 0");
                        let msg = match crate::log::first_run_difference(&r.dir, &rr.dir)? {
                            Some(d) => {
                                println!("{d}");
                                format!("run {k} differs from run 0: {d}")
                            }
                            None => {
                                println!("logs equal; outcome or output differ");
                                format!("run {k} differs from run 0 in its outcome or output")
                            }
                        };
                        let c = Classified::new(Outcome::Nondeterministic, "divergence", msg);
                        return Ok(VerifyOutcome {
                            classified: c,
                            code: ExitCode::from(Outcome::Nondeterministic.exit()),
                            runs: obs.executed,
                            varied: obs.collect(vary_list),
                            matched: Some(false),
                        });
                    }
                    let key = |v: &Option<crate::check::Verdict>| {
                        crate::signature::check_key(&serde_json::to_value(v).unwrap())
                    };
                    if key(&r.oc.check) != key(&rr.oc.check) {
                        println!(
                            "check-unstable: run {k}'s checker answered otherwise than run 0's"
                        );
                        let c = Classified::new(
                            Outcome::Error,
                            "check-unstable",
                            format!("run {k} equals run 0 and the checker answered differently: it depends on something outside the run directory"),
                        );
                        return Ok(VerifyOutcome {
                            classified: c,
                            code: ExitCode::from(Outcome::Error.exit()),
                            runs: obs.executed,
                            varied: obs.collect(vary_list),
                            matched: Some(true),
                        });
                    }
                    // Long soaks: PATINA_TEST_VERIFY_PRUNE removes each run found identical
                    // to run 0 (run 0 stays for comparison).
                    if std::env::var_os("PATINA_TEST_VERIFY_PRUNE").is_some() {
                        let _ = std::fs::remove_dir_all(&rr.dir);
                    }
                }
            }
        }
        i += batch;
    }
    if vary("zygote") && obs.executed >= 2 && !obs.zygote_seen {
        println!(
            "zygote: 0 of {} runs used zygote reuse (program not zygote-eligible or --runs < 3 with aslr/env)",
            obs.executed
        );
    }
    println!("identical: {n} runs in {}", out.display());
    let r = reference.ok_or("no runs")?;
    let c = crate::result::classified(&r.oc);
    let code = ExitCode::from(c.outcome.exit());
    Ok(VerifyOutcome {
        classified: c,
        code,
        runs: obs.executed,
        varied: obs.collect(vary_list),
        matched: (obs.executed >= 2).then_some(true),
    })
}
