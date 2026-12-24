//! The crash/restart loop:
//!
//! ```text
//! boot K:   guest runs; a crash point fires -> verdict "crash", all guests killed,
//!           live tree exported to RUN/boot-K/live.tree
//! launcher: process crash: next /in = the live tree
//!           machine crash: next /in = materialise(oplog of boot-K, seed, model)
//!           written to RUN/boot-K/post-crash/
//! boot K+1: fresh sandbox, same command, PATINA_BOOT=K+1, the boundary sequence
//!           number continues, virtual time continues plus a seeded reboot gap
//! ```
//!
//! Crashes are drawn only while boots remain: the last permitted boot runs
//! with crashes off. An `-at` crash fires once. A run with crashes on ends with the
//! operation log's self-check (`self_check`).

use super::attribution::{lost, Faults};
use crate::cli::Res;
use crate::config::Opts;
use crate::durability::log::OpLog;
use crate::durability::materialise::materialise;
use crate::durability::tree::Tree;
use crate::launch::{run_boot_with_worker, shm_carrier, Start};
use crate::result::RunEnd;
use proto::faults::{CRASH_MACHINE, CRASH_NONE};
use serde_json::json;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

/// Parse the crash verdict detail `KIND SEQ VCLOCK SUBPOINT`.
fn crash_detail(d: &str) -> Option<(String, u64, u64)> {
    let mut f = d.split_whitespace();
    let kind = f.next()?.to_string();
    let seq = f.next()?.parse().ok()?;
    let vclock = f.next()?.parse().ok()?;
    Some((kind, seq, vclock))
}

/// Replay every disk's operation log (each boot's, each machine's) and compare it with
/// the live tree it exported (`durability::check`). `PATINA_TEST_OPLOG_CORRUPT=1` inverts the bytes of the
/// first boot's logged data first, so a test can show how a mismatch is reported.
fn self_check(run: &Path) -> Res<()> {
    if std::env::var_os("PATINA_TEST_OPLOG_CORRUPT").is_some() {
        let p = run.join("boot-1/oplog.data");
        let b: Vec<u8> = std::fs::read(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?
            .iter()
            .map(|x| !x)
            .collect();
        std::fs::write(&p, b).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    for bdir in crate::durability::check::disks(run) {
        crate::durability::check::check_disk(&bdir)
            .map_err(|e| format!("operation log self-check: {e}"))?;
    }
    Ok(())
}

/// The tree the next boot starts from.
pub fn next_tree(
    bdir: &Path,
    machine: bool,
    seed: u64,
    key: u64,
    model: crate::durability::materialise::Model,
) -> Res<Tree> {
    if !machine {
        return Tree::read_archive(&bdir.join("live.tree"));
    }
    let log = OpLog::load(bdir)?;
    let mut t = materialise(&log, u64::MAX, seed, key, model)?;
    t.times_from(&Tree::read_archive(&bdir.join("live.tree"))?);
    Ok(t)
}

/// A run with machines: each machine disk a machine crash ended (`machine/NAME/boot-K/`, its log closed
/// by a `Crash` record [`CRASH_MACHINE`, boot, point]) gets `post-crash/`, the tree its next
/// boot started from (materialised again from that disk's log, the run's seed and the crash's
/// sequence number: the same pure function the supervisor ran), and its crash what it lost
/// (`attribution::lost`, live tree against that tree): in the machine's `downs` entry and in the
/// crash's `faults.recent` event; the crash points they came at count as the class's eligible
/// calls.
fn machine_crashes(
    run: &Path,
    machines: &mut serde_json::Value,
    works: &[&str],
    faults: &mut Faults,
    seed: u64,
    model: crate::durability::materialise::Model,
) -> Res<()> {
    let names: Vec<String> = machines["list"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|n| n["name"].as_str().unwrap_or("").to_string())
        .collect();
    for (k, name) in names.iter().enumerate().skip(1) {
        let n = &mut machines["list"][k];
        faults.add_points(
            n["crash_points"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| p.as_u64())
                .sum(),
        );
        for disk in crate::durability::check::boots(&run.join("machine").join(name)) {
            if !disk.join("oplog.meta").exists() {
                continue;
            }
            let log = OpLog::load(&disk)?;
            let Some(c) = log
                .ops
                .last()
                .filter(|o| o.kind == proto::oplog::OpKind::Crash && o.a[0] == CRASH_MACHINE)
            else {
                continue;
            };
            let (seq, boot) = (c.seq, c.a[1]);
            let live = Tree::read_archive(&disk.join("live.tree"))?;
            let mut tree = materialise(&log, u64::MAX, seed, seq, model)?;
            tree.times_from(&live);
            // The next boot's disk began with that tree (its base records), less what a disk
            // cannot hold as a file (a Unix socket's inode: `Tree::write_dir` drops it,
            // as a restarted server makes its socket again): a difference is a Patina defect.
            let next = disk.with_file_name(crate::durability::check::boot_dir(boot + 1));
            if next.join("oplog.meta").exists() {
                let base = crate::durability::materialise::replay(&OpLog::load(&next)?.upto(0))?;
                let mut kept = tree.clone();
                kept.nodes.retain(|_, n| {
                    !matches!(
                        n.kind,
                        crate::durability::tree::Kind::Socket
                            | crate::durability::tree::Kind::Other
                    )
                });
                if let Some(d) = crate::durability::tree::diff(&kept, &base.to_tree(), false) {
                    return Err(format!(
                        "machine {name}: the tree after its machine crash in boot {} is not the \
                         one its next boot started from: {d}",
                        boot + 1
                    ));
                }
            }
            let post = disk.join("post-crash");
            tree.write_dir(&post)
                .map_err(|e| format!("{}: {e}", post.display()))?;
            let what = lost(&live, &tree, works.get(k - 1).copied().unwrap_or("/work"));
            if let Some(d) = n["downs"]
                .as_array_mut()
                .into_iter()
                .flatten()
                .find(|d| d["boot"] == boot + 1)
            {
                d["lost"] = what.clone();
            }
            faults.machine_lost(k, boot, what);
        }
    }
    Ok(())
}

pub fn run_chain(o: &Opts, out: &Path, cpu: usize, no_personality: bool) -> Res<RunEnd> {
    run_chain_with_worker(o, out, cpu, no_personality, None, None)
}

pub fn run_chain_with_worker(
    o: &Opts,
    out: &Path,
    cpu: usize,
    no_personality: bool,
    shared_planner: Option<&crate::launcher::plans::Planner>,
    worker: Option<&mut Option<crate::sandbox::SandboxWorker>>,
) -> Res<RunEnd> {
    run_chain_with_coverage(
        o,
        out,
        cpu,
        no_personality,
        shared_planner,
        worker,
        CoverageMode::Full,
        None,
    )
}

/// Output of a batch chain run: the standard `RunEnd` plus boundary-log feedback keys
/// and optional runtime CmpLog tokens (`--cmplog`).
pub struct BatchRunOutput {
    pub end: RunEnd,
    pub fault_keys: Vec<u64>,
    pub interleaving_keys: Vec<u64>,
    pub cmplog_tokens: Vec<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
pub fn run_chain_with_coverage(
    o: &Opts,
    out: &Path,
    cpu: usize,
    no_personality: bool,
    shared_planner: Option<&crate::launcher::plans::Planner>,
    worker: Option<&mut Option<crate::sandbox::SandboxWorker>>,
    cov_mode: CoverageMode,
    virgin: Option<&mut VirginMap>,
) -> Res<RunEnd> {
    run_chain_inner(
        o,
        Some(out),
        cpu,
        no_personality,
        shared_planner,
        None,
        worker,
        cov_mode,
        virgin.map(VirginState::Local),
        false,
    )
    .map(|r| r.end)
}

/// Run a boot chain using a persistent `BatchWorker` (reusable sandbox, memfds, plan broker, and scan cache).
///
/// - `out: None`: ephemeral memfd-only single-boot mode (zero disk files/dirs; skips `/work`
///   walks; reads `boundary.log` and `coverage` directly from `bw`'s persistent mappings).
/// - `out: Some(dir)`: disk mode writing run artifacts to `dir`, while still reusing `bw`'s
///   `SandboxWorker`, persistent plan `Broker`, `ctl`/`shm`/`coverage` memfds, and `ScanTab`.
#[allow(clippy::too_many_arguments, dead_code)]
pub fn run_chain_with_batch_worker(
    o: &Opts,
    out: Option<&Path>,
    cpu: usize,
    no_personality: bool,
    shared_planner: Option<&crate::launcher::plans::Planner>,
    bw: &mut crate::launch::BatchWorker,
    cov_mode: CoverageMode,
    virgin: Option<&mut VirginMap>,
) -> Res<RunEnd> {
    run_chain_with_batch_worker_feedback(
        o,
        out,
        cpu,
        no_personality,
        shared_planner,
        bw,
        cov_mode,
        virgin.map(VirginState::Local),
        false,
    )
    .map(|r| r.end)
}

/// Like [`run_chain_with_batch_worker`], also returning `fault_keys` and `interleaving_keys`
/// extracted from the boot chain's `boundary.log`, and supporting `SharedVirginMap` + per-request
/// `no_mark_virgin`.
#[allow(clippy::too_many_arguments)]
pub fn run_chain_with_batch_worker_feedback(
    o: &Opts,
    out: Option<&Path>,
    cpu: usize,
    no_personality: bool,
    shared_planner: Option<&crate::launcher::plans::Planner>,
    bw: &mut crate::launch::BatchWorker,
    cov_mode: CoverageMode,
    virgin: Option<VirginState<'_>>,
    no_mark_virgin: bool,
) -> Res<BatchRunOutput> {
    run_chain_inner(
        o,
        out,
        cpu,
        no_personality,
        shared_planner,
        Some(bw),
        None,
        cov_mode,
        virgin,
        no_mark_virgin,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_chain_inner(
    o: &Opts,
    out: Option<&Path>,
    cpu: usize,
    no_personality: bool,
    shared_planner: Option<&crate::launcher::plans::Planner>,
    mut bw: Option<&mut crate::launch::BatchWorker>,
    mut worker: Option<&mut Option<crate::sandbox::SandboxWorker>>,
    cov_mode: CoverageMode,
    mut virgin: Option<VirginState<'_>>,
    no_mark_virgin: bool,
) -> Res<BatchRunOutput> {
    let t0 = Instant::now();
    if let Some(dir) = out {
        if dir.join("result.json").exists() || dir.join("boot-1").exists() {
            return Err(format!("{} already holds a run", dir.display()));
        }
    } else if bw.is_none() {
        return Err("ephemeral run requires a BatchWorker".into());
    }
    // A debug session waits as long as its user does (`patina debug`).
    let timeout = match o.cfg.debug_at {
        Some(_) => crate::debug::NO_TIMEOUT,
        None => o.cfg.timeout,
    };
    let deadline = t0 + std::time::Duration::from_secs(timeout);
    let max = o.plan.max_boots.max(1);
    let mut cfg = o.plan.faults;
    let mut seq0 = 0;
    let mut vclock0 = 0;
    let mut crashes = vec![];
    let mut faults = Faults::default();
    if !o.cfg.machines.is_empty() {
        faults.machines = std::iter::once("main".to_string())
            .chain(o.cfg.machines.iter().map(|n| n.name.clone()))
            .collect();
    }
    let mut crash_check: Option<String> = None;
    let mut digests = vec![];
    let (mut traps, mut switches) = (0, 0);
    let mut io = [0u64; 5];
    let mut insn = crate::result::InsnCounts::default();
    let mut net = [0u64; crate::result::NET_FIELDS];
    let mut unix_sockets = 0;
    let mut tmpfs_full = 0;
    let mut passive_sdk_dropped = 0;
    let mut shadow_bytes = 0;
    let mut sdk = crate::result::SdkReport::default();
    let mut sched = [0u64; proto::ctl::SCHED_FIELDS];
    let mut compute = [0u64; 5];
    let mut images = crate::result::ComputeImages::default();
    let mut refused: Vec<String> = vec![];
    let mut missing: Vec<(u8, String)> = vec![];
    let mut root = o.cfg.disk.clone();
    let mut log_used = 0;
    let mut k = 0;
    let owned_shm = if bw.is_none() {
        Some(shm_carrier()?)
    } else {
        None
    };
    let owned_cov_fd = if bw.is_none() && o.cfg.coverage {
        Some(crate::launch::coverage_carrier()?)
    } else {
        None
    };
    let mut plans = [0u64; proto::ctl::PLAN_FIELDS];
    let t_plan0 = crate::profile::stamp();
    let planner = match shared_planner {
        Some(p) => Some(std::sync::Arc::new(p.session())),
        None => planner(o)?,
    };
    let t_plan1 = crate::profile::stamp();
    let planner_span = if crate::profile::enabled() && shared_planner.is_none() {
        Some(crate::profile::Span::new(
            "planner_warm",
            "launcher",
            t_plan0,
            t_plan1,
        ))
    } else {
        None
    };
    let mut profile_boots: Vec<crate::profile::BootTiming> = Vec::new();
    let mut settle = [0u64; 2];
    let mut ready_ns = [0u64; proto::machine::MAX_MACHINES];
    loop {
        let bdir = out.map(|dir| dir.join(crate::durability::check::boot_dir(k)));
        cfg.boot = k;
        cfg.crash_enabled = (cfg.crash_kind != CRASH_NONE && k + 1 < max) as u64;
        let (shm_fd, cov_arg) = if let Some(w) = bw.as_deref_mut() {
            // For `BatchWorker`: pass `-1` / `None` on `k == 0` so `run_boot_with_batch_worker`
            // truncates/zeroes and attaches the worker's reused memfds; on `k > 0` pass the
            // reused fds directly so coverage and shm accumulate across boots without resetting.
            let shm_fd = if k == 0 { -1 } else { w.shm_fd()? };
            let cov_arg = if o.cfg.coverage && k > 0 {
                Some(w.coverage_fd()?)
            } else {
                None
            };
            (shm_fd, cov_arg)
        } else {
            (
                owned_shm.as_ref().unwrap().as_raw_fd(),
                owned_cov_fd.as_ref().map(|f| f.as_raw_fd()),
            )
        };
        let start = Start {
            k,
            root: root.as_deref(),
            seq0,
            vclock0,
            faults: cfg,
            deadline,
            log_used,
            shm: shm_fd,
            planner: planner.clone(),
            coverage: cov_arg,
        };
        let mut end = if let Some(w) = bw.as_deref_mut() {
            crate::launch::run_boot_with_batch_worker(
                o,
                bdir.as_deref(),
                cpu,
                no_personality,
                &start,
                w,
            )?
        } else {
            run_boot_with_worker(
                o,
                bdir.as_deref().unwrap(),
                cpu,
                no_personality,
                &start,
                worker.as_deref_mut(),
            )?
        };
        if let Some(bt) = end.timing.take() {
            profile_boots.push(bt);
        }
        let log_policy = if bdir.is_none() || o.cfg.observe {
            crate::launch::LogPolicy::Disk
        } else {
            bw.as_deref()
                .map_or(crate::launch::LogPolicy::Disk, |w| w.log_policy())
        };
        if bdir.is_none() || log_policy != crate::launch::LogPolicy::Disk {
            if let Some(w) = bw.as_deref() {
                faults.add_boot_bytes(w.boundary_log(), k, &end);
                if let Some(dir) = bdir.as_deref() {
                    match log_policy {
                        crate::launch::LogPolicy::MemfdCut { cut_over, cut_keep } => {
                            crate::log::write_cut_bytes(dir, w.boundary_log(), cut_over, cut_keep)?;
                        }
                        crate::launch::LogPolicy::MemfdLazy { cut_over, cut_keep }
                            if end.verdict.class == "crash" =>
                        {
                            // Multi-boot crash: flush this boot before the next boot reuses the memfd.
                            crate::log::write_cut_bytes(dir, w.boundary_log(), cut_over, cut_keep)?;
                        }
                        _ => {}
                    }
                }
            }
        } else if let Some(dir) = bdir.as_deref() {
            faults.add_boot(dir, k, &end);
        }
        if let (Some(n), Some(dir)) = (end.machines.as_mut(), out) {
            let works: Vec<&str> = o.cfg.machines.iter().map(|n| n.disk_path()).collect();
            // A post-crash tree that is not the next boot's is a Patina defect: reported as
            // the self-check's failure, beside the run's own outcome.
            if let Err(e) = machine_crashes(dir, n, &works, &mut faults, o.cfg.seed, o.fs_model) {
                crash_check.get_or_insert(e);
            }
        }
        log_used += end.log_bytes;
        digests.push(end.digest);
        traps += end.traps;
        switches += end.switches;
        for (a, b) in io.iter_mut().zip(end.io) {
            *a += b;
        }
        insn.add(&end.insn);
        crate::result::net_add(&mut net, &end.net);
        unix_sockets += end.unix_sockets;
        tmpfs_full += end.tmpfs_full;
        passive_sdk_dropped += end.passive_sdk_dropped;
        shadow_bytes = shadow_bytes.max(end.shadow_bytes);
        sdk.add(end.sdk);
        // Where the faults began and ended holds for the boots after them.
        cfg.fault_after_seq = end.fault_after_seq;
        cfg.fault_until_seq = end.fault_until_seq;
        if end.settle[0] != 0 {
            settle = end.settle;
        }
        // Probes run at the first boot only: its times are the run's.
        if k == 0 {
            ready_ns = end.ready_ns;
        }
        for (a, b) in sched.iter_mut().zip(end.sched) {
            *a += b;
        }
        for (a, b) in plans.iter_mut().zip(end.plans) {
            *a += b;
        }
        images.add(end.compute_images);
        for (i, (a, b)) in compute.iter_mut().zip(end.compute).enumerate() {
            // [1] is the kinds named, a bit set.
            *a = if i == 1 { *a | b } else { *a + b };
        }
        for r in end.refused {
            if !refused.contains(&r) {
                refused.push(r);
            }
        }
        for m in end.missing {
            if !missing.contains(&m) {
                missing.push(m);
            }
        }
        if end.verdict.class != "crash" {
            // With crashes on, the operation log checks itself: replaying it must give the
            // live tree of every boot. A difference is a tracker bug, reported next to
            // the run's outcome (`result::run_exit`), which stays the program's own.
            let verdict = end.verdict;
            let self_check = out
                .filter(|_| o.plan.faults.crash_kind != CRASH_NONE || !o.cfg.machines.is_empty())
                .map(|dir| match crash_check.take() {
                    Some(e) => Err(format!("operation log self-check: {e}")),
                    None => self_check(dir),
                });
            let digest = if digests.len() == 1 {
                format!("{:016x}", digests[0])
            } else {
                let b: Vec<u8> = digests.iter().flat_map(|d| d.to_le_bytes()).collect();
                format!("{:016x}", proto::rec::hash_bytes(0x696e_6361_726e, &b))
            };
            let coverage = if o.cfg.coverage {
                let cov_images = planner
                    .as_deref()
                    .map(|p| match bw.as_deref() {
                        Some(w) => w.coverage_images(p),
                        None => p.cov_reported(),
                    })
                    .unwrap_or_default();
                if let Some(w) = bw.as_deref() {
                    let bytes = w.coverage_bytes();
                    let mut rep = match virgin.as_mut() {
                        Some(v) => v.extract_slice(bytes, cov_mode, no_mark_virgin),
                        None => extract_coverage_with_seen(bytes, None),
                    };
                    finalize_coverage(&mut rep, bytes, &cov_images, out)?;
                    Some(rep)
                } else {
                    owned_cov_fd
                        .as_ref()
                        .map(|f| {
                            read_coverage_with_mode(
                                f.as_raw_fd(),
                                cov_mode,
                                virgin.as_mut(),
                                no_mark_virgin,
                                &cov_images,
                                out,
                            )
                        })
                        .transpose()?
                }
            } else {
                None
            };
            let (fault_keys, interleaving_keys) = faults.feedback_keys();
            let cmplog_tokens = if o.cfg.cmplog {
                bw.as_deref()
                    .map(|w| extract_cmplog_tokens(w.cmplog_bytes()))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            return Ok(BatchRunOutput {
                end: RunEnd {
                    verdict,
                    seed: o.cfg.seed,
                    boots: k + 1,
                    digest,
                    traps,
                    switches,
                    refused,
                    missing: crate::launch::not_in_sandbox(o, &missing),
                    wall_ms: t0.elapsed().as_millis() as u64,
                    crashes,
                    faults: faults.json(&o.plan, &net),
                    io,
                    insn,
                    net,
                    unix_sockets,
                    tmpfs: [o.cfg.tmpfs_bytes, tmpfs_full],
                    shadow_bytes,
                    sdk,
                    sched: crate::result::SchedCounts {
                        pause_sites: insn.patched[proto::insn::SiteKind::Pause as usize],
                        stats: sched,
                    },
                    compute: crate::result::ComputeCounts {
                        hellos: compute[0],
                        events: compute[2],
                        switches: compute[3],
                        deadline_stops: compute[4],
                        gap: o.plan.compute_gap,
                        images,
                    },
                    check: None,
                    rules: None,
                    passive_sdk_dropped,
                    ok_exit: o.cfg.ok_exit.clone(),
                    rewrite: planner.as_ref().map(|p| crate::result::RewriteReport {
                        images: p.images(),
                        plans,
                        walk: o.plan.compute_walk,
                    }),
                    self_check,
                    machines: end.machines.clone(),
                    ready: o.cfg.has_ready().then(|| {
                        let names: Vec<String> = std::iter::once("main".to_string())
                            .chain(o.cfg.machines.iter().map(|m| m.name.clone()))
                            .collect();
                        crate::result::ready_json(&names, &ready_ns)
                    }),
                    settle: (settle[0] != 0).then_some(settle),
                    planner_span,
                    profile_boots,
                    coverage,
                },
                fault_keys,
                interleaving_keys,
                cmplog_tokens,
            });
        }
        let bdir = bdir
            .as_deref()
            .ok_or_else(|| "crash verdict in ephemeral run".to_string())?;
        let (kind, seq, vclock) = crash_detail(&end.verdict.detail)
            .ok_or_else(|| format!("bad crash verdict: {}", end.verdict.detail))?;
        let machine = cfg.crash_kind == CRASH_MACHINE;
        let t_tree = crate::launch::mono_ns();
        let tree = next_tree(bdir, machine, o.cfg.seed, seq, o.fs_model)?;
        let t_written = crate::launch::mono_ns();
        let post = bdir.join("post-crash");
        tree.write_dir(&post)
            .map_err(|e| format!("{}: {e}", post.display()))?;
        let carry_shm_fd = if let Some(w) = bw.as_deref_mut() {
            w.shm_fd()?
        } else {
            owned_shm.as_ref().unwrap().as_raw_fd()
        };
        crate::sup::crash::carry_times(carry_shm_fd, &tree.times())?;
        let t_digest = crate::launch::mono_ns();
        let mut c = json!({
            "boot": k + 1,
            "kind": kind,
            "seq": seq,
            "point": end.crash_points,
            "vclock_ns": vclock,
            "tree_digest": tree.digest(),
            "paths": tree.nodes.len(),
        });
        let mut what = None;
        if machine {
            c["model"] = json!(o.fs_model.name());
            let live = Tree::read_archive(&bdir.join("live.tree"))?;
            what = Some(lost(&live, &tree, o.cfg.disk_path()));
        }
        crashes.push(c);
        faults.add_crash(k, &kind, seq, end.crash_points, vclock, what);
        if std::env::var_os("PATINA_TEST_TIMING").is_some() {
            // the launcher's crash work: build the next tree, write it, digest it.
            eprintln!(
                "patina-timing crash boot={} tree={t_tree} written={t_written} digest={t_digest} end={}",
                k + 1,
                crate::launch::mono_ns()
            );
        }
        // The next boot.
        root = Some(post);
        seq0 = end.seq;
        let (lo, hi) = o.plan.restart_gap_ns;
        let draw = proto::draw(o.cfg.seed, proto::Stream::Crash, 0x7265_626f_6f74 ^ k);
        let gap = lo + if hi > lo { draw % (hi - lo) } else { 0 };
        vclock0 = end.vclock_ns.max(vclock) + gap;
        if cfg.crash_at != 0 {
            // An `-at` crash fires once.
            cfg.crash_kind = CRASH_NONE;
            cfg.crash_at = 0;
        }
        k += 1;
    }
}

/// How edge-coverage hashes are reported for a run (`--coverage=full|new`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoverageMode {
    /// Emit all hit `(edge_idx, hit_bucket)` hashes from this run (default, backward compatible).
    #[default]
    Full,
    /// AFL-style virgin-map filtering: emit only `(edge_idx, hit_bucket)` hashes not previously
    /// seen by this worker, and mark them seen in the worker's `VirginMap`.
    New,
}

impl CoverageMode {
    pub fn parse(s: &str) -> Res<CoverageMode> {
        match s {
            "" | "full" => Ok(CoverageMode::Full),
            "new" => Ok(CoverageMode::New),
            other => Err(format!("--coverage: expected full or new, not {other}")),
        }
    }
}

/// Per-worker AFL-style virgin map for `--coverage=new`.
///
/// Tracks which `(edge_idx, hit_bucket)` pairs (`bucket` in `1..=8`) have already been observed
/// by this worker: bit `bucket - 1` of `seen[idx]` is set once `(idx, bucket)` is emitted.
/// Also owns a reusable 1 MiB scratch buffer so `pread`-based extraction avoids a per-run
/// 1 MiB heap allocation.
pub struct VirginMap {
    seen: Box<[u8; proto::plan::COVERAGE_SIZE as usize]>,
    scratch: Box<[u8; proto::plan::COVERAGE_SIZE as usize]>,
}

impl Default for VirginMap {
    fn default() -> Self {
        Self::new()
    }
}

impl VirginMap {
    pub fn new() -> Self {
        let len = proto::plan::COVERAGE_SIZE as usize;
        Self {
            seen: vec![0u8; len].into_boxed_slice().try_into().unwrap(),
            scratch: vec![0u8; len].into_boxed_slice().try_into().unwrap(),
        }
    }

    #[allow(dead_code)]
    pub fn reset(&mut self) {
        self.seen.fill(0);
    }

    #[allow(dead_code)]
    pub fn seen_count(&self) -> u64 {
        self.seen.iter().map(|b| b.count_ones() as u64).sum()
    }

    /// Extract coverage directly from an in-memory bitmap slice (e.g. persistently mmapped
    /// `cov` memfd in ephemeral mode), updating `seen` when `mode == CoverageMode::New`.
    #[allow(dead_code)]
    pub fn extract_slice(
        &mut self,
        buf: &[u8],
        mode: CoverageMode,
    ) -> crate::result::CoverageReport {
        self.extract_slice_opts(buf, mode, false)
    }

    /// Like [`Self::extract_slice`], with `no_mark_virgin`: when `true`, checks novelty against
    /// `seen` without mutating `seen`.
    pub fn extract_slice_opts(
        &mut self,
        buf: &[u8],
        mode: CoverageMode,
        no_mark_virgin: bool,
    ) -> crate::result::CoverageReport {
        match (mode, no_mark_virgin) {
            (CoverageMode::Full, _) => extract_coverage_with_seen(buf, None),
            (CoverageMode::New, false) => extract_coverage_with_seen(buf, Some(&mut self.seen[..])),
            (CoverageMode::New, true) => extract_coverage_readonly(buf, &self.seen[..]),
        }
    }

    /// Read a coverage bitmap fd into the reusable scratch buffer and extract coverage.
    #[allow(dead_code)]
    pub fn read_fd(&mut self, fd: RawFd, mode: CoverageMode) -> Res<crate::result::CoverageReport> {
        self.read_fd_opts(fd, mode, false)
    }

    /// Like [`Self::read_fd`], with `no_mark_virgin`.
    pub fn read_fd_opts(
        &mut self,
        fd: RawFd,
        mode: CoverageMode,
        no_mark_virgin: bool,
    ) -> Res<crate::result::CoverageReport> {
        pread_coverage(fd, &mut *self.scratch)?;
        Ok(match (mode, no_mark_virgin) {
            (CoverageMode::Full, _) => extract_coverage_with_seen(&*self.scratch, None),
            (CoverageMode::New, false) => {
                extract_coverage_with_seen(&*self.scratch, Some(&mut self.seen[..]))
            }
            (CoverageMode::New, true) => extract_coverage_readonly(&*self.scratch, &self.seen[..]),
        })
    }
}

/// Process-wide atomic AFL-style virgin map backed by a 1 MiB `memfd` (`--shared-virgin`).
///
/// Shared across all `-j N` batch workers via `Arc<SharedVirginMap>` so duplicate `(edge_idx,
/// hit_bucket)` discoveries on different workers are deduplicated lock-free without allocating
/// per-worker 1 MiB virgin maps. Hot already-seen edges take a relaxed atomic read only (zero
/// cacheline writes).
pub struct SharedVirginMap {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
}

// SAFETY: `SharedVirginMap` accesses its mmap'd `memfd` exclusively through atomic operations
// (`AtomicU8`) and unmaps it only in `Drop` when the last `Arc` is dropped.
unsafe impl Send for SharedVirginMap {}
unsafe impl Sync for SharedVirginMap {}

impl Drop for SharedVirginMap {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

impl SharedVirginMap {
    /// Allocate a zeroed 1 MiB `memfd` and `MAP_SHARED` mapping for atomic virgin-map updates.
    pub fn new() -> Res<Self> {
        let len = proto::plan::COVERAGE_SIZE as usize;
        let name = std::ffi::CString::new("patina-virgin").unwrap();
        let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if raw_fd < 0 {
            return Err(format!(
                "memfd_create(patina-virgin): {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } < 0 {
            return Err(format!(
                "ftruncate(patina-virgin, {len}): {}",
                std::io::Error::last_os_error()
            ));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!(
                "mmap(patina-virgin, {len}): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            fd,
            ptr: ptr as *mut u8,
            len,
        })
    }

    #[allow(dead_code)]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline]
    fn atomics(&self) -> &[AtomicU8] {
        // SAFETY: `self.ptr` is page-aligned (`mmap`), valid for `self.len` bytes, and
        // `AtomicU8` has identical size and alignment (1 byte) to `u8`.
        unsafe { std::slice::from_raw_parts(self.ptr as *const AtomicU8, self.len) }
    }

    #[allow(dead_code)]
    pub fn reset(&self) {
        for slot in self.atomics() {
            slot.store(0, Ordering::Relaxed);
        }
    }

    #[allow(dead_code)]
    pub fn seen_count(&self) -> u64 {
        self.atomics()
            .iter()
            .map(|b| b.load(Ordering::Relaxed).count_ones() as u64)
            .sum()
    }

    /// Extract coverage from `buf` against this shared atomic virgin map.
    ///
    /// - `CoverageMode::Full`: emits all hit edges without touching the shared map.
    /// - `CoverageMode::New` with `no_mark_virgin == false`: atomically sets newly discovered
    ///   `(edge_idx, bucket)` bits via `fetch_or(bit, Relaxed)` after a fast relaxed-load check,
    ///   guaranteeing each `(edge_idx, bucket)` is reported at most once across `-j N` workers.
    /// - `CoverageMode::New` with `no_mark_virgin == true`: emits edges not yet set in the shared
    ///   map without mutating any bit.
    pub fn extract_slice(
        &self,
        buf: &[u8],
        mode: CoverageMode,
        no_mark_virgin: bool,
    ) -> crate::result::CoverageReport {
        if mode == CoverageMode::Full {
            return extract_coverage_with_seen(buf, None);
        }
        extract_coverage_atomic(buf, self.atomics(), no_mark_virgin)
    }

    /// Read a coverage bitmap fd into `scratch` (growing it lazily to `COVERAGE_SIZE`) and
    /// extract coverage against this shared atomic virgin map.
    pub fn read_fd(
        &self,
        fd: RawFd,
        scratch: &mut Vec<u8>,
        mode: CoverageMode,
        no_mark_virgin: bool,
    ) -> Res<crate::result::CoverageReport> {
        let len = proto::plan::COVERAGE_SIZE as usize;
        if scratch.len() != len {
            scratch.resize(len, 0);
        }
        pread_coverage(fd, scratch)?;
        Ok(self.extract_slice(scratch, mode, no_mark_virgin))
    }
}

/// Active virgin-map state for a batch worker (either per-worker local or shared `-j N` memfd).
pub enum VirginState<'a> {
    Local(&'a mut VirginMap),
    Shared {
        map: &'a SharedVirginMap,
        scratch: &'a mut Vec<u8>,
    },
}

impl VirginState<'_> {
    pub fn extract_slice(
        &mut self,
        buf: &[u8],
        mode: CoverageMode,
        no_mark_virgin: bool,
    ) -> crate::result::CoverageReport {
        match self {
            VirginState::Local(v) => v.extract_slice_opts(buf, mode, no_mark_virgin),
            VirginState::Shared { map, .. } => map.extract_slice(buf, mode, no_mark_virgin),
        }
    }

    pub fn read_fd(
        &mut self,
        fd: RawFd,
        mode: CoverageMode,
        no_mark_virgin: bool,
    ) -> Res<crate::result::CoverageReport> {
        match self {
            VirginState::Local(v) => v.read_fd_opts(fd, mode, no_mark_virgin),
            VirginState::Shared { map, scratch } => map.read_fd(fd, scratch, mode, no_mark_virgin),
        }
    }

    pub fn scratch_slice(&self) -> &[u8] {
        match self {
            VirginState::Local(v) => &*v.scratch,
            VirginState::Shared { scratch, .. } => scratch.as_slice(),
        }
    }
}

/// Branchless lookup table mapping a raw hit count `0..=255` to its AFL bucket (`0..=8`).
const BUCKET_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = proto::guest_profile::hit_bucket(i as u8);
        i += 1;
    }
    t
};

fn pread_coverage(fd: std::os::fd::RawFd, buf: &mut [u8]) -> Res<()> {
    let mut off = 0usize;
    while off < buf.len() {
        let r = unsafe {
            libc::pread(
                fd,
                buf[off..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - off,
                off as i64,
            )
        };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("read coverage bitmap: {e}"));
        }
        if r == 0 {
            buf[off..].fill(0);
            break;
        }
        off += r as usize;
    }
    Ok(())
}

/// Collision-free FNV-1a 64-bit hash for a `(edge_idx, hit_bucket)` pair across the full
/// `proto::plan::COVERAGE_SIZE` (1 MiB in Plan v3) bitmap. Preserves exact compatibility with
/// `proto::guest_profile::edge_hash` for indices `<= u16::MAX`.
#[inline]
pub const fn coverage_edge_hash(edge_idx: u32, bucket: u8) -> u64 {
    if edge_idx <= u16::MAX as u32 {
        proto::guest_profile::edge_hash(edge_idx as u16, bucket)
    } else {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        h ^= (edge_idx & 0xff) as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= ((edge_idx >> 8) & 0xff) as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= ((edge_idx >> 16) & 0xff) as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= ((edge_idx >> 24) & 0xff) as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= bucket as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h
    }
}

/// Fast SIMD-accelerated scan of a 256-byte aligned/unaligned block: returns `true` iff any byte
/// in `p[0..256]` is non-zero.
#[inline(always)]
unsafe fn any_nonzero_256(p: *const u8) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;
        let mut a = vorrq_u8(vld1q_u8(p), vld1q_u8(p.add(16)));
        let mut b = vorrq_u8(vld1q_u8(p.add(32)), vld1q_u8(p.add(48)));
        let mut c = vorrq_u8(vld1q_u8(p.add(64)), vld1q_u8(p.add(80)));
        let mut d = vorrq_u8(vld1q_u8(p.add(96)), vld1q_u8(p.add(112)));
        a = vorrq_u8(a, vorrq_u8(vld1q_u8(p.add(128)), vld1q_u8(p.add(144))));
        b = vorrq_u8(b, vorrq_u8(vld1q_u8(p.add(160)), vld1q_u8(p.add(176))));
        c = vorrq_u8(c, vorrq_u8(vld1q_u8(p.add(192)), vld1q_u8(p.add(208))));
        d = vorrq_u8(d, vorrq_u8(vld1q_u8(p.add(224)), vld1q_u8(p.add(240))));
        let o = vorrq_u8(vorrq_u8(a, b), vorrq_u8(c, d));
        vmaxvq_u32(vreinterpretq_u32_u8(o)) != 0
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut acc0 = 0u64;
        let mut acc1 = 0u64;
        let mut acc2 = 0u64;
        let mut acc3 = 0u64;
        let mut i = 0usize;
        while i < 256 {
            acc0 |= (p.add(i) as *const u64).read_unaligned();
            acc1 |= (p.add(i + 8) as *const u64).read_unaligned();
            acc2 |= (p.add(i + 16) as *const u64).read_unaligned();
            acc3 |= (p.add(i + 24) as *const u64).read_unaligned();
            i += 32;
        }
        (acc0 | acc1 | acc2 | acc3) != 0
    }
}

/// Fast SIMD-accelerated scan of a coverage bitmap (1 MiB in Plan v3).
/// Skips empty 256-byte regions via NEON / unrolled word OR-reductions and drills down to 8-byte
/// words only on non-zero regions, avoiding hashing/allocating already-seen `(edge_idx, bucket)`
/// pairs when `seen` is `Some`.
pub fn extract_coverage_with_seen(
    buf: &[u8],
    mut seen: Option<&mut [u8]>,
) -> crate::result::CoverageReport {
    let mut edges_hit = 0u64;
    let mut total_hits = 0u64;
    let mut edge_hashes = Vec::new();

    #[inline(always)]
    fn load_u64(b: &[u8], off: usize) -> u64 {
        unsafe { (b.as_ptr().add(off) as *const u64).read_unaligned() }
    }

    let blocks256 = buf.len() / 256;
    let base_ptr = buf.as_ptr();
    match seen.as_deref_mut() {
        Some(seen) => {
            for blk in 0..blocks256 {
                let off256 = blk * 256;
                if unsafe { !any_nonzero_256(base_ptr.add(off256)) } {
                    continue;
                }
                let s = &buf[off256..off256 + 256];
                for w in 0..32 {
                    let woff = w * 8;
                    if load_u64(s, woff) == 0 {
                        continue;
                    }
                    let base = off256 + woff;
                    for (j, &hits) in s[woff..woff + 8].iter().enumerate() {
                        if hits == 0 {
                            continue;
                        }
                        edges_hit += 1;
                        total_hits += hits as u64;
                        let idx = base + j;
                        let bucket = BUCKET_LUT[hits as usize];
                        let bit = 1u8 << (bucket - 1);
                        let slot = &mut seen[idx];
                        if (*slot & bit) == 0 {
                            *slot |= bit;
                            edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
                        }
                    }
                }
            }
        }
        None => {
            for blk in 0..blocks256 {
                let off256 = blk * 256;
                if unsafe { !any_nonzero_256(base_ptr.add(off256)) } {
                    continue;
                }
                let s = &buf[off256..off256 + 256];
                for w in 0..32 {
                    let woff = w * 8;
                    if load_u64(s, woff) == 0 {
                        continue;
                    }
                    let base = off256 + woff;
                    for (j, &hits) in s[woff..woff + 8].iter().enumerate() {
                        if hits == 0 {
                            continue;
                        }
                        edges_hit += 1;
                        total_hits += hits as u64;
                        let idx = base + j;
                        let bucket = BUCKET_LUT[hits as usize];
                        edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
                    }
                }
            }
        }
    }

    let rem_base = blocks256 * 256;
    for (off, &hits) in buf[rem_base..].iter().enumerate() {
        if hits == 0 {
            continue;
        }
        edges_hit += 1;
        total_hits += hits as u64;
        let idx = rem_base + off;
        let bucket = BUCKET_LUT[hits as usize];
        if let Some(seen) = seen.as_deref_mut() {
            let bit = 1u8 << (bucket - 1);
            let slot = &mut seen[idx];
            if (*slot & bit) == 0 {
                *slot |= bit;
                edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
            }
        } else {
            edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
        }
    }

    crate::result::CoverageReport {
        edges_hit,
        total_hits,
        edge_hashes,
        ..Default::default()
    }
}

/// Read-only virgin-map scan (`no_mark_virgin == true` on local `VirginMap`): emits every hit
/// `(edge_idx, bucket)` not yet set in `seen`, without mutating `seen`.
fn extract_coverage_readonly(buf: &[u8], seen: &[u8]) -> crate::result::CoverageReport {
    let mut edges_hit = 0u64;
    let mut total_hits = 0u64;
    let mut edge_hashes = Vec::new();

    #[inline(always)]
    fn load_u64(b: &[u8], off: usize) -> u64 {
        unsafe { (b.as_ptr().add(off) as *const u64).read_unaligned() }
    }

    let blocks256 = buf.len() / 256;
    let base_ptr = buf.as_ptr();
    for blk in 0..blocks256 {
        let off256 = blk * 256;
        if unsafe { !any_nonzero_256(base_ptr.add(off256)) } {
            continue;
        }
        let s = &buf[off256..off256 + 256];
        for w in 0..32 {
            let woff = w * 8;
            if load_u64(s, woff) == 0 {
                continue;
            }
            let base = off256 + woff;
            for (j, &hits) in s[woff..woff + 8].iter().enumerate() {
                if hits == 0 {
                    continue;
                }
                edges_hit += 1;
                total_hits += hits as u64;
                let idx = base + j;
                let bucket = BUCKET_LUT[hits as usize];
                let bit = 1u8 << (bucket - 1);
                if (seen[idx] & bit) == 0 {
                    edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
                }
            }
        }
    }

    let rem_base = blocks256 * 256;
    for (off, &hits) in buf[rem_base..].iter().enumerate() {
        if hits == 0 {
            continue;
        }
        edges_hit += 1;
        total_hits += hits as u64;
        let idx = rem_base + off;
        let bucket = BUCKET_LUT[hits as usize];
        let bit = 1u8 << (bucket - 1);
        if (seen[idx] & bit) == 0 {
            edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
        }
    }

    crate::result::CoverageReport {
        edges_hit,
        total_hits,
        edge_hashes,
        ..Default::default()
    }
}

/// Lock-free SIMD-accelerated scan against a shared atomic virgin map (`SharedVirginMap`).
/// Uses a fast relaxed read first so hot already-seen edges never dirty shared cache lines.
fn extract_coverage_atomic(
    buf: &[u8],
    seen: &[AtomicU8],
    no_mark_virgin: bool,
) -> crate::result::CoverageReport {
    let mut edges_hit = 0u64;
    let mut total_hits = 0u64;
    let mut edge_hashes = Vec::new();

    #[inline(always)]
    fn load_u64(b: &[u8], off: usize) -> u64 {
        unsafe { (b.as_ptr().add(off) as *const u64).read_unaligned() }
    }

    let blocks256 = buf.len() / 256;
    let base_ptr = buf.as_ptr();
    if no_mark_virgin {
        for blk in 0..blocks256 {
            let off256 = blk * 256;
            if unsafe { !any_nonzero_256(base_ptr.add(off256)) } {
                continue;
            }
            let s = &buf[off256..off256 + 256];
            for w in 0..32 {
                let woff = w * 8;
                if load_u64(s, woff) == 0 {
                    continue;
                }
                let base = off256 + woff;
                for (j, &hits) in s[woff..woff + 8].iter().enumerate() {
                    if hits == 0 {
                        continue;
                    }
                    edges_hit += 1;
                    total_hits += hits as u64;
                    let idx = base + j;
                    let bucket = BUCKET_LUT[hits as usize];
                    let bit = 1u8 << (bucket - 1);
                    if (seen[idx].load(Ordering::Relaxed) & bit) == 0 {
                        edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
                    }
                }
            }
        }
    } else {
        for blk in 0..blocks256 {
            let off256 = blk * 256;
            if unsafe { !any_nonzero_256(base_ptr.add(off256)) } {
                continue;
            }
            let s = &buf[off256..off256 + 256];
            for w in 0..32 {
                let woff = w * 8;
                if load_u64(s, woff) == 0 {
                    continue;
                }
                let base = off256 + woff;
                for (j, &hits) in s[woff..woff + 8].iter().enumerate() {
                    if hits == 0 {
                        continue;
                    }
                    edges_hit += 1;
                    total_hits += hits as u64;
                    let idx = base + j;
                    let bucket = BUCKET_LUT[hits as usize];
                    let bit = 1u8 << (bucket - 1);
                    let slot = &seen[idx];
                    if (slot.load(Ordering::Relaxed) & bit) == 0
                        && (slot.fetch_or(bit, Ordering::Relaxed) & bit) == 0
                    {
                        edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
                    }
                }
            }
        }
    }

    let rem_base = blocks256 * 256;
    for (off, &hits) in buf[rem_base..].iter().enumerate() {
        if hits == 0 {
            continue;
        }
        edges_hit += 1;
        total_hits += hits as u64;
        let idx = rem_base + off;
        let bucket = BUCKET_LUT[hits as usize];
        let bit = 1u8 << (bucket - 1);
        let slot = &seen[idx];
        if (slot.load(Ordering::Relaxed) & bit) == 0
            && (no_mark_virgin || (slot.fetch_or(bit, Ordering::Relaxed) & bit) == 0)
        {
            edge_hashes.push(coverage_edge_hash(idx as u32, bucket));
        }
    }

    crate::result::CoverageReport {
        edges_hit,
        total_hits,
        edge_hashes,
        ..Default::default()
    }
}

/// Attach per-image relative site counts (`sites_hit / instrumented_sites`) to `rep` and,
/// when the run writes to an output directory `out`, persist `coverage.bin` for offline
/// `patina inspect coverage` symbol/DWARF resolution.
fn finalize_coverage(
    rep: &mut crate::result::CoverageReport,
    buf: &[u8],
    cov_images: &[crate::rewrite::cache::CoverageImage],
    out: Option<&Path>,
) -> Res<()> {
    if cov_images.is_empty() {
        return Ok(());
    }
    let stats = crate::coverage::compute_image_coverage(buf, cov_images);
    rep.instrumented_sites = stats.total_sites;
    rep.sites_hit = stats.total_sites_hit;
    rep.instrumented_edges = stats.total_edges;
    rep.slot_collisions = stats.slot_collisions;
    rep.images = stats.images;
    if let Some(dir) = out {
        crate::coverage::write_coverage_bin(dir, buf, cov_images)?;
    }
    Ok(())
}

/// Parse a raw 64 KiB `CMPLOG_MAP` snapshot into deduplicated compact byte tokens
/// (`2..=CMPLOG_VAL_MAX` bytes), skipping allocation when the ring header count is zero.
pub fn extract_cmplog_tokens(buf: &[u8]) -> Vec<Vec<u8>> {
    if buf.len() < proto::plan::CMPLOG_HEADER_BYTES {
        return Vec::new();
    }
    let count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if count == 0 {
        return Vec::new();
    }
    crate::rewrite::parse_cmplog_tokens(buf)
}

/// Read the edge-coverage bitmap accumulated across boots into a compact `CoverageReport`.
fn read_coverage_with_mode(
    fd: RawFd,
    mode: CoverageMode,
    virgin: Option<&mut VirginState<'_>>,
    no_mark_virgin: bool,
    cov_images: &[crate::rewrite::cache::CoverageImage],
    out: Option<&Path>,
) -> Res<crate::result::CoverageReport> {
    if let Some(v) = virgin {
        let mut rep = v.read_fd(fd, mode, no_mark_virgin)?;
        finalize_coverage(&mut rep, v.scratch_slice(), cov_images, out)?;
        return Ok(rep);
    }
    let mut buf = vec![0u8; proto::plan::COVERAGE_SIZE as usize];
    pread_coverage(fd, &mut buf)?;
    let mut rep = extract_coverage_with_seen(&buf, None);
    finalize_coverage(&mut rep, &buf, cov_images, out)?;
    Ok(rep)
}

/// Warm a shared `Planner` once for reuse across many runs (e.g. `patina batch`).
pub fn warm_planner(o: &Opts) -> Res<Option<crate::launcher::plans::Planner>> {
    if !o.cfg.preempt.points() {
        return Ok(None);
    }
    let mut p = crate::launcher::plans::Planner::new_with_coverage(
        crate::result::build()?,
        crate::rewrite::default_threads(),
        o.cfg.coverage,
    )
    .with_cmplog(o.cfg.cmplog);
    let filter = match o.cfg.coverage_filter.as_deref() {
        Some(spec) => crate::rewrite::cache::CoverageFilter::parse(spec),
        None => crate::rewrite::cache::CoverageFilter::default_sut_only(),
    };
    p = p.with_coverage_filter(filter);
    crate::rewrite::cache::warm_all(&p, &o.program.host);
    Ok(Some(p))
}

/// With load-time points, the run's plans: made for the program and the libraries it names
/// before the sandbox starts (on the CPUs this process may use, at most 8), the rest when the
/// runtime asks (`launcher::plans`).
fn planner(o: &Opts) -> Res<Option<std::sync::Arc<crate::launcher::plans::Planner>>> {
    Ok(warm_planner(o)?.map(std::sync::Arc::new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_mode_parse() {
        assert_eq!(CoverageMode::parse("").unwrap(), CoverageMode::Full);
        assert_eq!(CoverageMode::parse("full").unwrap(), CoverageMode::Full);
        assert_eq!(CoverageMode::parse("new").unwrap(), CoverageMode::New);
        assert!(CoverageMode::parse("bogus").is_err());
    }

    #[test]
    fn virgin_map_filters_already_seen_edges_and_tracks_buckets() {
        let mut vm = VirginMap::new();
        let mut bmp = vec![0u8; proto::plan::COVERAGE_SIZE as usize];
        bmp[0] = 1; // bucket 1
        bmp[17] = 5; // bucket 4
        bmp[65535] = 255; // bucket 8

        // Full mode emits all hit edges and does NOT mark virgin map.
        let full1 = vm.extract_slice(&bmp, CoverageMode::Full);
        assert_eq!(full1.edges_hit, 3);
        assert_eq!(full1.total_hits, 1 + 5 + 255);
        assert_eq!(full1.edge_hashes.len(), 3);
        assert_eq!(vm.seen_count(), 0);

        // First New mode run emits all 3 edges and marks them seen.
        let new1 = vm.extract_slice(&bmp, CoverageMode::New);
        assert_eq!(new1, full1);
        assert_eq!(vm.seen_count(), 3);

        // Second identical New mode run emits 0 edge_hashes (zero novelty) while keeping counts.
        let new2 = vm.extract_slice(&bmp, CoverageMode::New);
        assert_eq!(new2.edges_hit, 3);
        assert_eq!(new2.total_hits, 1 + 5 + 255);
        assert!(new2.edge_hashes.is_empty());
        assert_eq!(vm.seen_count(), 3);

        // Same edge in same bucket (count 6 is still bucket 4) produces no novelty;
        // same edge in NEW bucket (idx 0 count 2 -> bucket 2) and brand new edge (idx 1024 -> bucket 1)
        // produce exactly 2 new hashes.
        bmp[0] = 2; // bucket 2 (new for idx 0!)
        bmp[17] = 6; // still bucket 4 (already seen!)
        bmp[1024] = 1; // bucket 1 (new edge!)
        let new3 = vm.extract_slice(&bmp, CoverageMode::New);
        assert_eq!(new3.edges_hit, 4);
        assert_eq!(new3.total_hits, 2 + 6 + 1 + 255);
        assert_eq!(
            new3.edge_hashes,
            vec![
                proto::guest_profile::edge_hash(0, 2),
                proto::guest_profile::edge_hash(1024, 1),
            ]
        );
        assert_eq!(vm.seen_count(), 5);

        // Full mode after New mode still returns all 4 hit edges without altering virgin map.
        let full2 = vm.extract_slice(&bmp, CoverageMode::Full);
        assert_eq!(full2.edges_hit, 4);
        assert_eq!(full2.edge_hashes.len(), 4);
        assert_eq!(vm.seen_count(), 5);
    }

    #[test]
    fn virgin_map_read_fd_matches_extract_slice() {
        let name = std::ffi::CString::new("test-cov").unwrap();
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let mut bmp = vec![0u8; proto::plan::COVERAGE_SIZE as usize];
        bmp[8] = 3;
        bmp[9] = 16;
        bmp[4096] = 128;
        let written =
            unsafe { libc::pwrite(fd, bmp.as_ptr() as *const libc::c_void, bmp.len(), 0) };
        assert_eq!(written as usize, bmp.len());

        let mut vm1 = VirginMap::new();
        let mut vm2 = VirginMap::new();
        let r1 = vm1.read_fd(fd, CoverageMode::New).unwrap();
        let r2 = vm2.extract_slice(&bmp, CoverageMode::New);
        assert_eq!(r1, r2);
        let r1_again = vm1.read_fd(fd, CoverageMode::New).unwrap();
        assert!(r1_again.edge_hashes.is_empty());
        assert_eq!(r1_again.edges_hit, 3);
        unsafe { libc::close(fd) };
    }

    #[test]
    fn virgin_map_1mib_high_indices_collision_free_and_fast() {
        let len = proto::plan::COVERAGE_SIZE as usize;
        assert_eq!(len, 1 << 20, "Plan v3 coverage bitmap must be 1 MiB");

        let mut vm = VirginMap::new();
        let mut bmp = vec![0u8; len];
        let indices: [usize; 5] = [0, 65_535, 65_536, 524_288, len - 1];
        for &idx in &indices {
            bmp[idx] = 3; // bucket 3
        }

        let r1 = vm.extract_slice(&bmp, CoverageMode::New);
        assert_eq!(r1.edges_hit, indices.len() as u64);
        assert_eq!(r1.edge_hashes.len(), indices.len());
        let mut dedup = r1.edge_hashes.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(
            dedup.len(),
            indices.len(),
            "high 20-bit edge indices must not collide with low 16-bit indices"
        );
        // Low indices preserve exact compatibility with `proto::guest_profile::edge_hash`.
        assert_eq!(r1.edge_hashes[0], proto::guest_profile::edge_hash(0, 3));
        assert_eq!(
            r1.edge_hashes[1],
            proto::guest_profile::edge_hash(65_535, 3)
        );
        // Second scan emits 0 new hashes.
        let r2 = vm.extract_slice(&bmp, CoverageMode::New);
        assert!(r2.edge_hashes.is_empty());

        // Scan speed sanity check across 1 MiB (100 scans).
        let t0 = Instant::now();
        for _ in 0..100 {
            let r = vm.extract_slice(&bmp, CoverageMode::New);
            assert_eq!(r.edges_hit, indices.len() as u64);
        }
        let us_per_scan = t0.elapsed().as_secs_f64() * 1e6 / 100.0;
        eprintln!("1 MiB VirginMap scan: {us_per_scan:.2} us/scan");
        #[cfg(not(debug_assertions))]
        assert!(
            us_per_scan < 200.0,
            "1 MiB VirginMap scan too slow in release: {us_per_scan:.2} us"
        );
    }

    #[test]
    fn shared_virgin_map_dedup_across_4_threads_and_memfd_backing() {
        use std::sync::{Arc, Barrier};

        let shared = Arc::new(SharedVirginMap::new().expect("create shared virgin memfd"));
        assert!(shared.as_raw_fd() >= 0);
        assert_eq!(shared.seen_count(), 0);

        let len = proto::plan::COVERAGE_SIZE as usize;
        let barrier = Arc::new(Barrier::new(4));

        // 4 concurrent workers scan overlapping bitmaps:
        // - 200 shared edges (0..200) hit by ALL 4 threads
        // - 50 thread-exclusive edges per thread at high 20-bit indices (> 65536)
        // Total unique (edge_idx, bucket) pairs across all 4 threads = 200 + 4 * 50 = 400.
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let sv = Arc::clone(&shared);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut bmp = vec![0u8; len];
                for i in 0..200 {
                    bmp[i * 13] = 3; // bucket 3 (shared across all 4 threads)
                }
                let base = 100_000 + tid * 10_000;
                for i in 0..50 {
                    bmp[base + i * 7] = 5; // bucket 4 (exclusive to thread `tid`)
                }
                b.wait();
                let r1 = sv.extract_slice(&bmp, CoverageMode::New, false);
                // Second scan after marking must report 0 new hashes.
                let r2 = sv.extract_slice(&bmp, CoverageMode::New, false);
                assert!(r2.edge_hashes.is_empty());
                assert_eq!(r2.edges_hit, 250);
                r1.edge_hashes
            }));
        }

        let mut all_hashes = Vec::new();
        for h in handles {
            all_hashes.extend(h.join().unwrap());
        }
        assert_eq!(
            all_hashes.len(),
            400,
            "each unique (edge_idx, bucket) must be emitted exactly once across 4 threads"
        );
        all_hashes.sort_unstable();
        all_hashes.dedup();
        assert_eq!(all_hashes.len(), 400, "zero duplicate edge hashes allowed");
        assert_eq!(shared.seen_count(), 400);

        // Verify the underlying memfd reflects the atomic updates.
        let mut memfd_bytes = vec![0u8; len];
        pread_coverage(shared.as_raw_fd(), &mut memfd_bytes).unwrap();
        let memfd_bits: u64 = memfd_bytes.iter().map(|b| b.count_ones() as u64).sum();
        assert_eq!(memfd_bits, 400);
    }

    #[test]
    fn no_mark_virgin_leaves_local_and_shared_maps_untouched() {
        let len = proto::plan::COVERAGE_SIZE as usize;
        let mut bmp = vec![0u8; len];
        bmp[5] = 1; // bucket 1
        bmp[70_000] = 9; // bucket 5

        // Local VirginMap with no_mark_virgin = true.
        let mut local = VirginMap::new();
        let ro1 = local.extract_slice_opts(&bmp, CoverageMode::New, true);
        assert_eq!(ro1.edges_hit, 2);
        assert_eq!(ro1.edge_hashes.len(), 2);
        assert_eq!(
            local.seen_count(),
            0,
            "no_mark_virgin must not mutate local VirginMap"
        );

        // Second read-only scan still sees both edges as novel.
        let ro2 = local.extract_slice_opts(&bmp, CoverageMode::New, true);
        assert_eq!(ro2, ro1);
        assert_eq!(local.seen_count(), 0);

        // Normal marking scan consumes them.
        let mk = local.extract_slice_opts(&bmp, CoverageMode::New, false);
        assert_eq!(mk, ro1);
        assert_eq!(local.seen_count(), 2);

        // Subsequent read-only scan sees 0 novel edges.
        let ro3 = local.extract_slice_opts(&bmp, CoverageMode::New, true);
        assert!(ro3.edge_hashes.is_empty());
        assert_eq!(local.seen_count(), 2);

        // SharedVirginMap with no_mark_virgin = true.
        let shared = SharedVirginMap::new().unwrap();
        let sro1 = shared.extract_slice(&bmp, CoverageMode::New, true);
        assert_eq!(sro1, ro1);
        assert_eq!(
            shared.seen_count(),
            0,
            "no_mark_virgin must not mutate SharedVirginMap"
        );

        let sro2 = shared.extract_slice(&bmp, CoverageMode::New, true);
        assert_eq!(sro2, ro1);
        assert_eq!(shared.seen_count(), 0);

        let smk = shared.extract_slice(&bmp, CoverageMode::New, false);
        assert_eq!(smk, ro1);
        assert_eq!(shared.seen_count(), 2);

        let sro3 = shared.extract_slice(&bmp, CoverageMode::New, true);
        assert!(sro3.edge_hashes.is_empty());
        assert_eq!(shared.seen_count(), 2);
    }

    #[test]
    fn extract_cmplog_tokens_deduplicates_and_skips_trivial_or_equal_operands() {
        let mut buf = vec![0u8; proto::plan::CMPLOG_SIZE as usize];
        // Empty header -> empty tokens.
        assert!(extract_cmplog_tokens(&buf).is_empty());

        let write_entry = |buf: &mut [u8], i: usize, kind: u8, a: &[u8], b: &[u8]| {
            let base = proto::plan::CMPLOG_HEADER_BYTES + i * proto::plan::CMPLOG_ENTRY_BYTES;
            buf[base] = kind;
            buf[base + 1] = a.len() as u8;
            buf[base + 2] = b.len() as u8;
            buf[base + 8..base + 8 + a.len()].copy_from_slice(a);
            buf[base + 36..base + 36 + b.len()].copy_from_slice(b);
        };
        // Entry 0: differing 4-byte operands -> both kept.
        write_entry(
            &mut buf,
            0,
            proto::plan::CMPLOG_KIND_MEMCMP,
            b"MAG1",
            b"abcd",
        );
        // Entry 1: equal operands -> skipped.
        write_entry(
            &mut buf,
            1,
            proto::plan::CMPLOG_KIND_STRCMP,
            b"SAME",
            b"SAME",
        );
        // Entry 2: duplicate "MAG1" + trivial all-zero + new "TOKEN1" -> only "TOKEN1" added.
        write_entry(
            &mut buf,
            2,
            proto::plan::CMPLOG_KIND_STRNCMP,
            b"MAG1",
            &[0, 0, 0, 0],
        );
        write_entry(
            &mut buf,
            3,
            proto::plan::CMPLOG_KIND_STRCMP,
            b"TOKEN1",
            b"x",
        );

        buf[0..4].copy_from_slice(&4u32.to_le_bytes());
        buf[4..8].copy_from_slice(&4u32.to_le_bytes());

        let toks = extract_cmplog_tokens(&buf);
        assert_eq!(
            toks,
            vec![b"MAG1".to_vec(), b"abcd".to_vec(), b"TOKEN1".to_vec()]
        );
    }
}
