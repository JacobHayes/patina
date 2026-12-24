//! Plans for a run with load-time points: made on the host, once per file and patina build,
//! kept in the plan cache, and answered to the runtime by the launcher's broker
//! (`launcher::plans`, protocol in `proto::plan`).
//!
//! The cache is `$XDG_CACHE_HOME/patina/plans/` (default `~/.cache/patina/plans/`), on the host
//! only: no sandbox mounts it, and the runtime gets a read-only descriptor of one plan file at a
//! time from the broker. An entry is `<file SHA-256>-<build key>.plan`, the plan exactly as
//! `Plan::to_bytes` writes it, and `.ok` beside it: the plan file's inode, size and
//! change time when it was written and verified, and the SHA-256 of its bytes (the change time,
//! which no program can set back, moves with any write). A plan is
//! a cache, never an input: deleting one changes nothing but time.
//!
//! - A hit is checked cheaply: the header (magic, version, machine, the file's SHA-256, this
//!   build, the cell) and the length the header implies, and the plan file's identity against
//!   its `.ok`. A plan whose identity changed (anything wrote it) is hashed whole and used only
//!   if its bytes are still the ones verified; otherwise it is made again.
//! - A miss makes the plan (`make_plan`) and runs the independent verifier on it before it is
//!   written; a plan the verifier rejects is not used (the file runs unpatched, named in the
//!   report). Files that get no plan have a `.none` entry with the reason. A miss holds the
//!   entry's `.lock` (`flock`) while it makes the entry: another process that misses the same
//!   file waits for it and then finds the entry, so concurrent runs (a sweep's) make each plan
//!   once. The wait is bounded (`wait_bound`): a holder that is stopped, stuck or far slower
//!   than planning that file should be is named on stderr with the lock, and the waiter makes
//!   the plan itself, outside the cache (`bypassed`): the same bytes, written nowhere, so the
//!   entry has one writer. A plan is made on up to the planner's threads (`par`), the same
//!   bytes on any number.
//! - The SHA-256 of a file is kept under its identity (device, inode, size, change time) in
//!   `$XDG_CACHE_HOME/patina/sha256/`, as for programs (`config::sha256_file`).
//! - Size: at most `CACHE_MAX` bytes of plans; writing one that passes it removes the least
//!   recently used plans (by their `.ok`'s modification time, renewed at each use) down to
//!   three quarters of it, and any partly written plan whose writer is gone.
//! - Making plans that takes more than a moment says so once on stderr (`Notice`).

use super::elf::Elf;
use super::par::Par;
use super::plan::{CovSite, CELL, MAGIC, PAGE, VERSION};
use crate::cli::Res;
use proto::plan::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The plan cache's size bound.
pub const CACHE_MAX: u64 = 4 << 30;
/// Files larger than this get no plan (they would be read whole on the host).
pub const FILE_MAX: u64 = 1 << 30;

/// A name for a temporary file beside `p`, unique to this process and call.
fn tmp_name(p: &Path, ext: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    p.with_extension(format!("{ext}{}-{n}", std::process::id()))
}

/// One file the run mapped executable, for `result.json`'s `rewrite.images`.
#[derive(Clone, Debug)]
pub struct ImageReport {
    /// The path the runtime named (the program's view).
    pub path: String,
    pub sha256: String,
    /// The backing file's inode number when planned (`fstat` on the open fd).
    pub ino: u64,
    /// `planned`, or why not: `not-elf`, `refused`, `unverified`, `empty`, `changed` (written
    /// to while it was planned).
    pub status: &'static str,
    pub why: String,
    /// The plan's counts (`rewrite --plan`'s report): bytes of text, proven, extent and dark
    /// code, sites found and patched per class.
    pub counts: Vec<(String, u64)>,
    /// `hit`, `made`, `rebuilt` (an entry was found changed and made again), or `bypassed`
    /// (made here, outside the cache: another process held the entry past `wait_bound`).
    pub cache: &'static str,
    /// Wall time of making the plan (0 for a hit).
    pub ms: u64,
}

/// Per-image coverage filter (`--coverage-filter`). Filtered-out images still receive their
/// normal compute-only plan (never unplanned), while matching images receive `--coverage`
/// instrumentation (`PLAN_FLAG_COVERAGE`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoverageFilter {
    /// If non-empty, only images matching at least one include pattern receive coverage.
    pub include: Vec<String>,
    /// Images matching any exclude pattern receive compute-only plans (no coverage).
    pub exclude: Vec<String>,
}

/// Default system-library basename patterns excluded by `CoverageFilter::default_sut_only()`.
pub const DEFAULT_SYSLIB_EXCLUDES: &[&str] = &[
    "ld-linux*",
    "libc.so*",
    "libm.so*",
    "libpthread.so*",
    "libdl.so*",
    "librt.so*",
    "libgcc_s.so*",
    "libstdc++.so*",
    "libresolv.so*",
    "libnss_*",
];

impl CoverageFilter {
    /// Instrument every image (matches `--coverage-filter=*`).
    pub fn all() -> Self {
        Self::default()
    }

    /// Default SUT-focused coverage filter: excludes standard system libraries (`libc`, `libm`,
    /// `ld-linux`, `libpthread`, `libdl`, `librt`, `libgcc_s`, `libstdc++`, `libresolv`,
    /// `libnss_*`) so coverage bitmaps, plan-build time, and static dictionaries stay focused on the SUT.
    pub fn default_sut_only() -> Self {
        Self {
            include: vec![],
            exclude: DEFAULT_SYSLIB_EXCLUDES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }

    /// True if `path` matches one of the default excluded system libraries.
    pub fn is_default_syslib(path: &str) -> bool {
        let base = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path);
        DEFAULT_SYSLIB_EXCLUDES
            .iter()
            .any(|pat| glob_match(pat, base) || glob_match(pat, path))
    }

    /// Parse a comma-separated filter spec: patterns prefixed with `!` exclude matching images;
    /// other patterns form an include allowlist. Empty or `"all"` matches every image.
    /// Patterns support `*` wildcards and match against both basename and full path.
    pub fn parse(spec: &str) -> Self {
        let mut out = Self::default();
        for raw in spec.split(',') {
            let s = raw.trim();
            if s.is_empty() || s == "all" || s == "*" {
                continue;
            }
            if let Some(ex) = s.strip_prefix('!') {
                let ex = ex.trim();
                if !ex.is_empty() {
                    out.exclude.push(ex.to_string());
                }
            } else {
                out.include.push(s.to_string());
            }
        }
        out
    }

    /// True if an image at `path` should receive `--coverage` instrumentation.
    pub fn matches(&self, path: &str) -> bool {
        let base = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path);
        let hits = |pat: &str| glob_match(pat, base) || glob_match(pat, path);
        if !self.include.is_empty() && !self.include.iter().any(|p| hits(p)) {
            return false;
        }
        if self.exclude.iter().any(|p| hits(p)) {
            return false;
        }
        true
    }
}

fn glob_match(pat: &str, text: &str) -> bool {
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(sp) = star {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Coverage-instrumented image metadata tracked by `Planner` for relative coverage reporting.
#[derive(Clone, Debug)]
pub struct CoverageImage {
    pub path: String,
    pub sha256: String,
    pub sites: Arc<Vec<CovSite>>,
}

/// What the broker answers for one file.
#[derive(Clone)]
enum Entry {
    Plan {
        file: Arc<File>,
        hdr: [u64; REPLY_WORDS],
        /// (link address, file offset, file size) of each load segment.
        loads: Arc<Vec<(u64, u64, u64)>>,
        /// Host-only static auto-dictionary tokens.
        dict: Arc<Vec<Vec<u8>>>,
        /// Host-only coverage site table (non-empty when planned with `PLAN_FLAG_COVERAGE`).
        cov_sites: Arc<Vec<CovSite>>,
        report: ImageReport,
    },
    None(u64, ImageReport),
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Key {
    dev: u64,
    ino: u64,
    size: u64,
    ctime: (i64, i64),
}

fn key(m: &fs::Metadata) -> Key {
    Key {
        dev: m.dev(),
        ino: m.ino(),
        size: m.size(),
        ctime: (m.ctime(), m.ctime_nsec()),
    }
}

/// The run's plans: the cache, and what this process has answered already.
pub struct Planner {
    dir: PathBuf,
    build: String,
    coverage: bool,
    cmplog: bool,
    filter: CoverageFilter,
    par: Par,
    notice: Arc<Notice>,
    known: KnownPlans,
    /// True for per-run views created via `session()` / `session_with_config()` from a shared
    /// pre-warmed `Planner` (`patina sweep`, `patina batch`). Entries already present in `known`
    /// were warmed before the run (or by an earlier run), so hitting `known` reports `cache: "hit"`
    /// rather than attributing the earlier `"made"`/`"rebuilt"` build to every subsequent run.
    is_session: bool,
    /// Files the runtime asked for, in the order first asked.
    reported: Mutex<Vec<ImageReport>>,
    /// Coverage-instrumented files the runtime asked for in this session, in first-seen order.
    cov_reported: Mutex<Vec<CoverageImage>>,
    seen: Mutex<std::collections::HashSet<(Key, bool, bool)>>,
}

type KnownPlans = Arc<Mutex<HashMap<(Key, bool, bool), Entry>>>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn le(d: &[u8], o: usize, n: usize) -> u64 {
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(&d[o..o + n]);
    u64::from_le_bytes(v)
}

/// The fixed part of a Plan header: magic 8, version 4, machine|flags 4, SHA-256 32, cell,
/// trampolines' address and span 8 each, then counts of page runs, trampoline runs, sites,
/// entries, baked scans, counts, build bytes, dict tokens, and coverage sites, 4 each (108 bytes).
const FIXED: usize = 108;

/// Check the header of the plan file `f` (length `len`) for the file `sha` and build `build`,
/// and find what the runtime needs: the reply's words but `R_STATUS` and `R_VADDR`, where
/// the counts+dict+cov_sites start, and `(nc, nd, ncov)`.
fn header(
    f: &File,
    len: u64,
    sha: &[u8; 32],
    build: &str,
    coverage: bool,
    cmplog: bool,
) -> Res<([u64; REPLY_WORDS], u64, u32, u32, u32)> {
    let mut h = [0u8; FIXED];
    f.read_exact_at(&mut h, 0).map_err(|e| e.to_string())?;
    let (np, nt, ns, ne, nsc, nc, nb, nd, ncov) = (
        le(&h, 72, 4),
        le(&h, 76, 4),
        le(&h, 80, 4),
        le(&h, 84, 4),
        le(&h, 88, 4),
        le(&h, 92, 4) as u32,
        le(&h, 96, 4),
        le(&h, 100, 4) as u32,
        le(&h, 104, 4) as u32,
    );
    let span = le(&h, 64, 8);
    let machine_flags = le(&h, 12, 4);
    let machine = machine_flags & 0xffff;
    let flags = (machine_flags >> 16) as u16;
    if &h[..8] != MAGIC
        || le(&h, 8, 4) != VERSION as u64
        || machine != super::HOST_MACHINE as u64
        || flags & !PLAN_FLAGS_KNOWN != 0
        || (flags & PLAN_FLAG_COVERAGE != 0) != coverage
        || (flags & PLAN_FLAG_CMPLOG != 0) != cmplog
        || h[16..48] != sha[..]
        || le(&h, 48, 8) != CELL
        || nb != build.len() as u64
        || np + nt > len / PAGE
        || ns > len
        || ne > len
        || nsc > len
        || !span.is_multiple_of(PAGE)
    {
        return Err("header".into());
    }
    let mut rest = vec![0u8; nb as usize + RUN_BYTES * (np + nt) as usize];
    f.read_exact_at(&mut rest, FIXED as u64)
        .map_err(|e| e.to_string())?;
    if &rest[..nb as usize] != build.as_bytes() {
        return Err("build".into());
    }
    let runs = FIXED as u64 + nb;
    let truns = runs + (RUN_BYTES as u64) * np;
    let sites = truns + (RUN_BYTES as u64) * nt;
    let entries = sites + (SITE_BYTES as u64) * ns;
    let scans = entries + (ENTRY_BYTES as u64) * ne;
    let counts = scans + (SCAN_BYTES as u64) * nsc;
    let mut end = counts;
    let mut hdr = None;
    let mut tlast = 0;
    for k in 0..(np + nt) as usize {
        let r = &rest[nb as usize + RUN_BYTES * k..];
        let (va, n, off) = (le(r, 0, 8), le(r, 8, 8), le(r, 16, 8));
        let tramp = k >= np as usize;
        if off % PAGE != 0
            || va % PAGE != 0
            || n % PAGE != 0
            || off < end
            || n == 0
            || (tramp && (va < tlast || va.saturating_add(n) > span))
        {
            return Err("page directory".into());
        }
        if tramp {
            tlast = va + n;
        }
        hdr.get_or_insert(off);
        end = off + n;
    }
    if end != len {
        return Err("length".into());
    }
    let mut w = [0u64; REPLY_WORDS];
    w[R_HDR] = hdr.unwrap_or(end);
    w[R_RUNS] = runs;
    w[R_NRUNS] = np;
    w[R_SITES] = sites;
    w[R_NSITES] = ns;
    w[R_TRAMP_VADDR] = le(&h, 56, 8);
    w[R_TRAMP_LEN] = span;
    w[R_TRUNS] = truns;
    w[R_NTRUNS] = nt;
    w[R_ENTRIES] = entries;
    w[R_NENTRIES] = ne;
    w[R_SCANS] = scans;
    w[R_NSCANS] = nsc;
    w[R_FLAGS] = flags as u64;
    Ok((w, counts, nc, nd, ncov))
}

type PlanHostTables = (Vec<(String, u64)>, Vec<Vec<u8>>, Vec<CovSite>);

fn read_counts_and_dict(
    f: &File,
    from: u64,
    to: u64,
    nc: u32,
    nd: u32,
    ncov: u32,
) -> PlanHostTables {
    let mut b = vec![0u8; to.saturating_sub(from) as usize];
    if f.read_exact_at(&mut b, from).is_err() {
        return (vec![], vec![], vec![]);
    }
    let mut counts = Vec::with_capacity(nc as usize);
    let mut p = 0;
    for _ in 0..nc {
        if p + 2 > b.len() {
            break;
        }
        let n = le(&b, p, 2) as usize;
        if n == 0 || p + 2 + n + 8 > b.len() {
            break;
        }
        let k = String::from_utf8_lossy(&b[p + 2..p + 2 + n]).to_string();
        counts.push((k, le(&b, p + 2 + n, 8)));
        p += 2 + n + 8;
    }
    let mut dict = Vec::with_capacity(nd as usize);
    for _ in 0..nd {
        if p >= b.len() {
            break;
        }
        let n = b[p] as usize;
        p += 1;
        if p + n > b.len() {
            break;
        }
        dict.push(b[p..p + n].to_vec());
        p += n;
    }
    let mut cov_sites = Vec::with_capacity(ncov as usize);
    for _ in 0..ncov {
        if p + 16 > b.len() {
            break;
        }
        let addr = le(&b, p, 8);
        let slot = le(&b, p + 8, 4) as u32;
        let alt_slot = le(&b, p + 12, 4) as u32;
        cov_sites.push(CovSite {
            addr,
            slot,
            alt_slot,
        });
        p += 16;
    }
    (counts, dict, cov_sites)
}

/// The executable load segments of an ELF file of this host's machine: (link address, file offset, file size). Only
/// those: a request is for an executable mapping, and the page it starts at can also hold the
/// end of the read-only segment before (lld's layout).
fn loads(f: &File) -> Option<Vec<(u64, u64, u64)>> {
    let mut eh = [0u8; 64];
    f.read_exact_at(&mut eh, 0).ok()?;
    let (phoff, phnum) = (le(&eh, 0x20, 8), le(&eh, 0x38, 2) as usize);
    if &eh[..4] != b"\x7fELF"
        || le(&eh, 0x12, 2) != super::HOST_MACHINE as u64
        || le(&eh, 0x36, 2) != 56
        || phnum > 4096
    {
        return None;
    }
    let mut ph = vec![0u8; 56 * phnum];
    f.read_exact_at(&mut ph, phoff).ok()?;
    Some(
        ph.chunks(56)
            .filter(|p| le(p, 0, 4) == 1 && le(p, 4, 4) & 1 != 0)
            .map(|p| (le(p, 0x10, 8), le(p, 8, 8), le(p, 0x20, 8)))
            .collect(),
    )
}

/// The link address the mapping offset `off` (page-aligned) holds: in the load segment whose
/// file range that page belongs to.
fn vaddr_of(loads: &[(u64, u64, u64)], off: u64) -> u64 {
    loads
        .iter()
        .find(|&&(_, o, n)| (o & !(PAGE - 1)) <= off && off < o + n.max(1))
        .map_or(u64::MAX, |&(v, o, _)| v.wrapping_sub(o).wrapping_add(off))
}

/// The plan cache's directory.
pub fn dir() -> PathBuf {
    crate::launch::cache_dir().join("plans")
}

/// Making a plan is assumed to take at most a second per this many bytes of the file (on one
/// thread, Chromium's 167 MB took 13 s before plans were made in parallel).
const PLAN_RATE: u64 = 2 << 20;

/// How long a process waits for another that holds a file's entry (`size` bytes) before it
/// makes the plan itself, outside the cache: five seconds and a second per `PLAN_RATE` bytes,
/// several times what planning that file takes, and long enough for processes started together
/// to meet at the lock. Waiting longer could only be a holder that is stopped, stuck or
/// starved; ending sooner costs only the time of a plan made twice.
pub fn wait_bound(size: u64) -> Duration {
    Duration::from_secs(5 + size / PLAN_RATE)
}

/// How long a guest thread's wait for the plan of a file of `size` bytes counts as progress
/// for the stall watchdog: `wait_bound`, then making the plan here at a quarter of
/// `PLAN_RATE`, and 30 s. Past it the watchdog's backstop applies again.
pub fn planning_budget(size: u64) -> Duration {
    wait_bound(size) + Duration::from_secs(30 + 4 * size / PLAN_RATE)
}

/// What `lock` got.
enum Lock {
    Held(File),
    /// No lock can be had (no cache directory).
    None,
    /// Another process held it past the bound.
    Busy,
}

/// An exclusive `flock` on the file `p` (created), held until it is dropped. `wait` is called
/// once before blocking on another holder; after `bound` the wait ends (`Lock::Busy`), and
/// stderr has named the holder and the lock (`name`: the file planned). A lock file is only
/// removed by a holder of it (`unlink_held`), so a lock had on a file that is no longer `p` is
/// let go and `p` locked again.
fn lock(p: &Path, bound: Duration, name: &str, wait: impl FnOnce()) -> Lock {
    let t0 = Instant::now();
    let mut wait = Some(wait);
    let mut said = false;
    loop {
        let Ok(f) = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(p)
        else {
            return Lock::None;
        };
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            if still(&f, p) {
                return Lock::Held(f);
            }
            continue;
        }
        if let Some(w) = wait.take() {
            w();
        }
        // Blocked on a thread of its own, so that the wait can end: a stopped holder keeps its
        // lock. Given up on, the thread lets the lock go as soon as it has it.
        let (tx, rx) = std::sync::mpsc::channel();
        let blocked = std::thread::Builder::new()
            .name("patina-plan-lock".into())
            .spawn(move || loop {
                if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    let _ = tx.send(Some(f));
                    return;
                }
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    let _ = tx.send(None);
                    return;
                }
            });
        if blocked.is_err() {
            return Lock::None;
        }
        let got = loop {
            let at = t0.elapsed();
            if at >= bound {
                break Err(());
            }
            let note = Notice::after();
            let until = if !said && note < bound { note } else { bound };
            match rx.recv_timeout(until.saturating_sub(at)) {
                Ok(r) => break Ok(r),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break Ok(None),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if !said && t0.elapsed() >= note {
                        said = true;
                        eprintln!(
                            "patina: load-time points: waiting for the plan of {name}: {} holds {} \
                             (after {} s in all, {name} is planned here, without the cache)",
                            holder(p),
                            p.display(),
                            bound.as_secs()
                        );
                    }
                }
            }
        };
        match got {
            Ok(Some(f)) if still(&f, p) => return Lock::Held(f),
            Ok(Some(_)) => {}
            Ok(None) => return Lock::None,
            Err(()) => {
                eprintln!(
                    "patina: load-time points: {} has held {} for {} s; planning {name} here, \
                     without the cache",
                    holder(p),
                    p.display(),
                    t0.elapsed().as_secs()
                );
                return Lock::Busy;
            }
        }
    }
}

/// Who holds the `flock` on `p`, as `/proc/locks` says: "process PID", or "another process".
fn holder(p: &Path) -> String {
    let pid = (|| {
        let m = fs::metadata(p).ok()?;
        let d = m.dev();
        let (major, minor) = (
            ((d >> 32) & 0xffff_f000) | ((d >> 8) & 0xfff),
            ((d >> 12) & 0xffff_ff00) | (d & 0xff),
        );
        let id = format!("{major:02x}:{minor:02x}:{}", m.ino());
        // `N: FLOCK ADVISORY WRITE PID MAJ:MIN:INODE 0 EOF`; a waiter's line has `->` after `N:`.
        fs::read_to_string("/proc/locks")
            .ok()?
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f.get(1) == Some(&"FLOCK") && f.get(5) == Some(&id.as_str()))
                    .then(|| f[4].parse::<i32>().ok())
                    .flatten()
            })
    })();
    pid.map_or("another process".into(), |p| format!("process {p}"))
}

/// Is the open file `f` still the file at `p`?
fn still(f: &File, p: &Path) -> bool {
    match (f.metadata(), fs::metadata(p)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// An exclusive `flock` on the file `p` (created) if no one holds it now.
fn lock_now(p: &Path) -> Option<File> {
    let f = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(p)
        .ok()?;
    let held = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    (held && still(&f, p)).then_some(f)
}

/// Remove the lock file `p` while holding it (a process waiting on it then locks the new one).
fn unlink_held(p: &Path, _held: &File) {
    let _ = fs::remove_file(p);
}

/// A file's part of a planning period: begun at most once, ended when dropped.
struct BusyGuard<'a> {
    notice: &'a Arc<Notice>,
    begun: std::cell::Cell<bool>,
}

impl<'a> BusyGuard<'a> {
    fn new(notice: &'a Arc<Notice>) -> BusyGuard<'a> {
        BusyGuard {
            notice,
            begun: std::cell::Cell::new(false),
        }
    }

    fn begin(&self, path: &str, dir: &Path) {
        if !self.begun.replace(true) {
            self.notice.begin(path, dir);
        }
    }
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        if self.begun.get() {
            self.notice.end();
        }
    }
}

/// The one line that says plans are being made, once a planning period has lasted `after`:
/// a second on a terminal, else ten (a log gets it only for a long wait). Printed at most
/// once per process, to stderr only, and never after the plans it names are made.
struct Notice {
    state: Mutex<NoticeState>,
    done: Condvar,
}

#[derive(Default)]
struct NoticeState {
    /// Files being made (or waited for) now; files begun in this period; the first's name.
    busy: usize,
    files: usize,
    first: String,
    said: bool,
    /// Planning periods begun: a watcher stops when its own has ended.
    period: u64,
}

impl Notice {
    fn after() -> Duration {
        use std::io::IsTerminal;
        if std::io::stderr().is_terminal() {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(10)
        }
    }

    /// A file's plan is being made (or waited for) until `end`.
    fn begin(self: &Arc<Self>, path: &str, dir: &Path) {
        let mut st = self.state.lock().unwrap();
        st.busy += 1;
        st.files += 1;
        if st.busy > 1 || st.said {
            return;
        }
        st.files = 1;
        st.period += 1;
        let period = st.period;
        st.first = Path::new(path)
            .file_name()
            .map_or(path.to_string(), |n| n.to_string_lossy().to_string());
        let (me, dir) = (self.clone(), dir.to_path_buf());
        let deadline = Instant::now() + Notice::after();
        // A period with nothing more to say ends its watcher at once: the line is never
        // printed after the plans are made.
        let _ = std::thread::Builder::new()
            .name("patina-plan-note".into())
            .spawn(move || {
                let mut st = me.state.lock().unwrap();
                loop {
                    if st.busy == 0 || st.said || st.period != period {
                        return;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    st = me.done.wait_timeout(st, deadline - now).unwrap().0;
                }
                st.said = true;
                let (n, first) = (st.files, &st.first);
                let files = match n {
                    1 => format!("1 file ({first}"),
                    _ => format!("{n} files ({first} and {} more", n - 1),
                };
                eprintln!(
                    "patina: preparing switch points for {files}; once per file, cached in {})",
                    dir.display()
                );
            });
    }

    fn end(&self) {
        let mut st = self.state.lock().unwrap();
        st.busy -= 1;
        if st.busy == 0 {
            self.done.notify_all();
        }
    }
}

impl Planner {
    /// Plans made on up to `threads` threads at once (more: sooner, never other bytes).
    pub fn new_with_coverage(build: &str, threads: usize, coverage: bool) -> Planner {
        Planner {
            dir: dir(),
            build: build.to_string(),
            coverage,
            cmplog: false,
            filter: CoverageFilter::all(),
            par: Par::new(threads).on(crate::launch::allowed_cpus()),
            notice: Arc::new(Notice {
                state: Mutex::new(NoticeState::default()),
                done: Condvar::new(),
            }),
            known: Arc::new(Mutex::new(HashMap::new())),
            is_session: false,
            reported: Mutex::new(vec![]),
            cov_reported: Mutex::new(vec![]),
            seen: Mutex::new(Default::default()),
        }
    }

    /// Enable or disable Runtime CmpLog comparison hooks (`PLAN_FLAG_CMPLOG`) for images
    /// matching `self.filter` (opt-in; zero overhead when false).
    pub fn with_cmplog(mut self, cmplog: bool) -> Self {
        self.cmplog = cmplog;
        self
    }

    /// Configure a per-image coverage filter: filtered-out libraries still receive their
    /// compute-only plan (never unplanned), without `PLAN_FLAG_COVERAGE` or `PLAN_FLAG_CMPLOG`.
    pub fn with_coverage_filter(mut self, filter: CoverageFilter) -> Self {
        self.filter = filter;
        self
    }

    /// A per-run view sharing the in-memory plan lookup cache (`known`), with isolated
    /// `reported` and `seen` state so concurrent or sequential runs never mix image reports.
    pub fn session(&self) -> Planner {
        self.session_with_config(self.coverage, self.cmplog, self.filter.clone())
    }

    /// A view sharing the in-memory plan lookup cache (`known`) and parallel planning budget
    /// (`par`/`notice`) with different coverage/cmplog/filter settings (e.g. heterogeneous
    /// `patina sweep --cases` entries). Since `known` is keyed by `(Key, img_cov, img_cmplog)`,
    /// images with identical effective flags share a single read-only `.plan` FD across all cases.
    pub fn session_with_config(
        &self,
        coverage: bool,
        cmplog: bool,
        filter: CoverageFilter,
    ) -> Planner {
        Planner {
            dir: self.dir.clone(),
            build: self.build.clone(),
            coverage,
            cmplog,
            filter,
            par: self.par.clone(),
            notice: Arc::clone(&self.notice),
            known: Arc::clone(&self.known),
            is_session: true,
            reported: Mutex::new(vec![]),
            cov_reported: Mutex::new(vec![]),
            seen: Mutex::new(Default::default()),
        }
    }

    /// Priority-ordered, deduplicated static auto-dictionary tokens across
    /// non-system-library planned images loaded in this `Planner` (capped at `dict::MAX_TOKENS`).
    ///
    /// Preserves each image's Tier 1 -> Tier 5 ranking (never alphabetically re-sorts) and
    /// excludes standard system libraries (`libc`, `ld-linux`, `libm`, etc.) so SUT tokens
    /// are never diluted.
    pub fn dict_tokens(&self) -> Vec<Vec<u8>> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(super::dict::MAX_TOKENS);
        let known = self.known.lock().unwrap();
        let mut sut_entries: Vec<(&str, &Arc<Vec<Vec<u8>>>)> = Vec::new();
        for entry in known.values() {
            if let Entry::Plan { dict, report, .. } = entry {
                if !CoverageFilter::is_default_syslib(&report.path) {
                    sut_entries.push((report.path.as_str(), dict));
                }
            }
        }
        // Deterministic ordering: non-`.so` main executable(s) first, then other non-syslib
        // images sorted by path so dict order is reproducible across runs.
        sut_entries.sort_by(|(pa, _), (pb, _)| {
            let a_so = pa.contains(".so");
            let b_so = pb.contains(".so");
            a_so.cmp(&b_so).then_with(|| pa.cmp(pb))
        });
        for (_, dict) in sut_entries {
            for tok in dict.iter() {
                if out.len() >= super::dict::MAX_TOKENS {
                    return out;
                }
                if seen.insert(tok.clone()) {
                    out.push(tok.clone());
                }
            }
        }
        out
    }

    /// Static auto-dictionary tokens for `path` (loading/building its plan via cache).
    #[allow(dead_code)]
    pub fn dict_for_path(&self, path: &Path) -> Vec<Vec<u8>> {
        let Ok(f) = File::open(path) else {
            return vec![];
        };
        let Ok((_, Entry::Plan { dict, .. })) = self.lookup(&f, &path.to_string_lossy()) else {
            return vec![];
        };
        (*dict).clone()
    }

    fn base(&self, sha: &str, img_cov: bool, img_cmplog: bool) -> PathBuf {
        let b: String = hex(&Sha256::digest(self.build.as_bytes()))[..16].to_string();
        match (img_cov, img_cmplog) {
            (false, false) => self.dir.join(format!("{sha}-{b}")),
            (true, false) => self.dir.join(format!("{sha}-{b}-cov")),
            (false, true) => self.dir.join(format!("{sha}-{b}-cmplog")),
            (true, true) => self.dir.join(format!("{sha}-{b}-cov-cmplog")),
        }
    }

    /// The SHA-256 of the file `f` (identity `m`), kept under its identity; and its bytes, if
    /// they were read for it.
    fn sha(&self, f: &File, m: &fs::Metadata) -> Res<([u8; 32], Option<Vec<u8>>)> {
        let at = crate::launch::cache_dir()
            .join("sha256")
            .join(format!("{}-{}", m.dev(), m.ino()));
        let k = format!("{} {}.{}", m.size(), m.ctime(), m.ctime_nsec());
        if let Some(h) = fs::read_to_string(&at).ok().and_then(|t| {
            let (kk, h) = t.rsplit_once(' ')?;
            (kk == k && h.len() == 64).then(|| h.to_string())
        }) {
            let mut out = [0u8; 32];
            for (i, o) in out.iter_mut().enumerate() {
                *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
            }
            return Ok((out, None));
        }
        let mut data = vec![0u8; m.size() as usize];
        f.read_exact_at(&mut data, 0).map_err(|e| e.to_string())?;
        let h: [u8; 32] = Sha256::digest(&data).into();
        let tmp = tmp_name(&at, "");
        let _ = fs::create_dir_all(at.parent().unwrap())
            .and_then(|_| fs::write(&tmp, format!("{k} {}", hex(&h))))
            .and_then(|_| fs::rename(&tmp, &at));
        Ok((h, Some(data)))
    }

    /// The cached plan at `base`, if its entry is sound.
    fn cached(
        &self,
        base: &Path,
        sha: &[u8; 32],
        img_cov: bool,
        img_cmplog: bool,
    ) -> Option<(File, [u64; REPLY_WORDS], u64, u32, u32, u32)> {
        let f = File::open(base.with_extension("plan")).ok()?;
        let m = f.metadata().ok()?;
        let ok_path = base.with_extension("ok");
        let mut ok_file = File::open(&ok_path).ok()?;
        let ok_mtime = ok_file.metadata().ok().and_then(|om| om.modified().ok());
        let mut ok = String::new();
        std::io::Read::read_to_string(&mut ok_file, &mut ok).ok()?;
        drop(ok_file);
        let w: Vec<&str> = ok.split_whitespace().collect();
        let (hdr, counts, nc, nd, ncov) =
            header(&f, m.size(), sha, &self.build, img_cov, img_cmplog).ok()?;
        let same = w.len() == 4
            && w[0] == m.ino().to_string()
            && w[1] == m.size().to_string()
            && w[2] == format!("{}.{}", m.ctime(), m.ctime_nsec());
        if !same {
            // Written since it was verified, or copied: its bytes must be the ones verified.
            let mut d = vec![0u8; m.size() as usize];
            f.read_exact_at(&mut d, 0).ok()?;
            if w.len() != 4 || hex(&Sha256::digest(&d)) != w[3] {
                return None;
            }
            self.seal(base, &f, w[3]);
        } else {
            // The least recently used go first when the cache is full; throttle mtime touches
            // to once per hour to avoid metadata write storms across sweep seeds.
            let now = std::time::SystemTime::now();
            let stale = ok_mtime
                .and_then(|mt| now.duration_since(mt).ok())
                .is_none_or(|age| age >= std::time::Duration::from_secs(3600));
            if stale {
                let _ = File::options()
                    .append(true)
                    .open(&ok_path)
                    .and_then(|o| o.set_modified(now));
            }
        }
        Some((f, hdr, counts, nc, nd, ncov))
    }

    /// Write the `.ok` of the plan `f` at `base` (its identity and digest), whole then renamed.
    fn seal(&self, base: &Path, f: &File, digest: &str) {
        let Ok(m) = f.metadata() else { return };
        let tmp = tmp_name(base, "ok");
        let line = format!(
            "{} {} {}.{} {digest}\n",
            m.ino(),
            m.size(),
            m.ctime(),
            m.ctime_nsec()
        );
        let _ = fs::write(&tmp, line).and_then(|_| fs::rename(&tmp, base.with_extension("ok")));
    }

    /// Make, verify and (with `keep`, under the entry's lock) keep the plan of `elf`; the plan
    /// file, opened read-only.
    fn make(
        &self,
        base: &Path,
        elf: &Elf,
        img_cov: bool,
        img_cmplog: bool,
        keep: bool,
    ) -> Result<(File, u128), (u64, String)> {
        let t0 = Instant::now();
        let (plan, bytes, bad) =
            super::plan_verified_full(elf, &self.build, img_cov, img_cmplog, &self.par)
                .map_err(|e| (NONE_REFUSED, e))?;
        if plan.sites.is_empty() && plan.entries.is_empty() {
            return Err((NONE_EMPTY, "no site".into()));
        }
        if let Some(b) = bad.first() {
            return Err((
                NONE_UNVERIFIED,
                format!(
                    "the plan failed verification ({} findings; first: {b})",
                    bad.len()
                ),
            ));
        }
        drop(plan);
        if !keep {
            let file = tempfile_with(&bytes).map_err(|e| (NONE_REFUSED, e))?;
            return Ok((file, t0.elapsed().as_millis()));
        }
        let tmp = tmp_name(base, "plan");
        let (written, digest) = self.par.join(
            || {
                fs::create_dir_all(&self.dir)
                    .and_then(|_| fs::write(&tmp, &bytes))
                    .and_then(|_| File::open(&tmp))
            },
            || hex(&Sha256::digest(&bytes)),
        );
        let ms = t0.elapsed().as_millis();
        // The `.ok` after the rename (which moves the change time): until it is there, the
        // entry is not used.
        let kept = written
            .and_then(|f| fs::rename(&tmp, base.with_extension("plan")).map(|_| f))
            .inspect(|f| self.seal(base, f, &digest));
        let file = match kept {
            Ok(f) => {
                self.evict(base);
                f
            }
            Err(_) => {
                // No cache (read-only or full): the plan lives in an unlinked file for this run.
                let _ = fs::remove_file(&tmp);
                tempfile_with(&bytes).map_err(|e| (NONE_REFUSED, e))?
            }
        };
        Ok((file, ms))
    }

    /// Keep the cache under `CACHE_MAX`: remove the least recently used plans but `keep`.
    fn evict(&self, keep: &Path) {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut plans: Vec<(std::time::SystemTime, u64, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let ext = p.extension()?.to_str()?;
                if ext != "plan" {
                    // A plan being written (`tmp_name`) whose entry no writer holds: left by
                    // a process that was killed.
                    if ext.starts_with("plan")
                        && ext[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
                    {
                        let l = p.with_extension("lock");
                        if let Some(held) = lock_now(&l) {
                            let _ = fs::remove_file(&p);
                            if !p.with_extension("plan").exists() {
                                unlink_held(&l, &held);
                            }
                        }
                    }
                    return None;
                }
                let n = e.metadata().ok()?.len();
                let used = fs::metadata(p.with_extension("ok"))
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                Some((used, n, p))
            })
            .collect();
        let mut total: u64 = plans.iter().map(|p| p.1).sum();
        if total <= CACHE_MAX {
            return;
        }
        plans.sort();
        for (_, n, p) in plans {
            if total <= CACHE_MAX / 4 * 3 {
                break;
            }
            if p == keep.with_extension("plan") {
                continue;
            }
            // An entry another process is making or sealing is left to it.
            let l = p.with_extension("lock");
            let Some(held) = lock_now(&l) else {
                continue;
            };
            let _ = fs::remove_file(p.with_extension("ok"));
            if fs::remove_file(&p).is_ok() {
                total -= n;
            }
            unlink_held(&l, &held);
        }
    }

    fn entry(
        &self,
        f: &File,
        m: &fs::Metadata,
        path: &str,
        img_cov: bool,
        img_cmplog: bool,
    ) -> Res<Entry> {
        // Nothing is read whole before the file is a 64-bit ELF file with executable load
        // segments, of a size the host reads.
        let loads = loads(f).filter(|_| m.size() <= FILE_MAX);
        let (sha, read) = match &loads {
            Some(l) if !l.is_empty() => self.sha(f, m)?,
            _ => ([0; 32], None),
        };
        let mut report = ImageReport {
            path: path.to_string(),
            sha256: hex(&sha),
            ino: m.ino(),
            status: "planned",
            why: String::new(),
            counts: vec![],
            cache: "hit",
            ms: 0,
        };
        let none = |why: u64, text: String, mut r: ImageReport| {
            r.status = match why {
                NONE_NOT_ELF => "not-elf",
                NONE_REFUSED => "refused",
                NONE_UNVERIFIED => "unverified",
                _ => "empty",
            };
            r.why = text;
            Entry::None(why, r)
        };
        // An ELF file with no executable segment (a data-only library) has nothing to rewrite.
        if loads.as_ref().is_some_and(|l| l.is_empty()) {
            let Entry::None(w, mut r) = none(NONE_EMPTY, "no executable segment".into(), report)
            else {
                unreachable!()
            };
            r.status = "data";
            return Ok(Entry::None(w, r));
        }
        let Some(loads) = loads else {
            let why = format!(
                "not a 64-bit ELF file with executable segments of at most {FILE_MAX} bytes"
            );
            return Ok(none(NONE_NOT_ELF, why, report));
        };
        let base = self.base(&report.sha256, img_cov, img_cmplog);
        let known = |report: &ImageReport| -> Option<Res<Entry>> {
            let t = fs::read_to_string(base.with_extension("none")).ok()?;
            let (w, text) = t.split_once(' ')?;
            let w = w.parse().ok()?;
            Some(Ok(none(w, text.trim_end().to_string(), report.clone())))
        };
        if let Some(e) = known(&report) {
            return e;
        }
        let mut found = self.cached(&base, &sha, img_cov, img_cmplog);
        // A miss: made here while this process holds the entry's lock, unless another process
        // that held it first made it meanwhile.
        let mut _held = None;
        let mut keep = true;
        let busy = BusyGuard::new(&self.notice);
        if found.is_none() {
            let _ = fs::create_dir_all(&self.dir);
            let name = Path::new(path)
                .file_name()
                .map_or(path.into(), |n| n.to_string_lossy());
            match lock(
                &base.with_extension("lock"),
                wait_bound(m.size()),
                &name,
                || busy.begin(path, &self.dir),
            ) {
                Lock::Held(f) => _held = Some(f),
                Lock::None => {}
                // Made here and kept nowhere: the entry is its holder's to write.
                Lock::Busy => keep = false,
            }
            if let Some(e) = known(&report) {
                return e;
            }
            found = self.cached(&base, &sha, img_cov, img_cmplog);
            if found.is_none() {
                busy.begin(path, &self.dir);
            }
        }
        let (file, hdr, counts, nc, nd, ncov) = match found {
            Some(c) => c,
            None => {
                if !keep {
                    report.cache = "bypassed";
                } else if base.with_extension("plan").exists() {
                    report.cache = "rebuilt";
                } else {
                    report.cache = "made";
                }
                let data = match read {
                    Some(d) => d,
                    None => {
                        let mut data = vec![0u8; m.size() as usize];
                        f.read_exact_at(&mut data, 0).map_err(|e| e.to_string())?;
                        if Sha256::digest(&data)[..] != sha[..] {
                            // Written to while being planned: it runs as it is, unpatched.
                            let why = "the file changed while it was being planned".to_string();
                            let Entry::None(w, mut r) = none(NONE_REFUSED, why, report) else {
                                unreachable!()
                            };
                            r.status = "changed";
                            return Ok(Entry::None(w, r));
                        }
                        data
                    }
                };
                let elf = match Elf::parse_hashed(&data, sha) {
                    Ok(e) => e,
                    Err(e) => return Ok(none(NONE_NOT_ELF, e, report)),
                };
                match self.make(&base, &elf, img_cov, img_cmplog, keep) {
                    Ok((file, ms)) => {
                        report.ms = ms as u64;
                        let len = file.metadata().map_err(|e| e.to_string())?.len();
                        let (hdr, counts, nc, nd, ncov) =
                            header(&file, len, &sha, &self.build, img_cov, img_cmplog)
                                .map_err(|e| format!("{path}: the plan just made: {e}"))?;
                        (file, hdr, counts, nc, nd, ncov)
                    }
                    Err((why, text)) => {
                        if keep {
                            let _ = fs::create_dir_all(&self.dir).and_then(|_| {
                                fs::write(base.with_extension("none"), format!("{why} {text}\n"))
                            });
                        }
                        return Ok(none(why, text, report));
                    }
                }
            }
        };
        let (counts_vec, dict_vec, cov_sites_vec) =
            read_counts_and_dict(&file, counts, hdr[R_HDR], nc, nd, ncov);
        report.counts = counts_vec;
        Ok(Entry::Plan {
            file: Arc::new(file),
            hdr,
            loads: Arc::new(loads),
            dict: Arc::new(dict_vec),
            cov_sites: Arc::new(cov_sites_vec),
            report,
        })
    }

    fn lookup(&self, f: &File, path: &str) -> Res<((Key, bool, bool), Entry)> {
        let m = f.metadata().map_err(|e| format!("{path}: {e}"))?;
        let matched = self.filter.matches(path);
        let img_cov = self.coverage && matched;
        let img_cmplog = self.cmplog && matched;
        let k = (key(&m), img_cov, img_cmplog);
        let as_hit = |mut e: Entry| -> Entry {
            if self.is_session {
                if let Entry::Plan { report, .. } = &mut e {
                    report.cache = "hit";
                    report.ms = 0;
                }
            }
            e
        };
        if let Some(e) = self.known.lock().unwrap().get(&k) {
            return Ok((k, as_hit(e.clone())));
        }
        let e = self.entry(f, &m, path, img_cov, img_cmplog)?;
        // Concurrent first-time misses for the same image (e.g. dlopen across workers) converge
        // on a single cached `Entry::Plan` so duplicate `.plan` FDs are closed immediately.
        let mut stale = None;
        let kept = {
            let mut known = self.known.lock().unwrap();
            match known.get(&k) {
                Some(existing) => {
                    stale = Some(e);
                    as_hit(existing.clone())
                }
                None => {
                    known.insert(k, e.clone());
                    e
                }
            }
        };
        drop(stale);
        Ok((k, kept))
    }

    /// The broker's answer for a mapping of the file `f` (named `path` by the program) at the
    /// file offset `off`: the reply's words and the shared read-only plan file to send via
    /// `SCM_RIGHTS`.
    ///
    /// Sharing the `Arc<File>` directly across concurrent workers without per-reply `dup()` is
    /// offset-safe: every read on `.plan` descriptors in both `patina-cli` (`read_exact_at`) and
    /// `patina-rt` (`pread64` / `mmap` / `fstat` / `close`) uses explicit offsets and never
    /// touches the open file description's mutable cursor.
    pub fn answer(
        &self,
        f: &File,
        off: u64,
        path: &str,
    ) -> Res<([u64; REPLY_WORDS], Option<Arc<File>>)> {
        let (k, e) = self.lookup(f, path)?;
        let report = match &e {
            Entry::Plan { report, .. } | Entry::None(_, report) => report,
        };
        if self.seen.lock().unwrap().insert(k) {
            self.reported.lock().unwrap().push(report.clone());
            if let Entry::Plan {
                cov_sites, report, ..
            } = &e
            {
                if !cov_sites.is_empty() {
                    self.cov_reported.lock().unwrap().push(CoverageImage {
                        path: report.path.clone(),
                        sha256: report.sha256.clone(),
                        sites: Arc::clone(cov_sites),
                    });
                }
            }
        }
        match e {
            Entry::None(why, _) => {
                let mut w = [0u64; REPLY_WORDS];
                w[R_STATUS] = why;
                Ok((w, None))
            }
            Entry::Plan {
                file, hdr, loads, ..
            } => {
                let mut w = hdr;
                w[R_STATUS] = OK;
                w[R_VADDR] = vaddr_of(&loads, off);
                Ok((w, Some(file)))
            }
        }
    }

    /// Plan `path` ahead of the run (the launcher's pre-pass): errors are left for the
    /// broker to meet again.
    pub fn warm(&self, path: &Path) {
        if let Ok(f) = File::open(path) {
            let _ = self.lookup(&f, &path.to_string_lossy());
        }
    }

    /// The files the runtime asked for, in order, as `result.json` lists them.
    pub fn images(&self) -> Vec<serde_json::Value> {
        self.reported
            .lock()
            .unwrap()
            .iter()
            .map(ImageReport::json)
            .collect()
    }

    /// Coverage-instrumented images mapped during this run (or warmed in `known` for
    /// zygote-forked batch runs where the child inherited mappings without calling `answer()`).
    pub fn coverage_images(&self) -> Vec<CoverageImage> {
        let reported = self.cov_reported.lock().unwrap();
        if !reported.is_empty() {
            return reported.clone();
        }
        drop(reported);
        let known = self.known.lock().unwrap();
        let mut out: Vec<CoverageImage> = Vec::new();
        let mut seen_sha = std::collections::HashSet::new();
        for entry in known.values() {
            if let Entry::Plan {
                cov_sites, report, ..
            } = entry
            {
                if !cov_sites.is_empty() && seen_sha.insert(report.sha256.clone()) {
                    out.push(CoverageImage {
                        path: report.path.clone(),
                        sha256: report.sha256.clone(),
                        sites: Arc::clone(cov_sites),
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            let a_so = a.path.contains(".so");
            let b_so = b.path.contains(".so");
            a_so.cmp(&b_so).then_with(|| a.path.cmp(&b.path))
        });
        out
    }
}

/// A sealed memory file holding `bytes`: nothing can write it after this.
fn tempfile_with(bytes: &[u8]) -> Res<File> {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    let name = c"patina-plan";
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(format!("plan: memfd: {}", std::io::Error::last_os_error()));
    }
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(bytes).map_err(|e| format!("plan: {e}"))?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(format!("plan: seal: {}", std::io::Error::last_os_error()));
    }
    Ok(f)
}

/// The program and the shared libraries it needs (`DT_NEEDED`, followed through `DT_RUNPATH`
/// or `DT_RPATH` with `$ORIGIN`, then the system's directories) and its interpreter: what the
/// pre-pass plans before the sandbox starts, so a first run plans them in parallel. A file not
/// found here is planned when the runtime asks for it.
pub fn closure(program: &Path) -> Vec<PathBuf> {
    #[cfg(target_arch = "x86_64")]
    const MULTIARCH: &str = "x86_64-linux-gnu";
    #[cfg(target_arch = "aarch64")]
    const MULTIARCH: &str = "aarch64-linux-gnu";
    let (lib, usr) = (format!("/lib/{MULTIARCH}"), format!("/usr/lib/{MULTIARCH}"));
    let dirs: [&str; 4] = [&lib, &usr, "/lib64", "/usr/lib"];
    let mut out: Vec<PathBuf> = vec![];
    let mut todo = vec![program.to_path_buf()];
    while let Some(p) = todo.pop() {
        // One file once, whatever path names it (`/lib64/ld-linux-x86-64.so.2` is a link).
        let p = fs::canonicalize(&p).unwrap_or(p);
        if out.contains(&p) || out.len() > 256 {
            continue;
        }
        let Ok(f) = File::open(&p) else { continue };
        if !f.metadata().is_ok_and(|m| m.is_file()) {
            continue;
        }
        out.push(p.clone());
        let Ok(d) = needed(&f) else { continue };
        let origin = p
            .parent()
            .unwrap_or(Path::new("/"))
            .to_string_lossy()
            .to_string();
        if let Some(i) = d.interp {
            todo.push(PathBuf::from(i));
        }
        for n in d.needed {
            let dirs = d
                .runpath
                .iter()
                .flat_map(|r| r.split(':'))
                .map(|r| r.replace("$ORIGIN", &origin).replace("${ORIGIN}", &origin))
                .chain(dirs.iter().map(|s| s.to_string()));
            for dir in dirs {
                let c = Path::new(&dir).join(&n);
                if c.is_file() {
                    todo.push(c);
                    break;
                }
            }
        }
    }
    out
}

struct Needed {
    interp: Option<String>,
    needed: Vec<String>,
    runpath: Option<String>,
}

/// What `closure` needs of an ELF file: its header, program headers, interpreter, dynamic
/// section and dynamic string table, read alone (a program and its libraries are megabytes).
fn needed(f: &File) -> Res<Needed> {
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    let rd = |o: u64, n: u64| -> Res<Vec<u8>> {
        if o.checked_add(n).is_none_or(|e| e > size) {
            return Err("short".into());
        }
        let mut b = vec![0u8; n as usize];
        f.read_exact_at(&mut b, o)
            .map_err(|_| "short".to_string())?;
        Ok(b)
    };
    let h = rd(0, 64)?;
    if h.get(..4) != Some(b"\x7fELF") || h.get(4) != Some(&2) {
        return Err("not ELF".into());
    }
    let (phoff, phnum) = (le(&h, 0x20, 8), le(&h, 0x38, 2));
    let ph = rd(phoff, 56 * phnum)?;
    let mut loads = vec![];
    let (mut dynamic, mut interp) = (None, None);
    for i in 0..phnum as usize {
        let p = 56 * i;
        let (t, off, va, fsz) = (
            le(&ph, p, 4),
            le(&ph, p + 8, 8),
            le(&ph, p + 16, 8),
            le(&ph, p + 32, 8),
        );
        match t {
            1 => loads.push((va, off, fsz)),
            2 => dynamic = Some((off, fsz)),
            3 => {
                let s = rd(off, fsz).map_err(|_| "interp")?;
                interp = Some(
                    String::from_utf8_lossy(&s)
                        .trim_end_matches('\0')
                        .to_string(),
                );
            }
            _ => {}
        }
    }
    let file_of = |va: u64| -> Option<u64> {
        loads
            .iter()
            .find(|&&(v, _, n)| va >= v && va < v + n)
            .map(|&(v, o, _)| o + va - v)
    };
    let mut r = Needed {
        interp,
        needed: vec![],
        runpath: None,
    };
    let Some((doff, dsz)) = dynamic else {
        return Ok(r);
    };
    // A malformed dynamic section or string table loses the names, never the interpreter.
    let Ok(d) = rd(doff, dsz.min(size.saturating_sub(doff))) else {
        return Ok(r);
    };
    let (mut strtab, mut strsz, mut names, mut rp) = (None, None, vec![], None);
    for k in 0..d.len() / 16 {
        let (tag, val) = (le(&d, 16 * k, 8), le(&d, 16 * k + 8, 8));
        match tag {
            0 => break,
            1 => names.push(val),
            5 => strtab = Some(val),
            10 => strsz = Some(val),
            15 | 29 => rp = Some(val),
            _ => {}
        }
    }
    let Some(st) = strtab.and_then(file_of) else {
        return Ok(r);
    };
    // Without a size, the strings up to the end of the file.
    let Ok(strs) = rd(
        st,
        strsz
            .unwrap_or(size.saturating_sub(st))
            .min(size.saturating_sub(st)),
    ) else {
        return Ok(r);
    };
    let s = |o: u64| -> Option<String> {
        let b = strs.get(o as usize..)?;
        let n = b.iter().position(|&c| c == 0)?;
        Some(String::from_utf8_lossy(&b[..n]).to_string())
    };
    r.needed = names.into_iter().filter_map(s).collect();
    r.runpath = rp.and_then(s);
    Ok(r)
}

impl ImageReport {
    fn get(&self, k: &str) -> u64 {
        self.counts
            .iter()
            .find(|(n, _)| n == k)
            .map_or(0, |(_, v)| *v)
    }

    /// `result.json`'s entry for this image: what load-time points did to it.
    pub fn json(&self) -> serde_json::Value {
        let pct = |a: u64, b: u64| (1000.0 * a as f64 / b.max(1) as f64).round() / 10.0;
        let (mut found, mut covered) = (0, 0);
        for c in super::class::Class::ALL {
            let n = |o: &str| self.get(&format!("{}.{o}", c.name()));
            found += n("found");
            covered += n("in-place") + n("moved") + n("shared") + n("grouped");
        }
        let n = |o: &str| self.get(&format!("back-branch.{o}"));
        let mut v = serde_json::json!({
            "path": self.path,
            "sha256": self.sha256,
            "ino": self.ino,
            "status": self.status,
        });
        if !self.why.is_empty() {
            v["why"] = self.why.clone().into();
        }
        if self.status == "planned" {
            let text = self.get("text-bytes");
            v["text_bytes"] = text.into();
            v["dark_pct"] = pct(self.get("dark-bytes") + self.get("tainted-bytes"), text).into();
            v["sites"] = found.into();
            v["patches"] = self.get("patches").into();
            v["covered_pct"] = pct(covered, found).into();
            v["back_edges_covered_pct"] = pct(
                n("in-place") + n("moved") + n("shared") + n("grouped"),
                n("found"),
            )
            .into();
            if self.get("go-anchors") != 0 {
                v["go_anchors"] = self.get("go-anchors").into();
            }
            if let Some(msg) = self
                .counts
                .iter()
                .find_map(|(k, val)| super::elf::GoWarning::from_count(k, *val))
            {
                v["go_pclntab_warning"] = msg.into();
            }
            v["cpuid_patched"] = self.get("cpuid-patched").into();
            v["cpuid_unpatched"] = self.get("cpuid-unpatched").into();
            let cb_anchors = self.get("callback-anchors");
            if cb_anchors > 0 {
                v["callback_anchors"] = cb_anchors.into();
            }
            v["cache"] = self.cache.into();
            v["rewrite_ms"] = self.ms.into();
        }
        v
    }
}

/// Where the plans are, how many and how large (of `CACHE_MAX`), for `patina doctor`. A plan
/// is only a cache: deleting the directory costs the next run the time to make them again.
pub fn summary() -> String {
    let d = dir();
    let (mut plans, mut bytes) = (0u64, 0u64);
    for e in fs::read_dir(&d).into_iter().flatten().flatten() {
        if e.path().extension().is_some_and(|x| x == "plan") {
            plans += 1;
            bytes += e.metadata().map_or(0, |m| m.len());
        }
    }
    let size = crate::report::bytes;
    format!(
        "{}: {plans} plans, {} (at most {}, the least recently used removed first; deleting it costs only the time to plan again)",
        d.display(),
        size(bytes),
        size(CACHE_MAX)
    )
}

/// Plan the files of `closure(program)`, the largest first, on the planner's threads.
pub fn warm_all(planner: &Planner, program: &Path) {
    let mut files: Vec<(u64, PathBuf)> = closure(program)
        .into_iter()
        .map(|p| (fs::metadata(&p).map_or(0, |m| m.len()), p))
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    planner.par.each(&files, |_, (_, f)| planner.warm(f));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Seek;

    #[test]
    fn planner_sessions_share_single_plan_fd_across_threads() {
        let exe = std::env::current_exe().expect("current_exe");
        let exe_path = exe.to_string_lossy().into_owned();
        let root = Planner::new_with_coverage("shared-fd-test", 2, false);
        root.warm(&exe);

        // Spawn 8 concurrent sessions (including one via `session_with_config`) and ask for the
        // same ELF image; every worker must receive the exact same underlying read-only `.plan` FD
        // with isolated per-session image reports and untouched file offset.
        let mut handles = Vec::new();
        for i in 0..8usize {
            let sess = if i == 0 {
                root.session_with_config(false, false, CoverageFilter::default_sut_only())
            } else {
                root.session()
            };
            let p = exe.clone();
            let name = exe_path.clone();
            handles.push(std::thread::spawn(move || {
                let f = File::open(&p).expect("open exe");
                let (w, plan) = sess.answer(&f, 0, &name).expect("answer");
                assert_eq!(w[R_STATUS], OK);
                let plan = plan.expect("plan fd");
                let mut hdr = [0u8; 64];
                plan.read_exact_at(&mut hdr, 0).expect("pread header");
                // Every session gets its own isolated reported list, and hitting an already-warmed
                // entry in the shared cache reports `cache: "hit"` / `rewrite_ms: 0` (never `"made"`).
                let imgs = sess.images();
                assert_eq!(imgs.len(), 1);
                assert_eq!(imgs[0]["cache"], "hit");
                assert_eq!(imgs[0]["rewrite_ms"], 0);
                (plan, hdr)
            }));
        }

        let results: Vec<(Arc<File>, [u8; 64])> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let first_fd = results[0].0.as_raw_fd();
        let first_hdr = results[0].1;
        for (plan, hdr) in &results[1..] {
            assert!(
                Arc::ptr_eq(&results[0].0, plan),
                "sessions must share the exact same Arc<File>"
            );
            assert_eq!(
                plan.as_raw_fd(),
                first_fd,
                "sessions must share a single .plan RawFd without per-worker duplication"
            );
            assert_eq!(
                *hdr, first_hdr,
                "concurrent pread must return identical bytes"
            );
        }
        // Root planner's per-run reported list stayed untouched by child sessions.
        assert!(root.images().is_empty());
        // Explicit-offset `read_exact_at` never mutates the shared open file description offset.
        let mut f_ref: &File = &results[0].0;
        assert_eq!(f_ref.stream_position().unwrap(), 0);
    }
}
