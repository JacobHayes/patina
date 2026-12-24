//! Spin probes: find a syscall-free spin-wait and make it a scheduling point, without
//! privilege and without changing the schedule's dependence on the seed.
//!
//! The supervisor runs one guest thread at a time, so a thread that waits for another by
//! spinning on memory, with no system call and no `pause` in its loop, never hands over.
//! When the thread holding the turn has computed for a while with no boundary event, the
//! supervisor sends it a probe (a real `SIGTRAP` by `tgkill`; nothing else sends one). The
//! probe arrives at an arbitrary instruction, which is not deterministic. What the probe
//! decides must not depend on that instruction (`proto::spin` states the invariant and tests
//! it). What the probe looks for is:
//!
//! 1. **A periodic path.** Single steps from the arrival point record instruction
//!    addresses; the least period of the trace so far is a candidate once the trace holds it
//!    twice (candidates come in increasing order: an inner loop's before the loop around it).
//! 2. **A canonical point.** The least rotation of the candidate's addresses names one
//!    position in its cycle, the same whichever instruction the probe arrived at.
//! 3. **A fixed point.** At that position, a full iteration later and another after that,
//!    the registers (general, flags, the whole FPU/SIMD state) are equal, and so is every
//!    page the iteration wrote (x86_64: soft-dirty bits; arm64: userfaultfd's asynchronous
//!    write-protection; both read by `PAGEMAP_SCAN`; the runtime's own region is excluded).
//!    The thread's next state is a function of its
//!    state alone (no other thread runs, no system call is made), so equal states mean the
//!    loop never ends by itself, and every later arrival at the point is in that same state.
//!    A candidate whose state keeps changing (a bounded inner loop's counter) is rejected,
//!    and the trace goes on to the loop around it.
//!
//! The state there is therefore the same in every run, however late the probe came: the
//! thread yields there exactly as at a trap (a `preempt` record with `nr` 2, virtual time
//! charged, virtual signals delivered at its exit). It then stays a scheduling point: a
//! breakpoint is planted at it, and each arrival yields again, until the thread's next other
//! runtime entry. A probe that does not find a fixed point changes nothing the guest can see,
//! so the supervisor can probe again, and in the end reports `compute-stall`.
//!
//! The architecture's part is `arch::step`: how one step is taken and recognised (x86_64: the
//! trap flag; arm64: a `brk` planted at the decoded successor, `proto::step`), the planted
//! word (`int3`, `brk`), the state words, and how written pages are tracked. Only one guest
//! thread runs at a time, and every planted word is restored before the thread yields or
//! enters the runtime otherwise, so no other thread or process executes one; a fork child
//! gets copies of the pages as they were before the plant.
//!
//! Not found: loops whose iterations change state (a counter in memory or a register), loops
//! longer than `proto::spin::PERIOD_MAX` steps, and code the runtime cannot step (arm64: an exclusive pair the
//! rule does not cover, an exception-generating instruction, an undecoded branch, code in a
//! writable mapping; a wait inside a pair, `ldaxr` and a branch back to it while the value is
//! held, never ends its step, so its probe never ends either and the run ends
//! `compute-stall`). A store-exclusive also fails, natively, when the host interrupts its
//! pair; a program that reads the status (a weak compare-and-swap) can take another path,
//! more or less often by host, which Patina does not hide. Stepping shows itself only to a
//! guest that reads its own flags, which sees the trap flag (x86_64), or its own code at the
//! point or at the step's stop while it is planted, which sees the breakpoint (only the stepped thread runs then, and it reads its code only by
//! executing a load; a guest that checksums its text between probes sees it unchanged,
//! `spinpoints text`).

use crate::arch::step::{self as st, Arm, Word, STATE_WORDS};
use crate::arch::Frame;
use crate::raw::*;
use crate::state::{config, ctl, thread, ThreadState};
use crate::sys::sig::SigInfo;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::Relaxed};
use proto::ctl::{Op, SCHED_SPIN_PROBE};
use proto::layout::*;
use proto::spin::{Checked, Step, Trace, TRACE_MAX};

const PH_NONE: u64 = 0;
const PH_TRACE: u64 = 1;
/// A load-time point's switch walking on (`walk`).
const PH_WALK: u64 = 2;

const SI_TKILL: i32 = -6;

/// Pages an iteration may write.
const COPY_PAGES: usize = 256;
const FP_MAX: usize = 8192;
const REGIONS: usize = 128;

// Per-process scratch at the top of the runtime's private region, mapped on first use: the
// trace and its prefix function, the saved state of the last checkpoint and its pages.
const TRACE_OFF: u64 = 0;
const PREFIX_OFF: u64 = TRACE_OFF + (TRACE_MAX as u64) * 8;
const FP_OFF: u64 = PREFIX_OFF + (TRACE_MAX as u64) * 4;
const PAGES_LIST_OFF: u64 = FP_OFF + FP_MAX as u64;
const COPY_OFF: u64 = PAGES_LIST_OFF + (COPY_PAGES as u64) * 8;
const SCRATCH_SIZE: u64 = (COPY_OFF + (COPY_PAGES as u64) * PAGE + 0xfffff) & !0xfffff;
const SCRATCH: u64 = RT_PRIV + RT_PRIV_SIZE - SCRATCH_SIZE;

/// Maximum single-steps for a cell-aborted probe to count as cheap (keeping the watchdog's
/// retry interval at `PROBE_FIRST_NS` instead of 4x-backing off). Longer bodies (e.g. an
/// instrumented loop calling a large uninstrumented/JIT inner loop) still abort on cell
/// change, but let the watchdog back off 4x so stepping never dominates CPU time.
const CELL_ABORT_CHEAP_STEPS: u64 = 512;

/// Per-thread probe state, in `ThreadState`.
#[repr(C)]
pub struct Spin {
    pub phase: u64,
    /// The trace's reading: its length, the candidate period and its checks.
    pub tr: Trace,
    /// The last checkpoint's registers (`arch::step::state_words`) and how many pages it
    /// saved.
    pub regs: [u64; STATE_WORDS],
    pub npages: u64,
    pub fp_len: u64,
    /// The spin point (0: none), its original word, whether the breakpoint is planted there,
    /// and whether the thread is stepping over it.
    pub point: u64,
    pub orig: Word,
    pub planted: u8,
    pub over: u8,
    /// Whether the trace was restarted after the probe's first exclusive pair.
    pub anchored: u8,
    /// Whether `cell_start` holds a compute-cell snapshot for the probe in progress.
    pub cell_watch: u8,
    /// Snapshot of the compute cell at `start()` when compute mode is `ON`.
    pub cell_start: i64,
    /// Single-steps taken by the probe in progress (for `CELL_ABORT_CHEAP_STEPS`).
    pub probe_steps: u64,
    /// The step in progress (`arch::step`).
    pub st: st::Stepper,
    /// A walk: the program's instructions left and walked, whether the step in progress is
    /// in a trampoline (not counted), and its segment (`compute::Seg`).
    pub left: u64,
    pub walked: u64,
    pub in_tramp: u8,
    pub seg: crate::compute::Seg,
}

impl Spin {
    pub const fn new() -> Spin {
        Spin {
            phase: PH_NONE,
            tr: Trace::new(),
            regs: [0; STATE_WORDS],
            npages: 0,
            fp_len: 0,
            point: 0,
            orig: 0,
            planted: 0,
            over: 0,
            anchored: 0,
            cell_watch: 0,
            cell_start: 0,
            probe_steps: 0,
            st: st::Stepper::new(),
            left: 0,
            walked: 0,
            in_tramp: 0,
            seg: crate::compute::Seg::NONE,
        }
    }
}

fn bump(a: &AtomicU64, n: u64) {
    a.store(a.load(Relaxed) + n, Relaxed);
}

fn in_runtime(a: u64) -> bool {
    (RT_BASE..RT_REGION_END).contains(&a)
}

// ---------------------------------------------------------------------------------------
// Process resources: the scratch mapping and `/proc/self` descriptors, opened lazily and
// reopened in a fork child (a descriptor on `/proc/self/...` names the process that opened it).

static OWNER: AtomicI32 = AtomicI32::new(0);
static MEM: AtomicI32 = AtomicI32::new(-1);
static PAGEMAP: AtomicI32 = AtomicI32::new(-1);
static TRACK: AtomicI32 = AtomicI32::new(-1);
/// `/proc/self/maps`, for `PROCMAP_QUERY` (`vma`).
static MAPS: AtomicI32 = AtomicI32::new(-1);
/// The process `MEM` and `MAPS` were opened in for walks alone (`step_ready`).
static STEP_OWNER: AtomicI32 = AtomicI32::new(0);
/// A write to code through `MEM` failed: the kernel refuses them (`poke`).
static POKE_FAILED: AtomicBool = AtomicBool::new(false);

/// Open `path` (close-on-exec) as a hidden descriptor: at `at`, or with `None` at the lowest
/// free number from `FD_RT_DYN`. -1 if it cannot be opened.
pub(crate) fn open_hidden(path: &[u8], flags: u64, at: Option<i32>) -> i32 {
    let fd = crate::fdlim::transient(|| unsafe {
        sc4(
            nr::OPENAT,
            (-100i64) as u64,
            path.as_ptr() as u64,
            flags | 0x80000,
            0,
        )
    });
    if fd < 0 {
        return -1;
    }
    let h = match at {
        Some(n) => crate::fdlim::place(fd, n),
        None => crate::fdlim::hide(fd, FD_RT_DYN),
    };
    if h < 0 {
        -1
    } else {
        h as i32
    }
}

/// Make the scratch and descriptors ready for this process. False if they cannot be (the
/// host's refusal is noted).
fn resources() -> bool {
    let pid = unsafe { sc0(nr::GETPID) } as i32;
    if OWNER.load(Relaxed) == pid {
        return true;
    }
    for d in [&MEM, &PAGEMAP, &TRACK, &MAPS] {
        let fd = d.swap(-1, Relaxed);
        if fd >= 0 {
            unsafe { sc1(nr::CLOSE, fd as u64) };
        }
    }
    // A fork child inherits the parent's mapping; a fresh image maps it.
    let r = unsafe {
        sc6(
            nr::MMAP,
            SCRATCH,
            SCRATCH_SIZE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            u64::MAX,
            0,
        )
    };
    if r as u64 != SCRATCH && r != -e::EEXIST {
        return false;
    }
    let mem = open_hidden(b"/proc/self/mem\0", 2, Some(FD_PROBE_MEM));
    let pm = open_hidden(b"/proc/self/pagemap\0", 0, Some(FD_PROBE_PAGEMAP));
    let maps = open_hidden(b"/proc/self/maps\0", 0, Some(FD_PROBE_MAPS));
    let cl = st::track_open(|p, f| open_hidden(p, f, Some(FD_PROBE_TRACK)));
    MEM.store(mem, Relaxed);
    PAGEMAP.store(pm, Relaxed);
    MAPS.store(maps, Relaxed);
    TRACK.store(cl.unwrap_or(-1), Relaxed);
    if mem < 0 || pm < 0 || maps < 0 || cl.is_none() {
        note_host(proto::ctl::SPIN_HOST_MEM, 0);
        return false;
    }
    OWNER.store(pid, Relaxed);
    true
}

/// The host refused something a probe needs (`proto::ctl::SPIN_HOST_*`): the first one is
/// kept for a `compute-stall` message. Never seen by the program or the log.
pub(crate) fn note_host(what: u64, errno: i64) {
    let _ = ctl().sched.spin_host.compare_exchange(
        0,
        what << 32 | (errno as u64 & 0xffff_ffff),
        Relaxed,
        Relaxed,
    );
}

/// `struct procmap_query` (Linux 6.11).
#[repr(C)]
#[derive(Default)]
pub(crate) struct ProcmapQuery {
    size: u64,
    query_flags: u64,
    query_addr: u64,
    pub vma_start: u64,
    pub vma_end: u64,
    pub vma_flags: u64,
    vma_page_size: u64,
    vma_offset: u64,
    inode: u64,
    dev_major: u32,
    dev_minor: u32,
    vma_name_size: u32,
    build_id_size: u32,
    vma_name_addr: u64,
    build_id_addr: u64,
}

/// `ProcmapQuery::vma_flags`.
pub(crate) const VMA_WRITE: u64 = 2;
pub(crate) const VMA_EXEC: u64 = 4;
pub(crate) const VMA_SHARED: u64 = 8;

/// The mapping that holds `a` (or, with `next`, the first one at or above it). A kernel
/// before 6.11 has no `PROCMAP_QUERY`: the covering mapping is read from the text of
/// `/proc/self/maps` (x86_64; arm64 needs 6.12).
pub(crate) fn vma(a: u64, next: bool) -> Option<ProcmapQuery> {
    const PROCMAP_QUERY: u64 = 0xc068_6611;
    const COVERING_OR_NEXT_VMA: u64 = 0x10;
    let mut q = ProcmapQuery {
        size: core::mem::size_of::<ProcmapQuery>() as u64,
        query_flags: if next { COVERING_OR_NEXT_VMA } else { 0 },
        query_addr: a,
        ..Default::default()
    };
    let fd = MAPS.load(Relaxed) as u64;
    let r = unsafe {
        sc3(
            nr::IOCTL,
            fd,
            PROCMAP_QUERY,
            &mut q as *mut ProcmapQuery as u64,
        )
    };
    if r == -e::ENOTTY && !next {
        return vma_text(fd, a);
    }
    (r == 0).then_some(q)
}

/// The mapping that holds `a`, from the text of `/proc/self/maps` (`start-end perms ...`).
fn vma_text(fd: u64, a: u64) -> Option<ProcmapQuery> {
    let mut buf = [0u8; 4096];
    let mut off = 0u64;
    loop {
        let n = unsafe {
            sc4(
                nr::PREAD64,
                fd,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                off,
            )
        };
        if n <= 0 {
            return None;
        }
        let b = &buf[..n as usize];
        // Whole lines only; the last partial one is read again.
        let end = b.iter().rposition(|&c| c == b'\n')? + 1;
        for line in b[..end].split(|&c| c == b'\n') {
            let mut f = line.split(|&c| c == b' ');
            let (Some(range), Some(perms)) = (f.next(), f.next()) else {
                continue;
            };
            let Some(dash) = range.iter().position(|&c| c == b'-') else {
                continue;
            };
            let (lo, hi) = (hex(&range[..dash]), hex(&range[dash + 1..]));
            if a < lo || a >= hi || perms.len() < 4 {
                continue;
            }
            let bit = |i: usize, c: u8, v: u64| if perms[i] == c { v } else { 0 };
            return Some(ProcmapQuery {
                vma_start: lo,
                vma_end: hi,
                vma_flags: bit(0, b'r', 1)
                    | bit(1, b'w', VMA_WRITE)
                    | bit(2, b'x', VMA_EXEC)
                    | bit(3, b's', VMA_SHARED),
                ..Default::default()
            });
        }
        off += end as u64;
    }
}

fn hex(s: &[u8]) -> u64 {
    s.iter()
        .map_while(|&c| (c as char).to_digit(16))
        .fold(0, |v, d| v * 16 + d as u64)
}

const VMA_CACHE_CAP: usize = 8;

/// Small per-process cache of `[start, end)` ranges known to be plantable (private, executable,
/// non-writable, outside the runtime's region). Cleared on every mapping change in `sys::mem`
/// and `plans`, so single-step walks and spin probes avoid repeated `PROCMAP_QUERY` ioctls.
struct VmaCache {
    ranges: [(u64, u64); VMA_CACHE_CAP],
    n: usize,
    next: usize,
}

static VMA_CACHE: crate::state::Global<VmaCache> =
    crate::state::Global(core::cell::UnsafeCell::new(VmaCache {
        ranges: [(0, 0); VMA_CACHE_CAP],
        n: 0,
        next: 0,
    }));

#[inline]
pub(crate) fn invalidate_vma_cache() {
    unsafe {
        let c = &mut *VMA_CACHE.0.get();
        c.n = 0;
        c.next = 0;
    }
}

/// Whether a breakpoint may be planted at `a`: in a private, executable, non-writable mapping
/// outside the runtime's region. Never a shared one, whose other views and processes would see
/// it; never a writable one, where a store of the program's to the planted word (a JIT patching
/// its code) would be undone when the original word goes back.
pub(crate) fn plantable(a: u64) -> bool {
    if in_runtime(a) {
        return false;
    }
    let cache = unsafe { &mut *VMA_CACHE.0.get() };
    for &(lo, hi) in &cache.ranges[..cache.n] {
        if a >= lo && a < hi {
            return true;
        }
    }
    match vma(a, false) {
        Some(q) if q.vma_flags & (VMA_WRITE | VMA_EXEC | VMA_SHARED) == VMA_EXEC => {
            if q.vma_start < q.vma_end {
                let slot = if cache.n < VMA_CACHE_CAP {
                    let i = cache.n;
                    cache.n += 1;
                    i
                } else {
                    let i = cache.next;
                    cache.next = (cache.next + 1) % VMA_CACHE_CAP;
                    i
                };
                cache.ranges[slot] = (q.vma_start, q.vma_end);
            }
            true
        }
        _ => false,
    }
}

/// The trace and its prefix function.
fn trace() -> (&'static mut [u64], &'static mut [u32]) {
    unsafe {
        (
            core::slice::from_raw_parts_mut((SCRATCH + TRACE_OFF) as *mut u64, TRACE_MAX),
            core::slice::from_raw_parts_mut((SCRATCH + PREFIX_OFF) as *mut u32, TRACE_MAX),
        )
    }
}

const WORD: u64 = core::mem::size_of::<Word>() as u64;

/// Write the code word at `a` through `/proc/self/mem` (which reaches read-only and
/// execute-only pages, and makes the CPU fetch the new word).
pub(crate) fn poke(a: u64, w: Word) -> bool {
    let r = unsafe {
        sc4(
            nr::PWRITE64,
            MEM.load(Relaxed) as u64,
            &w as *const Word as u64,
            WORD,
            a,
        )
    };
    if r < 0 {
        note_host(proto::ctl::SPIN_HOST_POKE, -r);
        POKE_FAILED.store(true, Relaxed);
    }
    r == WORD as i64
}

pub(crate) fn peek(a: u64) -> Option<Word> {
    let mut w: Word = 0;
    let r = unsafe {
        sc4(
            nr::PREAD64,
            MEM.load(Relaxed) as u64,
            &mut w as *mut Word as u64,
            WORD,
            a,
        )
    };
    (r == WORD as i64).then_some(w)
}

/// Read code at `a` into `out`; the bytes read (fewer at the end of a mapping).
#[cfg_attr(target_arch = "x86_64", allow(dead_code))]
pub(crate) fn peek_bytes(a: u64, out: &mut [u8]) -> usize {
    let r = unsafe {
        sc4(
            nr::PREAD64,
            MEM.load(Relaxed) as u64,
            out.as_mut_ptr() as u64,
            out.len() as u64,
            a,
        )
    };
    r.max(0) as usize
}

pub(crate) const PAGEMAP_SCAN: u64 = 0xc060_6610;

#[repr(C)]
pub(crate) struct ScanArg {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

impl ScanArg {
    /// A scan of `[start, end)` for pages in category `cat`, with no output vector.
    pub(crate) fn new(start: u64, end: u64, flags: u64, cat: u64) -> ScanArg {
        ScanArg {
            size: core::mem::size_of::<ScanArg>() as u64,
            flags,
            start,
            end,
            walk_end: 0,
            vec: 0,
            vec_len: 0,
            max_pages: 0,
            category_inverted: 0,
            category_mask: cat,
            category_anyof_mask: 0,
            return_mask: cat,
        }
    }
}

/// `PAGEMAP_SCAN` of `[lo, hi)` for pages in category `cat` (with `flags`), appended to
/// `out` from index `n`; the new count, or None when `out` is full or the scan fails.
pub(crate) fn scan(
    pagemap: i32,
    lo: u64,
    hi: u64,
    cat: u64,
    flags: u64,
    out: &mut [u64],
    mut n: usize,
) -> Option<usize> {
    let mut start = lo;
    while start < hi {
        let mut regions = [[0u64; 3]; REGIONS];
        let mut a = ScanArg::new(start, hi, flags, cat);
        a.vec = regions.as_mut_ptr() as u64;
        a.vec_len = REGIONS as u64;
        let r = unsafe {
            sc3(
                nr::IOCTL,
                pagemap as u64,
                PAGEMAP_SCAN,
                &mut a as *mut ScanArg as u64,
            )
        };
        if r < 0 {
            return None;
        }
        for reg in &regions[..r as usize] {
            let mut p = reg[0];
            while p < reg[1] {
                if n == out.len() {
                    return None;
                }
                out[n] = p;
                n += 1;
                p += PAGE;
            }
        }
        if (r as usize) < REGIONS || a.walk_end <= start {
            break;
        }
        start = a.walk_end;
    }
    Some(n)
}

/// Pages written since the last reset, outside the runtime's region, into `out` (sorted).
/// None when there are more than `out` holds.
fn dirty_pages(out: &mut [u64]) -> Option<usize> {
    st::track_written(PAGEMAP.load(Relaxed), out)
}

fn clear_dirty() -> bool {
    st::track_reset(TRACK.load(Relaxed), PAGEMAP.load(Relaxed))
}

// ---------------------------------------------------------------------------------------
// Entry points.

/// A runtime entry other than the spin point (`on_sigsys`, `on_fault`): a probe in progress
/// ends without a trace, and the spin point stops being one.
#[inline]
pub fn enter(ts: &mut ThreadState, frame: Option<&mut Frame>, syscall: bool) {
    let s = &ts.spin;
    if s.phase == PH_NONE && s.point == 0 && s.over == 0 {
        return;
    }
    enter_slow(ts, frame, syscall);
}

#[inline(never)]
fn enter_slow(ts: &mut ThreadState, frame: Option<&mut Frame>, syscall: bool) {
    if let Some(f) = frame {
        if ts.spin.phase != PH_NONE || ts.spin.over != 0 {
            st::step_disarm(&mut ts.spin.st, f);
            if syscall {
                // The flags a system call saved (x86_64 r11) as the program's own.
                st::syscall_flags(f);
            }
        }
    }
    if ts.spin.phase == PH_WALK {
        crate::plans::count(proto::ctl::PLAN_WALKS_CUT);
    }
    st::track_end();
    ts.spin.phase = PH_NONE;
    ts.spin.cell_watch = 0;
    ts.spin.in_tramp = 0;
    disarm(ts);
}

fn disarm(ts: &mut ThreadState) {
    let s = &mut ts.spin;
    if s.planted != 0 {
        poke(s.point, s.orig);
        s.planted = 0;
    }
    s.over = 0;
    s.point = 0;
}

/// The address the stepper must not plant at: the spin point, while its breakpoint is there.
fn planted_point(ts: &ThreadState) -> u64 {
    if ts.spin.planted != 0 {
        ts.spin.point
    } else {
        0
    }
}

/// Every SIGTRAP first:
/// probes, single steps and the spin point. True when handled.
pub fn on_sigtrap(info: &SigInfo, frame: &mut Frame) -> bool {
    let ts = thread();
    let code = (info[1] & 0xffff_ffff) as i32;
    let pc = frame.pc();
    if code == SI_TKILL && (info[2] & 0xffff_ffff) as i32 == 1 {
        // A probe from the supervisor (PID 1). Ignored unless the thread is in guest code
        // with nothing of ours in progress. Where it was is kept for a stall's message.
        if !in_runtime(pc) {
            unsafe { &*ctl().slot(ts.slot as usize) }
                .probe_pc
                .store(pc, Relaxed);
        }
        if config().sched & SCHED_SPIN_PROBE != 0
            && !in_runtime(pc)
            && ts.vfork == 0
            && ts.spin.phase == PH_NONE
            && ts.spin.over == 0
        {
            start(ts, frame);
        }
        return true;
    }
    if in_runtime(pc) {
        return false;
    }
    if ts.spin.planted != 0 && st::at_point(code, frame, ts.spin.point) {
        if ts.spin.phase != PH_NONE {
            ts.spin.phase = PH_NONE;
            st::track_end();
        }
        st::step_disarm(&mut ts.spin.st, frame);
        let s = &mut ts.spin;
        poke(s.point, s.orig);
        s.planted = 0;
        bump(&ctl().sched.spin_yields, 1);
        spin_yield(ts, frame, 0);
        return true;
    }
    if st::step_trap(&ts.spin.st, code, frame) {
        if ts.spin.over != 0 {
            // Stepped over the spin point: plant it again.
            st::step_disarm(&mut ts.spin.st, frame);
            ts.spin.over = 0;
            replant(ts);
            return true;
        }
        if ts.spin.phase == PH_WALK {
            st::step_disarm(&mut ts.spin.st, frame);
            walked(ts);
            walk_on(ts, frame);
            return true;
        }
        if ts.spin.phase != PH_NONE {
            step(ts, frame);
            return true;
        }
        if st::step_owned(&ts.spin.st) {
            st::step_disarm(&mut ts.spin.st, frame);
            return true;
        }
    }
    false
}

/// Plant the spin point's breakpoint again, or let the point go.
fn replant(ts: &mut ThreadState) {
    let s = &mut ts.spin;
    if s.point != 0 && st::plantable(s.point) && poke(s.point, st::BRK) {
        s.planted = 1;
    } else {
        s.point = 0;
    }
}

/// End the probe in progress: no fixed point (or one, handled by the caller).
fn end(ts: &mut ThreadState, frame: &mut Frame) {
    ts.spin.phase = PH_NONE;
    ts.spin.cell_watch = 0;
    st::step_disarm(&mut ts.spin.st, frame);
    st::track_end();
}

fn abort(ts: &mut ThreadState, frame: &mut Frame) {
    end(ts, frame);
}

/// The compute cell changed during the probe: the thread is executing instrumented code, so
/// its fixed-point check can never succeed (every counted event writes the cell in guest
/// memory). Abort at once, and if the abort was cheap (`<= CELL_ABORT_CHEAP_STEPS`), tell the
/// stall watchdog so it retries at `PROBE_FIRST_NS` instead of backing off 4x.
fn abort_by_cell(ts: &mut ThreadState, frame: &mut Frame) {
    if ts.spin.probe_steps <= CELL_ABORT_CHEAP_STEPS {
        bump(
            &unsafe { &*ctl().slot(ts.slot as usize) }.probe_cell_aborts,
            1,
        );
    }
    end(ts, frame);
}

fn start(ts: &mut ThreadState, frame: &mut Frame) {
    let c = ctl();
    bump(&c.sched.spin_probes, 1);
    if !resources() {
        return;
    }
    if !st::track_begin(PAGEMAP.load(Relaxed)) {
        note_host(proto::ctl::SPIN_HOST_TRACK, 0);
        return;
    }
    let (cell_watch, cell_start) = match crate::compute::peek_cell() {
        Some(v) => (1, v),
        None => (0, 0),
    };
    let s = &mut ts.spin;
    let (t, f) = trace();
    s.tr.start(t, f, frame.pc(), st::RETRACES);
    s.npages = 0;
    s.anchored = 0;
    s.cell_watch = cell_watch;
    s.cell_start = cell_start;
    s.probe_steps = 0;
    s.phase = PH_TRACE;
    arm(ts, frame);
}

/// Arm the next step of the probe in progress. A step the stepper takes in the frame
/// itself (arm64: a branch to itself) is recorded at once.
fn arm(ts: &mut ThreadState, frame: &mut Frame) {
    while ts.spin.phase != PH_NONE {
        let p = planted_point(ts);
        match st::step_arm(&mut ts.spin.st, frame, p) {
            Arm::Armed => return,
            Arm::Refused => return abort(ts, frame),
            Arm::Taken => record(ts, frame),
        }
    }
}

/// A single step of a probe finished.
fn step(ts: &mut ThreadState, frame: &mut Frame) {
    st::step_disarm(&mut ts.spin.st, frame);
    record(ts, frame);
    arm(ts, frame);
}

/// Start the trace again at `rip`, with nothing compared yet.
fn retrace(ts: &mut ThreadState, rip: u64) {
    let s = &mut ts.spin;
    let (t, f) = trace();
    s.tr.restart(t, f, rip);
    s.npages = 0;
}

/// Record the step that ended at `frame`: extend the trace, and compare at the canonical
/// position.
fn record(ts: &mut ThreadState, frame: &mut Frame) {
    bump(&ctl().sched.spin_steps, 1);
    ts.spin.probe_steps += 1;
    if ts.spin.cell_watch != 0 {
        if let Some(v) = crate::compute::peek_cell() {
            if v != ts.spin.cell_start {
                return abort_by_cell(ts, frame);
            }
        }
    }
    let rip = frame.pc();
    if st::step_was_pair(&ts.spin.st) && ts.spin.anchored == 0 && ts.spin.tr.period == 0 {
        // The first exclusive pair of the probe: the trace starts again after it. Stops are
        // never inside a pair from here on, but the probe may have arrived inside one, and
        // that address would not come round again.
        ts.spin.anchored = 1;
        return retrace(ts, rip);
    }
    let (t, f) = trace();
    match ts.spin.tr.record(t, f, rip) {
        Step::Go => {}
        Step::Check => checkpoint(ts, frame),
        // The path left a cycle the trace had come back to (a store-exclusive that failed
        // once made the loop retry): start again here.
        Step::Retrace => retrace(ts, rip),
        Step::Abort => abort(ts, frame),
    }
}

/// The thread is at the canonical position. Compare with the last checkpoint; on a fixed
/// point, yield; after `proto::spin::CHECKS` unequal ones, the candidate is rejected.
fn checkpoint(ts: &mut ThreadState, frame: &mut Frame) {
    let list = unsafe {
        core::slice::from_raw_parts_mut((SCRATCH + PAGES_LIST_OFF) as *mut u64, COPY_PAGES)
    };
    let saved_fp =
        unsafe { core::slice::from_raw_parts_mut((SCRATCH + FP_OFF) as *mut u8, FP_MAX) };
    let copies = SCRATCH + COPY_OFF;
    let regs = st::state_words(frame);
    let Some(fp) = st::fp_state(frame, FP_MAX) else {
        note_host(proto::ctl::SPIN_HOST_EXTRA, 0);
        return abort(ts, frame);
    };
    let s = &mut ts.spin;
    let checks = s.tr.checks;
    let mut now = [0u64; COPY_PAGES];
    let mut n = 0;
    let mut equal = false;
    if checks > 0 {
        let Some(k) = dirty_pages(&mut now) else {
            return abort(ts, frame);
        };
        n = k;
        let prev = &list[..s.npages as usize];
        equal = checks > 1 && regs == s.regs && st::fp_equal(fp, &saved_fp[..s.fp_len as usize]);
        // Every page written in this iteration was written in the last one too (so its
        // contents then were saved) and holds the same bytes.
        let mut k = 0;
        for &p in &now[..n] {
            if !equal {
                break;
            }
            while k < prev.len() && prev[k] < p {
                k += 1;
            }
            equal = k < prev.len()
                && prev[k] == p
                && unsafe {
                    core::slice::from_raw_parts(p as *const u8, PAGE as usize)
                        == core::slice::from_raw_parts(
                            (copies + k as u64 * PAGE) as *const u8,
                            PAGE as usize,
                        )
                };
        }
    }
    match s.tr.checked(equal) {
        Checked::Found => return found(ts, frame),
        Checked::Rejected => return,
        Checked::Again => {}
    }
    if checks > 0 {
        // Save this iteration's pages for the next comparison.
        list[..n].copy_from_slice(&now[..n]);
        for (j, &p) in now[..n].iter().enumerate() {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    p as *const u8,
                    (copies + j as u64 * PAGE) as *mut u8,
                    PAGE as usize,
                )
            };
        }
        s.npages = n as u64;
    }
    s.regs = regs;
    saved_fp[..fp.len()].copy_from_slice(fp);
    s.fp_len = fp.len() as u64;
    if !clear_dirty() {
        note_host(proto::ctl::SPIN_HOST_TRACK, 0);
        abort(ts, frame);
    }
}

/// A fixed point: the canonical position is a spin point from now on.
fn found(ts: &mut ThreadState, frame: &mut Frame) {
    let c = ctl();
    bump(&c.sched.spin_found, 1);
    bump(&c.sched.spin_yields, 1);
    end(ts, frame);
    // The last spin point, if still planted (this loop was reached from it without a runtime
    // entry), comes out: nothing stays planted across a yield.
    disarm(ts);
    let period = ts.spin.tr.period as u64;
    spin_yield(ts, frame, period);
}

/// Yield at the spin point (the frame's `pc`), as at a trap; then keep it a spin point.
fn spin_yield(ts: &mut ThreadState, frame: &mut Frame, period: u64) {
    let c = ctl();
    let point = frame.pc();
    // A spin point is a runtime entry at a state that is the same in every run (it was found
    // as a fixed point, or arrived at again): charge compute events here, as at a trap.
    crate::compute::enter(ts);
    crate::entry::next_seq(ts);
    let t = c.vclock_ns.load(Relaxed) + c.config.spin_charge_ns;
    c.vclock_ns.store(t, Relaxed);
    let g = st::state_words(frame);
    let bytes = unsafe { core::slice::from_raw_parts(g.as_ptr() as *const u8, STATE_WORDS * 8) };
    let [a2, a3, a4] = st::record_args(&g);
    let rec = proto::Rec {
        seq: ts.seq,
        vclock_ns: t,
        slot: ts.slot as u16,
        kind: proto::RecKind::Preempt as u8,
        class: 0,
        nr: 2,
        args: [point, period, a2, a3, a4, 0],
        ret: 0,
        out_hash: proto::rec::hash_bytes(0, bytes),
        in_hash: 0,
    };
    crate::log::append(&rec);
    crate::sup::call_sup(Op::Yield, [0; 6]);
    crate::sys::sig::trap_exit(frame, None);
    crate::entry::check_real_mask(frame);
    crate::compute::exit(ts);
    // Arm the point: plant the breakpoint there, or, when the thread resumes at it, step its
    // instruction first and plant after.
    let Some(orig) = peek(point) else {
        return;
    };
    let s = &mut ts.spin;
    s.point = point;
    s.orig = orig;
    if frame.pc() == point {
        match st::step_arm(&mut s.st, frame, 0) {
            Arm::Armed => s.over = 1,
            // Stepped already (a branch to itself): the point is planted for the next arrival.
            Arm::Taken => replant(ts),
            Arm::Refused => s.point = 0,
        }
    } else {
        replant(ts);
    }
}

// ---------------------------------------------------------------------------------------
// Walks: a load-time point's switch moved on into straight-line code.

/// A switch at a load-time point (`compute::point`) is taken `n` of the program's instructions
/// on: from the trap's exit (`walk_go`) the thread steps one instruction at a time, counting
/// those outside trampolines, and yields where the count runs out (`walk_on`). The stop is a
/// function of the program's execution alone: instructions are counted, never time. It is
/// never inside a trampoline (the walk steps on to the first instruction out of it, where the
/// program's registers are its own), and it comes before an instruction that would save the
/// stepper's state where the program can read it (`st::stop_before`: x86_64 `pushf`; arm64 an
/// exclusive load, where a stepped pair could fail natively and retry, a different count by
/// run). Any runtime entry on the way (a system call, a fault, another point) ends the walk
/// with no switch (`enter`; counted `walks_cut`), as does an instruction the stepper refuses
/// for what it is. A host that cannot step (arm64: `/proc/self/mem` closed to the runtime)
/// ends the run (`HE_WALK`), so a seed's walks never depend on the host.
pub fn walk(ts: &mut ThreadState, n: u64, seg: crate::compute::Seg) {
    let s = &mut ts.spin;
    s.phase = PH_WALK;
    s.left = n;
    s.walked = 0;
    s.seg = seg;
}

/// The trap of a point that began a walk has made its exit: take the first step.
pub fn walk_go(ts: &mut ThreadState, frame: &mut Frame) {
    // Every runtime entry ends a walk (`enter`), so one here is the point's own.
    if ts.spin.phase == PH_WALK {
        if !step_ready() {
            crate::sup::host_error(0, 0, proto::ctl::HE_WALK);
        }
        walk_on(ts, frame);
    }
}

/// What a walk needs to step: nothing on x86_64 (the trap flag is in the frame); on arm64
/// `/proc/self/mem` (the breakpoints) and `/proc/self/maps` (where one may go), this process's.
fn step_ready() -> bool {
    if cfg!(target_arch = "x86_64") {
        return true;
    }
    let pid = unsafe { sc0(nr::GETPID) } as i32;
    let open = MEM.load(Relaxed) >= 0 && MAPS.load(Relaxed) >= 0;
    if open && (OWNER.load(Relaxed) == pid || STEP_OWNER.load(Relaxed) == pid) {
        return true;
    }
    for d in [&MEM, &MAPS] {
        let fd = d.swap(-1, Relaxed);
        if fd >= 0 {
            unsafe { sc1(nr::CLOSE, fd as u64) };
        }
    }
    let mem = open_hidden(b"/proc/self/mem\0", 2, Some(FD_PROBE_MEM));
    let maps = open_hidden(b"/proc/self/maps\0", 0, Some(FD_PROBE_MAPS));
    MEM.store(mem, Relaxed);
    MAPS.store(maps, Relaxed);
    if mem < 0 || maps < 0 {
        return false;
    }
    STEP_OWNER.store(pid, Relaxed);
    true
}

/// One step of a walk is done: count it if it was the program's own instruction.
fn walked(ts: &mut ThreadState) {
    if ts.spin.in_tramp == 0 {
        ts.spin.left = ts.spin.left.saturating_sub(1);
        ts.spin.walked += 1;
    }
}

/// Step on, or stop here and switch.
fn walk_on(ts: &mut ThreadState, frame: &mut Frame) {
    loop {
        let pc = frame.pc();
        let tramp = crate::plans::in_tramp(pc);
        if !tramp && (ts.spin.left == 0 || st::stop_before(pc)) {
            return walk_end(ts, frame);
        }
        ts.spin.in_tramp = tramp as u8;
        match st::step_arm(&mut ts.spin.st, frame, 0) {
            Arm::Armed => return,
            Arm::Taken => walked(ts),
            Arm::Refused => {
                if POKE_FAILED.load(Relaxed) {
                    crate::sup::host_error(0, 0, proto::ctl::HE_WALK);
                }
                ts.spin.phase = PH_NONE;
                ts.spin.in_tramp = 0;
                return crate::plans::count(proto::ctl::PLAN_WALKS_CUT);
            }
        }
    }
}

/// The walk is over: the switch is taken here, as at a trap (`spin_yield`).
fn walk_end(ts: &mut ThreadState, frame: &mut Frame) {
    ts.spin.phase = PH_NONE;
    ts.spin.in_tramp = 0;
    crate::plans::count(proto::ctl::PLAN_WALKS);
    crate::plans::count_n(proto::ctl::PLAN_WALK_STEPS, ts.spin.walked);
    crate::compute::enter(ts);
    let pc = crate::plans::shown(frame.pc());
    let (seg, walked) = (ts.spin.seg, ts.spin.walked);
    crate::compute::switch(ts, frame, pc, proto::compute::REASON_SWITCH, seg, walked);
    crate::sys::sig::trap_exit(frame, None);
    crate::entry::check_real_mask(frame);
    crate::compute::exit(ts);
}
