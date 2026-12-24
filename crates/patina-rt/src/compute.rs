//! Compute points: scheduling points and virtual time inside code rebuilt with the compilers'
//! coverage hooks (`proto::compute`, `sdk/c/patina_compute.c`).
//!
//! The program's hooks decrement one word of its own memory, the cell (one page per address
//! space at `COMPUTE_CELL`, mapped at the first `COMPUTE_HELLO`), and make the SDK call
//! `COMPUTE_POINT` when it reaches 0. Nothing in the program calls runtime code.
//!
//! - `enter`, at every runtime entry: the events since the last `exit`
//!   are `handed - cell` (clamped to `0..=handed`, so a stray store into the cell moves only
//!   this process's own count); they are charged to virtual time at `compute_charge_ns` each.
//! - `exit`, the last thing before every return to program code: draws the
//!   next segment's gap (`proto::compute::gap`), cuts it short at the next deadline or the
//!   time limit and at `REFILL` (`proto::compute::arm`), writes it to the cell and remembers
//!   which of the three it was.
//! - `point`, the trap of `COMPUTE_POINT`: when the runtime's own count says the cell ran out,
//!   one `Preempt` record with that reason and a yield (the supervisor fires what is due);
//!   otherwise nothing (no record, no charge). So a timer, a timeout or the time limit falls
//!   due inside instrumented code at the exact event, with or without switches.
//!
//! Only the thread holding the turn runs, so the one cell of a process is never contended: a
//! thread's events are read and charged at its own next entry, before any other thread of the
//! process runs, and the next thread to return to program code writes its own gap. A spin
//! probe (`spin.rs`) arrives at a host-chosen instruction and touches none of this; the spin
//! point it may find is a state the same in every run, and an entry and exit like a trap.

use crate::arch::Frame;
use crate::state::{ctl, proc, ThreadState};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use proto::compute::{PREEMPT_NR, REASON_DEADLINE, REASON_SWITCH};
use proto::layout::{COMPUTE_CELL, PAGE};

/// The cell's address: with load-time points the plans' (`proto::plan::CELL`, mapped at the
/// image's start), otherwise `COMPUTE_CELL` (mapped at the first hello).
#[inline]
fn cell() -> u64 {
    if crate::plans::on() {
        proto::plan::CELL
    } else {
        COMPUTE_CELL
    }
}

/// No hello yet in this image: every function here is one test of `mode`.
pub const OFF: u64 = 0;
/// Counting, charging and switching.
pub const ON: u64 = 1;

/// Per-process (per address space) state, in `Proc`. Shared with a vfork child, as the cell is.
pub struct Compute {
    pub mode: u64,
    /// Whether an image of this address space said hello: its first is a start, also when
    /// load-time points turned the cell on before it (`start_points`).
    pub hello: bool,
    /// Event kinds the image's hook copies named.
    pub kinds: u64,
    /// The value last written to the cell, and that less the events charged since; the
    /// segment's drawn gap (0: switches off); why the cell will run out (`proto::compute`
    /// `REASON_*`).
    pub armed: i64,
    pub handed: i64,
    pub draw: u64,
    pub cut: u64,
    /// With load-time points: the segment's points that stayed with the thread before the
    /// one it ends at, and whether that one was drawn as a switch to another thread (`chain`).
    pub stays: u64,
    pub other: bool,
    /// Events charged in this process.
    pub events: u64,
    /// Deterministic CPU profiling (`--profile-cpu`): remaining events in the current segment
    /// after a mid-segment sample slice, whether the active slice ends on a sample boundary,
    /// and whether the next `exit_slow` resumes `seg_rem` without drawing a new segment.
    pub seg_rem: i64,
    pub sample_cut: bool,
    pub continue_seg: bool,
    /// SDK quiet-region nesting depth (`OP_QUIET_BEGIN` / `OP_QUIET_END`) and the saved `CELL`
    /// value restored on `OP_QUIET_END` or before `enter` on any real runtime entry.
    pub quiet_depth: u32,
    pub quiet_saved_cell: i64,
}

impl Compute {
    pub const fn new() -> Compute {
        Compute {
            mode: OFF,
            hello: false,
            kinds: 0,
            armed: 0,
            handed: 0,
            draw: 0,
            cut: 0,
            stays: 0,
            other: false,
            events: 0,
            seg_rem: 0,
            sample_cut: false,
            continue_seg: false,
            quiet_depth: 0,
            quiet_saved_cell: 0,
        }
    }

    fn seg(&self) -> Seg {
        Seg {
            armed: self.armed as u64,
            draw: self.draw,
            stays: self.stays,
            other: self.other,
        }
    }
}

/// What a point's record and its yield take from the segment it ends: the value the cell was
/// armed with, the last gap drawn, the points that stayed before it, and whether it was drawn as
/// a switch to another thread. Kept by a walk until its switch (`spin::walk`).
#[derive(Clone, Copy)]
pub struct Seg {
    pub armed: u64,
    pub draw: u64,
    pub stays: u64,
    pub other: bool,
}

impl Seg {
    pub const NONE: Seg = Seg {
        armed: 0,
        draw: 0,
        stays: 0,
        other: false,
    };
}

/// A hello in this image: `COMPUTE_POINT` is a compute point (otherwise an unknown SDK call).
#[inline]
pub fn active() -> bool {
    proc().compute.mode != OFF
}

fn bump(a: &AtomicU64, n: u64) {
    a.store(a.load(Relaxed) + n, Relaxed);
}

/// The program unmapped, protected or mapped over the cell: the run ends `unsupported`.
pub fn cell_lost(errno: i64, mapping: bool) -> ! {
    crate::sup::host_error(errno, mapping as u64, proto::ctl::HE_COMPUTE_CELL)
}

fn read_cell() -> i64 {
    let mut v = 0i64;
    if unsafe { crate::arch::guest_copy(&mut v as *mut i64 as *mut u8, cell() as *const u8, 8) }
        != 0
    {
        cell_lost(-crate::raw::e::EFAULT, false);
    }
    v
}

/// Read the compute cell without ending the run if it is unreadable (for spin probes, which
/// arrive at host-chosen instructions and must never alter guest-visible behavior).
/// Returns `None` when compute mode is off.
#[inline]
pub(crate) fn peek_cell() -> Option<i64> {
    if proc().compute.mode != ON {
        return None;
    }
    let mut v = 0i64;
    if unsafe { crate::arch::guest_copy(&mut v as *mut i64 as *mut u8, cell() as *const u8, 8) }
        != 0
    {
        return None;
    }
    Some(v)
}

fn write_cell(v: i64) {
    if unsafe { crate::arch::guest_copy(cell() as *mut u8, &v as *const i64 as *const u8, 8) } != 0
    {
        cell_lost(-crate::raw::e::EFAULT, false);
    }
}

/// Mirror the active thread's `TPIDR_EL0` into `CELL + 8` so arm64 coverage-only trampolines can
/// use `TPIDR_EL0` as a transient scratch register without touching guest stack bytes below `sp`.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn write_tls_shadow(tp: u64) {
    if crate::plans::on()
        && crate::state::config().coverage != 0
        && unsafe {
            crate::arch::guest_copy(
                (proto::plan::CELL + 8) as *mut u8,
                &tp as *const u64 as *const u8,
                8,
            )
        } != 0
    {
        cell_lost(-crate::raw::e::EFAULT, false);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn sync_tls() {
    if crate::plans::on() && crate::state::config().coverage != 0 {
        let tp: u64;
        unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack)) };
        write_tls_shadow(tp);
    }
}

/// Sentinel written to `CELL` during an SDK quiet region (`OP_QUIET_BEGIN`..`OP_QUIET_END`) so
/// formatting helpers (`vsnprintf`/`core::fmt`) cannot exhaust `CELL` or trigger switches.
const QUIET_CELL: i64 = 1i64 << 60;

/// Enter an SDK quiet region (`OP_QUIET_BEGIN`): save `CELL` on depth 0 -> 1 and arm `QUIET_CELL`.
pub fn quiet_begin() {
    let p = &mut proc().compute;
    if p.quiet_depth == 0 {
        if p.mode == ON {
            p.quiet_saved_cell = read_cell();
            write_cell(QUIET_CELL);
        }
        p.quiet_depth = 1;
    } else {
        p.quiet_depth = p.quiet_depth.saturating_add(1);
    }
}

/// Leave an SDK quiet region (`OP_QUIET_END`): decrement depth and restore saved `CELL` at depth 0.
pub fn quiet_end() {
    let p = &mut proc().compute;
    if p.quiet_depth == 0 {
        return;
    }
    p.quiet_depth -= 1;
    if p.quiet_depth == 0 && p.mode == ON {
        write_cell(p.quiet_saved_cell);
    }
}

/// Auto-exit any active quiet region and restore `CELL` before `compute::enter` on a real syscall
/// or fault, so a quiet region can never hide blocking calls or drop pre-quiet compute events.
#[inline]
pub fn quiet_abort_before_enter() {
    let p = &mut proc().compute;
    if p.quiet_depth != 0 {
        p.quiet_depth = 0;
        if p.mode == ON {
            write_cell(p.quiet_saved_cell);
        }
    }
}

/// A runtime entry: charge the events of the segment that ended.
#[inline]
pub fn enter(ts: &mut ThreadState) {
    if proc().compute.mode != ON {
        return;
    }
    enter_slow(ts);
}

fn enter_slow(ts: &mut ThreadState) {
    let t0 = crate::profile::now_ns();
    let p = &mut proc().compute;
    if p.quiet_depth != 0 {
        p.quiet_depth = 0;
        write_cell(p.quiet_saved_cell);
    }
    let cell = read_cell();
    let used = p.handed.saturating_sub(cell).clamp(0, p.handed) as u64;
    if used == 0 {
        crate::profile::record_compute_enter(crate::profile::now_ns().saturating_sub(t0));
        return;
    }
    p.handed -= used as i64;
    // At most `REFILL` events per entry, whatever the program wrote into its cell.
    p.events += used;
    ts.compute_events += used;
    let c = ctl();
    bump(&c.compute.events, used);
    let t = (c.vclock_ns.load(Relaxed)).saturating_add(used * c.config.compute_charge_ns);
    c.vclock_ns.store(t, Relaxed);
    if c.config.profile_cpu_interval != 0 {
        ts.sample_rem = ts.sample_rem.saturating_sub(used);
    }
    crate::profile::record_compute_enter(crate::profile::now_ns().saturating_sub(t0));
}

/// A return to program code: arm the next segment.
#[inline]
pub fn exit(ts: &mut ThreadState) {
    if proc().compute.mode != ON {
        return;
    }
    exit_slow(ts);
}

/// With load-time points, a segment armed right after the supervisor gave this thread the
/// turn, with nothing since (`Ctl::view`: the run's `seq` is still the one it left), is armed
/// knowing how many threads are runnable: the supervisor's state is the one it would answer a
/// yield from, so the points that would stay with this thread are drawn here and not taken
/// (`proto::compute::chain`); when it is alone there is none. Anything else since (a system
/// call the runtime answered, a signal delivered, a record of any kind) moves `seq`, and the
/// segment is armed with one gap, its point a yield the supervisor picks for as before. What
/// this reads is the supervisor's (`view`, `seq`, the deadline) and the run's seed; a program
/// that wrote there would change only when its own points come, as for its cell. A process
/// whose rebuilt code has said hello does not read the view: one gap at a time.
fn exit_slow(ts: &mut ThreadState) {
    let t0 = crate::profile::now_ns();
    #[cfg(target_arch = "aarch64")]
    sync_tls();
    let c = ctl();
    let cfg = &c.config;
    let sample_k = cfg.profile_cpu_interval;
    if sample_k != 0 {
        if ts.sample_rem == 0 {
            ts.sample_rem = sample_k;
        }
        let p = &mut proc().compute;
        if p.continue_seg {
            p.continue_seg = false;
            let srem = ts.sample_rem.max(1);
            let slice = (p.seg_rem as u64).min(srem) as i64;
            p.handed = slice;
            p.seg_rem -= slice;
            p.sample_cut = slice as u64 == srem;
            write_cell(slice);
            crate::profile::record_compute_exit(crate::profile::now_ns().saturating_sub(t0));
            return;
        }
    }
    ts.compute_segs += 1;
    let seq = c.seq.load(Relaxed);
    // The first event at or after the next deadline, or past the time limit, is a point.
    let due = c.next_deadline_ns.load(Relaxed).min(
        proto::layout::VCLOCK_BOOT_NS
            .saturating_add(cfg.vtime_limit_ns)
            .saturating_add(1),
    );
    // In a process whose rebuilt code has said hello (an interpreter's lines included) the
    // points are drawn one gap at a time, as without plans, and held to no budget: its own
    // points are a deeper search the user built for. With the view, two threads of a CPU-bound
    // Python program that hand the interpreter's lock to each other ran one after the other
    // on several arm64 seeds (compute/09-python, d); without it they alternate, as without
    // plans.
    let rebuilt = proc().compute.kinds != 0;
    let v = &c.view;
    let runnable = if crate::plans::on()
        && !rebuilt
        && v.seq.load(Relaxed) == seq
        && v.slot.load(Relaxed) == ts.slot as u64
        && v.quiet.load(Relaxed) != 0
    {
        v.runnable.load(Relaxed).max(1)
    } else {
        0
    };
    let (slot, segs) = (ts.slot, ts.compute_segs);
    // The budget holds load-time points to a multiple of the program's work.
    let budget = crate::plans::on() && cfg.compute_budget != 0 && !rebuilt;
    let mean = if budget {
        let s = &c.compute;
        proto::compute::budget(
            cfg.compute_gap,
            s.switches.load(Relaxed),
            s.events.load(Relaxed),
        )
    } else {
        cfg.compute_gap
    };
    let ch = proto::compute::chain(
        cfg.seed,
        mean,
        |k| proto::compute::key(seq, slot, segs + k),
        runnable,
        c.vclock_ns.load(Relaxed),
        due,
        cfg.compute_charge_ns,
    );
    ts.compute_segs += ch.gaps - 1;
    let p = &mut proc().compute;
    p.armed = ch.armed as i64;
    p.draw = ch.draw;
    p.cut = ch.reason;
    p.stays = ch.stays;
    p.other = runnable >= 2 && ch.reason == REASON_SWITCH;
    if sample_k != 0 {
        let srem = ts.sample_rem.max(1);
        let total = ch.armed as i64;
        let slice = (total as u64).min(srem) as i64;
        p.handed = slice;
        p.seg_rem = total - slice;
        p.sample_cut = slice as u64 == srem;
        p.continue_seg = false;
        write_cell(slice);
    } else {
        p.handed = ch.armed as i64;
        p.seg_rem = 0;
        p.sample_cut = false;
        p.continue_seg = false;
        write_cell(ch.armed as i64);
    }
    crate::profile::record_compute_exit(crate::profile::now_ns().saturating_sub(t0));
}

/// `COMPUTE_HELLO`: map the cell (first hook copy of this image), note the image and its kinds
/// in the run's image table (`proto::ctl::ComputeTab`, keyed by the guest path; the first
/// hello of an address space is a start), and answer the cell's address.
/// `COMPUTE_HELLO` from the system call instruction at `pc`, in the image whose hook copy
/// asked; an interpreter's hello (`COMPUTE_LINE`) notes the program, whatever image made the
/// call.
pub fn hello(arg: u64, pc: u64) -> i64 {
    let version = arg & 0xff;
    let kinds = arg >> 8;
    if version != proto::sdk::COMPUTE_VERSION || kinds & !proto::sdk::COMPUTE_KINDS != 0 {
        return -crate::raw::e::EINVAL;
    }
    let p = &mut proc().compute;
    let start = !p.hello;
    p.hello = true;
    if p.mode == OFF {
        map_cell();
        // `exit` writes the first gap on the way out of this trap.
        p.mode = ON;
        p.handed = 0;
    }
    p.kinds |= kinds;
    if kinds & proto::sdk::COMPUTE_LINE != 0 {
        crate::plans::lines();
    } else {
        crate::plans::rebuilt(pc);
    }
    let mut path = [0u8; 4096];
    let n = match kinds & proto::sdk::COMPUTE_LINE {
        0 => image_at(pc, &mut path),
        _ => None,
    };
    let image = match n {
        Some(n) => &path[..n],
        None => proc().guest_path(),
    };
    unsafe { proto::ctl::ComputeTab::at(crate::state::ctl_base()) }.note(image, kinds, start);
    let c = ctl();
    bump(&c.compute.hellos, 1);
    c.compute
        .kinds
        .store(c.compute.kinds.load(Relaxed) | kinds, Relaxed);
    cell() as i64
}

fn map_cell() {
    use crate::raw::*;
    let r = unsafe {
        sc6(
            nr::MMAP,
            cell(),
            PAGE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            u64::MAX,
            0,
        )
    };
    if r as u64 != cell() {
        cell_lost(r.min(0), true);
    }
}

fn map_coverage() {
    use crate::raw::*;
    let r = unsafe {
        sc6(
            nr::MMAP,
            proto::plan::COVERAGE_MAP,
            proto::plan::COVERAGE_SIZE,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_FIXED_NOREPLACE,
            proto::layout::FD_COVERAGE as u64,
            0,
        )
    };
    if r as u64 != proto::plan::COVERAGE_MAP {
        cell_lost(r.min(0), true);
    }
}

fn map_cmplog() {
    use crate::raw::*;
    let r = unsafe {
        sc6(
            nr::MMAP,
            proto::plan::CMPLOG_MAP,
            proto::plan::CMPLOG_SIZE,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_FIXED_NOREPLACE,
            proto::zygote::FD_CMPLOG as u64,
            0,
        )
    };
    if r as u64 != proto::plan::CMPLOG_MAP {
        cell_lost(r.min(0), true);
    }
}

/// An image's start with load-time points: the cell is there before the first instruction,
/// since every trampoline counts in it; `exit` arms it on the way into the program.
pub fn start_points() {
    if crate::plans::on() {
        // An interior boundary of a group traps only while port I/O does (`plans::entry`):
        // no I/O permission inherited across execve (lowering it needs no privilege).
        #[cfg(target_arch = "x86_64")]
        unsafe {
            use crate::raw::*;
            sc1(nr::IOPL, 0);
            sc3(nr::IOPERM, 0, 65536, 0);
        }
        map_cell();
        let cov = crate::state::config().coverage;
        if cov & 1 != 0 {
            map_coverage();
        }
        if cov & 2 != 0 {
            map_cmplog();
        }
        let p = &mut proc().compute;
        p.mode = ON;
        p.handed = 0;
    }
}

/// The path of the file mapped at `pc`, read from the kernel's map into `out`; None (the
/// program is named) for the program itself, anonymous memory, or a map that cannot be read.
fn image_at(pc: u64, out: &mut [u8; 4096]) -> Option<usize> {
    use crate::raw::*;
    let fd = crate::fdlim::transient(|| unsafe {
        sc4(
            nr::OPENAT,
            (-100i64) as u64,
            c"/proc/self/maps".as_ptr() as u64,
            0o2000000,
            0,
        )
    });
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 8192];
    let (mut have, mut hit) = (0usize, None);
    // As the program sees the map: a page a plan patched names the original file.
    let mut maps = crate::plans::Maps::new();
    let mut take = |line: &[u8]| {
        if hit.is_some() {
            return;
        }
        if let Some((dev, ino, path)) = maps_hit(line, pc) {
            hit = Some((0, 0, 0));
            if ino != 0 && path.first() == Some(&b'/') && path.len() <= out.len() {
                out[..path.len()].copy_from_slice(path);
                hit = Some((dev, ino, path.len()));
            }
        }
    };
    loop {
        let r = unsafe {
            sc3(
                nr::READ,
                fd as u64,
                buf.as_mut_ptr() as u64 + have as u64,
                (buf.len() - have) as u64,
            )
        };
        if r <= 0 {
            break;
        }
        have += r as usize;
        let mut used = 0;
        while let Some(nl) = buf[used..have].iter().position(|&c| c == b'\n') {
            let line = &buf[used..used + nl];
            used += nl + 1;
            maps.feed(line, &mut take);
        }
        if used == 0 && have == buf.len() {
            break; // a line longer than the buffer
        }
        buf.copy_within(used..have, 0);
        have -= used;
    }
    maps.flush(&mut take);
    unsafe { sc1(nr::CLOSE, fd as u64) };
    let (dev, ino, n) = hit.filter(|h| h.2 > 0)?;
    let me = crate::sys::fs::fstatat_raw(-100, proc().guest_path.as_ptr() as u64, 0);
    (!me.is_some_and(|st| st.dev() == dev && st.ino() == ino)).then_some(n)
}

/// `(device, inode, path)` of a `/proc/self/maps` line when its range holds `pc`.
fn maps_hit(line: &[u8], pc: u64) -> Option<(u64, u64, &[u8])> {
    let mut f = line.splitn(6, |&c| c == b' ');
    let (range, _perms, _off, dev, ino) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    let rest = f.next().unwrap_or(b"");
    let hex = |s: &[u8]| {
        s.iter()
            .map_while(|&c| (c as char).to_digit(16))
            .fold(0u64, |v, d| v << 4 | d as u64)
    };
    let dash = range.iter().position(|&c| c == b'-')?;
    if !(hex(&range[..dash])..hex(&range[dash + 1..])).contains(&pc) {
        return None;
    }
    let colon = dev.iter().position(|&c| c == b':')?;
    let ino = ino
        .iter()
        .map_while(|&c| (c as char).to_digit(10))
        .fold(0u64, |v, d| v * 10 + d as u64);
    let path = &rest[rest.iter().position(|&c| c != b' ').unwrap_or(rest.len())..];
    Some((
        crate::path::makedev(hex(&dev[..colon]), hex(&dev[colon + 1..])),
        ino,
        path,
    ))
}

/// The trap of `COMPUTE_POINT` or of a plan's trampoline (after `enter`), with the program's
/// registers in `frame`, at `pc` as the program sees it (`plans::shown`). Returns `true` when
/// this was a real scheduling point (not a mid-segment CPU-profiling sample slice).
pub fn point(ts: &mut ThreadState, frame: &Frame, pc: u64, walk: bool) -> bool {
    let t0 = crate::profile::now_ns();
    let p = &mut proc().compute;
    let reason = match p.mode {
        // The cell ran out by the runtime's own count (a stray store that zeroed it counts the
        // same): consult the supervisor, for the reason `exit` armed it with.
        ON if p.handed == 0 => p.cut,
        // The cell has events left (a call by hand), or no stop is due: nothing happens.
        // `exit` rewrites the cell on the way out.
        _ => {
            crate::profile::record_compute_point(crate::profile::now_ns().saturating_sub(t0));
            return false;
        }
    };
    let sample_k = ctl().config.profile_cpu_interval;
    if sample_k != 0 && p.sample_cut {
        p.sample_cut = false;
        ts.sample_rem = sample_k;
        crate::guest_profile::record_sample(ts, frame, pc, sample_k);
    }
    if p.seg_rem > 0 {
        p.continue_seg = true;
        crate::profile::record_compute_point(crate::profile::now_ns().saturating_sub(t0));
        return false;
    }
    if walk && reason == REASON_SWITCH && ts.vfork == 0 {
        let c = ctl();
        let key = proto::compute::key(c.seq.load(Relaxed), ts.slot, ts.compute_segs);
        let n = proto::compute::walk(c.config.seed, c.config.compute_walk, key);
        if n > 0 {
            crate::spin::walk(ts, n, p.seg());
            crate::profile::record_compute_point(crate::profile::now_ns().saturating_sub(t0));
            return true;
        }
    }
    let seg = p.seg();
    switch(ts, frame, pc, reason, seg, 0);
    crate::profile::record_compute_point(crate::profile::now_ns().saturating_sub(t0));
    true
}

/// Take a compute point's stop at `pc` (as the program sees it): one `Preempt` record (`seg`:
/// the segment's armed value, drawn gap and the points that stayed before this one, in the
/// reason's high half; `walked`: the instructions walked past the site) and a yield, to another
/// thread when the point was drawn as a switch (`chain`).
pub fn switch(ts: &mut ThreadState, frame: &Frame, pc: u64, reason: u64, seg: Seg, walked: u64) {
    let c = ctl();
    crate::entry::next_seq(ts);
    if reason == REASON_DEADLINE {
        bump(&c.compute.deadline_stops, 1);
    } else {
        bump(&c.compute.switches, 1);
    }
    let mut words = frame.regs_for_record();
    words[crate::arch::RECORD_PC] = pc;
    let bytes =
        unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, words.len() * 8) };
    let rec = proto::Rec {
        seq: ts.seq,
        vclock_ns: c.vclock_ns.load(Relaxed),
        slot: ts.slot as u16,
        kind: proto::RecKind::Preempt as u8,
        class: 0,
        nr: PREEMPT_NR,
        args: [
            pc,
            seg.armed,
            reason | seg.stays << 32,
            proc().compute.events,
            seg.draw,
            walked,
        ],
        ret: 0,
        out_hash: proto::rec::hash_bytes(0, bytes),
        in_hash: 0,
    };
    crate::log::append(&rec);
    crate::plans::count_n(proto::ctl::PLAN_STAYS, seg.stays);
    let other = if seg.other {
        proto::ctl::YIELD_OTHER
    } else {
        0
    };
    crate::sup::call_sup(proto::ctl::Op::Yield, [other, 0, 0, 0, 0, 0]);
}
