//! The supervisor: PID 1 of the sandbox, one sequential program that owns the turn.
//! It serves the requests of one guest process and its threads: scheduling (`sched`),
//! virtual time (`time`), futexes (`futex`), thread creation and exit, the exit
//! barrier, the stall timeout, deadlock and liveness.

use crate::cli::Res;
use crate::outcome::Verdict;
use crate::sys::*;
use proto::ctl::*;
use proto::layout::*;
use proto::rec::{chain, Rec, REC_SIZE};
use proto::RecKind;
use std::ffi::CString;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::Ordering::*;

/// What a record of the boundary log is, for the `log-limit` message.
fn record_kind(r: &Rec) -> String {
    match RecKind::from_u8(r.kind) {
        Some(RecKind::Trap) => format!("{} system call records", proto::table::name(r.nr as u64)),
        Some(RecKind::Preempt) => match r.nr {
            2 => "spin-point records".into(),
            _ => "compute-switch records".into(),
        },
        Some(RecKind::SupDecision) => "scheduling-decision records".into(),
        Some(RecKind::SignalDelivery) => "signal-delivery records".into(),
        Some(RecKind::InsnEmulation) => "instruction-emulation records".into(),
        Some(RecKind::Injected) => "injected-fault records".into(),
        Some(RecKind::Str) => "string records (SDK labels, paths)".into(),
        _ => "other records".into(),
    }
}

/// A write to the run directory failed with `errno`.
fn log_write_verdict(errno: i32, what: &str) -> Verdict {
    if errno == libc::ENOSPC || errno == libc::EDQUOT {
        Verdict::new(
            "disk-full",
            format!("the filesystem holding the run directory is full ({what})"),
        )
    } else {
        Verdict::new("infra", format!("host error: errno {errno} {what}"))
    }
}

/// Record every writable sandbox tmpfs device visible in main's mount namespace into `Vfs`
/// before any machine view (`Keeper::view`) remounts shared sandbox tmpfs roots read-only.
fn record_sandbox_tmpfs(ctl: &Ctl) {
    let Ok(mi) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    let vfs = unsafe { proto::vfs::Vfs::at(ctl as *const Ctl as *mut u8) };
    for line in mi.lines() {
        let mut f = line.split(' ');
        let _id = f.next();
        let _parent = f.next();
        let Some(mm) = f.next() else { continue };
        let Some((ma, mi)) = mm.split_once(':') else {
            continue;
        };
        let (Ok(ma), Ok(mi)) = (ma.parse::<u64>(), mi.parse::<u64>()) else {
            continue;
        };
        let root = f.next().unwrap_or("");
        let point = f.next().unwrap_or("");
        let mopts = f.next().unwrap_or("");
        let ro = mopts.split(',').any(|o| o == "ro");
        let mut it = f.skip_while(|w| *w != "-");
        let _ = it.next();
        let fstype = it.next().unwrap_or("");
        if fstype == "tmpfs" && ma == 0 && !ro && (root == "/" || point == "/") {
            let dev =
                ((ma & 0xfff) << 8) | ((ma & !0xfff) << 32) | (mi & 0xff) | ((mi & !0xff) << 12);
            vfs.add_sandbox_tmpfs(dev);
        }
    }
}

/// For a copy into a sandbox tmpfs that failed with `ENOSPC`: the size that bounds it.
fn tmpfs_hint(ctl: &Ctl, e: &str) -> String {
    if !e.contains("(os error 28)") {
        return String::new();
    }
    format!(
        " (each sandbox tmpfs holds {} bytes: [run] disk-mb)",
        ctl.config.tmpfs_bytes
    )
}

/// The guest's fixed environment; `--env` adds to it. `PATINA=1` tells a program it runs
/// under Patina. The last `PATH` directory holds `patina` itself (`launch::GUEST_PATINA`).
pub(crate) const BASE_ENV: [&str; 5] = [
    "PATH=/guest:/usr/local/bin:/usr/bin:/bin:/opt/patina/bin",
    "HOME=/work",
    "LANG=C.UTF-8",
    "TZ=UTC",
    "PATINA=1",
];

// Parts of the scheduler's interface (`Wait::Io`, `WakeReason::Signal`, `io_generation`,
// `cancel`, ...) are for blocking I/O and signals; unit tests use the rest.
mod clock;
mod contain;
pub mod crash;
mod disks;
#[allow(dead_code)]
pub mod futex;
pub mod inherit;
pub mod io;
mod link;
mod machines;
mod maps;
mod pause;
pub mod proc;
mod ready;
mod root;
#[allow(dead_code)]
pub mod sched;
pub(crate) mod sdk;
pub mod settle;
mod shadows;
pub mod shm;
pub mod signal;
pub(crate) mod stall;
#[allow(dead_code)]
pub mod time;
pub mod udp;
mod vtgc;
pub mod wire;

#[allow(unused_imports)]
pub use sched::{Event, Sched, Wait, WakeReason};

/// Cached `futex_bloom` across `Sup::reply` calls (G7): avoids iterating `sched.futex.keys()` on
/// every turn handoff. Exact invariant: keys can only be inserted by `Op::FutexWait` (`note_wait`)
/// and `Op::FutexRequeue` (`mark_dirty`), so `dirty || futex.len() != keys` guarantees exact
/// bit-for-bit parity with a full recomputation.
#[derive(Default)]
struct FutexBloomCache {
    bloom: u64,
    keys: usize,
    dirty: bool,
}

impl FutexBloomCache {
    #[inline]
    fn note_wait(&mut self, pre_len: usize, post_len: usize, addr: u64) {
        if !self.dirty && pre_len == self.keys {
            self.bloom |= futex_bloom_mask(addr);
            self.keys = post_len;
        } else {
            self.dirty = true;
        }
    }

    #[inline]
    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    #[inline]
    fn get(
        &mut self,
        fast_base: bool,
        futex: &std::collections::BTreeMap<sched::FutexKey, std::collections::VecDeque<usize>>,
    ) -> u64 {
        if !fast_base || futex.is_empty() {
            if futex.is_empty() {
                self.bloom = 0;
                self.keys = 0;
                self.dirty = false;
            }
            return 0;
        }
        if self.dirty || futex.len() != self.keys {
            let mut b = 0u64;
            for &(_, addr) in futex.keys() {
                b |= futex_bloom_mask(addr);
            }
            self.bloom = b;
            self.keys = futex.len();
            self.dirty = false;
        }
        #[cfg(debug_assertions)]
        {
            let mut expected = 0u64;
            for &(_, addr) in futex.keys() {
                expected |= futex_bloom_mask(addr);
            }
            debug_assert_eq!(self.bloom, expected);
        }
        self.bloom
    }
}

struct Sup {
    ctl: &'static Ctl,
    log_base: *mut u8,
    log_mapped: u64,
    pidfd: i32,
    child: i32,
    /// Optional pipe read end carrying `waitpid(G)`'s 4-byte `i32` status from `Z_helper` (zygote).
    zygote_status_fd: i32,
    /// Cached result of `reap()` when `zygote_status_fd >= 0`.
    zygote_reaped: std::cell::Cell<Option<(i64, i64)>>,
    sched: Sched,
    /// Blocking I/O: I/O waiters and timerfds.
    io: io::Io,
    /// The slot holding the turn (None while the supervisor runs).
    running: Option<usize>,
    /// Virtual signals.
    sig: signal::Signals,
    /// Processes.
    procs: proc::Procs,
    /// The network wire.
    wire: wire::Wire,
    /// Datagram sockets.
    udp: udp::Udp,
    /// System V shared memory.
    shm: shm::Shm,
    /// Machines: their boot and end (a run with machines).
    machines: machines::Machines,
    /// Links between machines: the cuts of a script and of the seed.
    links: link::Links,
    /// Paused machines.
    pauses: pause::Pauses,
    /// The program's path in the sandbox (the first image).
    exe: String,
    /// How guest process trees are started (`root`).
    roots: root::Roots,
    /// Processes in which an `execve` has replaced an image (pids are unique in a run): a
    /// runtime there that cannot run its image was handed one an `execve` resolved, not the
    /// program (or a machine's command).
    execed: std::collections::BTreeSet<i32>,
    /// The shared mappings of the processes still alive were logged for the end of the run
    /// (`end_maps`): a crash point did it before its `Crash` record.
    maps_ended: std::cell::Cell<bool>,
    /// Each machine's disk.
    disks: disks::Disks,
    /// The `ready` probes and the start of the fault window (`ready`).
    ready: ready::Ready,
    /// Cached `futex_bloom` across `reply` calls (G7).
    futex_bloom: FutexBloomCache,
}

/// What a request does with the turn.
enum Next {
    /// The caller continues with this return value.
    Continue(i64),
    /// The caller parked, yielded or exited: pick who runs next.
    Pick,
    /// The caller yielded at a load-time point the runtime drew as a switch
    /// (`Op::Yield` with `YIELD_OTHER`): pick another runnable thread when there is one.
    PickOther,
}

impl Sup {
    fn ensure_log(&mut self, len: u64) {
        if len <= self.log_mapped {
            return;
        }
        let mut cap = self.ctl.log_cap.load(Relaxed);
        while len > cap {
            let step = log_grow_step(cap);
            // Blocks allocated now, as the runtime does (`rt::log::grow`).
            let r = unsafe { libc::fallocate(FD_LOG, 0, cap as i64, step as i64) };
            let err = std::io::Error::last_os_error();
            let r = if r != 0 && err.raw_os_error() == Some(libc::EOPNOTSUPP) {
                unsafe { libc::ftruncate(FD_LOG, (cap + step) as i64) }
            } else {
                r
            };
            if r != 0 {
                let err = std::io::Error::last_os_error();
                self.finish(log_write_verdict(
                    err.raw_os_error().unwrap_or(0),
                    "extending the boundary log",
                ));
            }
            cap += step;
            self.ctl.log_cap.store(cap, Relaxed);
        }
        let p = unsafe {
            libc::mmap(
                self.log_base.add(self.log_mapped as usize) as *mut _,
                (cap - self.log_mapped) as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                FD_LOG,
                self.log_mapped as i64,
            )
        };
        if p == libc::MAP_FAILED {
            self.finish(Verdict::new("infra", "cannot map the boundary log"));
        }
        self.log_mapped = cap;
    }

    fn append(&mut self, rec: &Rec) {
        let c = self.ctl;
        if c.log_used() + REC_SIZE as u64 > c.config.log_limit {
            {
                let v = self.log_limit_verdict();
                self.finish(v);
            }
        }
        let off = self.ctl.log_len.load(Relaxed);
        if self.ctl.config.log_discard == 0 {
            self.ensure_log(off + REC_SIZE as u64);
            unsafe {
                std::ptr::copy_nonoverlapping(
                    rec.as_bytes().as_ptr(),
                    self.log_base.add(off as usize),
                    REC_SIZE,
                );
            }
        }
        self.ctl.log_len.store(off + REC_SIZE as u64, Relaxed);
        self.ctl
            .log_hash
            .store(chain(self.ctl.log_hash.load(Relaxed), rec), Relaxed);
    }

    /// Take the next sequence number for an event of the supervisor's own: the one place it
    /// does. In a debug session (`Config::debug`) the supervisor parks before the stop's
    /// event, as the runtime does before a thread's (`proto::ctl::DebugCtl`); no guest thread
    /// runs meanwhile.
    fn next_seq(&mut self) -> u64 {
        let seq = self.ctl.seq.load(Relaxed) + 1;
        if self.ctl.config.debug == seq {
            let d = &self.ctl.debug;
            d.sup.store(1, Relaxed);
            d.slot
                .store(self.ctl.pending_slot.load(Relaxed) as u64 + 1, Relaxed);
            d.stopped.store(seq, SeqCst);
            while d.go.load(SeqCst) == 0 {
                crate::sys::futex_wait_ms(&d.go as *const _ as *const u32, 0, 1000);
            }
        }
        self.ctl.seq.store(seq, Relaxed);
        seq
    }

    /// A supervisor decision is a boundary event of its own.
    fn decide(&mut self, code: u32, slot: usize, args: [u64; 6], ret: i64) -> u64 {
        let seq = self.next_seq();
        let s = &self.ctl.stats.decisions;
        s.store(s.load(Relaxed) + 1, Relaxed);
        let rec = Rec {
            seq,
            vclock_ns: self.ctl.vclock_ns.load(Relaxed),
            slot: slot as u16,
            kind: RecKind::SupDecision as u8,
            class: 0,
            nr: code,
            args,
            ret,
            out_hash: 0,
            in_hash: 0,
        };
        self.append(&rec);
        seq
    }

    /// The run's logs reached `[run] log-limit`: what they hold, and which records filled them.
    fn log_limit_verdict(&mut self) -> Verdict {
        let c = self.ctl;
        let all = c.log_len.load(Relaxed);
        let (len, n, top) = if c.config.log_discard != 0 {
            let len = all.saturating_sub(c.log_exempt.load(Relaxed));
            (len, (len as usize) / REC_SIZE, String::new())
        } else {
            self.ensure_log(all);
            let recs = unsafe {
                std::slice::from_raw_parts(self.log_base, (all as usize / REC_SIZE) * REC_SIZE)
            };
            // Counted by (kind, nr), named once; an observation (`patina explain`'s replay) is not
            // the run's.
            let mut kinds: std::collections::HashMap<(u8, u32), u64> = Default::default();
            let mut n = 0usize;
            for r in recs.as_chunks::<REC_SIZE>().0 {
                let r = Rec::from_bytes(r);
                if r.kind != RecKind::Observe as u8 {
                    *kinds.entry((r.kind, r.nr)).or_default() += 1;
                    n += 1;
                }
            }
            let len = (n * REC_SIZE) as u64;
            let mut named: std::collections::BTreeMap<String, u64> = Default::default();
            for ((kind, nr), v) in kinds {
                let r = Rec {
                    kind,
                    nr,
                    ..Rec::from_bytes(&[0; REC_SIZE])
                };
                *named.entry(record_kind(&r)).or_default() += v;
            }
            let top = named
                .into_iter()
                .max_by_key(|(k, v)| (*v, std::cmp::Reverse(k.clone())))
                .map(|(k, v)| format!(", {}% {k}", v * 100 / n.max(1) as u64))
                .unwrap_or_default();
            (len, n, top)
        };
        let ops = (c.oplog_len.load(Relaxed) + c.opdata_len.load(Relaxed))
            .saturating_sub(c.log_exempt.load(Relaxed));
        let ops = if ops >= 1 << 20 {
            format!(" and {} of operation log", crate::report::bytes(ops))
        } else {
            String::new()
        };
        Verdict::new(
            "log-limit",
            format!(
                "{} of boundary log ({n} records{top}){ops} reached [run] log-limit: the program \
                 had not finished, likely a livelock under this schedule (a run that is only \
                 long, or writes that much to the disk, needs a higher [run] log-limit)",
                crate::report::bytes(len)
            ),
        )
    }

    fn slot(&self, i: usize) -> &'static Slot {
        unsafe { &*self.ctl.slot(i) }
    }

    fn now(&self) -> u64 {
        self.ctl.vclock_ns.load(Relaxed)
    }

    /// Give the turn to slot `to` with its pending reply.
    fn reply(&mut self, from: usize, to: usize) {
        if from != to {
            let s = &self.ctl.stats.switches;
            s.store(s.load(Relaxed) + 1, Relaxed);
        }
        let ret = self.sched.entries[to].reply;
        self.sched.entries[to].reply = 0;
        let flags = std::mem::take(&mut self.sig.threads[to].deliver);
        self.ctl
            .next_deadline_ns
            .store(self.sched.next_deadline().unwrap_or(u64::MAX), Relaxed);
        let pid = self.sched.entries[to].pid;
        let quiet = self.sig.proc_pending_count == 0
            || self.sig.procs.get(&pid).is_none_or(|p| p.pending.set == 0);
        let eligible = self.sched.eligible_count();
        let v = &self.ctl.view;
        v.seq.store(self.ctl.seq.load(Relaxed), Relaxed);
        v.slot.store(to as u64, Relaxed);
        v.runnable.store(eligible as u64, Relaxed);
        v.quiet.store(quiet as u64, Relaxed);
        // G7: `sig.waiting` (`sigtimedwait` waiters) does not block `fast_base`: fast-path ops
        // (`Yield`, `FutexWake`, `FutexRequeue`) never wake signal waiters, and timer expiries are
        // already guarded by `now >= next_deadline_ns` in `try_fast_sup`.
        let fast_base = self.machine_count() == 0
            && self.machines.pending.is_empty()
            && self.sig.proc_pending_count == 0
            && !self.wire.has_retry
            && self.pauses.proc_on == 0
            && !self.sched.is_frozen(to);
        let mut fast = if fast_base { FAST_BASE } else { 0 };
        if fast_base && eligible == 1 {
            fast |= FAST_SOLO;
        }
        let pos = if fast_base {
            self.sched.eligible_pos(to).map_or(u64::MAX, |i| i as u64)
        } else {
            u64::MAX
        };
        let bloom = self.futex_bloom.get(fast_base, &self.sched.futex);
        self.ctl
            .io_synced_gen
            .store(self.ctl.io.gen.load(Relaxed), Relaxed);
        self.ctl.runnable_pos.store(pos, Relaxed);
        self.ctl.futex_bloom.store(bloom, Relaxed);
        self.ctl.sup_fast.store(fast, Relaxed);
        self.running = Some(to);
        let s = unsafe { &mut *self.ctl.slot(to) };
        unsafe { std::ptr::write_volatile(&mut s.rep, Reply { ret, flags }) };
        s.go.store(1, Release);
        futex_wake(&s.go as *const _ as *const u32, 1);
    }

    /// `req`: the request being handled when this is checked (its thread is not parked).
    fn check_liveness(&self, req: Option<(usize, Request)>) {
        let cfg = self.ctl.config;
        if self.now() > VCLOCK_BOOT_NS + cfg.vtime_limit_ns {
            // Name what every thread is doing, as `deadlock` does, so a writer stuck
            // in a sleep loop is visible in the detail.
            let running = match req {
                Some((i, r)) => {
                    let op = Op::from_u32(r.op).map(|o| o.name()).unwrap_or("?");
                    let rel = r.args[0].saturating_sub(self.now());
                    format!(
                        "requesting: slot={i} tid={} op={op} arg0={} (now+{rel} ns); ",
                        self.sched.entries[i].tid, r.args[0]
                    )
                }
                None => String::new(),
            };
            self.finish(Verdict::new(
                "liveness",
                format!(
                    "virtual time passed [run] time-limit ({} s); {running}parked: {}",
                    cfg.vtime_limit_ns / 1_000_000_000,
                    self.parked_detail()
                ),
            ));
        }
    }

    /// Every parked thread: slot, tid, what it waits for, its deadline.
    fn parked_detail(&self) -> String {
        let parts: Vec<String> = self
            .sched
            .parked()
            .into_iter()
            .map(|(i, e, w, d)| {
                let d = d.map(|d| d.to_string()).unwrap_or_else(|| "none".into());
                format!(
                    "slot={i} tid={} wait={}{} deadline={d}",
                    e.tid,
                    Self::describe_wait(w),
                    self.io.describe(i)
                )
            })
            .collect();
        parts.join("; ")
    }

    /// Who runs next after `idx` yielded at a point drawn as a switch: the seeded pick among the
    /// runnable threads other than `idx`; `choose` when there is none.
    fn choose_other(&mut self, idx: usize) -> (usize, u64) {
        let seq = self.ctl.seq.load(Relaxed) + 1;
        match self.sched.pick_except(seq, idx) {
            Some(to) => (to, seq),
            None => self.choose(),
        }
    }

    /// Who runs next: the seeded pick among runnable threads; with nothing runnable,
    /// an idle jump to the earliest event; with nothing pending either, deadlock.
    /// Returns (slot, seq of the decision that will record it).
    fn choose(&mut self) -> (usize, u64) {
        loop {
            let seq = self.ctl.seq.load(Relaxed) + 1;
            if let Some(to) = self.sched.pick(seq) {
                return (to, seq);
            }
            if let Some(d) = self.lost_signal() {
                self.finish(Verdict::new("infra", d));
            }
            let old = self.now();
            if (self.machine_count() > 0 || !self.machines.pending.is_empty())
                && self.machine_actions_idle()
            {
                continue;
            }
            // Nothing pending that can wake anyone (a partition to come, or a kill before
            // faults may act): deadlock, now.
            if self.sched.only_weak(self.faults_on()) || self.only_frozen() {
                self.deadlock();
            }
            // A jump past the liveness limit is reported before it wakes anyone, so
            // the detail shows what every thread was parked on (a sleep loop, a futex).
            if self
                .sched
                .next_deadline()
                .is_some_and(|t| t > VCLOCK_BOOT_NS + self.ctl.config.vtime_limit_ns)
            {
                self.ctl
                    .vclock_ns
                    .store(VCLOCK_BOOT_NS + self.ctl.config.vtime_limit_ns + 1, Relaxed);
                self.check_liveness(None);
            }
            match self.sched.idle_jump(old, self.faults_on()) {
                Some(t) => {
                    self.ctl.vclock_ns.store(t, Relaxed);
                    self.decide(DEC_IDLE_JUMP, 0, [old, t, 0, 0, 0, 0], 0);
                    self.check_liveness(None);
                    self.fire_signal_timers();
                    self.after_events();
                    // A kill closed sockets and ended waits: the wire and the waiters see it now,
                    // not at the next event.
                    if (self.machine_count() > 0 || !self.machines.pending.is_empty())
                        && !self.machine_actions().is_empty()
                    {
                        self.wire_step();
                        self.io.sync(&mut self.sched, self.ctl);
                    }
                }
                None => self.deadlock(),
            }
        }
    }

    /// After timer events fired: deliver timerfd expiries (each a decision record), then
    /// wake the I/O waiters if the generation moved.
    fn after_events(&mut self) {
        if !self.sched.fired_timers.is_empty() {
            let now = self.now();
            for (key, count) in self.io.deliver_timers(&mut self.sched, self.ctl, now) {
                self.decide(DEC_TIMERFD, 0, [key, count, 0, 0, 0, 0], 0);
            }
        }
        // Machine events first: a heal re-stamps what the wire then delivers.
        if !self.sched.fired_machine.is_empty() {
            for key in std::mem::take(&mut self.sched.fired_machine) {
                self.machine_event(key);
            }
        }
        self.wire_step();
        self.io.sync(&mut self.sched, self.ctl);
    }

    pub(super) fn describe_wait(w: Wait) -> String {
        match w {
            Wait::Futex {
                key: (asid, addr),
                bitset,
            } => format!("futex addr=0x{addr:x} asid={asid} bitset=0x{bitset:x}"),
            Wait::Sleep => "sleep".into(),
            Wait::Io { gen } => format!("io gen={gen}"),
            Wait::Child => "child".into(),
            Wait::Signal => "signal".into(),
            Wait::Vfork => "vfork".into(),
        }
    }

    fn deadlock(&self) -> ! {
        let paused = if self.machine_count() > 0 {
            self.paused_detail()
        } else {
            String::new()
        };
        self.finish(Verdict::new(
            "deadlock",
            format!("{}{paused}", self.parked_detail()),
        ))
    }

    /// Log what the shared mappings of `pids` hold that the log does not: they end without
    /// their runtime (`maps`).
    fn flush_maps(&self, pids: &[(i32, usize)], seq: u64) -> Result<(), String> {
        let mut pass = maps::Pass::new(self.ctl, &self.disks, seq);
        for &(pid, machine) in pids {
            pass.process(pid, machine)?;
        }
        Ok(())
    }

    /// The end of the run (a finish, a crash point): log the shared mappings of every process
    /// still alive, once, in pid order, with sequence number `seq`. Not a vfork child's (its
    /// mappings are its parent's, logged with it). Only a stall ends the run while a thread
    /// runs guest code (the turn's holder): its process is stopped first (`stop_holder`), so
    /// nothing changes while the files are read; where it stopped depends on the host, as
    /// does a stall itself.
    fn end_maps(&self, seq: u64) -> Result<(), String> {
        if self.maps_ended.replace(true) {
            return Ok(());
        }
        if let Some(i) = self.running {
            if !self.stop_holder(i) {
                return Err("the thread holding the turn did not stop".into());
            }
        }
        let pids = self.mapping_pids();
        self.flush_maps(&pids, seq)
    }

    /// Every live process with mappings of its own, and its machine, in pid order: not a vfork
    /// child (its mappings are its parent's, logged with it).
    fn mapping_pids(&self) -> Vec<(i32, usize)> {
        self.procs
            .map
            .iter()
            .filter(|(_, p)| p.state == proc::PState::Live && p.vfork_parent.is_none())
            .map(|(pid, p)| (*pid, p.machine))
            .collect()
    }

    /// Stop the process of slot `i`'s thread, which runs guest code, with `SIGSTOP`, and wait
    /// (at most a second) until that thread is stopped. Whether it did.
    fn stop_holder(&self, i: usize) -> bool {
        let (pid, tid) = (
            self.slot(i).pid.load(Relaxed),
            self.slot(i).tid.load(Relaxed),
        );
        if unsafe { libc::kill(pid, libc::SIGSTOP) } != 0 {
            return false;
        }
        for _ in 0..1000 {
            let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")) else {
                return true; // gone: nothing runs
            };
            // The state follows the command's closing parenthesis.
            if let Some('T' | 't' | 'Z' | 'X') =
                s.rsplit_once(") ").and_then(|(_, r)| r.chars().next())
            {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        false
    }

    /// A failure to log shared mappings: a full disk is named as for the other logs.
    fn maps_verdict(e: String) -> Verdict {
        if ["(os error 28)", "(os error 122)"]
            .iter()
            .any(|c| e.contains(c))
        {
            log_write_verdict(libc::ENOSPC, "logging shared mappings")
        } else {
            Verdict::new("infra", e)
        }
    }

    fn finish(&self, v: Verdict) -> ! {
        self.ctl.timing[TM_FINISH].store(now_ns(), Relaxed);
        // The run ends whatever this finds: a failure shows in the operation log's check.
        let _ = self.end_maps(self.ctl.seq.load(Relaxed));
        unsafe {
            libc::kill(-1, libc::SIGKILL);
            let mut st = 0;
            while libc::waitpid(-1, &mut st, 0) > 0 {}
        }
        // Every guest is dead: the live tree is final, and so is the shared memory a process
        // crash leaves to the next boot (any other end leaves none).
        crash::export(self.ctl, &work_dir(self.ctl));
        for machine in self.disks.machines() {
            if let Some(p) = self.disks.path(machine) {
                let _ = crash::export_machine(self.ctl, machine, &p);
            }
        }
        let carried = if v.class == "crash" && v.detail.starts_with("process ") {
            self.shm.save(self.now())
        } else {
            vec![]
        };
        write_shm_state(&carried);
        self.wire_note_hwm();
        self.ctl.timing[TM_EXPORTED].store(now_ns(), Relaxed);
        let _ = write_fd(FD_OUTCOME, v.encode().as_bytes());
        unsafe {
            libc::close(FD_OUTCOME);
            libc::_exit(0);
        }
    }

    /// Reap the child and describe how it ended.
    fn reap(&self) -> (i64, i64) {
        if let Some(res) = self.zygote_reaped.get() {
            return res;
        }
        let mut st = 0i32;
        if self.zygote_status_fd >= 0 {
            let mut buf = [0u8; 4];
            let mut got = 0usize;
            while got < 4 {
                let r = unsafe {
                    libc::read(
                        self.zygote_status_fd,
                        buf.as_mut_ptr().add(got).cast(),
                        4 - got,
                    )
                };
                if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if r <= 0 {
                    break;
                }
                got += r as usize;
            }
            if got == 4 {
                st = i32::from_ne_bytes(buf);
            }
        } else {
            unsafe { libc::waitpid(self.child, &mut st, 0) };
        }
        let res = if libc::WIFSIGNALED(st) {
            (128 + libc::WTERMSIG(st) as i64, libc::WTERMSIG(st) as i64)
        } else {
            (libc::WEXITSTATUS(st) as i64, 0)
        };
        if self.zygote_status_fd >= 0 {
            self.zygote_reaped.set(Some(res));
        }
        res
    }

    /// A System V shared memory request (`Op::Shm`).
    fn shm_op(&mut self, idx: usize, a: [u64; 6]) -> i64 {
        let pid = self.sched.entries[idx].pid;
        let now = self.now();
        let id = a[1] as i32 as i64;
        let slot = unsafe { self.ctl.slot(idx) };
        let mut out = [0u64; 16];
        // Each machine is its own IPC namespace: its own table of segments.
        let machine = self.machine_of(idx);
        let shm = if machine == 0 {
            &mut self.shm
        } else {
            self.machines.shm.entry(machine).or_default()
        };
        let r = match a[0] {
            SHMOP_GET => shm.get(
                pid,
                a[1] as i32,
                a[2],
                a[3],
                (a[4] as u32, (a[4] >> 32) as u32),
                now,
            ),
            _ if id < 0 => -(libc::EINVAL as i64),
            SHMOP_AT => match shm.attach(pid, id, now) {
                Ok((size, fd)) => {
                    out[0] = fd as u64;
                    size as i64
                }
                Err(e) => e,
            },
            SHMOP_DT => shm.detach(pid, id, now),
            SHMOP_CTL => shm.ctl(id, a[2], [a[3], a[4], a[5]], now, &mut out),
            _ => -(libc::EINVAL as i64),
        };
        unsafe { std::ptr::write_volatile(&mut (*slot).siginfo, out) };
        r
    }

    /// The process of `idx` is ending (`exit_group`, a fatal signal, or the exit of its
    /// last thread). Exit barrier and the rest: `proc::process_died`. The run ends when main's
    /// command exits.
    fn proc_exit(&mut self, op: Op, idx: usize, args: [u64; 6], status: i64, sig: i64) -> Next {
        let pid = self.sched.entries[idx].pid;
        if pid == self.procs.main {
            self.ctl.timing[TM_MAIN_EXIT].store(now_ns(), Relaxed);
        }
        self.process_died(pid, status, sig as u64);
        if pid == self.procs.main {
            let _ = self.reap();
            self.decide(op as u32, idx, args, 0);
            self.main_exit(status, sig);
        }
        Next::Pick
    }

    /// Handle one request from `idx` (which held the turn).
    fn handle(&mut self, idx: usize, req: Request) -> Next {
        let a = req.args;
        let own_asid = self.sched.entries[idx].asid;
        // Words in memory shared across processes are keyed globally, per machine: the same
        // file or segment identity on two machines is two objects.
        let machine = if self.machine_count() > 0 {
            self.machine_of(idx) as u64
        } else {
            0
        };
        let asid_of = |addr: u64| {
            if addr & FUTEX_SHARED_BIT != 0 {
                u64::MAX - machine
            } else {
                own_asid
            }
        };
        let asid = own_asid;
        match Op::from_u32(req.op) {
            Some(Op::Hello) => self.hello(idx, a),
            Some(Op::VforkStart) => self.vfork_start(idx, a),
            Some(Op::Exec) => {
                let pid = self.sched.entries[idx].pid;
                self.execed.insert(pid);
                if let Err(e) = self.io.timers_exec(&mut self.sched, pid) {
                    self.finish(Verdict::new(
                        "infra",
                        format!("host error: errno {e} in kcmp (timers kept across execve)"),
                    ));
                }
                self.exec(idx, a)
            }
            Some(Op::WaitPark) => self.wait_park(idx, a),
            Some(Op::Yield) => {
                self.sched.entries[idx].reply = 0;
                if a[0] == YIELD_OTHER {
                    Next::PickOther
                } else {
                    Next::Pick
                }
            }
            Some(Op::Sleep) => {
                let clk = self.slot(idx).clock_flags.swap(0, Relaxed);
                let Some(ok) = self.may_block(idx) else {
                    return Next::Continue(-(libc::EINTR as i64));
                };
                self.sched.park(idx, Wait::Sleep, Some(a[0]), ok);
                self.park_clock(idx, clk);
                Next::Pick
            }
            Some(Op::FutexWait) => {
                let clk = self.slot(idx).clock_flags.swap(0, Relaxed);
                let deadline = if a[2] == NO_DEADLINE {
                    None
                } else {
                    Some(a[2])
                };
                let Some(ok) = self.may_block(idx) else {
                    return Next::Continue(-(libc::EINTR as i64));
                };
                let pre_len = self.sched.futex.len();
                self.sched
                    .futex_wait(idx, (asid_of(a[0]), a[0]), a[3] as u32, deadline, ok);
                self.futex_bloom
                    .note_wait(pre_len, self.sched.futex.len(), a[0]);
                self.park_clock(idx, clk);
                Next::Pick
            }
            Some(Op::FutexWake) => {
                let mut n = self
                    .sched
                    .futex_wake((asid_of(a[0]), a[0]), a[1], a[2] as u32);
                if a[3] != 0 {
                    n += self.sched.futex_wake((asid_of(a[3]), a[3]), a[4], u32::MAX);
                }
                Next::Continue(n as i64)
            }
            Some(Op::FutexRequeue) => {
                let (w, r) = self.sched.futex_requeue(
                    (asid_of(a[0]), a[0]),
                    (asid_of(a[1]), a[1]),
                    a[2],
                    a[3],
                );
                if w > 0 || r > 0 {
                    self.futex_bloom.mark_dirty();
                }
                Next::Continue(if a[4] != 0 { (w + r) as i64 } else { w as i64 })
            }
            Some(Op::Forked) if a[3] == FORKED_PROCESS => self.forked_process(idx, a),
            Some(Op::Forked) => {
                let (child, tid, pid) = (a[0] as usize, a[1] as i32, a[2] as i32);
                if child >= MAX_THREADS
                    || self.sched.entries[child].state != sched::State::Free
                        && self.sched.entries[child].state != sched::State::Exiting
                {
                    self.finish(Verdict::new(
                        "infra",
                        format!("Forked: slot {child} is in use"),
                    ));
                }
                self.sched.add(child, tid, pid, asid);
                self.slot_machine(child, self.machine_of(idx));
                if self.proc_paused(pid) {
                    self.sched.freeze(child);
                }
                let s = self.slot(child);
                s.tid.store(tid, Relaxed);
                s.pid.store(pid, Relaxed);
                s.state.store(SLOT_LIVE, SeqCst);
                self.signal_thread_new(child, pid);
                Next::Continue(0)
            }
            Some(Op::ThreadExit) => {
                // Emulated CLONE_CHILD_CLEARTID: the runtime stored 0; wake one waiter.
                if a[1] != 0 {
                    self.sched.futex_wake((asid, a[1]), 1, u32::MAX);
                }
                let pid = self.sched.entries[idx].pid;
                if self.sched.live_in(pid) <= 1 {
                    return self.proc_exit(Op::ThreadExit, idx, a, a[0] as i64, 0);
                }
                self.sched.exiting(idx);
                self.signal_thread_gone(idx);
                self.slot(idx).state.store(SLOT_EXITING, SeqCst);
                Next::Pick
            }
            Some(Op::ProcExit) => self.proc_exit(Op::ProcExit, idx, a, a[0] as i64, a[1] as i64),
            Some(Op::Park) => {
                // A signal the thread does not block came while it was runnable between two
                // attempts (woken to re-check, or before its first): the wait ends now, as
                // the kernel's would have, instead of parking past it (`Io::park`).
                let ok = self.may_block(idx);
                let now = self.now();
                match self.io.park(&mut self.sched, self.ctl, idx, a, now, ok) {
                    Some(r) => Next::Continue(r),
                    None => Next::Pick,
                }
            }
            Some(Op::TimerFdSet) => {
                let pid = self.sched.entries[idx].pid;
                let machine = self.machine_of(idx);
                let flags = self.slot(idx).clock_flags.swap(0, Relaxed);
                let r = self.io.timer_set(&mut self.sched, pid, machine, flags, a);
                // An expiry already due (an absolute time in the past) is delivered before
                // the call returns, as the kernel does.
                let now = self.now();
                if self.sched.fire_due(now) > 0 {
                    self.after_events();
                }
                Next::Continue(r)
            }
            Some(Op::TimerFdGet) => Next::Continue(self.io.timer_get(a)),
            Some(Op::Shm) => Next::Continue(self.shm_op(idx, a)),
            Some(Op::Stop) => {
                self.decide(Op::Stop as u32, idx, a, 0);
                self.finish(Verdict::new("unsupported", proto::table::name(a[0])));
            }
            Some(Op::HostError) => {
                let [errno, nr, code, ..] = a;
                if code == HE_LOG_LIMIT {
                    // No record: the log has no room for one.
                    {
                        let v = self.log_limit_verdict();
                        self.finish(v);
                    }
                }
                self.decide(Op::HostError as u32, idx, a, 0);
                if code == HE_CAPACITY {
                    self.finish(Verdict::new(
                        "capacity",
                        format!(
                            "the program keeps more than {nr} {} in use; Patina's table for them is full",
                            limit_name(errno)
                        ),
                    ));
                }
                if code == HE_EXEC {
                    let why = proto::exec::Why::from_code(nr);
                    if self.execed.contains(&self.sched.entries[idx].pid) {
                        // The image an `execve` resolved (and the guest left) does not resolve
                        // again in the new runtime: Patina's failure, not the program's.
                        self.finish(Verdict::new(
                            "infra",
                            format!(
                                "the runtime could not load again the image an execve resolved ({}errno {errno})",
                                match why.text() {
                                    "" => String::new(),
                                    t => format!("{t}, "),
                                }
                            ),
                        ));
                    }
                    // A machine's first image: its command (the launcher checked it on the host).
                    let machine = self.machine_of(idx);
                    let d = if machine > 0 {
                        let what = format!("machine {}'s command", self.machine_name(machine));
                        exec_failure(&what, errno, why, 0)
                    } else {
                        exec_failure(&self.exe, errno, why, a[3] as usize)
                    };
                    // What the kernel would run and Patina does not load is not the request's
                    // fault.
                    let class = match why {
                        proto::exec::Why::Elf32
                        | proto::exec::Why::ElfHeaders
                        | proto::exec::Why::Unreadable => "exec-unsupported",
                        _ => "exec",
                    };
                    self.finish(Verdict::new(class, d));
                }
                if code == HE_SIGNAL_CONTEXT {
                    self.finish(Verdict::new(
                        "signal-context",
                        format!(
                            "a signal frame would hold {} (record {errno:#x}), which Patina does not build",
                            signal_context_name(errno)
                        ),
                    ));
                }
                if code == HE_DISK_FULL {
                    self.finish(log_write_verdict(
                        -(errno as i64) as i32,
                        &format!("in {}", proto::table::name(nr)),
                    ));
                }
                if code == HE_WALK {
                    self.finish(Verdict::new(
                        "infra",
                        format!(
                            "load-time points: this host does not let a walk single-step (errno {}, {}); [sched] preempt = \"traps\" does not walk",
                            -(errno as i64),
                            if nr == 0 { "/proc/self/mem" } else { proto::table::name(nr) }
                        ),
                    ));
                }
                if code == HE_OUTSIDE_SIGNAL {
                    self.finish(Verdict::new(
                        "infra",
                        format!(
                            "signal {} ({errno}) from outside the sandbox",
                            signal::name(errno)
                        ),
                    ));
                }
                if code == HE_HOST_LIMIT {
                    self.finish(Verdict::new(
                        "infra",
                        format!("host limit: errno {} in {} (launcher rlimit or per-user kernel accounting)", -(errno as i64), proto::table::name(nr)),
                    ));
                }
                if code == HE_REAL_MASK {
                    self.finish(Verdict::new(
                        "infra",
                        format!("runtime invariant: real signal mask changed to {errno:#x}"),
                    ));
                }
                if code == HE_LOADER {
                    let step = proto::ctl::Setup::from_code(nr).name();
                    let why = match errno {
                        0 => String::new(),
                        e => format!(": errno {e}"),
                    };
                    self.finish(Verdict::new(
                        "infra",
                        format!("runtime setup failed: {step}{why}"),
                    ));
                }
                if code == HE_CONTAINMENT {
                    let [kind, addr, _, rip, store, _] = a;
                    self.finish(Verdict::new(
                        "containment",
                        contain::describe(kind, addr, rip, store != 0),
                    ));
                }
                if code == HE_COMPUTE_CELL {
                    let what = if nr == 1 {
                        "could not be mapped (the program has a mapping there)"
                    } else {
                        "was unmapped or protected by the program"
                    };
                    self.finish(Verdict::new(
                        "compute-cell",
                        format!(
                            "the compute-point cell at {:#x} {what} (errno {})",
                            proto::layout::COMPUTE_CELL,
                            -(errno as i64)
                        ),
                    ));
                }
                if code == HE_GUEST_FAULT_IN_RUNTIME {
                    self.finish(Verdict::new(
                        "infra",
                        format!("runtime fault: signal {errno} at {nr:#x}"),
                    ));
                }
                if code == HE_RUNTIME_ASSERT {
                    // args[1] is a value of the check (an address, a call), not always a call.
                    self.finish(Verdict::new(
                        "infra",
                        format!(
                            "runtime check failed: errno {}, value {nr:#x}",
                            -(errno as i64)
                        ),
                    ));
                }
                self.finish(Verdict::new(
                    "infra",
                    format!(
                        "host error: errno {} in {} (code {code})",
                        -(errno as i64),
                        proto::table::name(nr)
                    ),
                ));
            }
            Some(Op::SdkViolation) => self.sdk_violation(idx, a),
            Some(Op::VtReclaim) => {
                vtgc::reclaim(self.ctl);
                Next::Continue(0)
            }
            Some(Op::Net) => self.net_op(idx, a),
            Some(Op::PidMachine) => self.pid_machine(a),
            Some(Op::MapsSync) => {
                // A sync reaches the caller's machine only.
                let machine = self.machine_of(idx);
                let mut pids = self.mapping_pids();
                pids.retain(|&(_, n)| n == machine);
                if let Err(e) = self.flush_maps(&pids, a[0]) {
                    self.finish(Self::maps_verdict(e));
                }
                Next::Continue(0)
            }
            Some(Op::ShadowReclaim) => {
                shadows::reclaim(self.ctl, &self.disks);
                Next::Continue(0)
            }
            Some(Op::Machine) => self.machine_op(idx, a),
            Some(Op::Settle) => self.settle_req(idx, a),
            // A machine's crash at its crash point: the machine goes down, the run goes on.
            Some(Op::CrashPoint) if self.machine_of(idx) != 0 => self.machine_point_crash(idx),
            Some(Op::CrashPoint) => {
                // Every process ends here: what their shared mappings hold, then the end.
                let pid = self.sched.entries[idx].pid as u32;
                if let Err(e) = self
                    .end_maps(a[1])
                    .and_then(|_| crash::append_crash(self.ctl, 0, a[0], a[1], pid))
                {
                    self.finish(Self::maps_verdict(e));
                }
                self.decide(Op::CrashPoint as u32, idx, a, 0);
                self.finish(crash::crash_verdict(a, self.now()))
            }
            Some(
                op @ (Op::SigSend
                | Op::SigWait
                | Op::SigSuspend
                | Op::TimerSet
                | Op::SigTake
                | Op::SigAction
                | Op::SigFd),
            ) => self.signal_op(op, idx, a),
            Some(
                op @ (Op::WireSocket
                | Op::WireBind
                | Op::WireConnect
                | Op::WireAccepted
                | Op::WireSent
                | Op::WireRenew),
            ) => self.wire_op(op, idx, a),
            Some(op @ (Op::UdpSocket | Op::UdpBind | Op::UdpConnect | Op::UdpSend)) => {
                self.udp_op(op, idx, a)
            }
            None => self.finish(Verdict::new("infra", format!("unknown request {}", req.op))),
        }
    }

    fn serve(&mut self) -> ! {
        let cfg = self.ctl.config;
        let slice = stall::Watchdog::slice_ms(cfg.stall_ms);
        let mut dog = stall::Watchdog::new(
            cfg.stall_ms,
            cfg.sched & SCHED_SPIN_PROBE != 0,
            self.ctl.seq.load(Relaxed),
            now_ns(),
        );
        let mut planning = stall::Planning::default();
        loop {
            if self.ctl.sup_word.load(Acquire) == 0 {
                futex_wait_ms(&self.ctl.sup_word as *const _ as *const u32, 0, slice);
                if self.ctl.sup_word.load(Acquire) == 0 {
                    if let Some(pid) = self.unexpected_death() {
                        let name = proc::comm(pid);
                        let st = if pid == self.child {
                            Some(self.reap())
                        } else {
                            proc::zombie_status(pid)
                        };
                        self.finish(proc::death_verdict(pid, &name, st));
                    }
                    let holder = self.running.map(|i| stall::Holder {
                        slot: i,
                        tid: self.slot(i).tid.load(Relaxed),
                        pid: self.slot(i).pid.load(Relaxed),
                        pc: self.slot(i).probe_pc.load(Relaxed),
                        cell_aborts: self.slot(i).probe_cell_aborts.load(Relaxed),
                    });
                    let running = self.running;
                    let sched = &self.sched;
                    let poll_now = now_ns();
                    // A plan being made for the holder: wall time only, progress here for
                    // the budget the broker gave it.
                    if planning.counts(self.ctl.compute.planning.load(Relaxed), poll_now) {
                        dog.progress(self.ctl.seq.load(Relaxed), poll_now);
                    }
                    match dog.poll(self.ctl.seq.load(Relaxed), poll_now, holder, || {
                        sched.waiting_besides(running)
                    }) {
                        stall::Poll::Quiet => {}
                        stall::Poll::Probe { tid, pid, first } => {
                            if let (true, Some(i)) = (first, self.running) {
                                self.slot(i).probe_pc.store(0, Relaxed);
                            }
                            stall::probe(pid, tid)
                        }
                        // A debug session waits as long as its debugger holds the world:
                        // a thread at a stop or a breakpoint makes no progress.
                        stall::Poll::End(v)
                            if v.class == "infra" && self.ctl.debug.held.load(Relaxed) != 0 =>
                        {
                            dog.progress(self.ctl.seq.load(Relaxed), poll_now);
                        }
                        stall::Poll::End(mut v) => {
                            if v.class == "stall" {
                                v.detail += &stall::spin_host(self.ctl);
                            }
                            if let Some(w) = planning.overdue(poll_now) {
                                v.detail += &w;
                            }
                            self.finish(v)
                        }
                    }
                    continue;
                }
            }
            self.ctl.sup_word.store(0, Relaxed);
            dog.note_request();
            let idx = self.ctl.pending_slot.load(Relaxed) as usize;
            let req = unsafe { std::ptr::read_volatile(&(*self.ctl.slot(idx)).req) };
            #[cfg(feature = "profile")]
            let t_op = now_ns();
            self.running = None;
            self.exit_barrier_first(idx, req.op);
            // A runtime dropped a tracked mapping or started an image: slots of files nothing
            // maps any more go.
            if shadows::reclaim_asked(self.ctl) {
                shadows::reclaim(self.ctl, &self.disks);
            }
            self.check_liveness(Some((idx, req)));
            // Timers due by now fire before the request is handled (their seq order).
            let now = self.now();
            self.sched.fire_due(now);
            if !self.sched.due_timers.is_empty() || !self.sig.waiting.is_empty() {
                self.fire_signal_timers();
            }
            self.after_events();
            let pid = self.sched.entries[idx].pid;
            // Not while the turn holder is ending its process (`ProcExit`, a last thread's
            // `ThreadExit`): its own end is its machine's, not a kill's.
            let ending = req.op == Op::ProcExit as u32
                || (req.op == Op::ThreadExit as u32 && self.sched.live_in(pid) <= 1);
            if (self.machine_count() > 0 || !self.machines.pending.is_empty())
                && !ending
                && self.machine_actions().contains(&pid)
            {
                // A machine kill ended the process that asked: its request is not served.
                self.wire_step();
                self.io.sync(&mut self.sched, self.ctl);
                let (to, _) = self.choose();
                self.decide(req.op, idx, req.args, to as i64);
                dog.note_request();
                self.io.refresh(&self.sched, self.ctl);
                self.reply(idx, to);
                #[cfg(feature = "profile")]
                unsafe {
                    proto::profile::ProfileTab::at(self.ctl as *const Ctl as *mut u8)
                        .record_sup_op(req.op as usize, now_ns().saturating_sub(t_op));
                }
                continue;
            }
            let next = self.handle(idx, req);
            // The request may have followed a mask change or a thread's exit.
            self.retarget(pid);
            // What the request changed on the wire (a close by an exit, a connect) and
            // what that makes runnable.
            self.wire_step();
            self.io.sync(&mut self.sched, self.ctl);
            let to = match next {
                // A caller whose machine was paused before its request was served finishes the
                // call, and waits with its reply until the resume.
                Next::Continue(ret) if self.sched.is_frozen(idx) => {
                    self.sched.entries[idx].reply = ret;
                    let (to, seq) = self.choose();
                    let got = self.decide(req.op, idx, req.args, to as i64);
                    debug_assert_eq!(got, seq);
                    to
                }
                Next::Continue(ret) => {
                    self.sched.entries[idx].reply = ret;
                    self.decide(req.op, idx, req.args, idx as i64);
                    idx
                }
                Next::Pick | Next::PickOther => {
                    let (to, seq) = match next {
                        Next::PickOther => self.choose_other(idx),
                        _ => self.choose(),
                    };
                    let got = self.decide(req.op, idx, req.args, to as i64);
                    debug_assert_eq!(got, seq);
                    to
                }
            };
            dog.note_request();
            self.io.refresh(&self.sched, self.ctl);
            self.reply(idx, to);
            #[cfg(feature = "profile")]
            unsafe {
                proto::profile::ProfileTab::at(self.ctl as *const Ctl as *mut u8)
                    .record_sup_op(req.op as usize, now_ns().saturating_sub(t_op));
            }
        }
    }
}

/// Wall-clock monotonic time by a real syscall. The supervisor runs with the
/// timestamp counter faulting (see `main`), so it must not use the vDSO, which reads it.
pub(crate) fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::syscall(libc::SYS_clock_gettime, libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

pub fn main(args: &[String]) -> Res<ExitCode> {
    main_with_sandbox_times(args, [0, 0])
}

/// Close inherited descriptors in a single-machine supervisor run, preserving `FD_CMPLOG`
/// (runtime comparison logging) and, when started via `--zygote-child`, `FD_ZYGOTE_STATUS` and the
/// pre-created shadow store descriptors at `FD_SHADOWS..FD_SHADOWS + SHADOW_SLOTS`.
unsafe fn close_inherited_sup(keep_zygote: bool) {
    use proto::layout::FD_CMPLOG;
    use proto::oplog::SHADOW_SLOTS;
    use proto::zygote::FD_ZYGOTE_STATUS;
    if !keep_zygote {
        inherit::close_inherited(false);
        return;
    }
    const _: () = assert!(FD_PLAN == FD_PATINA + 1);
    const _: () = assert!(FD_SHM > FD_PLAN + 1 && FD_MACHINES == FD_SHM + 1);
    const _: () = assert!(FD_CPU_PROFILE == FD_MACHINES + 1 && FD_COVERAGE == FD_CPU_PROFILE + 1);
    const _: () = assert!(FD_CMPLOG == FD_COVERAGE + 1);
    const _: () = assert!(FD_ZYGOTE_STATUS > FD_CMPLOG + 1);
    const _: () = assert!(FD_SHADOWS > FD_ZYGOTE_STATUS + 1);
    libc::syscall(libc::SYS_close_range, 3u32, (FD_CTL - 1) as u32, 0u32);
    libc::syscall(
        libc::SYS_close_range,
        FD_PATINA as u32,
        FD_PATINA as u32,
        0u32,
    );
    libc::syscall(
        libc::SYS_close_range,
        (FD_PLAN + 1) as u32,
        (FD_SHM - 1) as u32,
        0u32,
    );
    libc::syscall(
        libc::SYS_close_range,
        FD_MACHINES as u32,
        FD_MACHINES as u32,
        0u32,
    );
    libc::syscall(
        libc::SYS_close_range,
        (FD_CMPLOG + 1) as u32,
        (FD_ZYGOTE_STATUS - 1) as u32,
        0u32,
    );
    libc::syscall(
        libc::SYS_close_range,
        (FD_ZYGOTE_STATUS + 1) as u32,
        (FD_SHADOWS - 1) as u32,
        0u32,
    );
    libc::syscall(
        libc::SYS_close_range,
        (FD_SHADOWS + SHADOW_SLOTS as i32) as u32,
        u32::MAX,
        0u32,
    );
}

pub fn main_with_sandbox_times(args: &[String], mut sandbox_times: [u64; 2]) -> Res<ExitCode> {
    let mut env: Vec<String> = BASE_ENV.iter().map(|s| s.to_string()).collect();
    let mut cmd: Vec<String> = vec![];
    // `HIDDEN:DST`: trees the launcher bound at a hidden place, copied to DST.
    let mut copies: Vec<(String, String)> = vec![];
    let mut exe: Option<String> = None;
    // A run with machines: the keeper's channel is at `FD_MACHINES`.
    let mut machines = false;
    // Post-loader zygote child PID (pre-forked by `Z'` before `execveat(__sup)`).
    let mut zygote_child: Option<i32> = None;
    // Each machine's `ready` probe (`ready`): `--ready K`, then its words.
    let mut probes: Vec<Vec<String>> = vec![];
    let mut probe_of: Option<usize> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--copy" => {
                let v = it.next().ok_or("--copy needs HIDDEN:DST")?;
                let (h, d) = v.split_once(':').ok_or("--copy needs HIDDEN:DST")?;
                copies.push((h.to_string(), d.to_string()));
            }
            "--exe" => exe = Some(it.next().ok_or("--exe needs PATH")?.clone()),
            "--machines" => machines = true,
            "--zygote-child" => {
                let p: i32 = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&p| p > 1)
                    .ok_or("--zygote-child needs PID > 1")?;
                zygote_child = Some(p);
            }
            "--sandbox-times" => {
                let v = it.next().ok_or("--sandbox-times needs T0,T1")?;
                let (t0, t1) = v.split_once(',').ok_or("--sandbox-times needs T0,T1")?;
                let t0: u64 = t0.parse().map_err(|_| "--sandbox-times: bad t0")?;
                let t1: u64 = t1.parse().map_err(|_| "--sandbox-times: bad t1")?;
                sandbox_times = [t0, t1];
            }
            "--ready" => {
                let k: usize = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&k| k < proto::machine::MAX_MACHINES)
                    .ok_or("--ready needs a machine number")?;
                if probes.len() <= k {
                    probes.resize(k + 1, vec![]);
                }
                probe_of = Some(k);
            }
            "--ready-arg" => {
                let v = it.next().ok_or("--ready-arg needs a word")?.clone();
                probes[probe_of.ok_or("--ready-arg before --ready")?].push(v);
            }
            "--env" => {
                let kv = it.next().ok_or("--env needs K=V")?;
                let k = kv.split('=').next().unwrap_or("");
                env.retain(|e| e.split('=').next() != Some(k));
                env.push(kv.clone());
            }
            "--" => {
                cmd = it.cloned().collect();
                break;
            }
            _ => return Err(format!("__sup: unknown option {a}")),
        }
    }
    if unsafe { libc::getpid() } != 1 {
        return Err("__sup must run as PID 1 of the sandbox".into());
    }
    if cmd.is_empty() {
        return Err("__sup: no command".into());
    }
    if zygote_child.is_some() && machines {
        return Err("__sup: --zygote-child is incompatible with --machines".into());
    }
    // Containment when the launcher is killed: die with the parent (the sandbox's keeper,
    // outside the PID namespace, which dies with the launcher); the kernel then kills every
    // process of the namespace. PID 1 set the same signal before executing this (`sandbox`);
    // set again here, where it is seen. If the launcher was already gone, the outcome pipe says
    // so (its only reader is the launcher; a pipe's write end polls POLLERR without readers).
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        let mut p = libc::pollfd {
            fd: FD_OUTCOME,
            events: 0,
            revents: 0,
        };
        if libc::poll(&mut p, 1, 0) == 1 && p.revents & libc::POLLERR != 0 {
            libc::_exit(1);
        }
    }
    // Read optional crash-restart tree archive (`FD_RESTORE`) before `close_inherited`
    // closes descriptors above `FD_COVERAGE`.
    let restore_tree = read_all_if_open(crate::sandbox::FD_RESTORE)
        .map_err(|e| format!("restore tree descriptor: {e}"))?;
    unsafe {
        // The guest's stdio memfds become 0, 1 and 2 of the supervisor, and so of every
        // guest process (the keeper's stdio, a host file, is dropped here).
        for (from, to) in [(FD_STDIN, 0), (FD_STDOUT, 1), (FD_STDERR, 2)] {
            if libc::dup2(from, to) != to {
                return Err(format!(
                    "stdio descriptor {from}: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        // Every other inherited descriptor, from the launcher's caller or the keeper.
        if machines {
            inherit::close_inherited(true);
        } else {
            close_inherited_sup(zygote_child.is_some());
        }
    }
    let ctl_ptr = map_shared(FD_CTL, CTL_SIZE).map_err(|e| format!("map ctl: {e}"))?;
    let ctl: &'static Ctl = unsafe { Ctl::at(ctl_ptr) };
    if !ctl.check() {
        return Err("control region magic mismatch".into());
    }
    if sandbox_times[0] != 0 {
        ctl.timing[proto::ctl::TM_SANDBOX_PID1].store(sandbox_times[0], Relaxed);
    }
    if sandbox_times[1] != 0 {
        ctl.timing[proto::ctl::TM_SANDBOX_SETUP].store(sandbox_times[1], Relaxed);
    }
    ctl.timing[TM_SUP_START].store(now_ns(), Relaxed);
    let log_base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            64 << 30,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if log_base == libc::MAP_FAILED {
        return Err("cannot reserve the log mapping".into());
    }
    let zygote_status_fd = if zygote_child.is_some()
        && unsafe { libc::fcntl(proto::zygote::FD_ZYGOTE_STATUS, libc::F_GETFD) } >= 0
    {
        proto::zygote::FD_ZYGOTE_STATUS
    } else {
        -1
    };
    let mut sup = Sup {
        ctl,
        log_base: log_base as *mut u8,
        log_mapped: 0,
        pidfd: -1,
        child: 0,
        zygote_status_fd,
        zygote_reaped: std::cell::Cell::new(None),
        sched: Sched::new(ctl.config.seed, MAX_THREADS),
        io: io::Io::default(),
        running: None,
        sig: signal::Signals::new(MAX_THREADS),
        procs: proc::Procs::default(),
        wire: wire::Wire::default(),
        udp: udp::Udp::default(),
        shm: shm::Shm::default(),
        machines: machines::Machines::default(),
        links: link::Links::default(),
        pauses: pause::Pauses::default(),
        exe: exe.clone().unwrap_or_else(|| cmd[0].clone()),
        execed: Default::default(),
        maps_ended: std::cell::Cell::new(false),
        disks: disks::Disks::new(work_dir(ctl)),
        roots: root::Roots::default(),
        ready: ready::Ready::new(probes),
        futex_bloom: FutexBloomCache::default(),
    };
    // The rest of the process state guests inherit from the supervisor.
    if let Err(e) = inherit::normalise(ctl.config.tmpfs_bytes) {
        sup.finish(Verdict::new("infra", e));
    }
    record_sandbox_tmpfs(ctl);
    // This boot's shadow stores, which every guest the supervisor starts inherits.
    // Under `--zygote-child`, `Z'` pre-created them before `fork(G)` so both `G` and `__sup`
    // already share identical memfds at `FD_SHADOWS..`.
    let has_zygote_shadows =
        zygote_child.is_some() && unsafe { libc::fcntl(FD_SHADOWS, libc::F_GETFD) } >= 0;
    if !has_zygote_shadows {
        if let Err(e) = shadows::create() {
            sup.finish(Verdict::new("infra", e));
        }
    }
    if let Err(e) = sup.wire.init() {
        sup.finish(Verdict::new("infra", e));
    }
    if let Err(e) = sup.udp.init() {
        sup.finish(Verdict::new("infra", e));
    }
    // Shared memory a process crash left for this boot, and after any crash the times
    // of the tree it starts from (`crash::carried`).
    let restart = unsafe { proto::sdk::SdkTab::at(ctl as *const Ctl as *mut u8) }
        .cfg
        .boot
        > 0;
    let carried = read_all_fd(FD_SHM)
        .unwrap_or_else(|e| sup.finish(Verdict::new("infra", format!("shared memory state: {e}"))));
    let (shm_state, times) =
        crash::carried(&carried, restart).unwrap_or_else(|e| sup.finish(Verdict::new("infra", e)));
    match shm::Shm::restore(shm_state) {
        Ok(s) => sup.shm = s,
        Err(e) => sup.finish(Verdict::new("infra", format!("shared memory state: {e}"))),
    }

    // The program and the `:copy` mounts: copies on sandbox tmpfs, not binds of the host's.
    for (h, d) in &copies {
        if let Err(e) = inherit::copy_tree(Path::new(h), Path::new(d)) {
            sup.finish(Verdict::new(
                "infra",
                format!("copying into {d}: {e}{}", tmpfs_hint(ctl, &e)),
            ));
        }
    }
    if let Some(bytes) = restore_tree.as_deref().filter(|_| restart) {
        let res = crate::durability::tree::Tree::decode(bytes).and_then(|t| {
            t.fill(&work_dir(ctl), 0)
                .map_err(|e| format!("writing {}: {e}", work_dir(ctl).display()))
        });
        if let Err(e) = res {
            sup.finish(Verdict::new(
                "infra",
                format!("restoring /in to the disk: {e}{}", tmpfs_hint(ctl, &e)),
            ));
        }
    } else if Path::new("/.patina/in").is_dir() {
        if let Err(e) = crash::copy_in(Path::new("/.patina/in"), &work_dir(ctl)) {
            sup.finish(Verdict::new(
                "infra",
                format!("copying /in to the disk: {e}{}", tmpfs_hint(ctl, &e)),
            ));
        }
    }
    if restart {
        if let Err(e) = crash::seed_times(ctl, 0, &work_dir(ctl), times) {
            sup.finish(Verdict::new("infra", format!("the disk's times: {e}")));
        }
    }
    // Only walk `/work` for initial base oplog records when durability/crash/export is needed
    // (launcher passed `FD_EXPORT`, crash faults are enabled, or machines are configured).
    if crash::export_enabled() || machines || ctl.faults.cfg.crash_kind != proto::faults::CRASH_NONE
    {
        if let Err(e) = crash::write_base(ctl, 0, &work_dir(ctl)) {
            if ["(os error 28)", "(os error 122)"]
                .iter()
                .any(|c| e.contains(c))
            {
                sup.finish(log_write_verdict(libc::ENOSPC, "writing the base records"));
            }
            sup.finish(Verdict::new("infra", format!("base records: {e}")));
        }
        // The starting tree's records are the program's input, not its output: not counted.
        ctl.log_exempt.store(
            ctl.oplog_len.load(Relaxed) + ctl.opdata_len.load(Relaxed),
            Relaxed,
        );
    }

    ctl.timing[TM_COPIED].store(now_ns(), Relaxed);
    // The first guest: slot 0, reserved before the task exists.
    sup.slot(0).state.store(SLOT_RESERVED, SeqCst);
    let main_exe = exe.unwrap_or_else(|| cmd[0].clone());
    let main_cmd = root::Cmd {
        argv: [vec!["rt".to_string(), main_exe.clone()], cmd].concat(),
        exe: main_exe,
    };
    sup.roots.env = env
        .iter()
        .map(|s| CString::new(s.as_bytes()).unwrap())
        .collect();

    // Make rdtsc fault in the supervisor too. Guest tasks run with it (set by the
    // runtime); if the supervisor did not, every hand-off would switch between tasks
    // with different CR4.TSD and, on this VM, cost about 13 us more (measured in the skeleton).
    if unsafe { libc::prctl(libc::PR_SET_TSC, libc::PR_TSC_SIGSEGV, 0, 0, 0) } != 0 {
        sup.finish(Verdict::new("infra", "PR_SET_TSC failed in the supervisor"));
    }
    if machines != (ctl.config.machines > 1) {
        sup.finish(Verdict::new(
            "infra",
            "--machines and the machine table disagree",
        ));
    }
    sup.exe = main_cmd.exe.clone();
    sup.roots.fds = root::open_fds();
    if let Some(zpid) = zygote_child {
        sup.child = zpid;
        // Post-loader zygote two-step handshake:
        //   Step 1: wait for zygote guest `G` (PID 2) to exist and map `ctl` (`zygote_ready >= 1`).
        //           Poll `FD_ZYGOTE_STATUS` if still 0 so a crashed `Z_helper` never hangs `__sup`.
        while sup.ctl.zygote_ready.load(Acquire) == 0 {
            futex_wait_ms(
                &sup.ctl.zygote_ready as *const std::sync::atomic::AtomicU32 as *const u32,
                0,
                20,
            );
            if sup.ctl.zygote_ready.load(Acquire) == 0 && sup.zygote_status_fd >= 0 {
                let mut p = libc::pollfd {
                    fd: sup.zygote_status_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut p, 1, 0) } > 0 && p.revents != 0 {
                    sup.finish(Verdict::new(
                        "infra",
                        "zygote helper exited before guest became ready",
                    ));
                }
            }
        }
        sup.pidfd = match pidfd_open(zpid) {
            Ok(fd) => fd,
            Err(e) => sup.finish(Verdict::new("infra", format!("pidfd_open: {e}"))),
        };
        // Step 2: release `G` now that `/work`, `slot(0)`, `PR_SET_TSC`, and `pidfd_open(zpid)`
        // are all in place.
        sup.ctl.zygote_ready.store(2, Release);
        futex_wake(
            &sup.ctl.zygote_ready as *const std::sync::atomic::AtomicU32 as *const u32,
            u32::MAX,
        );
    } else {
        let pid = sup.fork_root(&main_cmd);
        sup.child = pid;
        sup.pidfd = match pidfd_open(pid) {
            Ok(fd) => fd,
            Err(e) => sup.finish(Verdict::new("infra", format!("pidfd_open: {e}"))),
        };
    }
    if machines {
        sup.boot_machines();
    } else {
        if sup.ready.declared() {
            // Main's probe, alone: main's `Hello` first, then its runner's.
            sup.boot_hello(0, 0, 0);
            sup.ready_begin();
        }
        sup.proc_pauses_begin();
    }
    sup.serve()
}

/// The disk's guest path (`--disk DIR:GUEST`).
/// The whole of descriptor `fd` (a regular file or memfd), or `Ok(None)` if `fd` is not open.
fn read_all_if_open(fd: i32) -> Result<Option<Vec<u8>>, String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Ok(None);
    }
    let mut b = vec![0u8; st.st_size as usize];
    let mut done = 0;
    while done < b.len() {
        let r = unsafe {
            libc::pread(
                fd,
                b[done..].as_mut_ptr() as *mut _,
                b.len() - done,
                done as i64,
            )
        };
        if r <= 0 {
            return Err(format!(
                "reading descriptor {fd}: {}",
                std::io::Error::last_os_error()
            ));
        }
        done += r as usize;
    }
    Ok(Some(b))
}

/// The whole of descriptor `fd` (a regular file or memfd; absent: empty).
fn read_all_fd(fd: i32) -> Result<Vec<u8>, String> {
    Ok(read_all_if_open(fd)?.unwrap_or_default())
}

/// Replace what `FD_SHM` holds (absent when the launcher passed none).
fn write_shm_state(b: &[u8]) {
    unsafe {
        if libc::ftruncate(FD_SHM, 0) != 0 {
            return;
        }
        let mut done = 0;
        while done < b.len() {
            let r = libc::pwrite(
                FD_SHM,
                b[done..].as_ptr() as *const _,
                b.len() - done,
                done as i64,
            );
            if r <= 0 {
                return;
            }
            done += r as usize;
        }
    }
}

fn work_dir(ctl: &Ctl) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    Path::new(std::ffi::OsStr::from_bytes(ctl.config.work_path())).to_path_buf()
}

/// Why the first image cannot run, in a sentence: the program, the `#!` interpreter that
/// failed (read again along the program's `#!` lines, `depth` deep), the reason and the errno.
fn exec_failure(exe: &str, errno: u64, why: proto::exec::Why, depth: usize) -> String {
    use proto::exec::Why;
    use std::io::Read;
    let mut file = exe.to_string();
    let mut chain = vec![];
    for _ in 0..depth {
        let mut head = vec![0u8; proto::exec::BINPRM_BUF_SIZE];
        let n = std::fs::File::open(&file)
            .and_then(|mut f| f.read(&mut head))
            .unwrap_or(0);
        let Ok(s) = proto::exec::parse(&head[..n]) else {
            break;
        };
        file = String::from_utf8_lossy(s.interp).into_owned();
        chain.push(file.escape_debug().to_string());
    }
    let errno_name = match errno {
        1 => "EPERM",
        2 => "ENOENT",
        8 => "ENOEXEC",
        13 => "EACCES",
        20 => "ENOTDIR",
        26 => "ETXTBSY",
        36 => "ENAMETOOLONG",
        5 => "EIO",
        40 => "ELOOP",
        80 => "ELIBBAD",
        _ => "",
    };
    let reason = match (why, errno) {
        (Why::Errno, 2) => "not in the sandbox",
        (Why::Errno, 13) => "permission denied (a directory on its path)",
        (Why::Errno, 20) => "a component of its path is not a directory",
        (Why::Errno, 40) => "too many symbolic links",
        (Why::Errno, 36) => "its name is too long",
        (w, _) => w.text(),
    };
    let errno = match errno_name {
        "" => format!("errno {errno}"),
        n => n.to_string(),
    };
    let reason = if reason.is_empty() {
        "cannot run"
    } else {
        reason
    };
    match chain.as_slice() {
        [] if exe.starts_with("machine ") => format!("cannot run {exe}: {reason} ({errno})"),
        [] => format!("cannot run the program {exe}: {reason} ({errno})"),
        c => format!(
            "cannot run the program {exe}: its #! interpreter {}: {reason} ({errno})",
            c.join(" -> #! ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brute_bloom(s: &Sched) -> u64 {
        let mut b = 0u64;
        for &(_, addr) in s.futex.keys() {
            b |= futex_bloom_mask(addr);
        }
        b
    }

    #[test]
    fn futex_bloom_cache_matches_exact_across_mutations() {
        let mut s = Sched::new(1, 8);
        for i in 0..5 {
            s.add(i, 10 + i as i32, 2, 0);
        }
        let mut cache = FutexBloomCache::default();
        assert_eq!(cache.get(true, &s.futex), 0);

        let a1 = 0x1000u64;
        let a2 = 0x2040u64;
        let a3 = 0x3080u64;

        // Wait on a1 (with deadline) and a2.
        let pre = s.futex.len();
        s.futex_wait(
            0,
            (0, a1),
            u32::MAX,
            Some(100),
            signal::MayPark::for_test(0),
        );
        cache.note_wait(pre, s.futex.len(), a1);
        assert_eq!(cache.get(true, &s.futex), brute_bloom(&s));

        let pre = s.futex.len();
        s.futex_wait(1, (0, a2), u32::MAX, None, signal::MayPark::for_test(1));
        cache.note_wait(pre, s.futex.len(), a2);
        assert_eq!(cache.get(true, &s.futex), brute_bloom(&s));
        // Second waiter on same key a2.
        let pre = s.futex.len();
        s.futex_wait(2, (0, a2), u32::MAX, None, signal::MayPark::for_test(2));
        cache.note_wait(pre, s.futex.len(), a2);
        assert_eq!(cache.get(true, &s.futex), brute_bloom(&s));

        // Partial wake on a2: key remains, bloom unchanged without dirtying.
        assert_eq!(s.futex_wake((0, a2), 1, u32::MAX), 1);
        assert_eq!(cache.get(true, &s.futex), brute_bloom(&s));

        // Timeout removes a1 AND a new wait inserts a3 before next get() (same len!).
        assert_eq!(s.fire_due(100), 1);
        let pre = s.futex.len();
        s.futex_wait(3, (0, a3), u32::MAX, None, signal::MayPark::for_test(3));
        cache.note_wait(pre, s.futex.len(), a3);
        assert_eq!(cache.get(true, &s.futex), brute_bloom(&s));

        // Requeue a2 -> a1.
        let (w, r) = s.futex_requeue((0, a2), (0, a1), 0, 1);
        assert_eq!((w, r), (0, 1));
        cache.mark_dirty();
        assert_eq!(cache.get(true, &s.futex), brute_bloom(&s));

        // fast_base=false returns 0 without corrupting subsequent fast_base=true.
        assert_eq!(cache.get(false, &s.futex), 0);
        assert_eq!(cache.get(true, &s.futex), brute_bloom(&s));

        // Wake everything -> empty -> 0.
        assert_eq!(s.futex_wake((0, a1), 10, u32::MAX), 1);
        assert_eq!(s.futex_wake((0, a3), 10, u32::MAX), 1);
        assert_eq!(cache.get(true, &s.futex), 0);
    }
}
