//! Control region: the first page (`Ctl`) followed by `MAX_THREADS` slots.
//! Shared between every guest process (mapped where `rt::state::map_shared` draws), the supervisor
//! and, after the run, the launcher. Written only by whoever holds the turn.

use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

pub const MAGIC: u64 = 0x7461_705f_6c74_6321; // "!ctl_pat"
#[cfg(not(feature = "profile"))]
pub const LAYOUT_VERSION: u64 = 40;
#[cfg(feature = "profile")]
pub const LAYOUT_VERSION: u64 = 40 | (1 << 32);
pub const MAX_THREADS: usize = 1024;

/// `Ctl::sup_fast` capability bits published by the supervisor on each `reply`:
/// when set (and dynamic guards in `rt::sup::try_fast_sup` hold), the runtime may serve
/// solo `Op::Yield` or zero-waiter `Op::FutexWake` in-process with identical log records.
pub const FAST_BASE: u64 = 1 << 0;
pub const FAST_SOLO: u64 = 1 << 1;

/// Two-bit Bloom mask for a futex address (`Ctl::futex_bloom`).
/// Never has false negatives: if `(bloom & mask) != mask`, zero threads are parked on `addr`.
#[inline]
pub fn futex_bloom_mask(addr: u64) -> u64 {
    let h = crate::draw::mix64(addr ^ 0x517c_c1b7_2722_0a95);
    (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63))
}

/// Seed, rates and limits. Read-only after start.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub seed: u64,
    /// Probability per trap, in thousandths, that the runtime yields to the supervisor.
    pub preempt_permille: u64,
    /// Virtual time charged to every trap.
    pub trap_charge_ns: u64,
    pub vtime_limit_ns: u64,
    /// Wall-clock limit without a trap before the run ends as `stall`.
    pub stall_ms: u64,
    pub tmpfs_bytes: u64,
    /// CPU count the guest is told it has.
    pub cpu_count: u64,
    /// Scheduling points beyond traps (`SCHED_*` bits).
    pub sched: u64,
    /// Instruction channels (`INSN_*` bits).
    pub insn: u64,
    /// Virtual time charged to a pause point or a spin yield.
    pub spin_charge_ns: u64,
    /// Compute points (`crate::compute`): the run's mean gap in events (0: no seeded switches;
    /// time is still charged, deadlines still cut, and the cell still yields every `REFILL`), and the virtual time one event costs.
    pub compute_gap: u64,
    pub compute_charge_ns: u64,
    /// Whether the switch budget applies to the mean gap (`crate::compute::budget`): 1 when
    /// the gap was drawn by default, 0 when the fault plan names `compute-gap` (a process
    /// whose rebuilt code said hello is exempt either way, and draws one gap at a time).
    pub compute_budget: u64,
    /// Load-time points: the longest walk of a switch past its site, in instructions
    /// (`proto::compute::walk`; 0: a switch is taken at its site).
    pub compute_walk: u64,
    /// The most bytes this boot's logs (the boundary log and the operation log) may
    /// hold (`[run] log-limit`, less what earlier boots wrote). The append that would pass
    /// it ends the run `log-limit` instead: a count of records, never of wall time, so a seed
    /// ends at the same record in every run.
    pub log_limit: u64,
    /// Each call's path arguments (as passed, and the path the call walks) and `execve`'s
    /// arguments follow its trap record in clear (`rec::STR_PATH` ...). `patina run` always
    /// sets it; 0: off.
    pub log_paths: u64,
    /// `patina explain`'s replay: each data call's first bytes, its descriptor and peer follow
    /// its records as an observation (`rec::RecKind::Observe`), outside the digest and the log
    /// limit. 0: off (every run but that replay).
    pub observe: u64,
    /// The guest path of the disk, the crash-modelled tmpfs (`--disk DIR:GUEST`),
    /// NUL-padded; all zero is `/work`.
    pub work: [u8; WORK_PATH_MAX],
    /// Machines of the run, main (machine 0) included; 0 in a run without machines
    /// (`crate::machine`).
    pub machines: u64,
    /// `patina debug`'s replay: the sequence number to stop the world before (`DebugCtl`).
    /// 0: off, in every other run. The rules of a debug session (the gate, a debugger's
    /// `SIGINT` and `SIGCONT` taken by the runtime, the backstop waiting while the debugger
    /// holds the world) hold only when this is not 0.
    pub debug: u64,
    /// Deterministic compute-point CPU sampling interval in compute events (`--profile-cpu[=N]`).
    /// 0: off. Samples go to `FD_CPU_PROFILE` without altering `boundary.log` or scheduling.
    pub profile_cpu_interval: u64,
    /// Black-box ELF-rewriter edge-coverage bitmap (`--coverage`). 0: off, 1: active at
    /// `plan::COVERAGE_MAP` backed by `FD_COVERAGE`.
    pub coverage: u64,
    /// Lean boundary logging (`--lean-log`): skip `log_paths` `Str` records and use a faster
    /// wide buffer hash while preserving `log_limit` semantics and determinism. 0: off, 1: on.
    pub lean_log: u64,
    /// Discard `boundary.log` record bytes instead of writing them into `FD_LOG` while still
    /// maintaining `log_len`, `log_limit` enforcement, and `log_hash` chaining. Only used by
    /// ephemeral sweep/batch runs that will never inspect or persist `boundary.log`.
    pub log_discard: u64,
    /// Non-zero when `PATINA_TEST_COMPUTE_WALK` explicitly requested walks (test-only).
    pub compute_walk_forced: u64,
}

/// The longest disk path, with its NUL.
pub const WORK_PATH_MAX: usize = 64;

impl Config {
    /// The disk's guest path.
    pub fn work_path(&self) -> &[u8] {
        let n = self
            .work
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(WORK_PATH_MAX);
        if n == 0 {
            b"/work"
        } else {
            &self.work[..n]
        }
    }
    /// Is `p` the disk or under it?
    pub fn on_work(&self, p: &[u8]) -> bool {
        crate::vfs::under(p, self.work_path())
    }
}

/// `Config::sched`: `pause` sites are patched and each executed `pause` yields.
pub const SCHED_PAUSE_POINTS: u64 = 1;
/// `Config::sched`: the supervisor may probe a thread that computes without a boundary event
/// for a spin-wait whose iterations leave its state unchanged (`rt::spin`).
pub const SCHED_SPIN_PROBE: u64 = 2;
/// `Config::sched`: switch points from load-time plans (load-time points): the cell is at
/// `plan::CELL` and armed from the image's start, and executable file mappings get their plans.
pub const SCHED_POINTS: u64 = 8;
/// `Config::sched`: spin probes were asked for and this host cannot make them work
/// (`patina doctor`'s "spin probes"): they are off, and a `compute-stall` says why.
pub const SCHED_SPIN_HOST_OFF: u64 = 4;

/// `SchedStats::spin_host`: what a probe found this host refusing, as `SPIN_HOST_* << 32 |
/// errno` (the first one; 0: nothing).
pub const SPIN_HOST_MEM: u64 = 1;
pub const SPIN_HOST_TRACK: u64 = 2;
pub const SPIN_HOST_POKE: u64 = 3;
pub const SPIN_HOST_EXTRA: u64 = 4;

/// What a `SchedStats::spin_host` value names, for a `compute-stall` message.
pub fn spin_host_text(v: u64) -> Option<&'static str> {
    Some(match v >> 32 {
        0 => return None,
        SPIN_HOST_MEM => "/proc/self/mem or /proc/self/pagemap could not be opened",
        SPIN_HOST_TRACK => "written pages could not be tracked (soft-dirty bits on x86_64, userfaultfd write protection on arm64)",
        SPIN_HOST_POKE => "the kernel refused a write to code through /proc/self/mem (proc_mem.force_override)",
        SPIN_HOST_EXTRA => "the thread's register state is larger than a probe compares (arm64: SME's ZA storage in use; x86_64: an XSAVE area over 8 KiB)",
        _ => "an unknown host refusal",
    })
}

/// `Config::insn` (arm64): answer `RNDR`/`RNDRRS` from the seed and advertise them
/// (`HWCAP2_RNG`) even on a host without them: the test of that path on such hosts
/// (`PATINA_TEST_EMULATE_RNDR`).
pub const INSN_EMULATE_RNDR: u64 = 1;

impl Config {
    pub const fn default_with_seed(seed: u64) -> Config {
        Config {
            seed,
            preempt_permille: 100,
            trap_charge_ns: 1_000,
            vtime_limit_ns: 3_600 * 1_000_000_000,
            stall_ms: 10_000,
            tmpfs_bytes: 256 << 20,
            cpu_count: 1,
            sched: 0,
            insn: 0,
            spin_charge_ns: 0,
            compute_gap: 0,
            compute_charge_ns: 0,
            compute_budget: 0,
            compute_walk: 0,
            log_limit: crate::layout::LOG_MAX,
            log_paths: 0,
            observe: 0,
            work: [0; WORK_PATH_MAX],
            machines: 0,
            debug: 0,
            profile_cpu_interval: 0,
            coverage: 0,
            lean_log: 0,
            log_discard: 0,
            compute_walk_forced: 0,
        }
    }
}

/// Counters, written by whoever holds the turn.
#[repr(C)]
pub struct Stats {
    pub traps: AtomicU64,
    pub switches: AtomicU64,
    pub faults_injected: AtomicU64,
    pub refusals: AtomicU64,
    pub decisions: AtomicU64,
    pub insn_emulations: AtomicU64,
    /// `AF_UNIX` sockets sent in `SCM_RIGHTS` messages: the only way to build a reference
    /// cycle of in-flight descriptors, which the kernel releases from its garbage-collector worker
    /// at a time of its choosing (bucket D). A run with a non-zero count is labelled.
    pub unix_sockets_sent: AtomicU64,
    /// File calls a sandbox tmpfs answered `ENOSPC` (not injected): it is full at
    /// `Config::tmpfs_bytes`.
    pub tmpfs_full: AtomicU64,
    /// Passive SDK rule events/registrations (`OP_EVENT` / `OP_REGISTER`) dropped because the
    /// boundary log reached `LOG_MAX`. Non-zero fails rule evaluation.
    pub passive_sdk_dropped: AtomicU64,
}

/// First page of the control region.
#[repr(C)]
pub struct Ctl {
    pub magic: AtomicU64,
    pub layout_version: AtomicU64,
    pub config: Config,
    /// Global boundary sequence number: +1 per trap and per supervisor decision.
    pub seq: AtomicU64,
    pub vclock_ns: AtomicU64,
    pub next_deadline_ns: AtomicU64,
    /// Boundary log write offset, running hash and current file size.
    pub log_len: AtomicU64,
    pub log_hash: AtomicU64,
    pub log_cap: AtomicU64,
    pub oplog_len: AtomicU64,
    pub opdata_len: AtomicU64,
    /// Allocated file sizes of `oplog.meta` and `oplog.data` (page-aligned, for mmap growth).
    pub oplog_cap: AtomicU64,
    pub opdata_cap: AtomicU64,
    /// Monotonic generation bumped on `fcntl(F_SETFL)` / `ioctl(FIONBIO)` (per-fd flag cache).
    pub fl_gen: AtomicU64,
    /// Monotonic generation bumped on `unlink` / `rename` (per-fd `nlink > 0` cache).
    pub unlink_gen: AtomicU64,
    /// Futex word the supervisor sleeps on (1 = a request is pending).
    pub sup_word: AtomicU32,
    /// Which slot holds the current request.
    pub pending_slot: AtomicU32,
    pub stats: Stats,
    /// Bit `1 << machine` set once the first guest process of that machine (of this boot)
    /// has installed the runtime's seccomp filter. Every later guest process of the machine
    /// descends from it and inherits the filter, so the runtime's entry after an `execve`
    /// must not stack a second one; an inherited filter from outside the sandbox (a
    /// container's profile) is not a reason to skip it, which is why `PR_GET_SECCOMP` cannot
    /// be the test. A machine's first process descends from the keeper, not from main; the
    /// supervisor clears the machine's bit when it starts one (a restart's is a new tree).
    pub filter_installed: AtomicU64,
    /// Log bytes that do not count against `Config::log_limit`: the base records of the
    /// boot's starting disk, written by the supervisor before the program runs, and
    /// observations (`Config::observe`).
    pub log_exempt: AtomicU64,
    /// Address of the runtime's table of tracked shared mappings (`oplog::SharedMaps`), the
    /// same in every guest process; written by each image at its start.
    pub maps_table: AtomicU64,
    /// What the supervisor left when it last gave the turn (`SchedView`).
    pub view: SchedView,
    /// One bit per syscall number answered `Deny` at least once (`refused` in the outcome).
    pub denied: [AtomicU64; 8],
    /// Syscall number that ended the run with `Stop` (or u64::MAX).
    pub stop_nr: AtomicU64,
    /// Blocking I/O: see `IoCtl`.
    pub io: IoCtl,
    /// Fault injection and crash configuration and counters.
    pub faults: crate::faults::FaultCtl,
    /// Instruction channels: patched sites, emulations, unscanned code.
    pub insn: InsnCtl,
    /// Host `CLOCK_MONOTONIC` ns at supervisor milestones, for the start-up breakdown
    /// (`PATINA_TEST_TIMING=1` makes the launcher print them). Indexes `TM_*`. Never logged.
    pub timing: [AtomicU64; 8],
    /// Pause points and spin probes, summed over every process of the run.
    pub sched: SchedStats,
    /// Compute points, summed over every process of the run.
    pub compute: ComputeStats,
    /// `patina debug`'s stop (`Config::debug`).
    pub debug: DebugCtl,
    /// Where `patina ctl settle` stopped the faults (`sup::settle`).
    pub settle: SettleCtl,
    /// Fast-path flags (`FAST_*`) published by the supervisor when handing over the turn.
    pub sup_fast: AtomicU64,
    /// `Ctl::io.gen` as of the supervisor's last `io.sync`.
    pub io_synced_gen: AtomicU64,
    /// Position of the turn holder in `Sched::runnable` (`0..view.runnable`), or `u64::MAX`.
    pub runnable_pos: AtomicU64,
    /// 64-bit Bloom filter of parked futex addresses (`futex_bloom_mask`); 0 when none parked.
    pub futex_bloom: AtomicU64,
    /// Post-loader zygote 2-step barrier futex (`proto::zygote::ZYGOTE_READY_*`):
    /// `0` (initial) -> `1` (`GUEST_UP`, set by `G` after `map_shared`) ->
    /// `2` (`SUP_GO`, set by `P1` after `wire`/`udp`/`write_base`/`slot(0)`/`pidfd_open(2)`),
    /// or `3` (`ABORT`).
    pub zygote_ready: AtomicU32,
    pub _zygote_pad: u32,
}

/// Where `patina ctl settle` stopped the faults: its sequence number and virtual time (0: no
/// settle).
#[repr(C)]
pub struct SettleCtl {
    pub seq: AtomicU64,
    pub ns: AtomicU64,
}

/// The stop of a debug session: whoever takes sequence number `Config::debug` (a guest thread
/// in its runtime, or the supervisor for its own event) parks before the event, with nothing
/// recorded, no sequence number taken and no virtual time charged; every other thread is
/// already parked waiting for the turn. The launcher sees `stopped`, lets the user's debugger
/// attach, and releases the gate with `go`. Never logged.
#[repr(C)]
pub struct DebugCtl {
    /// The sequence number of the event the world stopped before (0: not stopped).
    pub stopped: AtomicU64,
    /// The thread at the gate: its slot + 1.
    pub slot: AtomicU64,
    /// Futex word: 0 parked, 1 released (written by the launcher).
    pub go: AtomicU32,
    /// 1: the supervisor's own event; `slot` is then the thread whose request it was serving.
    pub sup: AtomicU32,
    /// 1 while a debugger holds the world (from the stop until gdb exits; without gdb, until
    /// the release): the supervisor's stall backstop waits meanwhile (launcher).
    pub held: AtomicU32,
    pub _pad: u32,
}

/// The scheduler as the supervisor left it when it last gave the turn, written just before it
/// does: the run's `seq` then, the slot it gave the turn to, how many threads were runnable
/// (that one included), and whether that thread's process had no process-directed signal
/// pending. With load-time points the runtime arms the next segment from it while `seq` is
/// still that value (`compute::exit`): nothing has happened since but the program's own
/// computation, so the supervisor would make the same picks then as now.
#[repr(C)]
pub struct SchedView {
    pub seq: AtomicU64,
    pub slot: AtomicU64,
    pub runnable: AtomicU64,
    pub quiet: AtomicU64,
}

/// Compute points (`crate::compute`).
#[repr(C)]
pub struct ComputeStats {
    /// `COMPUTE_HELLO` calls answered with the cell, and the event kinds they named (or'ed).
    pub hellos: AtomicU64,
    pub kinds: AtomicU64,
    /// Events charged; points that consulted the supervisor because the gap or the longest
    /// run (`compute::REFILL`) ran out (`switches`), or a deadline fell due (`deadline_stops`).
    pub events: AtomicU64,
    pub switches: AtomicU64,
    pub deadline_stops: AtomicU64,
    /// With load-time points (`PLAN_NAMES` order): trampoline traps taken (each a compute
    /// point), image mappings a plan was applied to, plans dropped because the program
    /// unmapped, mapped over, moved or reprotected all their patched text (or a trampoline),
    /// executable memory left
    /// unpatched (anonymous or shared memory, files without a plan, memory made executable
    /// later), patched `cpuid`s answered, and jumps into a group's interior boundary resumed
    /// at the copy of its instruction; switches taken after a walk, the instructions
    /// walked, and walks a runtime entry or an instruction the stepper cannot step ended
    /// without a switch; points drawn ahead that stayed with their thread (no trap: `stays`);
    /// changes that put back part of a plan's patched text and left the rest (`restored`);
    /// processes whose plans went back when an interpreter's line points took over (`lines`);
    /// images whose plan went back when their code rebuilt with compute points said hello
    /// (`rebuilt`).
    pub plan: [AtomicU64; PLAN_FIELDS],
    /// Nonzero while the launcher's plan broker makes a plan a guest thread waits for: a
    /// token for the request and the seconds of that wall time the stall watchdog counts as
    /// progress (it costs no virtual time; the supervisor's `stall::Planning`).
    pub planning: AtomicU64,
}

pub const PLAN_FIELDS: usize = 13;
pub const PLAN_NAMES: [&str; PLAN_FIELDS] = [
    "points",
    "applied",
    "dropped",
    "unplanned",
    "cpuid",
    "interior",
    "walks",
    "walk_steps",
    "walks_cut",
    "stays",
    "restored",
    "lines",
    "rebuilt",
];
pub const PLAN_POINTS: usize = 0;
pub const PLAN_APPLIED: usize = 1;
pub const PLAN_DROPPED: usize = 2;
pub const PLAN_UNPLANNED: usize = 3;
pub const PLAN_CPUID: usize = 4;
pub const PLAN_INTERIOR: usize = 5;
pub const PLAN_WALKS: usize = 6;
pub const PLAN_WALK_STEPS: usize = 7;
pub const PLAN_WALKS_CUT: usize = 8;
pub const PLAN_STAYS: usize = 9;
pub const PLAN_RESTORED: usize = 10;
pub const PLAN_LINES: usize = 11;
pub const PLAN_REBUILT: usize = 12;

impl ComputeStats {
    pub fn plans(&self) -> [u64; PLAN_FIELDS] {
        core::array::from_fn(|i| self.plan[i].load(Ordering::Relaxed))
    }
    /// [hellos, kinds, events, switches, deadline_stops].
    pub fn read(&self) -> [u64; 5] {
        let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
        [
            r(&self.hellos),
            r(&self.kinds),
            r(&self.events),
            r(&self.switches),
            r(&self.deadline_stops),
        ]
    }
}

/// Pause points and spin probes (`SCHED_NAMES` order in the outcome).
#[repr(C)]
pub struct SchedStats {
    /// Executed `pause` instructions at patched sites (each a scheduling point; the sites
    /// are `InsnCtl::patched[4]`).
    pub pause_points: AtomicU64,
    /// Probes the supervisor sent that reached guest code; of them, the ones that found a
    /// spin-wait whose iteration is a fixed point.
    pub spin_probes: AtomicU64,
    pub spin_found: AtomicU64,
    /// Yields at a found spin point (the first at each find, then one per arrival).
    pub spin_yields: AtomicU64,
    /// Single steps taken by probes.
    pub spin_steps: AtomicU64,
    /// What a probe found the host refusing (`SPIN_HOST_*`); not in the outcome's `sched`.
    pub spin_host: AtomicU64,
}
pub const SCHED_FIELDS: usize = 5;
pub const SCHED_NAMES: [&str; SCHED_FIELDS] = [
    "pause_points",
    "spin_probes",
    "spin_found",
    "spin_yields",
    "spin_steps",
];

impl SchedStats {
    pub fn read(&self) -> [u64; SCHED_FIELDS] {
        let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
        [
            r(&self.pause_points),
            r(&self.spin_probes),
            r(&self.spin_found),
            r(&self.spin_yields),
            r(&self.spin_steps),
        ]
    }
}

/// Indexes of `Ctl::timing`.
pub const TM_SUP_START: usize = 0;
pub const TM_COPIED: usize = 1;
pub const TM_FIRST_HELLO: usize = 2;
pub const TM_MAIN_EXIT: usize = 3;
pub const TM_FINISH: usize = 4;
pub const TM_EXPORTED: usize = 5;
pub const TM_SANDBOX_PID1: usize = 6;
pub const TM_SANDBOX_SETUP: usize = 7;

/// Site kinds counted in `InsnCtl::patched` (index 0 unused).
pub const INSN_KINDS: usize = 6;

/// Instruction-channel counters, summed over every process of the run.
#[repr(C)]
pub struct InsnCtl {
    /// Sites patched, by `proto::insn::SiteKind` (x86_64: 1 rdrand, 2 rdseed, 4 pause; arm64:
    /// 1 rndr, 2 rndrrs, 4 pause, 5 set_tls).
    pub patched: [AtomicU64; INSN_KINDS],
    /// Emulated executions, by `INSN_*` index.
    pub emulated: [AtomicU64; 8],
    /// Executable mappings whose code the scanner could not see or vouch for: anonymous
    /// memory made executable (JIT) and shared file mappings (their bytes can change later).
    pub unscanned_exec_mappings: AtomicU64,
    /// Candidates the scanner refused (bytes inside another instruction, or skipped by the
    /// sweep), and candidates beyond the per-mapping limit. A refused real site would run
    /// unpatched; the count makes that visible.
    pub rejected_sites: AtomicU64,
    /// Sites seen and left alone, counted: `rdpid` on x86_64 (it reads the pinned core: no
    /// system ELF file seen has one), `pacga` on arm64 (its key cannot be disabled).
    pub counted_sites: AtomicU64,
    /// Executable file mappings scanned, and their bytes.
    pub scanned_mappings: AtomicU64,
    pub scanned_bytes: AtomicU64,
    /// Of the scanned mappings, those that took the verdicts of an earlier scan of the same
    /// bytes in the run (`ScanTab`) instead of decoding them again.
    pub reused_mappings: AtomicU64,
    /// Sites that could not be recorded because the side table was full (also rejected).
    pub table_full: AtomicU64,
    /// Executable mappings created or changed with both `PROT_WRITE` and `PROT_EXEC` (RWX / JIT).
    pub rwx_exec_mappings: AtomicU64,
    /// Regular files opened on read-only host mounts (`/usr`, `--mount` without `:copy`):
    /// passthrough host reads whose contents belong to the host filesystem.
    pub host_ro_opens: AtomicU64,
}

/// Indexes of `InsnCtl::emulated`, and their names in `result.json`.
#[cfg(target_arch = "x86_64")]
pub const INSN_RDTSC: usize = 0;
#[cfg(target_arch = "x86_64")]
pub const INSN_RDTSCP: usize = 1;
#[cfg(target_arch = "x86_64")]
pub const INSN_RDRAND: usize = 2;
#[cfg(target_arch = "x86_64")]
pub const INSN_RDSEED: usize = 3;
#[cfg(target_arch = "x86_64")]
pub const INSN_RDPID: usize = 4;
#[cfg(target_arch = "x86_64")]
pub const INSN_NAMES: &[&str] = &["rdtsc", "rdtscp", "rdrand", "rdseed", "rdpid"];
/// arm64: reads of the counter (`CNTVCT_EL0`, `CNTVCTSS_EL0`) and of its frequency, and the
/// random-number reads.
#[cfg(target_arch = "aarch64")]
pub const INSN_CNTVCT: usize = 0;
#[cfg(target_arch = "aarch64")]
pub const INSN_CNTFRQ: usize = 1;
#[cfg(target_arch = "aarch64")]
pub const INSN_RNDR: usize = 2;
#[cfg(target_arch = "aarch64")]
pub const INSN_RNDRRS: usize = 3;
#[cfg(target_arch = "aarch64")]
pub const INSN_NAMES: &[&str] = &["cntvct", "cntfrq", "rndr", "rndrrs"];

/// Blocking I/O state shared by the runtime and the supervisor.
/// Written only by whoever holds the turn.
#[repr(C)]
pub struct IoCtl {
    /// The global I/O generation: incremented after every call that can change readiness
    /// (by the runtime of the calling thread) and at every timerfd expiry (by the supervisor).
    pub gen: AtomicU64,
    /// Threads parked on I/O (maintained by the supervisor). A thread that moves the
    /// generation while this is non-zero yields at the end of its call so they can re-attempt.
    pub waiters: AtomicU64,
    /// Subset of `waiters` parked on file locks (`PARK_LOCK`), maintained by the supervisor.
    /// Closing a known-plain regular file skips bumping `gen` when this is zero.
    pub lock_waiters: AtomicU64,
    /// Parks sent (`Op::Park`).
    pub parks: AtomicU64,
    /// Attempts repeated after a park.
    pub reattempts: AtomicU64,
    /// Repeated attempts that would still have blocked.
    pub spurious: AtomicU64,
    /// Attempt-class calls on descriptors that can block, in blocking mode, that completed
    /// (not counting would-block answers to non-blocking descriptors).
    pub blocking_done: AtomicU64,
    /// Of those, calls that parked at least once.
    pub blocking_parked: AtomicU64,
    /// Next deterministic `AF_UNIX` autobind name.
    pub autobind_next: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<Ctl>() <= 4096);

pub const CTL_HEADER_SIZE: usize = 4096;
/// Header, slots, the shared filesystem state (`vfs`), the durability state (`oplog::Dur`),
/// the network wire's table (`wire::WireTab`), the SDK's site table (`sdk::SdkTab`), the
/// compute-point image table (`ComputeTab`), the instruction scans (`ScanTab`), the machine
/// table (`machine::MachineTab`), and (when `--features profile`) the inner-loop profile
/// counters (`profile::ProfileTab`).
#[cfg(not(feature = "profile"))]
pub const CTL_SIZE: usize = crate::machine::MACHINE_TAB_OFFSET + crate::machine::MACHINE_TAB_SIZE;
#[cfg(feature = "profile")]
pub const CTL_SIZE: usize = crate::profile::PROFILE_TAB_OFFSET + crate::profile::PROFILE_TAB_SIZE;

/// Images listed in `ComputeTab`, and the bytes of each one's path kept (its end).
pub const IMAGES_MAX: usize = 32;
pub const IMAGE_TAIL: usize = 96;

/// One program image that said `COMPUTE_HELLO` (`crate::compute`), keyed by its guest path.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ComputeImage {
    /// A hash of the whole path, never 0 (0: the entry is free).
    pub key: u64,
    /// The whole path's length; `tail` holds its last `IMAGE_TAIL` bytes at most.
    pub path_len: u64,
    /// Event kinds its hook copies named (`sdk::COMPUTE_*`, or'ed).
    pub kinds: u64,
    /// Processes that started this image and said hello (a fork child inherits its parent's
    /// hello and is not another start).
    pub starts: u64,
    pub tail: [u8; IMAGE_TAIL],
}

impl ComputeImage {
    pub fn tail(&self) -> &[u8] {
        &self.tail[..(self.path_len as usize).min(IMAGE_TAIL)]
    }
    /// The path was longer than the tail kept.
    pub fn cut(&self) -> bool {
        self.path_len as usize > IMAGE_TAIL
    }
}

/// The run's compute-point images, after the SDK's site table in the control region. Written
/// by the runtime under the turn at `COMPUTE_HELLO`, read by the launcher after the run.
#[repr(C)]
pub struct ComputeTab {
    pub n: u64,
    /// Starts of images that did not fit.
    pub dropped: u64,
    pub images: [ComputeImage; IMAGES_MAX],
}

pub const COMPUTE_TAB_OFFSET: usize =
    (crate::sdk::SDK_OFFSET + crate::sdk::SDK_SIZE + 0xFFF) & !0xFFF;
pub const COMPUTE_TAB_SIZE: usize = core::mem::size_of::<ComputeTab>();

impl ComputeTab {
    /// # Safety
    /// `ctl_base` must point at a full control region of `CTL_SIZE` bytes.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn at<'a>(ctl_base: *mut u8) -> &'a mut ComputeTab {
        &mut *(ctl_base.add(COMPUTE_TAB_OFFSET) as *mut ComputeTab)
    }

    /// A hello from an image at `path` naming `kinds`; `start` for the first hello of its
    /// address space. A new path when the table is full counts in `dropped`.
    pub fn note(&mut self, path: &[u8], kinds: u64, start: bool) {
        let key = crate::rec::hash_bytes(0x696d_6167_6573, path) | 1;
        let t = &path[path.len().saturating_sub(IMAGE_TAIL)..];
        let n = (self.n as usize).min(IMAGES_MAX);
        let i = match self.images[..n]
            .iter()
            .position(|e| e.key == key && e.path_len == path.len() as u64 && e.tail() == t)
        {
            Some(i) => i,
            None if n < IMAGES_MAX => {
                let e = &mut self.images[n];
                e.key = key;
                e.path_len = path.len() as u64;
                e.tail[..t.len()].copy_from_slice(t);
                self.n += 1;
                n
            }
            None => {
                self.dropped += start as u64;
                return;
            }
        };
        let e = &mut self.images[i];
        e.kinds |= kinds;
        e.starts += start as u64;
    }

    pub fn used(&self) -> &[ComputeImage] {
        &self.images[..(self.n as usize).min(IMAGES_MAX)]
    }
}

/// Scans kept, and verdicts kept over all of them.
pub const SCAN_ENTRIES: usize = 64;
pub const SCAN_VERDICTS: usize = 16384;

/// What a scan's bytes are a function of: the file (device, inode, size, mtime and ctime, on a
/// read-only mount, so its bytes cannot change during the run or falsely hit across carried-over
/// batch jobs if modified in place), the part of it mapped (file offset, length) and where the
/// mapping's bytes stop being the file's (`zero`: the loader zeroes the tail of an image's last
/// file page before its `.bss`; the length when nothing was zeroed).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ScanKey {
    pub dev: u64,
    pub ino: u64,
    pub off: u64,
    pub len: u64,
    pub zero: u64,
    pub size: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ScanEntry {
    pub key: ScanKey,
    /// Its verdicts: `ScanTab::verdicts[first..first + n]`.
    pub first: u32,
    pub n: u32,
}

/// Scans of executable file mappings, shared by the processes of a run, so that a file each
/// process maps (the program, its libraries) is scanned once. A scan's verdicts are a function
/// of its key (`ScanKey`); each is an offset in the mapping and an architecture's verdict code
/// (`(offset << 8) | code`), in the order the scan made them. Written by the runtime under the
/// turn; a scan that does not fit is not kept (the next process scans again).
#[repr(C)]
pub struct ScanTab {
    pub n: u64,
    pub used: u64,
    pub entries: [ScanEntry; SCAN_ENTRIES],
    pub verdicts: [u64; SCAN_VERDICTS],
}

pub const SCAN_TAB_OFFSET: usize = (COMPUTE_TAB_OFFSET + COMPUTE_TAB_SIZE + 0xFFF) & !0xFFF;
pub const SCAN_TAB_SIZE: usize = core::mem::size_of::<ScanTab>();

impl Default for ScanTab {
    fn default() -> ScanTab {
        ScanTab::empty()
    }
}

impl ScanTab {
    /// An empty `ScanTab` (all zero).
    pub const fn empty() -> ScanTab {
        ScanTab {
            n: 0,
            used: 0,
            entries: [ScanEntry {
                key: ScanKey {
                    dev: 0,
                    ino: 0,
                    off: 0,
                    len: 0,
                    zero: 0,
                    size: 0,
                    mtime_ns: 0,
                    ctime_ns: 0,
                },
                first: 0,
                n: 0,
            }; SCAN_ENTRIES],
            verdicts: [0; SCAN_VERDICTS],
        }
    }

    /// Number of valid entries stored in this table.
    pub fn len(&self) -> usize {
        (self.n as usize).min(SCAN_ENTRIES)
    }

    /// Whether no scan entries are stored.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// # Safety
    /// `ctl_base` must point at a full control region of `CTL_SIZE` bytes.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn at<'a>(ctl_base: *mut u8) -> &'a mut ScanTab {
        &mut *(ctl_base.add(SCAN_TAB_OFFSET) as *mut ScanTab)
    }

    /// The verdicts kept for `key`.
    pub fn find(&self, key: &ScanKey) -> Option<&[u64]> {
        let e = self.entries[..(self.n as usize).min(SCAN_ENTRIES)]
            .iter()
            .find(|e| e.key == *key)?;
        self.verdicts
            .get(e.first as usize..e.first as usize + e.n as usize)
    }

    /// Write the `k`-th verdict of a scan being made into the free space; false when it does
    /// not fit (the scan is then not kept).
    pub fn record(&mut self, k: usize, v: u64) -> bool {
        match self.verdicts.get_mut(self.used as usize + k) {
            Some(slot) => {
                *slot = v;
                true
            }
            None => false,
        }
    }

    /// Keep the `n` verdicts just recorded for `key`, if there is room.
    pub fn commit(&mut self, key: ScanKey, n: usize) {
        let used = self.used as usize;
        if self.n as usize >= SCAN_ENTRIES || used + n > SCAN_VERDICTS {
            return;
        }
        self.entries[self.n as usize] = ScanEntry {
            key,
            first: used as u32,
            n: n as u32,
        };
        self.used += n as u64;
        self.n += 1;
    }

    /// Replace `self` with all valid entries and verdicts from `src`, touching only the
    /// active prefix (`n` entries and `used` verdicts) so untouched pages in a fresh
    /// control memfd are never faulted in.
    pub fn copy_from(&mut self, src: &ScanTab) {
        self.n = 0;
        self.used = 0;
        self.merge_from(src);
    }

    /// Append any valid entries from `src` whose `ScanKey` is not already present in `self`,
    /// stopping cleanly if `self` runs out of entry or verdict capacity. Returns the number
    /// of newly added entries.
    pub fn merge_from(&mut self, src: &ScanTab) -> usize {
        let src_n = (src.n as usize).min(SCAN_ENTRIES);
        let src_used = (src.used as usize).min(SCAN_VERDICTS);
        let mut added = 0;
        for e in &src.entries[..src_n] {
            if e.key.len == 0 {
                continue;
            }
            let first = e.first as usize;
            let count = e.n as usize;
            let Some(end) = first.checked_add(count) else {
                continue;
            };
            if end > src_used {
                continue;
            }
            if self.find(&e.key).is_some() {
                continue;
            }
            let dst_n = self.n as usize;
            let dst_used = self.used as usize;
            if dst_n >= SCAN_ENTRIES || dst_used + count > SCAN_VERDICTS {
                continue;
            }
            self.verdicts[dst_used..dst_used + count].copy_from_slice(&src.verdicts[first..end]);
            self.entries[dst_n] = ScanEntry {
                key: e.key,
                first: dst_used as u32,
                n: count as u32,
            };
            self.used = (dst_used + count) as u64;
            self.n = (dst_n + 1) as u64;
            added += 1;
        }
        added
    }

    /// Seed `self`'s cached scans into a freshly initialized control region at `ctl_base`
    /// (after `Ctl::init`). Touches only the active prefix of `ScanTab`.
    ///
    /// # Safety
    /// `ctl_base` must point at a mapped, writable control region of `CTL_SIZE` bytes
    /// that no guest or supervisor is accessing yet.
    pub unsafe fn seed_into(&self, ctl_base: *mut u8) {
        if self.n == 0 {
            return;
        }
        ScanTab::at(ctl_base).copy_from(self);
    }

    /// Merge any newly scanned entries from a finished control region at `ctl_base`
    /// into `self`. Returns the number of newly captured entries.
    ///
    /// # Safety
    /// `ctl_base` must point at a mapped control region of `CTL_SIZE` bytes that no
    /// guest or supervisor is mutating.
    pub unsafe fn capture_from(&mut self, ctl_base: *mut u8) -> usize {
        let src = ScanTab::at(ctl_base);
        self.merge_from(src)
    }
}

/// Slot states.
pub const SLOT_FREE: u32 = 0;
/// Reserved by the supervisor for a task it is about to create (tid not known yet).
pub const SLOT_RESERVED: u32 = 1;
pub const SLOT_LIVE: u32 = 2;
pub const SLOT_EXITING: u32 = 3;

/// Request from a guest thread: op + 6 arguments.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Request {
    pub op: u32,
    pub _pad: u32,
    pub args: [u64; 6],
}

/// Reply from the supervisor. `flags` carries delivery instructions: the low byte
/// (`REP_DELIVER_MASK`) is the signal to deliver before returning to guest code
/// (`deliver`): set in the reply to `SigTake`, with the signal's `siginfo` in the slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Reply {
    pub ret: i64,
    pub flags: u64,
}

#[repr(C)]
pub struct Slot {
    /// Futex word this thread sleeps on while it does not hold the turn.
    pub go: AtomicU32,
    /// `SLOT_FREE`, `SLOT_RESERVED`, `SLOT_LIVE`, `SLOT_EXITING`.
    pub state: AtomicU32,
    /// Kernel tid inside the PID namespace.
    pub tid: AtomicI32,
    pub pid: AtomicI32,
    pub req: Request,
    pub rep: Reply,
    /// The thread's virtual signal mask. Written by the runtime under the turn,
    /// read by the supervisor to choose a receiving thread and to decide wake-ups.
    pub vmask: AtomicU64,
    /// Signals pending for this thread: its private set or'ed with its process's set.
    /// Written by the supervisor; the runtime tests `sigpend & !vmask` at every trap exit.
    pub sigpend: AtomicU64,
    /// A kernel `siginfo_t` (128 bytes): written by a sender before `SigSend`, by the
    /// supervisor in the reply to `SigTake`/`SigWait`, and the old timer by `TimerSet`.
    pub siginfo: [u64; 16],
    /// The scheduling attributes the thread last set (`setpriority`, `sched_setscheduler`,
    /// `sched_setattr`): the nice value (low byte, two's complement), the policy (next byte)
    /// and `SCHED_RESET_ON_FORK` (bit 16); 0 is `SCHED_OTHER` at nice 0. Kept by the runtimes
    /// so that a get after a set answers what was set; they change nothing in the schedule.
    pub sched: AtomicU64,
    /// The machine the thread belongs to (`crate::machine`; 0: main, or a run without
    /// machines). Written by the supervisor when it reserves the slot; the runtime reads it at
    /// `Hello`.
    pub machine: AtomicU64,
    /// What the deadline of the runtime's next `Sleep`, `FutexWait` or `TimerFdSet` is on
    /// (`CLK_*`): written by the runtime before it asks, read and cleared by the supervisor
    /// (so a call made in a signal handler before the runtime clears it does not see it),
    /// which moves a realtime deadline when the machine's clock is stepped. Not part of the request:
    /// the log is the same whatever it says.
    pub clock_flags: AtomicU64,
    /// The process's hard `RLIMIT_NOFILE` as the program sees it, across `execve`: written by
    /// the runtime just before the call, read by the new image at its start (0: the default).
    pub nofile_hard: AtomicU64,
    /// Where the thread was in program code when a spin probe last found it there (0: not
    /// since the supervisor cleared it at the first probe of a stretch of computing): for the
    /// `compute-stall` message only, never in the log.
    pub probe_pc: AtomicU64,
    /// Monotonic count of spin probes on this slot that aborted because the compute cell
    /// changed (`patina-rt/src/spin.rs`): read by the stall watchdog so a probe on active
    /// instrumented code retries after `PROBE_FIRST_NS` instead of backing off 4x. Never in
    /// the log.
    pub probe_cell_aborts: AtomicU64,
}

/// `Slot::clock_flags`: an absolute `CLOCK_REALTIME` deadline, and a timerfd's
/// `TFD_TIMER_CANCEL_ON_SET`.
pub const CLK_REALTIME_ABS: u64 = 1;
pub const CLK_CANCEL_ON_SET: u64 = 2;

/// Reply flag: signal number to deliver before returning (0: none).
pub const REP_DELIVER_MASK: u64 = 0xff;

/// Decision codes of supervisor records that answer no request (`Rec::nr` of a `SupDecision`).
/// Idle jump: nothing runnable, the clock moved to the earliest event (args: [old ns, new ns]).
pub const DEC_IDLE_JUMP: u32 = 0x100;
/// An interval timer expired and raised its signal (args: [pid, expiry ns, interval ns]).
pub const DEC_SIGNAL_TIMER: u32 = 0x120;

/// `Yield`'s argument: pick another thread than the caller, if one is runnable.
pub const YIELD_OTHER: u64 = 1;

/// "No deadline" in request arguments.
pub const NO_DEADLINE: u64 = u64::MAX;

/// Requests. Served so far: `Hello`, `Yield`, `Sleep`, `FutexWait`,
/// `FutexWake`, `FutexRequeue`, `ThreadExit`, `Forked` (threads), `ProcExit`, `Stop`, `HostError`;
/// the supervisor answers any other op with `infra`.
///
/// Arguments:
/// - `Hello`: [pid, tid, 1 if a thread created by `clone`]
/// - `Yield`: [`YIELD_OTHER` or 0]: with it, the next thread is picked from the runnable threads
///   other than the caller (a load-time point the runtime drew as a switch: `compute::chain`)
/// - `Sleep`: [deadline ns of the virtual monotonic clock]
/// - `FutexWait`: [address, value seen, deadline or `NO_DEADLINE`, bitset]; reply 0 or -ETIMEDOUT
/// - `FutexWake`: [address, n, bitset, address2 or 0, n2]; reply: threads woken
/// - `FutexRequeue`: [address, address2, n wake, n requeue, 1 if CMP_REQUEUE]; reply: woken
///   (plus requeued for CMP_REQUEUE)
/// - `ThreadExit`: [status, emulated clear-tid address or 0]; never answered
/// - `Forked`: [child slot, child tid, child pid] (thread: same address space as the caller)
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Hello = 1,
    Yield = 2,
    Sleep = 3,
    FutexWait = 4,
    FutexWake = 5,
    FutexRequeue = 6,
    Park = 7,
    ThreadExit = 8,
    /// args: [exit status, terminating signal or 0]
    ProcExit = 9,
    Forked = 10,
    VforkStart = 11,
    Exec = 12,
    WaitPark = 13,
    SigSend = 14,
    SigWait = 15,
    SigSuspend = 16,
    TimerSet = 17,
    CrashPoint = 18,
    /// args: [syscall number, first argument]
    Stop = 19,
    /// args: [errno, syscall number, code]
    HostError = 20,
    /// signals: dequeue one deliverable signal for the caller. args: [the caller's virtual mask].
    /// Reply: `flags & REP_DELIVER_MASK` = the signal (0: none), its siginfo in the slot.
    SigTake = 21,
    /// signals: a disposition changed its kind. args: [signal, kind (`SIGK_*`)].
    SigAction = 22,
    /// signalfd: the union of the masks of the signalfds the caller's process holds changed.
    /// args: [union]. A signal of it that becomes pending for the process moves the I/O
    /// generation (a signalfd may now be readable). Reply 0.
    SigFd = 23,
    /// System V shared memory: args[0] = `SHMOP_*`, see below.
    Shm = 24,
    /// timerfd. args[0] = sub-operation: `TFD_CREATE` [_, 0, guest fd, clock] (reply: the
    /// timer's key, > 0), `TFD_ARM` [_, key, first expiry ns (vclock) or 0 to disarm,
    /// interval ns], `TFD_RELEASE` [_, key], `TFD_FIND` [_, 0, guest fd] (a new image: the
    /// key of the timer of the caller's process that the descriptor names, or -ENOENT).
    /// Reply 0 or -errno.
    TimerFdSet = 40,
    /// timerfd. args: [key, 0 = next expiry (vclock ns, 0 if disarmed) | 1 = interval ns |
    /// 2 = clock].
    TimerFdGet = 41,
    /// Wire, see `WIRE_*` below.
    WireSocket = 50,
    WireBind = 51,
    WireConnect = 52,
    WireAccepted = 53,
    WireSent = 54,
    WireRenew = 55,
    /// Datagram sockets, see `UDP_*` below.
    UdpSocket = 56,
    UdpBind = 57,
    UdpConnect = 58,
    UdpSend = 59,
    /// A failed `always` (`sdk`): the run ends as `violation`; the message is in the SDK table.
    /// args: [op, payload pointer, length] of the trap. Never answered.
    SdkViolation = 60,
    /// The virtual time table is 3/4 full: drop the entries of inodes nothing can reach any
    /// more (`vfs::VtEntry::gone_dev`). Reply 0.
    VtReclaim = 61,
    /// A control call's network words (`crate::machine::Control`), from main:
    /// [`NET_CUT`|`NET_HEAL`, from set, to set] (sets of machine bits; a heal with both sets 0
    /// heals every scripted cut). Reply 0.
    Net = 62,
    /// In a run with machines, the machine of process [pid] as the supervisor's process table has
    /// it (zombies included): reply the machine, or `-ESRCH` when the run has no such process.
    PidMachine = 63,
    /// A `sync` or `syncfs` while a work file the caller does not map has a shadow: log what
    /// every live process's tracked mappings hold that the log does not, as at a crash point
    /// (`sup::maps`). args: [the caller's sequence number]. Reply 0.
    MapsSync = 64,
    /// The shadow store's table is full: free the slots of inodes no process maps
    /// (`oplog::Shadows`). Reply 0.
    ShadowReclaim = 65,
    /// A control call's machine words (`crate::machine::Control::Machine`), from main:
    /// [`MACHINE_KILL`|`MACHINE_START`, machine]. Reply 0, `-EALREADY` (a start of a machine that is up or
    /// whose start is queued, a kill of one that is down, which cancels its restart) or
    /// `-EAGAIN` (a start past `machine::BOOTS_MAX` boots).
    Machine = 66,
    /// `patina ctl settle` (`crate::machine::Control::Settle`, from main): [the call's
    /// sequence number, limit ns]. The first call ends the faults from its sequence
    /// number on, ends the seed's partitions and pauses in force, boots at once every machine
    /// the seed took down and runs the machines' `ready` probes again. Reply 0 once every
    /// machine the script did not take down is ready, `-EAGAIN` before that (the runtime asks
    /// again 100 ms of virtual time later); past the limit the run ends `liveness`, stop
    /// `settle` (never answered).
    Settle = 67,
}

/// How long the runtime waits between an `Op::Settle` answered `-EAGAIN` and the next.
pub const SETTLE_POLL_NS: u64 = 100_000_000;

/// Network wire requests. Socket indexes are `vino - VINO_BASE`.
///
/// - `WireSocket`: [index, family]: a new `AF_INET`/`AF_INET6` stream socket. Reply 0.
/// - `WireBind`: [index, port (0: allocate), address kind, `WIRE_BIND`|`WIRE_LISTEN`]. Reply the
///   port or -errno. The runtime then binds the real socket to `@patina-l-<port>` (and listens).
/// - `WireConnect`: [index, port, address kind, padding bytes, 1 if non-blocking]: the runtime has
///   connected the real socket to `@patina-wire` and written the preamble (and the padding). Reply 0
///   or -errno; the outcome arrives in the socket's table entry.
/// - `WireAccepted`: [connection id, index of the accepted socket, family]: reply 0 or -errno.
/// - `WireSent`: [] the supervisor reads the marked hidden ends now (a step of its own).
/// - `WireRenew`: [index, the descriptor it is open on, `RENEW_CONNECT`|`RENEW_STOP`]: the
///   runtime puts a fresh real socket in place of the old one, for a new connect on a socket
///   whose last attempt failed, or for a listener that `shutdown` stops (the supervisor stops
///   treating it as listening and resets the connections waiting in its backlog). Reply
///   -`EBUSY` when another descriptor (in any guest process) or an epoll set holds the real
///   socket, else the port and address kind its `bind` gave it (`port | kind << 16`; 0: none).
pub const WIRE_BIND: u64 = 0;
pub const WIRE_LISTEN: u64 = 1;
pub const RENEW_CONNECT: u64 = 0;
pub const RENEW_STOP: u64 = 1;
/// Decision codes of the wire (args documented in `patina/src/sup/wire.rs`).
pub const DEC_WIRE_READ: u32 = 0x140;
pub const DEC_WIRE_DELIVER: u32 = 0x141;
pub const DEC_WIRE_ESTABLISH: u32 = 0x142;
pub const DEC_WIRE_FIN: u32 = 0x143;
pub const DEC_WIRE_RST: u32 = 0x144;
pub const DEC_WIRE_FAIL: u32 = 0x145;
pub const DEC_WIRE_CLOSE: u32 = 0x146;
/// A heal reached a direction a cut held (`machine`): [conn, dir, the last held item's new time].
pub const DEC_WIRE_HEAL: u32 = 0x14a;
/// A machine crash took a connection's end (`machine`): [conn, side (1: the server's), machine]. Its
/// peer is not told; what reaches the end once its machine is back is answered with a RST.
pub const DEC_WIRE_DEAD: u32 = 0x14b;
/// A keepalive probe went unanswered (a cut link, a machine that is down, a blackout):
/// [conn, side (1: the server's), probes unanswered so far].
pub const DEC_WIRE_PROBE: u32 = 0x14c;

/// Datagram-socket requests (`patina/src/sup/udp.rs`). Socket indexes as for the wire.
///
/// - `UdpSocket`: [index, family]: the runtime connected the real `SOCK_SEQPACKET` socket to
///   `@patina-udp` and sent the preamble. Reply 0.
/// - `UdpBind`: [index, port (0: allocate), address kind, `UDP_REUSEADDR`|`UDP_REUSEPORT`|`UDP_V6ONLY`].
///   Reply the port or -errno (`EADDRINUSE`, `EADDRNOTAVAIL`).
/// - `UdpConnect`: [index, port, address kind, 1: connect | 0: disconnect | 2: the read side
///   was shut down (queue a wake marker)]. Reply 0.
/// - `UdpSend`: [index, destination port, destination address kind, payload bytes]: the
///   runtime has written the payload as one packet; the supervisor reads it now. Reply 0.
pub const UDP_REUSEADDR: u64 = 1;
pub const UDP_REUSEPORT: u64 = 2;
pub const UDP_V6ONLY: u64 = 4;
/// Decision codes of datagrams: `DEC_UDP_SEND` [id, source port, destination port, bytes,
/// delivery time (0: lost), fate (`UF_*` bits)]; `DEC_UDP_DELIVER` [id, receiving socket
/// index + 1 (0: none), bytes, outcome (`UD_*`), 1 for a duplicate]; `DEC_UDP_CLOSE` [index, port].
pub const DEC_UDP_SEND: u32 = 0x147;
pub const DEC_UDP_DELIVER: u32 = 0x148;
pub const DEC_UDP_CLOSE: u32 = 0x149;

/// `Shm` sub-operations (`patina/src/sup/shm.rs`):
/// - `SHMOP_GET` [_, key, size, flags, uid | gid << 32]: reply the id or -errno.
/// - `SHMOP_AT` [_, id]: reply the segment's size or -errno; the supervisor's descriptor of
///   its memory in the slot's `siginfo[0]` (the runtime opens `/proc/1/fd/N`).
/// - `SHMOP_DT` [_, id]: one attachment of the caller's process ends. Reply 0 or -EINVAL.
/// - `SHMOP_CTL` [_, id, `SHMCTL_*`, uid, gid, mode]: reply 0 or -errno; for `SHMCTL_STAT` the
///   segment's fields in `siginfo` (`sup::shm::stat_words`).
pub const SHMOP_GET: u64 = 0;
pub const SHMOP_AT: u64 = 1;
pub const SHMOP_DT: u64 = 2;
pub const SHMOP_CTL: u64 = 3;
pub const SHMCTL_RMID: u64 = 0;
pub const SHMCTL_SET: u64 = 1;
pub const SHMCTL_STAT: u64 = 2;

/// `TimerFdSet` sub-operations.
pub const TFD_CREATE: u64 = 0;
pub const TFD_ARM: u64 = 1;
pub const TFD_RELEASE: u64 = 2;
pub const TFD_FIND: u64 = 3;

/// `Park` args: [I/O generation seen before the attempt, deadline or `NO_DEADLINE`,
/// descriptor or -1, `PARK_IN`/`PARK_OUT`/`PARK_LOCK`/`PARK_OPEN`, syscall number, descriptor count].
/// Reply 0 (re-attempt) or -EINTR.
pub const PARK_IN: u64 = 1;
pub const PARK_OUT: u64 = 2;
pub const PARK_LOCK: u64 = 3;
pub const PARK_OPEN: u64 = 4;
/// Flag OR'd into `Park`'s `dir` argument to force conservative broadcast wakeup (e.g. signalfd).
/// High bits `(dir >> 32) & 0xffff` carry the `pollfd.events` mask for single-fd `poll`/`ppoll`.
pub const PARK_BROADCAST: u64 = 1 << 16;

/// Decision code: timerfd expiry (args: [key, expirations added]).
pub const DEC_TIMERFD: u32 = 0x101;

impl Op {
    pub fn from_u32(v: u32) -> Option<Op> {
        use Op::*;
        const ALL: [Op; 44] = [
            Hello,
            Yield,
            Sleep,
            FutexWait,
            FutexWake,
            FutexRequeue,
            Park,
            ThreadExit,
            ProcExit,
            Forked,
            VforkStart,
            Exec,
            WaitPark,
            SigSend,
            SigWait,
            SigSuspend,
            TimerSet,
            CrashPoint,
            Stop,
            HostError,
            SigTake,
            SigAction,
            SigFd,
            Shm,
            TimerFdSet,
            TimerFdGet,
            WireSocket,
            WireBind,
            WireConnect,
            WireAccepted,
            WireSent,
            WireRenew,
            UdpSocket,
            UdpBind,
            UdpConnect,
            UdpSend,
            SdkViolation,
            VtReclaim,
            Net,
            PidMachine,
            MapsSync,
            ShadowReclaim,
            Machine,
            Settle,
        ];
        ALL.iter().copied().find(|o| *o as u32 == v)
    }
    pub fn name(self) -> &'static str {
        use Op::*;
        match self {
            Hello => "Hello",
            Yield => "Yield",
            Sleep => "Sleep",
            FutexWait => "FutexWait",
            FutexWake => "FutexWake",
            FutexRequeue => "FutexRequeue",
            Park => "Park",
            ThreadExit => "ThreadExit",
            ProcExit => "ProcExit",
            Forked => "Forked",
            VforkStart => "VforkStart",
            Exec => "Exec",
            WaitPark => "WaitPark",
            SigSend => "SigSend",
            SigWait => "SigWait",
            SigSuspend => "SigSuspend",
            TimerSet => "TimerSet",
            CrashPoint => "CrashPoint",
            Stop => "Stop",
            HostError => "HostError",
            SigTake => "SigTake",
            SigAction => "SigAction",
            SigFd => "SigFd",
            Shm => "Shm",
            TimerFdSet => "TimerFdSet",
            TimerFdGet => "TimerFdGet",
            WireSocket => "WireSocket",
            WireBind => "WireBind",
            WireConnect => "WireConnect",
            WireAccepted => "WireAccepted",
            WireSent => "WireSent",
            WireRenew => "WireRenew",
            UdpSocket => "UdpSocket",
            UdpBind => "UdpBind",
            UdpConnect => "UdpConnect",
            UdpSend => "UdpSend",
            SdkViolation => "SdkViolation",
            VtReclaim => "VtReclaim",
            Net => "Net",
            PidMachine => "PidMachine",
            MapsSync => "MapsSync",
            ShadowReclaim => "ShadowReclaim",
            Machine => "Machine",
            Settle => "Settle",
        }
    }
}

/// Host-error codes carried in `HostError` args[2].
pub const HE_SYSCALL: u64 = 0;
pub const HE_RUNTIME_ASSERT: u64 = 1;
/// The runtime gave up setting up a process: args[1] = the `Setup` step, args[0] = the errno
/// of the call that failed (0 when the step failed a check rather than a call).
pub const HE_LOADER: u64 = 2;
/// A fault inside the runtime: args[0] = the signal, args[1] = the faulting instruction or
/// address.
pub const HE_GUEST_FAULT_IN_RUNTIME: u64 = 3;

macro_rules! setup_steps {
    ($($v:ident = $s:literal),* $(,)?) => {
        /// The step at which the runtime gave up setting up a process (`HE_LOADER`).
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[repr(u64)]
        pub enum Setup {
            Unknown = 0,
            $($v,)*
        }
        impl Setup {
            pub fn name(self) -> &'static str {
                match self {
                    Setup::Unknown => "an unknown step",
                    $(Setup::$v => $s,)*
                }
            }
            pub fn from_code(c: u64) -> Self {
                $(if c == Setup::$v as u64 {
                    return Setup::$v;
                })*
                Setup::Unknown
            }
        }
    };
}

setup_steps! {
    Usage = "usage: rt <path> <argv0> [args...]",
    PathTooLong = "guest path too long",
    OpenImage = "cannot open guest image",
    NotElf = "not a 64-bit ELF image of this architecture",
    ElfType = "ELF image is neither ET_EXEC nor ET_DYN",
    PhdrTable = "unsupported program header table",
    PhdrRead = "short program header read",
    NoLoad = "no loadable segments",
    ImageInRuntime = "guest image overlaps the runtime",
    ReserveImage = "cannot reserve the guest image range",
    MapSegment = "cannot map a segment",
    MapBss = "cannot map .bss",
    PhdrNotLoaded = "program headers are not inside a loaded segment",
    Brk = "cannot reserve brk",
    Stack = "cannot map the guest stack",
    AltStack = "cannot map alternate stack",
    CtlMap = "cannot map control region (descriptor 3000)",
    CtlCheck = "control region magic or layout mismatch",
    SigAltStack = "sigaltstack",
    SigactionSys = "sigaction SIGSYS",
    SigactionFault = "sigaction fault",
    SigactionIgnore = "sigaction ignore",
    NoNewPrivs = "no_new_privs",
    Seccomp = "seccomp",
    NoSlot = "no slot reserved for this task",
    SetTsc = "PR_SET_TSC",
    Panic = "runtime panic",
    PacKeys = "PR_PAC_SET_ENABLED_KEYS",
    RestorerPage = "cannot map the signal restorer page",
    Rlimit = "cannot set the program's RLIMIT_NOFILE",
}
/// A real signal from outside the sandbox is pending (args[0] = the signal number).
pub const HE_OUTSIDE_SIGNAL: u64 = 4;
/// The trap frame's real signal mask changed (runtime invariant).
pub const HE_REAL_MASK: u64 = 5;
/// A limit that belongs to the host, not the sandbox, was reached by a passed call:
/// the launcher's own `RLIMIT_FSIZE` (inherited by the sandbox and enforced by the kernel), or
/// the kernel's per-host-user pipe page accounting (`pipe-user-pages-soft`), which every
/// process of the launching user shares. args[0] = errno, args[1] = syscall.
pub const HE_HOST_LIMIT: u64 = 6;
/// Program code reached into the runtime: args[0] = `CONTAIN_*`, args[1] = the address,
/// args[3] = the program's instruction pointer, args[4] = 1 for a store.
pub const HE_CONTAINMENT: u64 = 8;
/// A load or store at an address of the runtime's region (the control region's or the
/// boundary log's published address, or any other part).
pub const CONTAIN_ACCESS: u64 = 0;
/// Program code ran runtime code (a jump into the runtime's text) at the address.
pub const CONTAIN_EXEC: u64 = 1;
/// A jump to the runtime's one permitted `syscall` instruction: the call reached the kernel
/// at most once, and the run ends when it returns, before any program code sees its result.
pub const CONTAIN_STUB: u64 = 2;
/// Any other `syscall` instruction in the runtime's text: trapped, never made.
pub const CONTAIN_SYSCALL: u64 = 3;
/// Compute points: the cell page could not be mapped, read or written (the program mapped
/// over it, unmapped or protected it). args[0] = the errno, args[1] = 1 for the mapping.
pub const HE_COMPUTE_CELL: u64 = 9;
/// The run's logs reached `Config::log_limit` (the append that would pass it was not made).
pub const HE_LOG_LIMIT: u64 = 10;
/// A fixed-capacity table of the runtime filled with entries the program still uses:
/// args[0] = `LIMIT_*`, args[1] = the capacity. The run ends `unsupported`, stop `capacity`.
pub const HE_CAPACITY: u64 = 11;
/// The host filesystem holding the run directory is full: args[0] = errno, args[1] = syscall.
pub const HE_DISK_FULL: u64 = 12;
/// The first image cannot run (as `execve` would fail): args[0] = errno, args[1] =
/// `exec::Why`, args[3] = the `#!` depth reached. The run ends `error`, stop `exec`.
pub const HE_EXEC: u64 = 13;

/// A signal frame the runtime does not build: the trap frame (or, at `rt_sigreturn`, the
/// program's frame) holds a context record outside those the runtime normalises (arm64:
/// streaming SVE mode, the SME ZA array or ZT0 in use, GCS, an extra-context
/// record, or a magic it does not know). args[0] = the record's magic. The run ends
/// `unsupported`, stop `signal-context`.
pub const HE_SIGNAL_CONTEXT: u64 = 14;
/// A walk (load-time points) could not step on this host: arm64's stepper
/// could not open or write `/proc/self/mem`, or x86_64's could not read code
/// (`process_vm_readv`). args[0] = the errno (0: open or write refused), args[1] = the call.
/// The run ends `infra` rather than walk differently by host.
pub const HE_WALK: u64 = 15;

/// The name of an arm64 signal context record (`HE_SIGNAL_CONTEXT`), for its message.
pub fn signal_context_name(magic: u64) -> &'static str {
    match magic {
        0x5356_4501 => "the SVE record in streaming mode",
        0x5436_6345 => "the SME ZA array in use",
        0x5a54_4e01 => "the SME2 ZT0 register",
        0x4743_5300 => "the guarded control stack",
        0x4558_5401 => "an extra-context record (a frame larger than 4096 bytes of records)",
        _ => "a record of unknown kind",
    }
}

macro_rules! limits {
    ($($v:ident = $n:literal: $s:literal),* $(,)?) => {
        $(pub const $v: u64 = $n;)*
        /// What the table of a `HE_CAPACITY` stop holds, for its message.
        pub fn limit_name(l: u64) -> &'static str {
            match l {
                $($n => $s,)*
                _ => "an unknown table",
            }
        }
    };
}

limits! {
    LIMIT_VTIME = 1: "files and directories changed in this run and still reachable (the virtual time table)",
    LIMIT_VINO = 2: "pipes, sockets, timers and other anonymous objects seen in this run (the virtual inode table)",
    LIMIT_SHARED_MAPS = 3: "shared, writable mappings of work-tree files open at once in one process",
    LIMIT_FSYNC_FAILURES = 4: "files given an injected fsync failure",
    LIMIT_DESCRIPTORS = 5: "open file descriptors (the runtime needs a few of its own)",
    LIMIT_SHARED = 6: "shared mappings in one process, a writable one among them (the runtime keys process-shared futexes by them)",
    LIMIT_RUNTIME_MEMORY = 7: "bytes of runtime memory used over one process's life (the threads' stacks and the runtime's own tables)",
    LIMIT_MAPPED_FILES = 9: "work-tree files with a shared, writable mapping at once in the run (the copy of what the operation log holds of each)",
}

/// Signal requests.
///
/// - `SigSend`: [mode, pid, tid, signal, 0, 0], the siginfo in the caller's slot. Modes:
///   `SIGSEND_PROC` (kill: process `pid`), `SIGSEND_TGKILL` (thread `tid` of `pid`),
///   `SIGSEND_TKILL` (thread `tid`). Signal 0 checks existence only. Reply 0 or -errno.
/// - `SigWait`: [set, deadline or `NO_DEADLINE`]: `rt_sigtimedwait`. Reply: the signal (siginfo
///   in the slot), 0 on timeout, -EINTR if another signal interrupted.
/// - `SigSuspend`: []: park until a signal is deliverable (the caller installed its temporary
///   mask first). Reply -EINTR.
/// - `TimerSet`: [which, value ns, interval ns, 1 to only read]: `setitimer`/`getitimer`/`alarm`
///   for `ITIMER_REAL`. The old [value ns, interval ns] are written to the slot's siginfo words.
pub const SIGSEND_PROC: u64 = 0;
pub const SIGSEND_TGKILL: u64 = 1;
pub const SIGSEND_TKILL: u64 = 2;
/// Every process of the group `pid` (`kill(-pgid)`, `kill(0)` with the caller's group).
pub const SIGSEND_PGRP: u64 = 3;
/// Every process except PID 1 and the caller (`kill(-1)`).
pub const SIGSEND_ALL: u64 = 4;

/// Processes.
///
/// - `Hello`: [pid, tid, `HELLO_*`, vfork parent slot]. For `HELLO_IMAGE` the reply's `ret` is
///   the set of signals whose disposition is `SIG_IGN` (bit `sig - 1`), carried across `execve`;
///   the thread's mask is in its slot.
/// - `Forked`: [child slot, child tid, child pid, `FORKED_*`, exit signal].
/// - `VforkStart`: [child slot, 0 = start | 1 = the clone failed]: start parks the caller (it keeps
///   the turn until it blocks in the kernel); the child's `Hello` (`HELLO_VFORK`) follows.
/// - `Exec`: [`SIG_IGN` set]: the caller is about to re-execute the runtime. The supervisor retires
///   the process's other threads, gives the image a new address space and records the dispositions.
/// - `WaitPark`: [`WAIT_PARK`]: park until a child of the caller's process passes its exit barrier;
///   reply 0 or -EINTR. [`WAIT_REAPED`, pid, 1 if the child was really reaped (not `WNOWAIT`)]:
///   reply the status word to report (the real one unless the death was by a virtual signal),
///   or -1 if the supervisor has no record.
/// - `SigAction` [0, `SIGACT_PDEATHSIG`, signal]: `PR_SET_PDEATHSIG`.
///   [17, kind, 1 if `SA_NOCLDWAIT` or `SIG_IGN`]: SIGCHLD's kind and whether children are auto-reaped.
pub const HELLO_IMAGE: u64 = 0;
pub const HELLO_THREAD: u64 = 1;
pub const HELLO_FORK: u64 = 2;
pub const HELLO_VFORK: u64 = 3;
pub const FORKED_THREAD: u64 = 0;
pub const FORKED_PROCESS: u64 = 1;
pub const WAIT_PARK: u64 = 0;
pub const WAIT_REAPED: u64 = 1;
pub const SIGACT_PDEATHSIG: u64 = 100;
/// Futex addresses with this bit set name memory shared across processes (`MAP_SHARED`):
/// the runtime encodes (mapping id, offset) and the supervisor keys them globally.
pub const FUTEX_SHARED_BIT: u64 = 1 << 63;
/// Decision code: a process passed its exit barrier (args: [pid, status word, virtual signal, parent]).
pub const DEC_PROC_GONE: u32 = 0x130;
/// Decision code: a machine's first process said `Hello` at boot (args: [machine, pid, boot]; the
/// boot is 0 at the run's start and counts restarts).
pub const DEC_MACHINE_START: u32 = 0x150;
/// Decision code: main ended the run while machine `machine` still had processes (args:
/// [machine, live processes]); one per such machine, in machine order, before the run's end.
pub const DEC_MACHINE_STOP: u32 = 0x151;
/// In a run with machines, slot [slot] now runs a thread of [machine] (only when that changed; a
/// slot's machine is main's until a record says otherwise).
pub const DEC_MACHINE_SLOT: u32 = 0x152;
/// A partition the seed drew starts (`machine`): [ordinal, shape, side A, side B (machine bits),
/// length ns, the bridge machine (bits; 0 but for `bridge`)]. Its links are cut until `DEC_NET_PART_END`.
pub const DEC_NET_PART: u32 = 0x153;
/// The seed's partition [ordinal] ends: its links open (a link a script cut stays cut).
pub const DEC_NET_PART_END: u32 = 0x154;
/// Machine [machine] is down (`proto::machine::DOWN_*`): [machine, boot, how, exit status or signal,
/// processes killed, down time ns until its restart (0: none queued)]. A kill writes it before
/// it kills; the end of a machine's first process after it.
pub const DEC_MACHINE_DOWN: u32 = 0x155;
/// Machine [machine] is paused: none of its threads runs and its links hold until `DEC_MACHINE_RESUME`:
/// [machine, boot, by (`proto::machine::BY_*`), the machine's pause ordinal, length ns (0: until a
/// script resumes it)].
pub const DEC_MACHINE_PAUSE: u32 = 0x156;
/// Machine [machine]'s pause ends: [machine, boot, how (`proto::machine::PEND_*`), ordinal, ns it lasted].
pub const DEC_MACHINE_RESUME: u32 = 0x157;
/// Machine [machine]'s realtime clock offset changed: [machine, boot, how (`proto::machine::CLK_*`), the
/// change ns, the new offset ns (both two's complement), 0].
pub const DEC_MACHINE_CLOCK: u32 = 0x158;

/// Machine [machine]'s `ready` probe passed (`sup::ready`): [machine, 1 when every machine is
/// now ready and the fault window opens here (0: machines still wait), 0, 0, 0, 0]. At boot,
/// [`READY_HOLD`, 0, ...] with the slot that runs first as its result: main's command waits
/// until every other machine is ready.
pub const DEC_READY: u32 = 0x15a;
pub const READY_HOLD: u64 = u64::MAX;
/// Process [pid] on machine [machine] is paused by `process-pause-ms`: none of its threads runs
/// until `DEC_PROC_RESUME`: [machine, pid, ordinal, length ns, 0, 0].
pub const DEC_PROC_PAUSE: u32 = 0x15b;
/// Process [pid]'s pause ends: [machine, pid, how (`proto::machine::PEND_*`), ordinal, ns it
/// lasted, 0].
pub const DEC_PROC_RESUME: u32 = 0x15c;

/// Signals whose default action is "ignore" (SIGCHLD, SIGCONT, SIGURG, SIGWINCH).
pub const fn sig_default_ignored(sig: u64) -> bool {
    matches!(sig, 17 | 18 | 23 | 28)
}

/// Disposition kinds the supervisor needs (per process, per signal).
pub const SIGK_DEFAULT: u64 = 0;
pub const SIGK_IGNORE: u64 = 1;
pub const SIGK_HANDLER: u64 = 2;

impl Ctl {
    /// # Safety
    /// `base` must point at a mapped control region of `CTL_SIZE` bytes.
    pub unsafe fn at<'a>(base: *mut u8) -> &'a Ctl {
        &*(base as *const Ctl)
    }
    /// # Safety
    /// `self` must be the header of a full control region.
    pub unsafe fn slot(&self, i: usize) -> *mut Slot {
        let base = self as *const Ctl as *mut u8;
        base.add(CTL_HEADER_SIZE + i * core::mem::size_of::<Slot>()) as *mut Slot
    }
    pub fn note_denied(&self, nr: u64) {
        if nr < 512 {
            self.denied[(nr / 64) as usize].fetch_or(1 << (nr % 64), Ordering::Relaxed);
        }
    }
    /// Bytes of this boot's logs that count against `Config::log_limit`.
    pub fn log_used(&self) -> u64 {
        let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
        (r(&self.log_len) + r(&self.oplog_len) + r(&self.opdata_len))
            .saturating_sub(r(&self.log_exempt))
    }
    pub fn denied_nrs(&self) -> impl Iterator<Item = u64> + '_ {
        (0..512u64).filter(move |nr| {
            self.denied[(*nr / 64) as usize].load(Ordering::Relaxed) & (1 << (nr % 64)) != 0
        })
    }
    /// Initialise a zeroed region (launcher).
    ///
    /// # Safety
    /// `this` must point at a mapped, writable, zeroed control region nobody else uses yet.
    pub unsafe fn init(this: *mut Ctl, cfg: Config) {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*this).config), cfg);
        let s = &*this;
        s.init_rest();
    }
    fn init_rest(&self) {
        self.vclock_ns
            .store(crate::layout::VCLOCK_BOOT_NS, Ordering::Relaxed);
        self.next_deadline_ns.store(u64::MAX, Ordering::Relaxed);
        self.stop_nr.store(u64::MAX, Ordering::Relaxed);
        self.layout_version.store(LAYOUT_VERSION, Ordering::Relaxed);
        self.magic.store(MAGIC, Ordering::Release);
    }
    pub fn check(&self) -> bool {
        self.magic.load(Ordering::Acquire) == MAGIC
            && self.layout_version.load(Ordering::Relaxed) == LAYOUT_VERSION
    }
    /// Seed a cached `ScanTab` into a freshly initialized control region (after `Ctl::init`),
    /// touching only the active prefix of entries and verdicts.
    ///
    /// # Safety
    /// `ctl_base` must point at a mapped, writable control region of `CTL_SIZE` bytes
    /// that no guest or supervisor is accessing yet.
    pub unsafe fn seed_scan_tab(ctl_base: *mut u8, cached: &ScanTab) {
        cached.seed_into(ctl_base);
    }
    /// Capture any newly scanned entries from a finished control region into `dst`.
    /// Returns the number of newly added entries.
    ///
    /// # Safety
    /// `ctl_base` must point at a mapped control region of `CTL_SIZE` bytes that no
    /// guest or supervisor is mutating.
    pub unsafe fn capture_scan_tab(ctl_base: *mut u8, dst: &mut ScanTab) -> usize {
        dst.capture_from(ctl_base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn images_are_keyed_by_path_and_overflow_is_counted() {
        // SAFETY: every field is an integer or an array of them.
        let mut t: ComputeTab = unsafe { core::mem::zeroed() };
        for _ in 0..3 {
            t.note(b"/guest/a", 1, true);
        }
        t.note(b"/guest/a", 2, false);
        assert_eq!(t.used().len(), 1);
        let a = &t.used()[0];
        assert_eq!(
            (a.tail(), a.kinds, a.starts, a.cut()),
            (&b"/guest/a"[..], 3, 3, false)
        );
        // Two long paths with one tail are two images.
        let long = |c: u8| {
            let mut p = [b'x'; IMAGE_TAIL + 20];
            p[0] = c;
            p
        };
        t.note(&long(b'/'), 1, true);
        t.note(&long(b'.'), 1, true);
        assert_eq!(t.used().len(), 3);
        assert!(t.used()[1].cut() && t.used()[1].tail().len() == IMAGE_TAIL);
        let total = IMAGES_MAX + 5;
        for i in 0..total as u8 {
            let p = [b'/', b'p', b'/', i];
            t.note(&p, 1, true);
            t.note(&p, 1, false);
        }
        let listed = IMAGES_MAX - 3;
        assert_eq!(t.used().len(), IMAGES_MAX);
        assert_eq!(t.dropped as usize, total - listed);
        assert!(t.used()[3..].iter().all(|e| e.starts == 1));
    }

    #[test]
    fn scan_key_rejects_modified_file_metadata() {
        let mut t = ScanTab::empty();
        let base = ScanKey {
            dev: 1,
            ino: 2,
            off: 0x1000,
            len: 0x4000,
            zero: 0x4000,
            size: 0x5000,
            mtime_ns: 1_700_000_000_000_000_000,
            ctime_ns: 1_700_000_000_000_000_000,
        };
        assert!(t.record(0, (0x10 << 8) | 4));
        assert!(t.record(1, (0x24 << 8) | 4));
        t.commit(base, 2);

        assert_eq!(t.find(&base), Some(&[(0x10 << 8) | 4, (0x24 << 8) | 4][..]));
        // Changing size, mtime_ns, or ctime_ns invalidates the cache hit.
        assert_eq!(
            t.find(&ScanKey {
                size: base.size + 4,
                ..base
            }),
            None
        );
        assert_eq!(
            t.find(&ScanKey {
                mtime_ns: base.mtime_ns + 1,
                ..base
            }),
            None
        );
        assert_eq!(
            t.find(&ScanKey {
                ctime_ns: base.ctime_ns + 1,
                ..base
            }),
            None
        );
    }

    #[test]
    fn scan_tab_carryover_merges_and_validates() {
        extern crate std;
        let alloc_ctl = || std::vec![0u64; CTL_SIZE.div_ceil(8)];
        let alloc_scan = || {
            let mut v = std::vec![0u64; SCAN_TAB_SIZE.div_ceil(8)];
            // SAFETY: ScanTab is plain integers and arrays, aligned to u64.
            let _ = &mut v;
            v
        };
        let as_scan =
            |v: &mut [u64]| -> &mut ScanTab { unsafe { &mut *(v.as_mut_ptr() as *mut ScanTab) } };

        let mut cache_mem = alloc_scan();
        let cache = as_scan(&mut cache_mem);

        let mut ctl1_mem = alloc_ctl();
        let ctl1_ptr = ctl1_mem.as_mut_ptr() as *mut u8;
        unsafe { Ctl::init(ctl1_ptr as *mut Ctl, Config::default_with_seed(1)) };

        let k1 = ScanKey {
            dev: 7,
            ino: 100,
            off: 0,
            len: 0x2000,
            zero: 0x2000,
            size: 0x2000,
            mtime_ns: 11,
            ctime_ns: 22,
        };
        let k2 = ScanKey { ino: 101, ..k1 };
        let k3 = ScanKey { ino: 102, ..k1 };

        // Job 1 scans k1 (2 verdicts) and k2 (0 verdicts: clean mapping).
        unsafe {
            let st1 = ScanTab::at(ctl1_ptr);
            assert!(st1.record(0, 0x1004));
            assert!(st1.record(1, 0x2004));
            st1.commit(k1, 2);
            st1.commit(k2, 0);
        }

        assert_eq!(unsafe { Ctl::capture_scan_tab(ctl1_ptr, cache) }, 2);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.used, 2);
        assert_eq!(cache.find(&k1), Some(&[0x1004, 0x2004][..]));
        assert_eq!(cache.find(&k2), Some(&[][..]));

        // Job 2 initializes a fresh Ctl, seeds cached ScanTab, and discovers k3.
        let mut ctl2_mem = alloc_ctl();
        let ctl2_ptr = ctl2_mem.as_mut_ptr() as *mut u8;
        unsafe {
            Ctl::init(ctl2_ptr as *mut Ctl, Config::default_with_seed(2));
            Ctl::seed_scan_tab(ctl2_ptr, cache);
            let st2 = ScanTab::at(ctl2_ptr);
            assert_eq!(st2.find(&k1), Some(&[0x1004, 0x2004][..]));
            assert_eq!(st2.find(&k2), Some(&[][..]));
            assert!(st2.record(0, 0x3004));
            st2.commit(k3, 1);
        }

        // Capturing ctl2 back into cache adds only k3 (no duplicates).
        assert_eq!(unsafe { Ctl::capture_scan_tab(ctl2_ptr, cache) }, 1);
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.used, 3);
        assert_eq!(cache.find(&k3), Some(&[0x3004][..]));

        // Corrupted/out-of-bounds entries and zeroed trailing entries are safely ignored.
        let mut bad_mem = alloc_scan();
        let bad = as_scan(&mut bad_mem);
        bad.n = (SCAN_ENTRIES + 5) as u64;
        bad.used = (SCAN_VERDICTS + 10) as u64;
        bad.entries[0] = ScanEntry {
            key: ScanKey { ino: 999, ..k1 },
            first: SCAN_VERDICTS as u32,
            n: 4,
        };
        bad.entries[1] = ScanEntry {
            key: ScanKey { ino: 1000, ..k1 },
            first: u32::MAX,
            n: 2,
        };
        assert_eq!(cache.merge_from(bad), 0);
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn config_lean_log_defaults_off() {
        let cfg = Config::default_with_seed(7);
        assert_eq!(cfg.lean_log, 0);
    }
}
