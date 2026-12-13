//! Runtime state. The runtime has no thread-local storage: per-thread state
//! sits at the base of the thread's alternate stack (found by masking the stack
//! pointer); per-process state is a static, which is safe because only the
//! thread holding the turn runs runtime code.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use proto::ctl::Ctl;
use proto::layout::*;

/// Where this image maps the control region and the boundary log read-write (`map_shared`).
/// Per-process statics: written once at image start, before anything else uses them.
static CTL_RW: AtomicU64 = AtomicU64::new(0);
static LOG_RW: AtomicU64 = AtomicU64::new(0);

/// The control region, through the runtime's read-write mapping.
#[inline]
pub fn ctl_base() -> *mut u8 {
    CTL_RW.load(Relaxed) as *mut u8
}

pub fn ctl() -> &'static Ctl {
    unsafe { Ctl::at(ctl_base()) }
}

/// Is the control region mapped yet (false only early in an image's start)?
pub fn ctl_mapped() -> bool {
    CTL_RW.load(Relaxed) != 0
}

/// Temporarily point `ctl_base()` at a staging `Ctl` during zygote warmup (or clear to 0).
pub fn set_ctl_base(base: u64) {
    CTL_RW.store(base, Relaxed);
}

/// The boundary log's read-write mapping (its first byte; `log::ensure` extends it).
#[inline]
pub fn log_base() -> u64 {
    LOG_RW.load(Relaxed)
}

/// Map the control region at a drawn address and reserve the published addresses of the
/// control region and the boundary log inaccessible (`proto::layout`). A program's access to
/// a published address faults (`fault::on_fault` names it); the drawn ones are written only
/// here and appear nowhere a program can read (`/proc/self/maps` hides the runtime's region).
pub fn map_shared() {
    use crate::raw::*;
    let mut r = [0u8; 8];
    // The draw comes from the host, not the seed: it decides no value the program can see.
    let n = unsafe { sc3(nr::GETRANDOM, r.as_mut_ptr() as u64, 8, 0) };
    if n != 8 {
        crate::fatal(proto::ctl::Setup::CtlMap, n.min(0));
    }
    let v = u64::from_le_bytes(r);
    let pages = RW_SPAN / PAGE;
    let ctl_rw = CTL_RW_LO + (v % pages) * PAGE;
    let log_rw = LOG_RW_LO + ((v >> 32) % pages) * PAGE;
    let size = proto::ctl::CTL_SIZE as u64;
    let maps = [
        (
            ctl_rw,
            size,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            FD_CTL as u64,
        ),
        (
            CTL_ADDR,
            size,
            0,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            u64::MAX,
        ),
        (
            LOG_ADDR,
            LOG_GUARD,
            0,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            u64::MAX,
        ),
    ];
    for (a, len, prot, flags, fd) in maps {
        let m = unsafe { sc6(nr::MMAP, a, len, prot, flags | MAP_FIXED_NOREPLACE, fd, 0) };
        if m as u64 != a {
            crate::fatal(proto::ctl::Setup::CtlMap, m);
        }
    }
    CTL_RW.store(ctl_rw, Relaxed);
    LOG_RW.store(log_rw, Relaxed);
}

pub fn config() -> &'static proto::Config {
    &ctl().config
}

pub const TS_MAGIC: u64 = 0x7473_5f74_725f_6b70;

/// Runtime per-thread state, at the base of the alternate stack.
#[repr(C)]
pub struct ThreadState {
    pub magic: u64,
    pub slot: u32,
    pub tid: i32,
    pub pid: i32,
    /// Traps taken by this thread (CPU-time clocks: `cpu_ns`).
    pub traps: u64,
    /// `seq` of the trap being handled.
    pub seq: u64,
    /// Class code actually applied to the current trap (a handler may change it).
    pub eff_class: u8,
    /// The guest's virtual signal mask.
    pub vmask: u64,
    /// The guest's virtual alternate stack: sp, flags, size.
    pub valt: [u64; 3],
    /// `set_tid_address` pointer and `set_robust_list` head/len.
    pub clear_tid: u64,
    pub robust: [u64; 2],
    /// Runtime-owned tid word: the kernel's clear-child-tid points here, so the kernel stores 0
    /// (and wakes it) when the task is really gone. Nonzero while the task may still run.
    pub ktid: u32,
    pub _pad: u32,
    /// Guest `CLONE_CHILD_SETTID` address, written by the child when it first holds the turn.
    pub child_settid: u64,
    /// Mask to restore after a temporary one (`sigsuspend`); valid when `has_saved` is 1.
    pub saved_mask: u64,
    pub has_saved: u64,
    /// The kernel's restart block: what `restart_syscall` continues after a signal
    /// that ran no handler. [kind, a, b, c, d]; kind 0 = none (`sys::sig::RB_*`).
    pub restart: [u64; 5],
    /// 1 in a vfork child: it shares the parent's memory, so it must not write the
    /// runtime's per-process tables (dispositions, descriptor marks); see `sigact()`.
    pub vfork: u64,
    /// A vfork child's own dispositions (copied from the parent at the clone).
    pub vf_sigact: [[u64; 4]; 65],
    /// A vfork child's own hard `RLIMIT_NOFILE` (`fdlim`; copied at the clone).
    pub vf_nofile_hard: u64,
    /// Spin probes and the spin point (`spin.rs`).
    pub spin: crate::spin::Spin,
    /// Compute points (`compute.rs`): events charged to this thread, segments it started.
    pub compute_events: u64,
    pub compute_segs: u64,
    /// Deterministic CPU profiling (`profile.rs`): compute events remaining until next sample.
    pub sample_rem: u64,
    /// The call being served (its row, 0 for none, and the guest's arguments), checked again
    /// by `guest::still_clear` after a park: other threads ran meanwhile.
    pub call_row: u64,
    pub call_args: [u64; 6],
    /// Per-trap resolved path buffers (kept in `ThreadState` instead of an 8 KiB stack frame).
    pub paths: crate::resolve::Paths,
}

impl ThreadState {
    /// A fresh thread state (signals fields zero).
    pub const fn new(slot: u32, tid: i32, pid: i32, vmask: u64) -> ThreadState {
        ThreadState {
            magic: TS_MAGIC,
            slot,
            tid,
            pid,
            traps: 0,
            seq: 0,
            eff_class: 0,
            vmask,
            valt: [0, 2, 0], // SS_DISABLE
            clear_tid: 0,
            robust: [0, 0],
            ktid: 1,
            _pad: 0,
            child_settid: 0,
            saved_mask: 0,
            has_saved: 0,
            restart: [0; 5],
            vfork: 0,
            vf_sigact: [[0; 4]; 65],
            vf_nofile_hard: 0,
            spin: crate::spin::Spin::new(),
            compute_events: 0,
            compute_segs: 0,
            sample_rem: 0,
            call_row: 0,
            call_args: [0; 6],
            paths: crate::resolve::Paths::new(),
        }
    }
    /// This thread's CPU time, the thread and process CPU clocks: its traps at the trap charge
    /// and its compute events at the event charge.
    pub fn cpu_ns(&self) -> u64 {
        let cfg = config();
        (self.traps * cfg.trap_charge_ns)
            .saturating_add(self.compute_events * cfg.compute_charge_ns)
    }
}

/// Is the calling thread a vfork child (sharing its parent's runtime memory)?
pub fn in_vfork_child() -> bool {
    thread().vfork != 0
}

/// The calling process's virtual dispositions: the runtime's per-process table, or a vfork
/// child's private copy (glibc's posix_spawn child resets handlers in shared memory).
#[allow(clippy::mut_from_ref)]
pub fn sigact() -> &'static mut [[u64; 4]; 65] {
    let ts = thread();
    if ts.vfork != 0 {
        &mut ts.vf_sigact
    } else {
        &mut proc().sigact
    }
}

/// A `MAP_SHARED` mapping: futex words in it are keyed by (id, offset), not address.
#[derive(Clone, Copy)]
pub struct Shared {
    pub addr: u64,
    pub len: u64,
    /// Mapping id (31 bits) and the file offset of `addr`.
    pub id: u64,
    pub off: u64,
}
pub const MAX_SHARED: usize = 256;

/// The calling thread's state (valid on the alternate stack only).
#[inline(always)]
pub fn thread() -> &'static mut ThreadState {
    let base = crate::arch::current_sp() & !(ALT_SIZE - 1);
    unsafe { &mut *(base as *mut ThreadState) }
}

pub const MAX_MOUNTS: usize = 64;
pub const URANDOM_WORDS: usize = (FD_HIDDEN_MIN as usize).div_ceil(64);
/// Per-descriptor cached metadata (immutable file identity + generation-validated flags/nlink).
pub const FD_META_CAP: usize = 1024;
pub const META_STAT: u8 = 1 << 0;
pub const META_WORK: u8 = 1 << 1;
pub const META_REG: u8 = 1 << 2;
pub const META_DIR: u8 = 1 << 3;
pub const META_HAS_VKEY: u8 = 1 << 4;
pub const META_NLINK_POS: u8 = 1 << 5;
pub const META_HAS_FL: u8 = 1 << 6;
pub const WIRE_UNKNOWN: u16 = u16::MAX;
pub const WIRE_NONE: u16 = u16::MAX - 1;

#[derive(Clone, Copy)]
pub struct FdMeta {
    /// Cached `sys::io::Kind`: `0 = unknown, 1 = Plain, 2 = Pipe, 3 = Sock, 4 = Anon`.
    pub kind: u8,
    /// `META_*` bits.
    pub flags: u8,
    /// `(st.mode() >> 12) as u16`: file type bits (`S_IFMT >> 12`).
    pub mode_fmt: u16,
    /// Cached wire socket index (`WIRE_UNKNOWN`, `WIRE_NONE`, or `0..VINO_CAP`).
    pub wire_idx: u16,
    pub _pad: u16,
    /// Cached `fcntl(F_GETFL)` result (valid when `META_HAS_FL` and `fl_gen == ctl().fl_gen`).
    pub fl: i32,
    pub fl_gen: u64,
    pub unlink_gen: u64,
    pub dev: u64,
    pub ino: u64,
    pub vkey: u64,
}

impl FdMeta {
    pub const EMPTY: FdMeta = FdMeta {
        kind: 0,
        flags: 0,
        mode_fmt: 0,
        wire_idx: WIRE_UNKNOWN,
        _pad: 0,
        fl: 0,
        fl_gen: 0,
        unlink_gen: 0,
        dev: 0,
        ino: 0,
        vkey: 0,
    };
}

/// Runtime per-process (per image) state.
pub struct Proc {
    pub guest_path: [u8; 4096],
    pub guest_path_len: usize,
    pub brk_cur: u64,
    pub mmap_cursor: u64,
    pub priv_cursor: u64,
    pub log_mapped: u64,
    pub oplog_mapped: u64,
    pub opdata_mapped: u64,
    /// Virtual dispositions: handler, flags, restorer, mask (kernel `struct sigaction` layout).
    pub sigact: [[u64; 4]; 65],
    /// Descriptors open on /dev/urandom or /dev/random: reads are entropy draws.
    pub urandom: [u64; URANDOM_WORDS],
    /// Cached per-descriptor metadata (invalidated on close/dup/exec; flags & nlink validated by gen).
    pub fd_meta: [FdMeta; FD_META_CAP],
    /// Mounts in mountinfo order: (mount id, st_dev encoding).
    pub mounts: [(u64, u64); MAX_MOUNTS],
    pub nmounts: usize,
    /// Futex address-space id: the slot of the process's first thread.
    pub asid: u64,
    /// Alternate stack of each slot owned by this process (0: none), for reclamation.
    pub alt_of_slot: [u64; proto::ctl::MAX_THREADS],
    /// Reclaimed alternate stacks, reused before new ones are mapped.
    pub alt_free: [u64; proto::ctl::MAX_THREADS],
    pub nalt_free: usize,
    /// The machine this process belongs to (`proto::machine`; 0 in a run without machines): read
    /// from the slot at each image start; a fork child's copy is its parent's.
    pub machine: usize,
    /// Standard-format XSAVE component offsets and sizes (CPUID 0xD), filled on use.
    #[cfg(target_arch = "x86_64")]
    pub xsave_off: [u32; 64],
    #[cfg(target_arch = "x86_64")]
    pub xsave_len: [u32; 64],
    /// The slot a `fork` child takes (written by the parent just before the real fork,
    /// read by the child in its copy).
    pub fork_slot: u64,
    /// `MAP_SHARED` mappings of this image (futex keys across processes).
    pub shared: [Shared; MAX_SHARED],
    pub nshared: usize,
    /// Compute points of this address space (`compute.rs`).
    pub compute: crate::compute::Compute,
    /// Images with load-time plans (`plans.rs`).
    pub plans: crate::plans::Plans,
    /// The hard `RLIMIT_NOFILE` the program is shown (`fdlim`; its soft one is the real one).
    pub nofile_hard: u64,
    /// True when this image was forked from a post-loader zygote (`EXE_BASE`/`INTERP_BASE`
    /// VMAs were mapped before `pivot_root("/newroot", ".")` so kernel `d_path` prepends `/newroot`).
    pub from_zygote: bool,
}

pub struct Global<T>(pub(crate) UnsafeCell<T>);
unsafe impl<T> Sync for Global<T> {}

static PROC: Global<Proc> = Global(UnsafeCell::new(Proc {
    guest_path: [0; 4096],
    guest_path_len: 0,
    brk_cur: BRK_BASE,
    mmap_cursor: MMAP_TOP,
    priv_cursor: RT_PRIV,
    log_mapped: 0,
    oplog_mapped: 0,
    opdata_mapped: 0,
    sigact: [[0; 4]; 65],
    urandom: [0; URANDOM_WORDS],
    fd_meta: [FdMeta::EMPTY; FD_META_CAP],
    mounts: [(0, 0); MAX_MOUNTS],
    nmounts: 0,
    asid: 0,
    alt_of_slot: [0; proto::ctl::MAX_THREADS],
    alt_free: [0; proto::ctl::MAX_THREADS],
    nalt_free: 0,
    machine: 0,
    #[cfg(target_arch = "x86_64")]
    xsave_off: [0; 64],
    #[cfg(target_arch = "x86_64")]
    xsave_len: [0; 64],
    fork_slot: 0,
    shared: [Shared {
        addr: 0,
        len: 0,
        id: 0,
        off: 0,
    }; MAX_SHARED],
    nshared: 0,
    compute: crate::compute::Compute::new(),
    plans: crate::plans::Plans::new(),
    nofile_hard: proto::layout::NOFILE_HARD,
    from_zygote: false,
}));

#[allow(clippy::mut_from_ref)]
pub fn proc() -> &'static mut Proc {
    unsafe { &mut *PROC.0.get() }
}

/// The machine this process belongs to: 0 in a run without machines, and for main.
/// Every reader goes through here (`Proc::machine` is set at each image start, `entry`).
pub fn machine() -> usize {
    proc().machine
}

/// This process's disk: main's (`Config::work`), or its machine's (`MachineTab::work`).
pub fn work_path() -> &'static [u8] {
    match machine() {
        0 => config().work_path(),
        k => unsafe { proto::machine::MachineTab::at(ctl_base()) }.work_path(k),
    }
}

/// This process's machine's realtime clock offset (ns; `MachineTab::clock_off`): 0 in a run
/// without machines.
pub fn clock_offset() -> i64 {
    match with_machines() {
        false => 0,
        true => unsafe { proto::machine::MachineTab::at(ctl_base()) }.clock_offset(machine()),
    }
}

/// A read of the realtime clock under offset `off`: on a machine with `clock-skew-ms`, counted
/// for the `clock` class (`MachineTab::clock_reads`).
pub fn clock_read(off: i64) {
    let k = machine();
    if !with_machines() || k >= proto::machine::MAX_MACHINES {
        return;
    }
    let t = unsafe { proto::machine::MachineTab::at(ctl_base()) };
    if t.conf[k].skew_max_ns == 0 {
        return;
    }
    t.clock_reads[k].fetch_add(1, Relaxed);
    if off != 0 {
        t.clock_reads_off[k].fetch_add(1, Relaxed);
    }
}

/// What the deadline of this thread's next `Sleep`, `FutexWait` or `TimerFdSet` is on
/// (`Slot::clock_flags`).
pub fn clock_flags(f: u64) {
    unsafe { &*ctl().slot(thread().slot as usize) }
        .clock_flags
        .store(f, Relaxed);
}

/// This process's disk and memory faults: main's are the run's (`Ctl::faults`), another
/// machine's its own (`MachineTab::faults`).
pub fn faults() -> &'static proto::faults::FaultCtl {
    match machine() {
        0 => &ctl().faults,
        k => {
            &unsafe { proto::machine::MachineTab::at(ctl_base()) }.faults
                [k.min(proto::machine::MAX_MACHINES - 1)]
        }
    }
}

/// Is `p` this process's disk or under it?
pub fn on_work(p: &[u8]) -> bool {
    proto::vfs::under(p, work_path())
}

/// Does the run have machines (`config().machines`: main and the declared machines, or 0)?
pub fn with_machines() -> bool {
    config().machines > 0
}

impl Proc {
    pub fn guest_path(&self) -> &[u8] {
        &self.guest_path[..self.guest_path_len]
    }
    pub fn is_urandom(&self, fd: i64) -> bool {
        (0..FD_HIDDEN_MIN as i64).contains(&fd)
            && self.urandom[fd as usize / 64] & (1 << (fd % 64)) != 0
    }
    pub fn set_urandom(&mut self, fd: i64, on: bool) {
        // A vfork child shares this table with its parent: its descriptor changes are its own.
        if in_vfork_child() {
            return;
        }
        if (0..FD_HIDDEN_MIN as i64).contains(&fd) {
            let (w, b) = (fd as usize / 64, 1u64 << (fd % 64));
            if on {
                self.urandom[w] |= b
            } else {
                self.urandom[w] &= !b
            }
        }
    }
    #[inline]
    pub fn get_fd_meta(&self, fd: i64) -> Option<FdMeta> {
        if in_vfork_child() || !(0..FD_META_CAP as i64).contains(&fd) {
            return None;
        }
        Some(self.fd_meta[fd as usize])
    }
    #[inline]
    pub fn get_fd_kind(&self, fd: i64) -> u8 {
        if in_vfork_child() || !(0..FD_META_CAP as i64).contains(&fd) {
            return 0;
        }
        self.fd_meta[fd as usize].kind
    }
    #[inline]
    pub fn clear_fd_meta(&mut self, fd: i64) {
        if in_vfork_child() || !(0..FD_META_CAP as i64).contains(&fd) {
            return;
        }
        self.fd_meta[fd as usize] = FdMeta::EMPTY;
    }
    #[inline]
    pub fn copy_fd_meta(&mut self, src: i64, dst: i64) {
        if in_vfork_child() {
            return;
        }
        let m = if (0..FD_META_CAP as i64).contains(&src) {
            self.fd_meta[src as usize]
        } else {
            FdMeta::EMPTY
        };
        if (0..FD_META_CAP as i64).contains(&dst) {
            self.fd_meta[dst as usize] = m;
        }
    }
    #[inline]
    pub fn cache_fd_stat(
        &mut self,
        fd: i64,
        st: &crate::sys::fs::St,
        work: bool,
        vk: Option<u64>,
    ) -> FdMeta {
        let fmt = st.mode() & 0o170000;
        let kind = match fmt {
            0o010000 => 2,
            0o140000 => 3,
            0 => 4,
            _ => 1,
        };
        let mut flags = META_STAT;
        if work {
            flags |= META_WORK;
        }
        if fmt == 0o100000 {
            flags |= META_REG;
        } else if fmt == 0o040000 {
            flags |= META_DIR;
        }
        let vkey = match vk {
            Some(k) => {
                flags |= META_HAS_VKEY;
                k
            }
            None => 0,
        };
        let unlink_gen = if st.nlink() > 0 {
            flags |= META_NLINK_POS;
            ctl().unlink_gen.load(Relaxed)
        } else {
            0
        };
        let mut m = if !in_vfork_child() && (0..FD_META_CAP as i64).contains(&fd) {
            self.fd_meta[fd as usize]
        } else {
            FdMeta::EMPTY
        };
        m.kind = kind;
        m.flags = (m.flags & META_HAS_FL) | flags;
        m.mode_fmt = (st.mode() >> 12) as u16;
        if kind != 3 {
            m.wire_idx = WIRE_NONE;
        }
        m.unlink_gen = unlink_gen;
        m.dev = st.dev();
        m.ino = st.ino();
        m.vkey = vkey;
        if !in_vfork_child() && (0..FD_META_CAP as i64).contains(&fd) {
            self.fd_meta[fd as usize] = m;
        }
        m
    }
    #[inline]
    pub fn set_fd_wire(&mut self, fd: i64, wire_idx: u16) {
        if in_vfork_child() || !(0..FD_META_CAP as i64).contains(&fd) {
            return;
        }
        self.fd_meta[fd as usize].wire_idx = wire_idx;
    }
    #[inline]
    pub fn mark_fd_nlink_pos(&mut self, fd: i64) {
        if in_vfork_child() || !(0..FD_META_CAP as i64).contains(&fd) {
            return;
        }
        let m = &mut self.fd_meta[fd as usize];
        m.flags |= META_NLINK_POS;
        m.unlink_gen = ctl().unlink_gen.load(Relaxed);
    }
    #[inline]
    pub fn get_fd_fl(&mut self, fd: i64) -> i64 {
        let gen = ctl().fl_gen.load(Relaxed);
        if !in_vfork_child() && (0..FD_META_CAP as i64).contains(&fd) {
            let m = &self.fd_meta[fd as usize];
            if m.flags & META_HAS_FL != 0 && m.fl_gen == gen {
                return m.fl as i64;
            }
        }
        let fl = unsafe { crate::raw::sc2(crate::raw::nr::FCNTL, fd as u64, 3) };
        if fl >= 0 && !in_vfork_child() && (0..FD_META_CAP as i64).contains(&fd) {
            let m = &mut self.fd_meta[fd as usize];
            m.fl = fl as i32;
            m.fl_gen = gen;
            m.flags |= META_HAS_FL;
        }
        fl
    }
}

#[inline]
pub fn bump_fl_gen() {
    let g = &ctl().fl_gen;
    g.store(g.load(Relaxed) + 1, Relaxed);
}

#[inline]
pub fn bump_unlink_gen() {
    let g = &ctl().unlink_gen;
    g.store(g.load(Relaxed) + 1, Relaxed);
}

/// Bump allocation in the runtime's private region.
pub fn priv_alloc(size: u64, align: u64) -> u64 {
    let p = proc();
    let a = (p.priv_cursor + align - 1) & !(align - 1);
    // The upper half holds fixed scratch areas (`spin.rs`); nothing is given back.
    const END: u64 = RT_PRIV + RT_PRIV_SIZE / 2;
    if a + size > END {
        crate::sup::capacity(proto::ctl::LIMIT_RUNTIME_MEMORY, RT_PRIV_SIZE / 2);
    }
    p.priv_cursor = a + size;
    a
}

/// Allocate and map an alternate stack, initialise its thread state.
pub fn new_alt_stack() -> u64 {
    use crate::raw::*;
    let a = priv_alloc(ALT_SIZE, ALT_SIZE);
    let r = unsafe {
        sc6(
            nr::MMAP,
            a,
            ALT_SIZE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            u64::MAX,
            0,
        )
    };
    if r as u64 != a {
        crate::fatal(proto::ctl::Setup::AltStack, r);
    }
    a
}
