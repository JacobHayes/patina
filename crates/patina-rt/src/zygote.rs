//! Zero-Exec Universal Post-Loader Zygote (`patina-rt --zygote <exe_path>`).
//!
//! Process tree per job:
//! ```text
//!   K (keeper)
//!     ├─ clone(NEWPID|NEWNS|NEWIPC|SIGCHLD) -> P1 (patina __sup in-process, PID 1, zero execveat)
//!     └─ sends ZygoteJobHdr + SCM_RIGHTS (guest FDs + p1_pidfd + st_w + sandbox_log) to Z:
//!          Z (warmed ELF + interp + plans + baked scans; NO ctl, NO seccomp, NO signal handlers)
//!            └─ clone(SIGCHLD) -> Z_helper:
//!                 setns(p1_pidfd, NEWPID|NEWNS|NEWIPC) -> setns(FD_GUESTS_USERNS, NEWUSER)
//!                 -> drop caps -> umask/chdir -> clone(SIGCHLD) -> G (PID 2)
//!                 Z_helper: wait4(G) -> write(st_w, 4B status) -> exit_group(0)
//!                 G (PID 2): relocate FDs, map_shared, publish ZYGOTE_READY_GUEST_UP,
//!                            handlers/seccomp/plans/mounts in parallel with P1,
//!                            wait ZYGOTE_READY_SUP_GO, apply ZygoteDeltas,
//!                            claim_slot, hello, stack, compute::exit, enter_guest
//! ```

use crate::loader::{self, HostAux, Image, KernelStart};
use crate::raw::*;
use crate::state::{config, ctl, ctl_base, proc, set_ctl_base, thread, ThreadState};
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use proto::ctl::{Config, Ctl, ScanTab, Setup, CTL_SIZE, INSN_KINDS, PLAN_FIELDS};
use proto::layout::*;
use proto::oplog::SHADOW_SLOTS;
use proto::sdk::{SdkTab, Site, MAX_SITES};
use proto::zygote::*;

const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const SIGCHLD: u64 = 17;

const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const FD_CLOEXEC: u64 = 1;
const F_DUPFD_CLOEXEC: u64 = 1030;

const PR_SET_PDEATHSIG: u64 = 1;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;
const PR_CAPBSET_DROP: u64 = 24;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_CAP_AMBIENT: u64 = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
const PR_SET_PTRACER: u64 = 0x5961_6d61;

const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
const POLLIN: i16 = 0x0001;
const SIGKILL: u64 = 9;

/// Temporary FD floor used when relocating per-job `SCM_RIGHTS` FDs in `G` so we never collide
/// with `plans::on_map`'s `orig_fd`s at `FD_RT_DYN` (3100..) or `FD_SHADOWS` (4032..4096).
const TMP_FD_BASE: u64 = 3400;

#[repr(C)]
struct MsgHdr {
    name: u64,
    namelen: u64,
    iov: u64,
    iovlen: u64,
    control: u64,
    controllen: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

/// Captured per-job `Ctl` deltas produced during `Z` warmup (plan stats, instruction scan stats,
/// declared SDK sites, and `ScanTab` entries) replayed into each job's fresh `Ctl` in `G`.
struct ZygoteDeltas {
    plan: [u64; PLAN_FIELDS],
    insn_patched: [u64; INSN_KINDS],
    insn_unscanned: u64,
    insn_rejected: u64,
    insn_counted: u64,
    insn_scanned_mappings: u64,
    insn_scanned_bytes: u64,
    insn_reused_mappings: u64,
    insn_table_full: u64,
    insn_rwx_exec: u64,
    /// Pointer in `RT_PRIV` holding `sdk_nsites` copied `Site` records (0 if none).
    sdk_sites_ptr: u64,
    sdk_nsites: usize,
    /// Pointer in `RT_PRIV` holding a `ScanTab` snapshot (0 if empty).
    scan_tab_ptr: u64,
}

impl ZygoteDeltas {
    fn capture(staging: *mut u8) -> Self {
        let c = unsafe { Ctl::at(staging) };
        let mut plan = [0u64; PLAN_FIELDS];
        for (dst, src) in plan.iter_mut().zip(&c.compute.plan) {
            *dst = src.load(Relaxed);
        }
        let mut insn_patched = [0u64; INSN_KINDS];
        for (dst, src) in insn_patched.iter_mut().zip(&c.insn.patched) {
            *dst = src.load(Relaxed);
        }

        let sdk_tab = unsafe { SdkTab::at(staging) };
        let sdk_nsites = (sdk_tab.nsites as usize).min(MAX_SITES);
        let sdk_sites_ptr = if sdk_nsites > 0 {
            let bytes =
                ((sdk_nsites * core::mem::size_of::<Site>()) as u64 + PAGE - 1) & !(PAGE - 1);
            let base = crate::state::priv_alloc(bytes, PAGE);
            let r = unsafe {
                sc6(
                    nr::MMAP,
                    base,
                    bytes,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                    u64::MAX,
                    0,
                )
            };
            if r as u64 == base {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        sdk_tab.sites.as_ptr(),
                        base as *mut Site,
                        sdk_nsites,
                    );
                }
                base
            } else {
                0
            }
        } else {
            0
        };

        let scan_tab = unsafe { ScanTab::at(staging) };
        let scan_tab_ptr = if !scan_tab.is_empty() {
            let bytes = (core::mem::size_of::<ScanTab>() as u64 + PAGE - 1) & !(PAGE - 1);
            let base = crate::state::priv_alloc(bytes, PAGE);
            let r = unsafe {
                sc6(
                    nr::MMAP,
                    base,
                    bytes,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                    u64::MAX,
                    0,
                )
            };
            if r as u64 == base {
                unsafe {
                    let dst = &mut *(base as *mut ScanTab);
                    dst.capture_from(staging);
                }
                base
            } else {
                0
            }
        } else {
            0
        };

        Self {
            plan,
            insn_patched,
            insn_unscanned: c.insn.unscanned_exec_mappings.load(Relaxed),
            insn_rejected: c.insn.rejected_sites.load(Relaxed),
            insn_counted: c.insn.counted_sites.load(Relaxed),
            insn_scanned_mappings: c.insn.scanned_mappings.load(Relaxed),
            insn_scanned_bytes: c.insn.scanned_bytes.load(Relaxed),
            insn_reused_mappings: c.insn.reused_mappings.load(Relaxed),
            insn_table_full: c.insn.table_full.load(Relaxed),
            insn_rwx_exec: c.insn.rwx_exec_mappings.load(Relaxed),
            sdk_sites_ptr,
            sdk_nsites,
            scan_tab_ptr,
        }
    }

    fn apply_to_current(&self) {
        let c = ctl();
        for (dst, &v) in c.compute.plan.iter().zip(&self.plan) {
            if v != 0 {
                dst.store(dst.load(Relaxed) + v, Relaxed);
            }
        }
        for (dst, &v) in c.insn.patched.iter().zip(&self.insn_patched) {
            if v != 0 {
                dst.store(dst.load(Relaxed) + v, Relaxed);
            }
        }
        let add = |a: &core::sync::atomic::AtomicU64, v: u64| {
            if v != 0 {
                a.store(a.load(Relaxed) + v, Relaxed);
            }
        };
        add(&c.insn.unscanned_exec_mappings, self.insn_unscanned);
        add(&c.insn.rejected_sites, self.insn_rejected);
        add(&c.insn.counted_sites, self.insn_counted);
        add(&c.insn.scanned_mappings, self.insn_scanned_mappings);
        add(&c.insn.scanned_bytes, self.insn_scanned_bytes);
        add(&c.insn.reused_mappings, self.insn_reused_mappings);
        add(&c.insn.table_full, self.insn_table_full);
        add(&c.insn.rwx_exec_mappings, self.insn_rwx_exec);

        if self.sdk_sites_ptr != 0 && self.sdk_nsites > 0 {
            let sites = unsafe {
                core::slice::from_raw_parts(self.sdk_sites_ptr as *const Site, self.sdk_nsites)
            };
            let tab = unsafe { SdkTab::at(ctl_base()) };
            for s in sites {
                if let Some(dst) = tab.site_on(s.kind, s.label(), s.machine) {
                    SdkTab::locate(dst, s.loc());
                }
            }
        }
        if self.scan_tab_ptr != 0 {
            unsafe {
                let src = &*(self.scan_tab_ptr as *const ScanTab);
                src.seed_into(ctl_base());
            }
        }
    }
}

/// Entry point when invoked as `rt --zygote <exe_path>`.
pub fn run(k: &KernelStart) -> ! {
    // 1. Mark keeper-owned startup FDs O_CLOEXEC.
    for fd in [
        FD_PATINA,
        FD_ZYGOTE,
        FD_NEWROOT,
        FD_GUESTS_USERNS,
        FD_ALIVE_R,
    ] {
        set_cloexec(fd, true);
    }

    let exe_path = k.arg(2);
    let p = proc();
    if exe_path.is_empty() || exe_path.len() >= p.guest_path.len() - 1 {
        send_ack(ZygoteAck::err(Setup::PathTooLong as i32, 0, 0));
        exit_group(1);
    }
    p.guest_path[..exe_path.len()].copy_from_slice(exe_path);
    p.guest_path[exe_path.len()] = 0;
    p.guest_path_len = exe_path.len();
    p.from_zygote = true;

    // 2. Receive ZygoteInitMsg from Keeper K on FD_ZYGOTE.
    let init = match recv_init() {
        Some(m) if m.valid() => m,
        _ => {
            send_ack(ZygoteAck::err(-1, e::EINVAL as i32, 1));
            exit_group(1);
        }
    };
    let static_cfg = init.cfg;

    // 3. One-time warmup in Z (no real FD_CTL, no seccomp, no signal handlers).
    let host_aux = HostAux::capture(k);
    let hwcap2 = k.aux(26); // AT_HWCAP2
    loader::unmap_vdso();
    crate::arch::image_init(hwcap2.unwrap_or(0));
    crate::arch::insn::init(hwcap2);

    let staging = unsafe {
        sc6(
            nr::MMAP,
            0,
            CTL_SIZE as u64,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            u64::MAX,
            0,
        )
    };
    if staging < 0 {
        send_ack(ZygoteAck::err(Setup::CtlMap as i32, (-staging) as i32, 0));
        exit_group(1);
    }
    let staging_ptr = staging as *mut u8;
    let mut scfg: Config = unsafe { core::mem::zeroed() };
    scfg.sched = static_cfg.sched_bits;
    scfg.insn = static_cfg.insn_bits;
    scfg.coverage = static_cfg.coverage;
    unsafe { Ctl::init(staging_ptr as *mut Ctl, scfg) };
    set_ctl_base(staging as u64);

    // Set task name (PR_SET_NAME) to basename of exe_path, matching loader::start.
    let base = exe_path.rsplit(|&c| c == b'/').next().unwrap_or(exe_path);
    let mut comm = [0u8; 16];
    let n = base.len().min(15);
    comm[..n].copy_from_slice(&base[..n]);
    unsafe { sc2(nr::PRCTL, PR_SET_NAME, comm.as_ptr() as u64) };

    crate::plans::set_zygote_warmup(true);
    let exe = loader::load_from(
        Some(FD_NEWROOT),
        &p.guest_path[..=p.guest_path_len],
        EXE_BASE,
        false,
    );
    let mut entry = exe.entry;
    let mut ibase = 0u64;
    if exe.interp_len > 0 {
        let li = loader::load_from(
            Some(FD_NEWROOT),
            &exe.interp[..=exe.interp_len],
            INTERP_BASE,
            true,
        );
        entry = li.entry;
        ibase = li.base;
    }
    crate::plans::set_zygote_warmup(false);
    // FD_NEWROOT is no longer needed once exe + interp are loaded.
    unsafe { sc1(nr::CLOSE, FD_NEWROOT as u64) };

    // Reserve 64 GiB brk and 8 MiB zeroed guest stack once in Z (COW-shared across all jobs).
    unsafe {
        let r = sc6(
            nr::MMAP,
            BRK_BASE,
            BRK_SIZE,
            0,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE,
            u64::MAX,
            0,
        );
        if r as u64 != BRK_BASE {
            send_ack(ZygoteAck::err(Setup::Brk as i32, (-r.min(0)) as i32, 0));
            exit_group(1);
        }
    }
    p.brk_cur = BRK_BASE;

    let stack_lo = STACK_TOP - STACK_SIZE;
    unsafe {
        let r = sc6(
            nr::MMAP,
            stack_lo,
            STACK_SIZE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            u64::MAX,
            0,
        );
        if r as u64 != stack_lo {
            send_ack(ZygoteAck::err(Setup::Stack as i32, (-r.min(0)) as i32, 0));
            exit_group(1);
        }
    }

    let deltas = ZygoteDeltas::capture(staging_ptr);
    set_ctl_base(0);
    unsafe { sc2(nr::MUNMAP, staging as u64, CTL_SIZE as u64) };

    // Allocate reusable datagram buffer in RT_PRIV.
    let pkt_addr = crate::state::priv_alloc(MAX_ZYGOTE_JOB_BYTES as u64, PAGE);
    let r = unsafe {
        sc6(
            nr::MMAP,
            pkt_addr,
            MAX_ZYGOTE_JOB_BYTES as u64,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            u64::MAX,
            0,
        )
    };
    if r as u64 != pkt_addr {
        send_ack(ZygoteAck::err(-1, (-r.min(0)) as i32, 2));
        exit_group(1);
    }
    let pkt = unsafe { core::slice::from_raw_parts_mut(pkt_addr as *mut u8, MAX_ZYGOTE_JOB_BYTES) };

    send_ack(ZygoteAck::ok());

    // 4. Per-job loop in Z.
    loop {
        let mut fds = [-1i32; MAX_ZYGOTE_JOB_FDS];
        let (nbytes, nfds) = match recv_job(pkt, &mut fds) {
            Some(v) => v,
            None => exit_group(0),
        };
        if nbytes == 0 || (nbytes == 1 && pkt[0] == ZYGOTE_QUIT) {
            close_slice(&fds[..nfds]);
            exit_group(0);
        }
        if nbytes == 1 && pkt[0] == ZYGOTE_CANCEL {
            close_slice(&fds[..nfds]);
            continue;
        }
        if nbytes < core::mem::size_of::<ZygoteJobHdr>() {
            close_slice(&fds[..nfds]);
            send_reply(ZygoteJobReply::clone_failed(e::EINVAL as i32));
            continue;
        }
        let hdr = unsafe { core::ptr::read_unaligned(pkt.as_ptr() as *const ZygoteJobHdr) };
        if !hdr.validate(nbytes) || nfds != hdr.expected_fds() {
            close_slice(&fds[..nfds]);
            send_reply(ZygoteJobReply::clone_failed(e::EINVAL as i32));
            continue;
        }

        // Fork short-lived Z_helper (stays in Z's PID ns; calls setns(p1_pidfd) then forks G).
        let pid = unsafe { sc6(nr::CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid < 0 {
            close_slice(&fds[..nfds]);
            send_reply(ZygoteJobReply::clone_failed((-pid) as i32));
            continue;
        }
        if pid == 0 {
            let hdr_sz = core::mem::size_of::<ZygoteJobHdr>();
            let blob = &pkt[hdr_sz..hdr_sz + hdr.blob_len as usize];
            run_z_helper(
                &hdr,
                blob,
                &fds[..nfds],
                &static_cfg,
                &exe,
                entry,
                ibase,
                &host_aux,
                &deltas,
            );
        }

        // Parent Z: close per-job FDs immediately, reap Z_helper, reply to Keeper K.
        close_slice(&fds[..nfds]);
        let reply = wait_for_helper(pid as i32);
        send_reply(reply);
    }
}

/// Wait for `Z_helper` (`pid`) while watching `FD_ZYGOTE` for `"K"` cancel or parent disconnect.
fn wait_for_helper(pid: i32) -> ZygoteJobReply {
    let pidfd = unsafe { sc2(nr::PIDFD_OPEN, pid as u64, 0) } as i32;
    let mut killed = false;
    if pidfd >= 0 {
        let mut pfds = [
            PollFd {
                fd: pidfd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: FD_ZYGOTE,
                events: POLLIN,
                revents: 0,
            },
        ];
        loop {
            pfds[0].revents = 0;
            pfds[1].revents = 0;
            let r = unsafe { sc4(nr::PPOLL, pfds.as_mut_ptr() as u64, 2, 0, 0) };
            if r < 0 {
                if r == -e::EINTR {
                    continue;
                }
                break;
            }
            if pfds[0].revents != 0 {
                break;
            }
            if pfds[1].revents != 0 {
                let mut b = [0u8; 8];
                let mut fds = [-1i32; 4];
                let got = recv_job(&mut b, &mut fds);
                if let Some((_, nf)) = got {
                    close_slice(&fds[..nf]);
                }
                if !killed {
                    unsafe { sc2(nr::KILL, pid as u64, SIGKILL) };
                    killed = true;
                }
                if got.is_none() {
                    break;
                }
            }
        }
        unsafe { sc1(nr::CLOSE, pidfd as u64) };
    }
    let mut status: i32 = 0;
    loop {
        let r = unsafe { sc4(nr::WAIT4, pid as u64, &mut status as *mut i32 as u64, 0, 0) };
        if r == -e::EINTR {
            continue;
        }
        if r < 0 {
            return ZygoteJobReply::clone_failed((-r) as i32);
        }
        return ZygoteJobReply::exited(status);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_z_helper(
    hdr: &ZygoteJobHdr,
    blob: &[u8],
    job_fds: &[i32],
    static_cfg: &ZygoteStaticCfg,
    exe: &Image,
    entry: u64,
    ibase: u64,
    host_aux: &HostAux,
    deltas: &ZygoteDeltas,
) -> ! {
    // Drop Z-only FDs (keep FD_GUESTS_USERNS until setns below) and tie lifetime to Z.
    for fd in [FD_ZYGOTE, FD_PATINA, FD_ALIVE_R] {
        unsafe { sc1(nr::CLOSE, fd as u64) };
    }
    unsafe { sc2(nr::PRCTL, PR_SET_PDEATHSIG, SIGKILL) };

    let p1_pidfd = job_fds[ZYGOTE_FD_IDX_P1_PIDFD];
    let st_w = job_fds[ZYGOTE_FD_IDX_STATUS_W];

    // 1. Enter P1's PID (for children), mount (root+cwd), and IPC namespaces in one syscall.
    let r = unsafe {
        sc2(
            nr::SETNS,
            p1_pidfd as u64,
            CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC,
        )
    };
    if r < 0 {
        exit_group(1);
    }
    unsafe { sc1(nr::CLOSE, p1_pidfd as u64) };

    // 2. Join guests' user namespace and drop bounding + all capabilities (matching sandbox.rs).
    let r = unsafe { sc2(nr::SETNS, FD_GUESTS_USERNS as u64, CLONE_NEWUSER) };
    if r < 0 {
        exit_group(1);
    }
    unsafe { sc1(nr::CLOSE, FD_GUESTS_USERNS as u64) };

    for cap in 0..64u64 {
        let r = unsafe { sc2(nr::PRCTL, PR_CAPBSET_DROP, cap) };
        if r < 0 {
            if r == -e::EINVAL {
                break;
            }
            exit_group(1);
        }
    }
    if unsafe { sc2(nr::PRCTL, PR_SET_DUMPABLE, 1) } < 0
        || unsafe { sc2(nr::PRCTL, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL) } < 0
    {
        exit_group(1);
    }
    let cap_hdr = [0x2008_0522u32, 0];
    let cap_zero = [0u32; 6];
    if unsafe {
        sc2(
            nr::CAPSET,
            cap_hdr.as_ptr() as u64,
            cap_zero.as_ptr() as u64,
        )
    } < 0
        || unsafe { sc2(nr::PRCTL, PR_SET_NO_NEW_PRIVS, 1) } < 0
    {
        exit_group(1);
    }

    // 3. Normalize umask, chdir to guest working directory, and detach session.
    unsafe { sc1(nr::UMASK, 0o022) };
    let Some(chdir_bytes) = blob_slice(blob, hdr.chdir_off, hdr.chdir_len) else {
        exit_group(1);
    };
    if chdir_bytes.is_empty() || *chdir_bytes.last().unwrap() != 0 {
        exit_group(1);
    }
    if unsafe { sc1(nr::CHDIR, chdir_bytes.as_ptr() as u64) } < 0 {
        exit_group(1);
    }
    let _ = unsafe { sc0(nr::SETSID) };

    // 4. Fork G (PID 2 in P1's PID namespace!).
    let g_pid = unsafe { sc6(nr::CLONE, SIGCHLD, 0, 0, 0, 0, 0) };
    if g_pid < 0 {
        exit_group(1);
    }
    if g_pid == 0 {
        run_guest_g(
            hdr, blob, job_fds, static_cfg, exe, entry, ibase, host_aux, deltas,
        );
    }

    // 5. Z_helper parent: release all guest FDs (keeping only st_w), reap G, write 4B status.
    for (i, &fd) in job_fds.iter().enumerate() {
        if i != ZYGOTE_FD_IDX_P1_PIDFD && i != ZYGOTE_FD_IDX_STATUS_W && fd >= 0 {
            unsafe { sc1(nr::CLOSE, fd as u64) };
        }
    }
    let mut status: i32 = 0;
    loop {
        let r = unsafe {
            sc4(
                nr::WAIT4,
                g_pid as u64,
                &mut status as *mut i32 as u64,
                0,
                0,
            )
        };
        if r == -e::EINTR {
            continue;
        }
        if r < 0 {
            unsafe { sc1(nr::CLOSE, st_w as u64) };
            exit_group(1);
        }
        break;
    }
    write_all(st_w as u64, &status.to_ne_bytes());
    unsafe { sc1(nr::CLOSE, st_w as u64) };
    exit_group(0)
}

#[allow(clippy::too_many_arguments)]
fn run_guest_g(
    hdr: &ZygoteJobHdr,
    blob: &[u8],
    job_fds: &[i32],
    static_cfg: &ZygoteStaticCfg,
    exe: &Image,
    entry: u64,
    ibase: u64,
    host_aux: &HostAux,
    deltas: &ZygoteDeltas,
) -> ! {
    // 0. Start a fresh session and process group inside P1's PID namespace (PID 2 -> PGID/SID 2),
    //    matching `sup/root.rs::fork_root`. Without this, G inherits `Z_helper`'s outer-namespace
    //    session/group, which has no PID in P1's namespace so `getpgrp`/`getpgid`/`getsid` return 0.
    let _ = unsafe { sc0(nr::SETSID) };

    // 1. Relocate per-job guest FDs (mapping FD_STDIN/STDOUT/STDERR directly to 0/1/2)
    //    without touching plans::on_map's orig_fds (at FD_RT_DYN = 3100..) or FD_RT.
    let mut place = [(0i32, 0i32); MAX_ZYGOTE_JOB_FDS];
    let mut nplace = 0usize;
    for (i, &target) in ZYGOTE_GUEST_FD_TARGETS.iter().enumerate() {
        let dst = match target {
            FD_STDIN => 0,
            FD_STDOUT => 1,
            FD_STDERR => 2,
            other => other,
        };
        place[nplace] = (job_fds[ZYGOTE_CTRL_FDS + i], dst);
        nplace += 1;
    }
    let mut next_opt = ZYGOTE_CTRL_FDS + ZYGOTE_GUEST_FD_TARGETS.len();
    if hdr.flags & JOB_HAS_PLAN != 0 {
        place[nplace] = (job_fds[next_opt], FD_PLAN);
        nplace += 1;
        next_opt += 1;
    }
    if hdr.flags & JOB_HAS_COVERAGE != 0 {
        place[nplace] = (job_fds[next_opt], FD_COVERAGE);
        nplace += 1;
        next_opt += 1;
    }
    if hdr.flags & JOB_HAS_CMPLOG != 0 {
        place[nplace] = (job_fds[next_opt], FD_CMPLOG);
        nplace += 1;
        next_opt += 1;
    }
    if hdr.flags & JOB_HAS_SHADOWS != 0 {
        for k in 0..SHADOW_SLOTS {
            place[nplace] = (job_fds[next_opt + k], FD_SHADOWS + k as i32);
            nplace += 1;
        }
    }

    let mut tmp = [(0i32, 0i32); MAX_ZYGOTE_JOB_FDS];
    for i in 0..nplace {
        let (src, dst) = place[i];
        let t = unsafe { sc3(nr::FCNTL, src as u64, F_DUPFD_CLOEXEC, TMP_FD_BASE) };
        if t < 0 {
            exit_group(1);
        }
        tmp[i] = (t as i32, dst);
    }
    // Close all originally received raw FDs (incl. status_w; p1_pidfd was already closed in Z_helper).
    for (i, &fd) in job_fds.iter().enumerate() {
        if i != ZYGOTE_FD_IDX_P1_PIDFD && fd >= 0 {
            unsafe { sc1(nr::CLOSE, fd as u64) };
        }
    }
    for &(t, dst) in &tmp[..nplace] {
        if dup2_raw(t, dst) < 0 {
            exit_group(1);
        }
        unsafe { sc1(nr::CLOSE, t as u64) };
    }

    // 2. Refresh per-thread state (PID/TID = 2) and clear-tid pointer.
    let ts = thread();
    let tid = unsafe { sc0(nr::GETTID) } as i32;
    let pid = unsafe { sc0(nr::GETPID) } as i32;
    *ts = ThreadState::new(u32::MAX, tid, pid, 0);
    unsafe { sc1(nr::SET_TID_ADDRESS, &ts.ktid as *const u32 as u64) };

    // 3. Allow PID 1 (`P1` supervisor) to `process_vm_readv` us under Yama `ptrace_scope=1`
    //    (since `G` was forked by `Z_helper` outside `P1`'s PID ns rather than by `P1`).
    unsafe { sc2(nr::PRCTL, PR_SET_PTRACER, 1) };

    // 4. Map per-job Ctl + guards and assert static config matches warmup.
    crate::state::map_shared();
    if !ctl().check() || !static_cfg.matches_config(config()) {
        crate::fatal(Setup::CtlCheck, 0);
    }

    // 4. Signal P1 that PID 2 is alive so P1 can pidfd_open(2) in parallel with our setup below.
    let ready = &ctl().zygote_ready;
    ready.store(ZYGOTE_READY_GUEST_UP, Release);
    unsafe { futex_wake(ready as *const _ as *const u32, 1) };

    // 5. Install handlers, TSC faulting, seccomp filter, fd limits, CELL/COVERAGE/CMPLOG, mounts.
    crate::entry::install_handlers();
    crate::insn::tsc::ensure_faulting();
    crate::entry::install_filter();
    crate::fdlim::start();
    crate::compute::start_points();
    crate::sys::fs::read_mounts();

    // 6. Wait for P1 (`sup`) to finish wire/udp/write_base/slot(0)/pidfd_open(2).
    loop {
        let st = ready.load(Acquire);
        if st == ZYGOTE_READY_SUP_GO {
            break;
        }
        if st == ZYGOTE_READY_ABORT {
            exit_group(1);
        }
        unsafe { futex_wait(ready as *const _ as *const u32, st) };
    }

    // 7. Replay warmup counters/sites/scans, claim slot 0, say Hello, build stack, enter guest.
    deltas.apply_to_current();
    crate::entry::claim_slot();
    crate::entry::hello();

    let argv_blob = blob_slice(blob, hdr.argv_off, hdr.argv_len).unwrap_or(&[]);
    let envp_blob = blob_slice(blob, hdr.envp_off, hdr.envp_len).unwrap_or(&[]);
    let exec_path = {
        let p = proc();
        &p.guest_path[..p.guest_path_len]
    };
    let start_sp = loader::build_guest_stack_from_blobs(
        exe,
        ibase,
        exec_path,
        host_aux,
        argv_blob,
        hdr.argc as usize,
        envp_blob,
        hdr.envc as usize,
    );

    crate::compute::exit(thread());
    crate::arch::enter_guest(start_sp, entry)
}

fn set_cloexec(fd: i32, on: bool) {
    let f = unsafe { sc2(nr::FCNTL, fd as u64, F_GETFD) };
    if f >= 0 {
        let nf = if on {
            (f as u64) | FD_CLOEXEC
        } else {
            (f as u64) & !FD_CLOEXEC
        };
        unsafe { sc3(nr::FCNTL, fd as u64, F_SETFD, nf) };
    }
}

fn dup2_raw(old: i32, new: i32) -> i64 {
    if old == new {
        set_cloexec(new, false);
        return new as i64;
    }
    unsafe { sc3(nr::DUP3, old as u64, new as u64, 0) }
}

fn close_slice(fds: &[i32]) {
    for &fd in fds {
        if fd >= 0 {
            unsafe { sc1(nr::CLOSE, fd as u64) };
        }
    }
}

fn recv_init() -> Option<ZygoteInitMsg> {
    let mut msg = ZygoteInitMsg::default();
    let iov = [
        &mut msg as *mut ZygoteInitMsg as u64,
        core::mem::size_of::<ZygoteInitMsg>() as u64,
    ];
    let mut mh = MsgHdr {
        name: 0,
        namelen: 0,
        iov: iov.as_ptr() as u64,
        iovlen: 1,
        control: 0,
        controllen: 0,
        flags: 0,
    };
    loop {
        let r = unsafe {
            sc3(
                nr::RECVMSG,
                FD_ZYGOTE as u64,
                &mut mh as *mut MsgHdr as u64,
                0,
            )
        };
        if r == -e::EINTR {
            continue;
        }
        return (r == core::mem::size_of::<ZygoteInitMsg>() as i64).then_some(msg);
    }
}

fn send_ack(ack: ZygoteAck) {
    let iov = [
        &ack as *const ZygoteAck as u64,
        core::mem::size_of::<ZygoteAck>() as u64,
    ];
    let mh = MsgHdr {
        name: 0,
        namelen: 0,
        iov: iov.as_ptr() as u64,
        iovlen: 1,
        control: 0,
        controllen: 0,
        flags: 0,
    };
    unsafe {
        sc3(
            nr::SENDMSG,
            FD_ZYGOTE as u64,
            &mh as *const MsgHdr as u64,
            MSG_NOSIGNAL,
        )
    };
}

fn send_reply(reply: ZygoteJobReply) {
    let iov = [
        &reply as *const ZygoteJobReply as u64,
        core::mem::size_of::<ZygoteJobReply>() as u64,
    ];
    let mh = MsgHdr {
        name: 0,
        namelen: 0,
        iov: iov.as_ptr() as u64,
        iovlen: 1,
        control: 0,
        controllen: 0,
        flags: 0,
    };
    unsafe {
        sc3(
            nr::SENDMSG,
            FD_ZYGOTE as u64,
            &mh as *const MsgHdr as u64,
            MSG_NOSIGNAL,
        )
    };
}

/// Receive one datagram + `SCM_RIGHTS` FDs from `FD_ZYGOTE`.
fn recv_job(buf: &mut [u8], fds_out: &mut [i32]) -> Option<(usize, usize)> {
    const SOL_SOCKET: u32 = 1;
    const SCM_RIGHTS: u32 = 1;
    let iov = [buf.as_mut_ptr() as u64, buf.len() as u64];
    // 64-bit aligned cmsg buffer large enough for header (16B) + MAX_ZYGOTE_JOB_FDS (76*4=304B).
    let mut cbuf = [0u64; 48];
    let mut mh = MsgHdr {
        name: 0,
        namelen: 0,
        iov: iov.as_ptr() as u64,
        iovlen: 1,
        control: cbuf.as_mut_ptr() as u64,
        controllen: core::mem::size_of_val(&cbuf) as u64,
        flags: 0,
    };
    let n = loop {
        let r = unsafe {
            sc3(
                nr::RECVMSG,
                FD_ZYGOTE as u64,
                &mut mh as *mut MsgHdr as u64,
                MSG_CMSG_CLOEXEC,
            )
        };
        if r == -e::EINTR {
            continue;
        }
        if r <= 0 {
            return None;
        }
        break r as usize;
    };
    let mut nfds = 0usize;
    let cbytes =
        unsafe { core::slice::from_raw_parts(cbuf.as_ptr() as *const u8, mh.controllen as usize) };
    let mut off = 0usize;
    while off + 16 <= cbytes.len() {
        let cmsg_len = u64::from_ne_bytes(cbytes[off..off + 8].try_into().unwrap()) as usize;
        let cmsg_level = u32::from_ne_bytes(cbytes[off + 8..off + 12].try_into().unwrap());
        let cmsg_type = u32::from_ne_bytes(cbytes[off + 12..off + 16].try_into().unwrap());
        if cmsg_len < 16 || off + cmsg_len > cbytes.len() {
            break;
        }
        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            let mut p = off + 16;
            while p + 4 <= off + cmsg_len {
                let fd = i32::from_ne_bytes(cbytes[p..p + 4].try_into().unwrap());
                if nfds < fds_out.len() {
                    fds_out[nfds] = fd;
                    nfds += 1;
                } else if fd >= 0 {
                    unsafe { sc1(nr::CLOSE, fd as u64) };
                }
                p += 4;
            }
        }
        off += (cmsg_len + 7) & !7;
    }
    Some((n, nfds))
}

fn exit_group(code: u64) -> ! {
    unsafe { sc1(nr::EXIT_GROUP, code) };
    loop {
        core::hint::spin_loop();
    }
}
