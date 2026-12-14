//! Synchronous faults: real SIGSEGV, SIGILL, SIGBUS, SIGFPE and SIGTRAP arrive at
//! `on_fault` on the runtime's alternate stack. In order: runtime code running on a program
//! stack (program code jumped into the runtime) ends the run (`HE_CONTAINMENT`); a fault in a
//! guest copy (`guest.rs`) returns `EFAULT` from it; any other fault in runtime code is a
//! runtime defect (`infra`); then the chain of instruction emulators; a program access to the
//! runtime's region ends the run (`HE_CONTAINMENT`); then the guest's virtual disposition: a
//! handler gets a frame built by `arch::deliver` with the kernel's siginfo, the default
//! action terminates.

use crate::arch::Frame;
use crate::entry::charge;
use crate::state::thread;
use crate::sys::sig::{self, SigInfo};
use proto::layout::*;

/// An instruction emulator: returns true when it handled the fault (and advanced `pc`).
pub type Emulator = fn(&mut Frame, i32, &SigInfo) -> bool;

/// The emulators, tried in order: the timestamp counter (SIGSEGV under `PR_SET_TSC`), load-time
/// points (a trampoline's trap, `plans::is_trap`), then patched sites (SIGILL at a `ud2` the
/// runtime wrote).
static EMULATORS: &[Emulator] = &[
    crate::insn::tsc::try_emulate,
    crate::plans::try_point,
    crate::insn::emulate::try_emulate,
];

pub fn in_runtime(a: u64) -> bool {
    (RT_BASE..RT_REGION_END).contains(&a)
}

/// The fault entry.
pub extern "C" fn on_fault(sig: i32, info: *mut SigInfo, uc: *mut Frame) {
    let frame = unsafe { &mut *uc };
    let pc = frame.pc();
    if sig as u64 == sig::SIGTRAP && crate::spin::on_sigtrap(unsafe { &*info }, frame) {
        return;
    }
    // A debug session of a load-time points run (`Config::debug`): gdb passes
    // every SIGTRAP on, since it cannot tell the runtime's from its own. One that is not the
    // runtime's (above) nor a plan's is the debugger's: dropped before anything is charged.
    // (A breakpoint instruction of the program's own is dropped too: the session then leaves
    // the recorded run, and its end says where.)
    if sig as u64 == sig::SIGTRAP
        && debugger_passes()
        && !crate::plans::owns_sigtrap(pc, unsafe { &*info })
    {
        return;
    }
    if in_runtime(pc) && !in_runtime(frame.sp()) {
        // Runtime code on a program stack: program code jumped into the runtime's text; at the
        // syscall stub's stop, after making a call through its instruction (`raw.rs`).
        let kind = if pc == crate::raw::stub_escape() {
            proto::ctl::CONTAIN_STUB
        } else {
            proto::ctl::CONTAIN_EXEC
        };
        crate::sup::containment(kind, pc, pc, false);
    }
    if in_runtime(pc) {
        // A guest pointer the runtime was copying through: the copy returns EFAULT.
        if matches!(sig as u64, sig::SIGSEGV | sig::SIGBUS) {
            if let Some(to) = crate::guest::fixup(pc) {
                frame.set_pc(to);
                return;
            }
        }
        crate::sup::host_error(sig as i64, pc, proto::ctl::HE_GUEST_FAULT_IN_RUNTIME);
    }
    #[cfg(target_arch = "aarch64")]
    if sig as u64 == sig::SIGILL {
        let info_ref = unsafe { &*info };
        if crate::arch::insn::emulate::try_set_tls(frame, sig, info_ref)
            || crate::plans::try_cmplog(frame, sig, info_ref)
        {
            return;
        }
    }
    let t0 = crate::profile::now_ns();
    crate::spin::enter(thread(), Some(frame), false);
    crate::compute::enter(thread());
    let info: SigInfo = unsafe { core::ptr::read(info) };
    let prev_seq = crate::state::ctl()
        .seq
        .load(core::sync::atomic::Ordering::Relaxed);
    let view_valid = crate::state::ctl()
        .view
        .seq
        .load(core::sync::atomic::Ordering::Relaxed)
        == prev_seq
        && crate::state::ctl()
            .view
            .slot
            .load(core::sync::atomic::Ordering::Relaxed)
            == thread().slot as u64;
    for emu in EMULATORS {
        if emu(frame, sig, &info) {
            sig::trap_exit(frame, None);
            crate::entry::check_real_mask(frame);
            if view_valid {
                crate::entry::keep_view_fresh(
                    prev_seq,
                    crate::state::ctl()
                        .next_deadline_ns
                        .load(core::sync::atomic::Ordering::Relaxed),
                    thread(),
                );
            }
            crate::compute::exit(thread());
            crate::spin::walk_go(thread(), frame);
            crate::profile::record_fault(crate::profile::now_ns().saturating_sub(t0));
            return;
        }
    }
    let sig = sig as u64;
    // The address without its tag bits (arm64: the runtime's handlers see them,
    // `arch::SA_ARCH_RUNTIME`), as an access resolves it.
    let addr = crate::arch::untagged(info[2]);
    if matches!(sig, sig::SIGSEGV | sig::SIGBUS) && in_runtime(addr) {
        // Program code loaded or stored at an address of the runtime's region.
        let store = frame.fault_is_store();
        crate::sup::containment(proto::ctl::CONTAIN_ACCESS, addr, pc, store);
    }
    let ts = thread();
    charge(ts);
    crate::log::fault(sig, &info, crate::plans::shown(pc));
    // The kernel's force_sig: a blocked or ignored fault signal is unblocked and its
    // disposition reset to the default, so the process dies of it.
    sig::force(frame, ts, sig, &info, true);
    sig::trap_exit(frame, None);
    crate::entry::check_real_mask(frame);
    crate::compute::exit(thread());
    crate::profile::record_fault(crate::profile::now_ns().saturating_sub(t0));
}

/// A debug session in which gdb passes `SIGTRAP` on (`patina debug`'s helper, for the runs
/// whose scheduling points take it: load-time points).
pub fn debugger_passes() -> bool {
    let c = crate::state::config();
    c.debug != 0 && c.sched & proto::ctl::SCHED_POINTS != 0
}
