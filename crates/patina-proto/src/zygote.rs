//! Wire protocol and constants shared by the launcher/keeper (`patina`) and
//! the Zero-Exec post-loader zygote runtime (`patina-rt --zygote`).
//!
//! All framing is flat `#[repr(C)]` binary over `FD_ZYGOTE` (`SOCK_SEQPACKET`)
//! so `patina-rt` (`#![no_std]`) parses requests without allocation or serde.

use crate::ctl::{Config, INSN_EMULATE_RNDR, SCHED_PAUSE_POINTS, SCHED_POINTS};
use crate::oplog::SHADOW_SLOTS;

/// Magic identifying zygote protocol frames (`"PZYG"`).
pub const ZYGOTE_MAGIC: u32 = 0x505a_5947;
/// Protocol version for Zero-Exec `setns(pidfd)` `ZygoteInitMsg`, `ZygoteJobHdr`, and `ZygoteJobReply`.
pub const ZYGOTE_VERSION: u32 = 2;

/// Single-byte control messages sent on `FD_ZYGOTE`.
pub const ZYGOTE_CANCEL: u8 = b'K';
pub const ZYGOTE_QUIT: u8 = b'Q';

/// Two-step handshake states stored in `Ctl::zygote_ready` (shared `FUTEX_WAIT`/`FUTEX_WAKE`).
pub const ZYGOTE_READY_NONE: u32 = 0;
/// Set by guest `G` (PID 2) once it exists in `P1`'s PID namespace and has mapped `FD_CTL`.
pub const ZYGOTE_READY_GUEST_UP: u32 = 1;
/// Set by supervisor `P1` once `wire`/`udp`/`write_base`/`slot(0)` and `pidfd_open(2)` are done.
pub const ZYGOTE_READY_SUP_GO: u32 = 2;
/// Set by keeper/supervisor on fatal abort so any waiter wakes and exits cleanly.
pub const ZYGOTE_READY_ABORT: u32 = 3;

/// Re-export of the shared CmpLog ring buffer memfd (`proto::layout::FD_CMPLOG`).
pub use crate::layout::FD_CMPLOG;

/// Fixed hidden FDs held (`O_CLOEXEC`) by the crash-restore path and zygote `Z` / `P1` / `Z_helper`.
/// `FD_RESTORE` sits between `FD_WORKER_CHAN` (3028) and `FD_MACHINE_STDIO0` (3030); the zygote
/// descriptors sit above `FD_MACHINE_STDIO0 + 3 * MAX_MACHINES` (3078) and below `FD_PROBE_MEM`
/// (3090) so they never overlap multi-machine stdio descriptors.
pub const FD_RESTORE: i32 = 3029;
pub const FD_ZYGOTE: i32 = 3080;
pub const FD_NEWROOT: i32 = 3081;
pub const FD_GUESTS_USERNS: i32 = 3082;
pub const FD_ALIVE_R: i32 = 3083;
/// Pipe read end held by `P1` (`__sup`) to receive 4-byte `wait4(G)` status from `Z_helper`.
pub const FD_ZYGOTE_STATUS: i32 = 3084;

const _: () = assert!(FD_CMPLOG == crate::layout::FD_COVERAGE + 1);
const _: () = assert!(FD_RESTORE > FD_CMPLOG);
const _: () = assert!(FD_ZYGOTE > FD_RESTORE);
const _: () = assert!(FD_ZYGOTE_STATUS < crate::layout::FD_PROBE_MEM);

/// Indices of the 2 leading control FDs in per-job `SCM_RIGHTS` (`p1_pidfd`, `status_w`).
pub const ZYGOTE_FD_IDX_P1_PIDFD: usize = 0;
pub const ZYGOTE_FD_IDX_STATUS_W: usize = 1;
/// Number of leading control FDs before `ZYGOTE_GUEST_FD_TARGETS`.
pub const ZYGOTE_CTRL_FDS: usize = 2;

/// Mandatory guest FD targets placed at `SCM_RIGHTS[2..9]` (following `p1_pidfd` and `status_w`):
/// `[FD_CTL, FD_LOG, FD_OPLOG_META, FD_OPLOG_DATA, FD_STDIN, FD_STDOUT, FD_STDERR]`.
pub const ZYGOTE_GUEST_FD_TARGETS: [i32; 7] = [
    crate::layout::FD_CTL,
    crate::layout::FD_LOG,
    crate::layout::FD_OPLOG_META,
    crate::layout::FD_OPLOG_DATA,
    crate::layout::FD_STDIN,
    crate::layout::FD_STDOUT,
    crate::layout::FD_STDERR,
];

/// Optional `SCM_RIGHTS` FD presence flags in `ZygoteJobHdr::flags` (passed in
/// ascending bit order after the 9 mandatory FDs: `p1_pidfd`, `status_w`, and 7 guest FDs).
pub const JOB_HAS_PLAN: u32 = 1 << 1;
pub const JOB_HAS_COVERAGE: u32 = 1 << 2;
pub const JOB_HAS_CMPLOG: u32 = 1 << 4;
/// When set, `SHADOW_SLOTS` (64) shadow memfds are appended at the end of `SCM_RIGHTS`
/// and placed at `FD_SHADOWS..FD_SHADOWS + SHADOW_SLOTS`.
pub const JOB_HAS_SHADOWS: u32 = 1 << 8;

/// Maximum FDs carried by a single `ZygoteJobHdr` `SCM_RIGHTS` message (`<= SCM_MAX_FD = 253`).
pub const MAX_ZYGOTE_JOB_FDS: usize =
    ZYGOTE_CTRL_FDS + ZYGOTE_GUEST_FD_TARGETS.len() + 3 + SHADOW_SLOTS;
/// Maximum serialized byte size of one `ZygoteJobHdr` + `blob` datagram.
pub const MAX_ZYGOTE_JOB_BYTES: usize = 64 * 1024;

/// Static configuration slice that defines a zygote's loaded image & plan state.
/// Any change in these fields requires a fresh zygote (or fallback to normal boot).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZygoteStaticCfg {
    /// `Config::sched & (SCHED_POINTS | SCHED_PAUSE_POINTS)`.
    pub sched_bits: u64,
    /// `Config::insn & INSN_EMULATE_RNDR`.
    pub insn_bits: u64,
    /// `Config::coverage` (bit 0 = coverage, bit 1 = cmplog).
    pub coverage: u64,
    /// Hash of the launcher's coverage-filter configuration.
    pub filter_hash: u64,
    /// SHA-256 of the guest executable loaded by `Z`.
    pub exe_sha: [u8; 32],
}

impl ZygoteStaticCfg {
    pub const SCHED_MASK: u64 = SCHED_POINTS | SCHED_PAUSE_POINTS;
    pub const INSN_MASK: u64 = INSN_EMULATE_RNDR;

    pub const fn from_config(cfg: &Config, filter_hash: u64, exe_sha: [u8; 32]) -> Self {
        Self {
            sched_bits: cfg.sched & Self::SCHED_MASK,
            insn_bits: cfg.insn & Self::INSN_MASK,
            coverage: cfg.coverage,
            filter_hash,
            exe_sha,
        }
    }

    /// Check that a per-job `Config` is compatible with the static slice `Z` warmed up with.
    pub const fn matches_config(&self, cfg: &Config) -> bool {
        (cfg.sched & Self::SCHED_MASK) == self.sched_bits
            && (cfg.insn & Self::INSN_MASK) == self.insn_bits
            && cfg.coverage == self.coverage
    }
}

/// First message sent from Keeper `K` to Zygote `Z` on `FD_ZYGOTE` before warmup.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZygoteInitMsg {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub _pad: u32,
    pub cfg: ZygoteStaticCfg,
}

impl ZygoteInitMsg {
    pub const fn new(cfg: ZygoteStaticCfg) -> Self {
        Self {
            magic: ZYGOTE_MAGIC,
            version: ZYGOTE_VERSION,
            flags: 0,
            _pad: 0,
            cfg,
        }
    }

    pub const fn valid(&self) -> bool {
        self.magic == ZYGOTE_MAGIC && self.version == ZYGOTE_VERSION
    }
}

/// Warmup acknowledgement sent from `Z` to `K` on `FD_ZYGOTE`.
/// `status == 0` means `Z` is warmed up and ready to accept `ZygoteJobHdr` requests.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZygoteAck {
    pub magic: u32,
    pub status: i32,
    pub errno: i32,
    pub detail: u32,
}

impl ZygoteAck {
    pub const fn ok() -> Self {
        Self {
            magic: ZYGOTE_MAGIC,
            status: 0,
            errno: 0,
            detail: 0,
        }
    }

    pub const fn err(status: i32, errno: i32, detail: u32) -> Self {
        Self {
            magic: ZYGOTE_MAGIC,
            status,
            errno,
            detail,
        }
    }

    pub const fn is_ok(&self) -> bool {
        self.magic == ZYGOTE_MAGIC && self.status == 0
    }
}

/// Per-job request header sent from `K` to `Z` on `FD_ZYGOTE` with `SCM_RIGHTS` FDs.
///
/// Wire frame layout (v2 Zero-Exec): `[ZygoteJobHdr][blob: blob_len bytes]`
/// (`nmounts == 0`, `sup_argv_len == 0`, `sup_argc == 0`; `blob` carries `chdir`, `argv`, `envp`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZygoteJobHdr {
    pub magic: u32,
    pub version: u32,
    /// `JOB_HAS_*` optional FD flags.
    pub flags: u32,
    /// Reserved (must be 0 in v2; mounts execute in `P1`).
    pub nmounts: u32,
    /// Offset and length (including trailing NUL) of `chdir` path in `blob`.
    pub chdir_off: u32,
    pub chdir_len: u32,
    /// Offset, byte length, and count of NUL-separated guest `argv` strings in `blob`.
    pub argv_off: u32,
    pub argv_len: u32,
    pub argc: u32,
    /// Offset, byte length, and count of NUL-separated guest `envp` strings in `blob`.
    pub envp_off: u32,
    pub envp_len: u32,
    pub envc: u32,
    /// Reserved (0 in v2; `P1` runs `__sup` in-process).
    pub sup_argv_off: u32,
    pub sup_argv_len: u32,
    pub sup_argc: u32,
    /// Total byte length of trailing `blob`.
    pub blob_len: u32,
    pub _pad: u32,
}

impl ZygoteJobHdr {
    /// Expected number of `SCM_RIGHTS` FDs accompanying this header.
    pub const fn expected_fds(&self) -> usize {
        let mut n = ZYGOTE_CTRL_FDS + ZYGOTE_GUEST_FD_TARGETS.len();
        if self.flags & JOB_HAS_PLAN != 0 {
            n += 1;
        }
        if self.flags & JOB_HAS_COVERAGE != 0 {
            n += 1;
        }
        if self.flags & JOB_HAS_CMPLOG != 0 {
            n += 1;
        }
        if self.flags & JOB_HAS_SHADOWS != 0 {
            n += SHADOW_SLOTS;
        }
        n
    }

    /// Expected total byte size of the datagram `[ZygoteJobHdr][blob]`.
    pub const fn expected_bytes(&self) -> Option<usize> {
        if self.nmounts != 0 || self.sup_argv_len != 0 || self.sup_argc != 0 {
            return None;
        }
        let hdr = core::mem::size_of::<ZygoteJobHdr>();
        match hdr.checked_add(self.blob_len as usize) {
            Some(total) if total <= MAX_ZYGOTE_JOB_BYTES => Some(total),
            _ => None,
        }
    }

    /// Basic structural validation of the header against the received datagram byte length.
    pub const fn validate(&self, recv_len: usize) -> bool {
        if self.magic != ZYGOTE_MAGIC || self.version != ZYGOTE_VERSION {
            return false;
        }
        let known = JOB_HAS_PLAN | JOB_HAS_COVERAGE | JOB_HAS_CMPLOG | JOB_HAS_SHADOWS;
        if self.flags & !known != 0 {
            return false;
        }
        match self.expected_bytes() {
            Some(expected) => expected == recv_len,
            None => false,
        }
    }
}

/// Reply sent from `Z` to `K` after `Z_helper` exits (reaping guest `G`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZygoteJobReply {
    pub magic: u32,
    /// Raw `waitpid` status of `Z_helper` (`0` = normal exit after reaping `G` and writing `status_w`).
    pub wait_status: i32,
    /// Nonzero errno if `Z` itself failed before spawning `Z_helper` (e.g. `clone` failed).
    pub errno: i32,
    pub _pad: u32,
}

impl ZygoteJobReply {
    pub const fn exited(wait_status: i32) -> Self {
        Self {
            magic: ZYGOTE_MAGIC,
            wait_status,
            errno: 0,
            _pad: 0,
        }
    }

    pub const fn clone_failed(errno: i32) -> Self {
        Self {
            magic: ZYGOTE_MAGIC,
            wait_status: 0,
            errno,
            _pad: 0,
        }
    }

    pub const fn valid(&self) -> bool {
        self.magic == ZYGOTE_MAGIC
    }
}

/// Helper to slice a checked subrange out of a job's trailing `blob`.
#[inline]
pub fn blob_slice(blob: &[u8], off: u32, len: u32) -> Option<&[u8]> {
    let start = off as usize;
    let end = start.checked_add(len as usize)?;
    blob.get(start..end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_cfg_matches_config_mask() {
        let mut cfg: Config = unsafe { core::mem::zeroed() };
        cfg.seed = 42;
        cfg.sched = SCHED_POINTS | 0x100;
        cfg.insn = INSN_EMULATE_RNDR | 0x80;
        cfg.coverage = 3;
        let sc = ZygoteStaticCfg::from_config(&cfg, 0xdead_beef, [7u8; 32]);
        assert!(sc.matches_config(&cfg));

        cfg.seed = 999;
        cfg.sched |= 0x200;
        assert!(sc.matches_config(&cfg));

        cfg.coverage = 1;
        assert!(!sc.matches_config(&cfg));
        cfg.coverage = 3;
        cfg.sched &= !SCHED_POINTS;
        assert!(!sc.matches_config(&cfg));
    }

    #[test]
    fn job_hdr_validation_and_fd_counts() {
        let mut hdr = ZygoteJobHdr {
            magic: ZYGOTE_MAGIC,
            version: ZYGOTE_VERSION,
            flags: JOB_HAS_PLAN | JOB_HAS_COVERAGE | JOB_HAS_CMPLOG,
            blob_len: 128,
            ..Default::default()
        };
        assert_eq!(
            hdr.expected_fds(),
            ZYGOTE_CTRL_FDS + ZYGOTE_GUEST_FD_TARGETS.len() + 3
        );
        let total = hdr.expected_bytes().unwrap();
        assert_eq!(total, core::mem::size_of::<ZygoteJobHdr>() + 128);
        assert!(hdr.validate(total));
        assert!(!hdr.validate(total - 1));

        hdr.flags |= JOB_HAS_SHADOWS;
        assert_eq!(hdr.expected_fds(), MAX_ZYGOTE_JOB_FDS);
        assert!(hdr.validate(total));

        hdr.nmounts = 1;
        assert!(!hdr.validate(total));
        hdr.nmounts = 0;

        hdr.flags |= 1 << 31;
        assert!(!hdr.validate(total));
    }
}
