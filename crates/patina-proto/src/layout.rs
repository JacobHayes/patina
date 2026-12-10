//! Fixed address map and hidden descriptor numbers.
//! Identical in every guest process.

/// Runtime image, text first (below `0x6000_1000_0000`, `link.ld`). The seccomp filter lets
/// through only the one `syscall` instruction of the runtime's stub (`rt::raw`).
pub const RT_BASE: u64 = 0x6000_0000_0000;
/// Runtime private memory: alternate stacks (aligned to their size), tables. Bump allocated.
pub const RT_PRIV: u64 = 0x6010_0000_0000;
pub const RT_PRIV_SIZE: u64 = 0x10_0000_0000;
/// Fixed shared mappings of the durability operation log (`FD_OPLOG_META`, `FD_OPLOG_DATA`) in
/// the unused upper half of `RT_PRIV` (below `spin.rs`'s top-of-region scratch area).
pub const OPLOG_META_BASE: u64 = 0x6018_0000_0000;
pub const OPLOG_META_MAX: u64 = 0x4_0000_0000; // 16 GiB
pub const OPLOG_DATA_BASE: u64 = 0x601c_0000_0000;
pub const OPLOG_DATA_MAX: u64 = 0x3_0000_0000; // 12 GiB
const _: () = assert!(OPLOG_META_BASE >= RT_PRIV + RT_PRIV_SIZE / 2);
const _: () = assert!(OPLOG_META_BASE + OPLOG_META_MAX <= OPLOG_DATA_BASE);
const _: () = assert!(OPLOG_DATA_BASE + OPLOG_DATA_MAX <= RT_PRIV + RT_PRIV_SIZE - (1 << 30));
/// The control region's published address: an inaccessible reservation, so that a program's
/// load or store there faults and is named (`HE_CONTAINMENT`). The runtime reaches the region
/// (a shared memfd) through a read-write mapping at a page in `[CTL_RW_LO, CTL_RW_LO +
/// RW_SPAN)` drawn from the host at each image start; nothing reports where.
pub const CTL_ADDR: u64 = 0x6020_0000_0000;
pub const CTL_RW_LO: u64 = 0x6021_0000_0000;
/// Boundary log: the published address (an inaccessible reservation of `LOG_GUARD` bytes),
/// and the window whose first `RW_SPAN` bytes hold the read-write mapping's drawn start (it
/// starts at `LOG_INIT` and grows geometrically up to `LOG_STEP` steps, to the end of the
/// runtime's region).
pub const LOG_ADDR: u64 = 0x6030_0000_0000;
pub const LOG_GUARD: u64 = 1 << 30;
pub const LOG_RW_LO: u64 = 0x6031_0000_0000;
pub const LOG_INIT: u64 = 64 << 10;
pub const LOG_STEP: u64 = 16 << 20;

/// Next growth step for the boundary log from current capacity `cap`: doubles up to `LOG_STEP`,
/// always a multiple of `PAGE`.
pub const fn log_grow_step(cap: u64) -> u64 {
    let s = if cap < LOG_INIT { LOG_INIT } else { cap };
    if s > LOG_STEP {
        LOG_STEP
    } else {
        s
    }
}
/// The longest boundary log (28 GiB): what fits above the highest drawn start, so the limit
/// does not depend on the draw.
pub const LOG_MAX: u64 = RT_REGION_END - (LOG_RW_LO + RW_SPAN);
/// Width of the windows the read-write mappings are drawn from (32 GiB: `2^23` pages).
pub const RW_SPAN: u64 = 0x8_0000_0000;
/// Everything in `[RT_BASE, RT_REGION_END)` belongs to the runtime; the guest may not map there.
pub const RT_REGION_END: u64 = 0x6040_0000_0000;
/// The runtime's region is `2^RT_REGION_SHIFT` bytes, aligned: an address `a` is in it exactly
/// when `a >> RT_REGION_SHIFT == RT_REGION_TAG`. The syscall stub checks its stack pointer so.
pub const RT_REGION_SHIFT: u32 = 38;
pub const RT_REGION_TAG: u64 = RT_BASE >> RT_REGION_SHIFT;
const _: () = assert!(RT_REGION_END - RT_BASE == 1 << RT_REGION_SHIFT);
const _: () = assert!(RT_BASE & ((1 << RT_REGION_SHIFT) - 1) == 0);
const _: () = assert!(CTL_RW_LO + RW_SPAN <= LOG_ADDR && LOG_RW_LO + RW_SPAN < RT_REGION_END);

/// Guest `ET_DYN` executable base; `ET_EXEC` images load where they were linked.
pub const EXE_BASE: u64 = 0x5555_5555_0000;
/// Guest interpreter (`PT_INTERP`) base.
pub const INTERP_BASE: u64 = 0x5700_0000_0000;
/// Guest `brk`: 64 GiB reserved, emulated.
pub const BRK_BASE: u64 = 0x5800_0000_0000;
pub const BRK_SIZE: u64 = 64 << 30;
/// Guest `mmap` without a fixed address: below this, growing down, never reused within an image.
pub const MMAP_TOP: u64 = 0x5f00_0000_0000;
/// Lowest address the top-down allocator hands out (above the brk reservation).
pub const MMAP_FLOOR: u64 = BRK_BASE + BRK_SIZE;
/// Compute points: the page whose first word is an address space's cell (`crate::compute`),
/// mapped by the runtime at the first `COMPUTE_HELLO`. Above the `mmap` area, below the
/// runtime's region; nothing else is placed here.
pub const COMPUTE_CELL: u64 = 0x5f80_0000_0000;
const _: () = assert!(MMAP_TOP <= COMPUTE_CELL && COMPUTE_CELL + PAGE <= RT_BASE);
/// The signal restorer (arm64): one read-execute page holding `mov x8, #139; svc #0`, the
/// kernel's own vDSO trampoline, which the runtime removes. A handler installed without
/// `SA_RESTORER` (glibc's on arm64) returns here; the `svc` is program code and traps like any
/// call. Mapped by the loader at every image start; nothing else is placed here.
pub const SIGRETURN_PAGE: u64 = 0x5fc0_0000_0000;
const _: () = assert!(COMPUTE_CELL + PAGE <= SIGRETURN_PAGE && SIGRETURN_PAGE + PAGE <= RT_BASE);
/// Guest initial stack.
pub const STACK_TOP: u64 = 0x7ff0_0000_0000;
pub const STACK_SIZE: u64 = 8 << 20;

/// Per-thread alternate stack of the runtime; thread state sits at its base.
pub const ALT_SIZE: u64 = 256 << 10;

pub const PAGE: u64 = 4096;

/// Hidden descriptors: every descriptor of the runtime, the supervisor and the launcher in a
/// guest process is at `FD_HIDDEN_MIN` or above. The program's own are below the soft
/// `RLIMIT_NOFILE` it is shown, which the kernel enforces and which can never exceed
/// `NOFILE_HARD` (`patina-rt`'s `fdlim`); a number from here named by the program is `EBADF`.
pub const FD_HIDDEN_MIN: i32 = 3000;
/// The `RLIMIT_NOFILE` a program starts with (soft, hard). The hard limit is the most it can
/// ever be shown or set, below every hidden descriptor.
pub const NOFILE_SOFT: u64 = 1024;
pub const NOFILE_HARD: u64 = 2048;
const _: () = assert!(NOFILE_SOFT <= NOFILE_HARD && NOFILE_HARD <= FD_HIDDEN_MIN as u64);
/// A number no descriptor ever has (at or above every limit a program can set, below the
/// hidden ones): a hidden number a call reads as a value or from a structure, not from an
/// argument its table row marks, is passed as this, so the kernel answers as for any closed one.
pub const FD_NEVER: i32 = FD_HIDDEN_MIN - 1;
const _: () = assert!(NOFILE_HARD <= FD_NEVER as u64);
pub const FD_CTL: i32 = 3000;
pub const FD_LOG: i32 = 3001;
pub const FD_OPLOG_META: i32 = 3002;
pub const FD_OPLOG_DATA: i32 = 3003;
pub const FD_RT: i32 = 3004;
/// Supervisor only.
pub const FD_OUTCOME: i32 = 3005;
/// Supervisor only.
pub const FD_EXPORT: i32 = 3006;
/// Launcher to the sandbox only: the `patina` executable, run inside the sandbox as `/proc/self/fd/3007 __sup`.
pub const FD_PATINA: i32 = 3007;
/// Launcher to supervisor only: the guest's stdio memfds, which the supervisor moves to
/// 0, 1 and 2 (for itself and so for every guest process) before anything else.
pub const FD_STDIN: i32 = 3020;
pub const FD_STDOUT: i32 = 3021;
pub const FD_STDERR: i32 = 3022;
/// The plan broker: a `SOCK_SEQPACKET` end whose peer is the launcher (only with load-time
/// points; `proto::plan` has the protocol).
pub const FD_PLAN: i32 = 3008;
/// The supervisor's System V shared memory carried from one boot to the next after a
/// process crash (`sup::shm`; a memfd the launcher makes once per run). Not given to guests.
pub const FD_SHM: i32 = 3023;
/// A run with machines: PID 1's end of the socket pair to the sandbox's keeper, which starts each
/// machine's first process in its own view (`SOCK_SEQPACKET`; `cli::sandbox::MachineReq`). Kept by
/// the supervisor, never given to guests. Absent in a run without machines.
pub const FD_MACHINES: i32 = 3024;
/// Deterministic CPU profile sidecar (`cpu_profile.bin`): written directly by `patina-rt` when
/// `--profile-cpu` is active, completely decoupled from `boundary.log` and its replay digest.
pub const FD_CPU_PROFILE: i32 = 3025;
/// Shared 64 KiB edge-coverage bitmap memfd (`plan::COVERAGE_MAP`): mapped `MAP_SHARED` by
/// `patina-rt` when `--coverage` is active and read by the launcher at run end.
pub const FD_COVERAGE: i32 = 3026;
/// Shared CmpLog ring buffer memfd (`plan::CMPLOG_MAP`): mapped `MAP_SHARED` by `patina-rt`
/// when `--cmplog` is active and read by the launcher at run end.
pub const FD_CMPLOG: i32 = 3027;
/// The shadow stores (`oplog::Shadows`): `oplog::SHADOW_SLOTS` sparse memfds from here, which
/// the supervisor makes at each boot's start and every guest process it starts
/// inherits. Read and written by the runtime and the supervisor only; never mapped. At the top
/// of the descriptor range (the sandbox's `RLIMIT_NOFILE` is `FD_LIMIT`), far above the
/// runtime's own (`FD_RT_DYN`).
pub const FD_SHADOWS: i32 = FD_LIMIT - crate::oplog::SHADOW_SLOTS as i32;
/// The sandbox's `RLIMIT_NOFILE`: one more than the highest descriptor number.
pub const FD_LIMIT: i32 = 4096;
const _: () = assert!(FD_SHADOWS > FD_RT_DYN + 512);
/// Hidden descriptors the runtime makes for itself (mappings' duplicates and the like) are
/// placed at the lowest free number from here.
pub const FD_RT_DYN: i32 = 3100;
/// A spin probe's descriptors, at fixed numbers: a probe starts when host timing says, so what
/// it opens must not move the numbers of anything opened after it. `/proc/self/mem`,
/// `/proc/self/pagemap`, `/proc/self/maps`, the written-page tracker (x86_64:
/// `/proc/self/clear_refs`; arm64: a userfaultfd).
pub const FD_PROBE_MEM: i32 = 3090;
pub const FD_PROBE_PAGEMAP: i32 = 3091;
pub const FD_PROBE_MAPS: i32 = 3092;
pub const FD_PROBE_TRACK: i32 = 3093;
const _: () = assert!(FD_PROBE_TRACK < FD_RT_DYN && FD_PROBE_MEM > FD_MACHINES);

/// Virtual time origin of the monotonic clock, and the realtime epoch added to it
/// (2026-01-01T00:00:00Z).
pub const VCLOCK_BOOT_NS: u64 = 100_000_000_000;
pub const REALTIME_EPOCH_S: u64 = 1_767_225_600;
/// Timestamp reported for every file on a sandbox-created filesystem until the
/// virtual time table exists: the realtime epoch.
pub const FILE_EPOCH_S: u64 = REALTIME_EPOCH_S;

/// Virtual device numbers (major 0). Mounts created by the sandbox get
/// `VDEV_MOUNT_BASE + index in mountinfo order`.
pub const VDEV_MOUNT_BASE: u64 = 0x20;
