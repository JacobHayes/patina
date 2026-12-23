//! Load-time plans (load-time points, ARCHITECTURE.md "Load-time rewriting"): what the
//! runtime and the launcher's plan broker agree on. The plan file's format is the host's
//! (`patina-cli/src/rewrite/plan.rs`); the runtime reads only the rows named here, at the
//! offsets the broker's answer gives, and never decodes an instruction.
//!
//! Protocol, on a `SOCK_SEQPACKET` pair whose sandbox end is descriptor
//! `layout::FD_PLAN`: the runtime sends `REQUEST` and the file offset of a mapping (16 bytes)
//! with the mapped file's descriptor (`SCM_RIGHTS`); the broker answers `REPLY_WORDS` words
//! and, when `R_STATUS` is `OK`, a read-only descriptor of the plan file.

/// The request's first 8 bytes.
pub const REQUEST: [u8; 8] = *b"patplan3";

pub const REPLY_WORDS: usize = 16;
/// `OK`, one of the `NONE_*` reasons (no plan for this file: its mappings stay unpatched), or
/// a negated errno (the broker failed: the run cannot go on as asked).
pub const R_STATUS: usize = 0;
/// The link-time address of the requested file offset (`u64::MAX`: no load segment holds it).
pub const R_VADDR: usize = 1;
/// Bytes at the plan file's start that hold the page directories, the site rows, the entry
/// rows and the baked scan rows (a multiple of the page size; the runtime maps them where the
/// program cannot see them).
pub const R_HDR: usize = 2;
/// Offset and count of the page directory: rows of `RUN_BYTES` (link address, length, offset
/// of the patched pages in the plan file), in address order.
pub const R_RUNS: usize = 3;
pub const R_NRUNS: usize = 4;
/// Offset and count of the site rows (`SITE_BYTES` each), in order of their trampolines.
pub const R_SITES: usize = 5;
pub const R_NSITES: usize = 6;
/// The trampolines' span: link address (the image end rounded up to a page) and length (a
/// multiple of the page size). Only the pages of the trampoline directory are mapped; the rest
/// of the span holds no trampoline.
pub const R_TRAMP_VADDR: usize = 7;
pub const R_TRAMP_LEN: usize = 8;
/// Offset and count of the trampoline directory: rows of `RUN_BYTES` (offset in the span,
/// length, offset in the plan file), in order.
pub const R_TRUNS: usize = 9;
pub const R_NTRUNS: usize = 10;
/// Offset and count of the entry rows (`ENTRY_BYTES` each), in address order.
pub const R_ENTRIES: usize = 11;
pub const R_NENTRIES: usize = 12;
/// Offset and count of the baked instruction-scan verdict rows (`SCAN_BYTES` each, packed
/// `(file_off << 8) | kind`), sorted by `file_off`.
pub const R_SCANS: usize = 13;
pub const R_NSCANS: usize = 14;
/// Per-image plan header flags (`PLAN_FLAG_*`, zero-extended from `u16`).
pub const R_FLAGS: usize = 15;

pub const OK: u64 = 0;
/// Not a 64-bit ELF file of this machine with an executable load segment.
pub const NONE_NOT_ELF: u64 = 1;
/// The rewriter refused the file (its report names why).
pub const NONE_REFUSED: u64 = 2;
/// The plan failed the independent verifier: a rewriter defect, the file stays unpatched and
/// the run's report names it.
pub const NONE_UNVERIFIED: u64 = 3;
/// No site in the file.
pub const NONE_EMPTY: u64 = 4;

/// A directory row: address (link address, or offset in the trampolines' span), length,
/// offset in the plan file (`u64` each).
pub const RUN_BYTES: usize = 24;
/// A site row: address `u64`, trampoline offset `u32`, trampoline length, trap offset and
/// copy offset `u16` each, patch length and kind `u8` each.
pub const SITE_BYTES: usize = 20;
pub const SITE_ADDR: usize = 0;
pub const SITE_TRAMP: usize = 8;
pub const SITE_TRAMP_LEN: usize = 12;
pub const SITE_TRAP: usize = 14;
pub const SITE_COPY: usize = 16;
pub const SITE_LEN: usize = 18;
pub const SITE_KIND: usize = 19;
/// An entry row: address `u64`, a trampoline offset `u32`, kind `u8`, 3 bytes of zero.
pub const ENTRY_BYTES: usize = 16;
pub const ENTRY_ADDR: usize = 0;
pub const ENTRY_TO: usize = 8;
pub const ENTRY_KIND: usize = 12;
/// A baked instruction-scan verdict row: little-endian `u64` packed as `(file_off << 8) | kind`,
/// matching `proto::ctl::ScanTab` (`kind` is `proto::insn::SiteKind as u8` or `SCAN_REJECTED`).
pub const SCAN_BYTES: usize = 8;
/// Verdict code for a scan candidate rejected as data or misaligned interior bytes.
pub const SCAN_REJECTED: u8 = 0xff;

/// Pack a baked instruction-scan verdict row `(file_off, kind)`.
#[inline]
pub const fn pack_scan(file_off: u64, kind: u8) -> u64 {
    (file_off << 8) | (kind as u64)
}

/// Extract the file offset from a baked instruction-scan verdict row.
#[inline]
pub const fn scan_off(row: u64) -> u64 {
    row >> 8
}

/// Extract the verdict kind (`proto::insn::SiteKind as u8` or `SCAN_REJECTED`) from a baked row.
#[inline]
pub const fn scan_kind(row: u64) -> u8 {
    row as u8
}

/// `SITE_TRAP` sentinel for coverage-only trampolines (`KIND_COV_*`) that never decrement `CELL`
/// and contain no trap instruction.
pub const NO_TRAP: u16 = u16::MAX;
/// `SITE_COPY` sentinel for sites without a copied instruction.
pub const NO_COPY: u16 = u16::MAX;

/// Site kinds. `KIND_JUMP`: the patched branch or call goes to the trampoline, which counts and
/// jumps to the original target (`JUMP_ROW` holds that `jmp rel32`). `KIND_BEFORE`: the
/// patched instructions (one, or a group of straight-line neighbours, the last of which may be
/// a direct branch) became a jump to the trampoline, which counts, runs a copy of each at the
/// copy offset plus its offset in the patch (only the last, a branch, may be longer in the
/// copy) and jumps to the instruction after them.
pub const KIND_JUMP: u8 = 1;
pub const KIND_BEFORE: u8 = 2;
/// Entry kinds. A `cpuid` (`0F A2`) written over with `ud2` (`0F 0B`) in place: the runtime
/// answers it with the identity fields that differ between cores (the APIC, x2APIC, compute
/// unit and machine ids, the hybrid core type) as core 0's, zero, so a value the program reads does
/// not depend on the core a run was given (ARCHITECTURE.md "Load-time rewriting").
pub const KIND_CPUID: u8 = 3;
/// The start of an instruction inside a group patch other than its first (an interior
/// boundary): its byte is one that faults (`int3`, `hlt`, `cli`, `sti`, port I/O), so a jump
/// there that the rewriter could not see traps; the runtime resumes at the copy of that
/// instruction, the entry's trampoline offset.
pub const KIND_INTERIOR: u8 = 4;
/// arm64 only: a conditional branch (`b.cond`, `cbz`, `cbnz`, `tbz`, `tbnz`) became `b T`; the
/// trampoline starts with the same condition aimed past the fall-through arm (8 bytes on without
/// coverage, `A64_COND_FALL_COV` bytes on with coverage) and a `b` back to the next instruction
/// (not taken), then counts and branches to the original target (taken).
pub const KIND_COND: u8 = 5;
/// arm64 only: a `bl` or `b` whose target a `b` from the trampoline does not reach (±128 MiB)
/// became `bl T` or `b T`; after the count the row is `adrp x16, target; add x16, x16, #lo12;
/// br x16`. Only where `x16` is free by the procedure call standard: a call, or a jump to a
/// function's start.
pub const KIND_FAR: u8 = 6;
/// Coverage-only forward `KIND_JUMP`: increments the coverage bitmap only (no `CELL` decrement,
/// no trap; `SITE_TRAP == NO_TRAP`), then jumps to the original target.
pub const KIND_COV_JUMP: u8 = 7;
/// arm64 only: coverage-only forward `KIND_COND`: increments coverage on both the fall-through
/// and taken paths (no `CELL` decrement, no trap; `SITE_TRAP == NO_TRAP`).
pub const KIND_COV_COND: u8 = 8;
/// arm64 only: coverage-only forward `KIND_FAR`: increments coverage only (`SITE_TRAP == NO_TRAP`),
/// then jumps via `adrp`/`add`/`br x16`.
pub const KIND_COV_FAR: u8 = 9;
/// Coverage-only `KIND_BEFORE` (e.g. x86_64 forward branch in a group or before-patch):
/// increments coverage only (`SITE_TRAP == NO_TRAP`), runs the copied instructions, jumps back.
pub const KIND_COV_BEFORE: u8 = 10;
/// Runtime CmpLog hook site (`PLAN_FLAG_CMPLOG`): checks `CMPLOG_MAP.traps < CMPLOG_MAX_TRAPS`,
/// traps via `A64_TRAP_CMPLOG_*` (arm64) without touching `CELL`/`seq`/`vclock`/stack/GPRs/NZCV,
/// then runs the copied (or relocated `adrp`) instruction and branches back (`SITE_TRAP == NO_TRAP`).
pub const KIND_CMPLOG: u8 = 11;

/// True when `kind` is a coverage-only trampoline (`SITE_TRAP == NO_TRAP`, never decrements `CELL`).
#[inline]
pub const fn is_cov_only_kind(kind: u8) -> bool {
    matches!(
        kind,
        KIND_COV_JUMP | KIND_COV_COND | KIND_COV_FAR | KIND_COV_BEFORE
    )
}

/// True when `kind` is a Runtime CmpLog hook trampoline (`SITE_TRAP == NO_TRAP`, never decrements `CELL`).
#[inline]
pub const fn is_cmplog_kind(kind: u8) -> bool {
    kind == KIND_CMPLOG
}

/// Offset of a `KIND_JUMP` trampoline's `jmp rel32` to the original target: after the count
/// (`dec qword [abs32]`, 8 bytes) and its `jz` (2 bytes).
pub const JUMP_ROW: u64 = 10;
/// Bytes prepended to an x86_64 trampoline in `--coverage` mode:
/// `inc byte [abs32]` (7 bytes) + `jnz +7` (2 bytes) + `dec byte [abs32]` (7 bytes),
/// saturating at 255 while preserving `CF`.
pub const X86_COV_LEN: u64 = 16;
/// Offset of a `KIND_JUMP` trampoline's `jmp rel32` when `--coverage` is active on the image.
pub const JUMP_ROW_COV: u64 = JUMP_ROW + X86_COV_LEN;
/// Offset of a `KIND_COV_JUMP` trampoline's `jmp rel32` (coverage-only, no `CELL` decrement).
pub const JUMP_ROW_COV_ONLY: u64 = X86_COV_LEN;

/// The count's cell with load-time points: one word below 2 GiB, so a trampoline in any image
/// reaches it with a 32-bit absolute operand (`dec qword [0x7fff0000]`).
pub const CELL: u64 = 0x7fff_0000;
/// Fixed 1 MiB edge-coverage bitmap immediately below `CELL` (`[0x7fef_0000, 0x7fff_0000)`):
/// below 2 GiB (32-bit absolute operand on x86_64) and 64 KiB-aligned (`movz`/`movk` on arm64).
pub const COVERAGE_SIZE: u64 = 1 << 20;
pub const COVERAGE_MAP: u64 = CELL - COVERAGE_SIZE;
pub const COVERAGE_MASK: u32 = (COVERAGE_SIZE as u32) - 1;
const _: () = assert!(COVERAGE_MAP + COVERAGE_SIZE == CELL && COVERAGE_MAP & 0xffff == 0);

/// Fixed 64 KiB runtime CmpLog ring buffer immediately below `COVERAGE_MAP`
/// (`[0x7fee_0000, 0x7fef_0000)`): below 2 GiB and 64 KiB-aligned (`movz` on arm64).
///
/// Layout:
/// - Header (`[0..64)`): `traps: u32` at `+0` (total traps taken this run; once
///   `>= CMPLOG_MAX_TRAPS`, inline guard skips trapping in ~1 ns), `count: u32` at `+4`
///   (valid entries written, capped at `CMPLOG_MAX_ENTRIES`), `[8..64)` zero/reserved.
/// - Entry `i` at `64 + 64 * i` (`0 <= i < count`):
///   `kind: u8` (`CMPLOG_KIND_*`), `len1: u8`, `len2: u8`, `flags: u8`, `site: u32`,
///   `arg1: [u8; 28]` (`+8..+36`), `arg2: [u8; 28]` (`+36..+64`).
pub const CMPLOG_SIZE: u64 = 1 << 16;
pub const CMPLOG_MAP: u64 = COVERAGE_MAP - CMPLOG_SIZE;
pub const CMPLOG_HEADER_BYTES: usize = 64;
pub const CMPLOG_ENTRY_BYTES: usize = 64;
pub const CMPLOG_MAX_ENTRIES: usize =
    (CMPLOG_SIZE as usize - CMPLOG_HEADER_BYTES) / CMPLOG_ENTRY_BYTES;
pub const CMPLOG_MAX_TRAPS_SHIFT: u32 = 10;
pub const CMPLOG_MAX_TRAPS: u32 = 1 << CMPLOG_MAX_TRAPS_SHIFT;
pub const CMPLOG_VAL_MAX: usize = 28;
pub const CMPLOG_KIND_MEMCMP: u8 = 1;
pub const CMPLOG_KIND_STRCMP: u8 = 2;
pub const CMPLOG_KIND_STRNCMP: u8 = 3;
const _: () = assert!(
    CMPLOG_MAP + CMPLOG_SIZE == COVERAGE_MAP
        && CMPLOG_MAP & 0xffff == 0
        && CMPLOG_HEADER_BYTES + CMPLOG_MAX_ENTRIES * CMPLOG_ENTRY_BYTES == CMPLOG_SIZE as usize
);

/// Visit every non-trivial differing operand slice (`2..=CMPLOG_VAL_MAX` bytes) recorded in a
/// raw 64 KiB `CMPLOG_MAP` snapshot (`no_std`, zero allocations).
pub fn for_each_cmplog_token(buf: &[u8], mut f: impl FnMut(&[u8])) {
    if buf.len() < CMPLOG_HEADER_BYTES {
        return;
    }
    let count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let max_fit = (buf.len() - CMPLOG_HEADER_BYTES) / CMPLOG_ENTRY_BYTES;
    let n = count.min(CMPLOG_MAX_ENTRIES).min(max_fit);
    for i in 0..n {
        let base = CMPLOG_HEADER_BYTES + i * CMPLOG_ENTRY_BYTES;
        let len1 = (buf[base + 1] as usize).min(CMPLOG_VAL_MAX);
        let len2 = (buf[base + 2] as usize).min(CMPLOG_VAL_MAX);
        let a1 = &buf[base + 8..base + 8 + len1];
        let a2 = &buf[base + 36..base + 36 + len2];
        if a1 == a2 {
            continue;
        }
        for slice in [a1, a2] {
            if slice.len() >= 2 && !slice.iter().all(|&b| b == 0 || b == 0xff) {
                f(slice);
            }
        }
    }
}

/// Plan header flag bits (packed into the upper 16 bits of the 32-bit machine field, and exposed
/// per image via `R_FLAGS`).
pub const PLAN_FLAG_COVERAGE: u16 = 1 << 0;
/// Plan header carries baked instruction-scan verdicts (`R_SCANS` / `R_NSCANS`).
pub const PLAN_FLAG_SCANS: u16 = 1 << 1;
/// Plan header carries a host-only static auto-dictionary table.
pub const PLAN_FLAG_DICT: u16 = 1 << 2;
/// Plan includes Runtime CmpLog comparison hooks (`KIND_CMPLOG`).
pub const PLAN_FLAG_CMPLOG: u16 = 1 << 3;
/// Bitmask of all defined Plan v3 header flags.
pub const PLAN_FLAGS_KNOWN: u16 =
    PLAN_FLAG_COVERAGE | PLAN_FLAG_SCANS | PLAN_FLAG_DICT | PLAN_FLAG_CMPLOG;

/// Deterministic 20-bit starting slot in `COVERAGE_MAP` for an image `sha256`.
/// Sequential edges within an image use `(coverage_base(sha256) + ordinal) & COVERAGE_MASK`,
/// giving zero intra-image collisions across up to 1,048,576 edges with zero runtime relocation.
#[inline]
pub fn coverage_base(sha256: &[u8; 32]) -> u32 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut i = 0;
    while i < 16 {
        h ^= sha256[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    ((h ^ (h >> 20) ^ (h >> 40)) as u32) & COVERAGE_MASK
}

/// Collision-free per-image 20-bit bucket index into `COVERAGE_MAP` for edge `ordinal`.
#[inline]
pub fn coverage_slot(sha256: &[u8; 32], ordinal: u32) -> u32 {
    coverage_base(sha256).wrapping_add(ordinal) & COVERAGE_MASK
}

/// Deterministic 20-bit hash bucket index into `COVERAGE_MAP` for `(sha256, addr)`.
#[inline]
pub fn coverage_index(sha256: &[u8; 32], addr: u64) -> u32 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut i = 0;
    while i < 8 {
        h ^= sha256[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    let ab = addr.to_le_bytes();
    let mut j = 0;
    while j < 8 {
        h ^= ab[j] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        j += 1;
    }
    ((h ^ (h >> 20) ^ (h >> 40)) as u32) & COVERAGE_MASK
}

/// arm64: a trampoline's trap, `udf #0x7074` (`SIGILL`): a compute point at its site.
pub const A64_TRAP: u32 = 0x7074;
/// arm64: Runtime CmpLog traps (`udf #imm16`, `SIGILL`): handled by `patina-rt` without touching
/// `CELL`, `seq`, `vclock`, stack, GPRs, or `NZCV`.
pub const A64_TRAP_CMPLOG_MEMCMP: u32 = 0x7075;
pub const A64_TRAP_CMPLOG_STRCMP: u32 = 0x7076;
pub const A64_TRAP_CMPLOG_STRNCMP: u32 = 0x7077;
/// arm64: words in a zero-stack, GPR/NZCV-preserving `KIND_CMPLOG` trampoline prefix
/// (`TPIDR_EL0`+`CELL+{8,16,24}` save, `CMPLOG_MAP.traps` guard, `udf`, restore).
pub const A64_CMPLOG_PREFIX_WORDS: u64 = 15;
pub const A64_CMPLOG_PREFIX: u64 = 4 * A64_CMPLOG_PREFIX_WORDS;

/// True if `word` is one of the arm64 Runtime CmpLog `udf` trap encodings.
#[inline]
pub const fn a64_cmplog_kind(word: u32) -> Option<u8> {
    match word {
        A64_TRAP_CMPLOG_MEMCMP => Some(CMPLOG_KIND_MEMCMP),
        A64_TRAP_CMPLOG_STRCMP => Some(CMPLOG_KIND_STRCMP),
        A64_TRAP_CMPLOG_STRNCMP => Some(CMPLOG_KIND_STRNCMP),
        _ => None,
    }
}
/// arm64: bytes of a trampoline's count (`stp x16, x17, [sp, #-32]!`, the cell's address, load,
/// subtract, store, `cbz` to the trap's restore, `ldp x16, x17, [sp], #32`). It starts the
/// trampoline, or 8 bytes in for compute-only `KIND_COND` (`A64_COND_FALL_COV` bytes in when
/// coverage is active); `copy` of an arm64 site is the offset right after it, the row:
/// `b <target>` (`KIND_JUMP`, `KIND_COND`, `KIND_COV_JUMP`, `KIND_COV_COND`) or the copied
/// instruction and `b` back (`KIND_BEFORE`, `KIND_COV_BEFORE`). After the row (for non-cov-only
/// sites): `ldp x16, x17, [sp], #32`, the trap, `b` to the row.
pub const A64_COUNT: u64 = 28;
/// arm64: additional words inside `count` when `--coverage` is active
/// (`movz`, `movk`, `ldrb`, `add`, `sub`, `strb`).
pub const A64_COV_WORDS: u64 = 6;
/// arm64: bytes of a trampoline's count when `--coverage` is active.
pub const A64_COUNT_COV: u64 = A64_COUNT + 4 * A64_COV_WORDS;
/// arm64: words of a zero-stack coverage-only stub (`TPIDR_EL0` + `CELL+{8,16,24}` scratch,
/// saturating `ldrb/add/sub/strb` increment; never writes below `sp`).
pub const A64_COV_ONLY_WORDS: u64 = 16;
/// arm64: bytes of a coverage-only stub (`64` bytes; plus `b target` = 17 words = 68 bytes total).
pub const A64_COV_ONLY: u64 = 4 * A64_COV_ONLY_WORDS;
/// arm64: offset of the taken arm in a coverage-instrumented conditional branch trampoline
/// (`KIND_COND` with `PLAN_FLAG_COVERAGE` or `KIND_COV_COND`): `cond` (4) + fall-through
/// `cov_only` (64) + `b next` (4) = 72 bytes.
pub const A64_COND_FALL_COV: u64 = 4 + A64_COV_ONLY + 4;

/// arm64's `shown`: where a stop at `off` bytes into a site's trampoline lands in the program.
/// `KIND_COND` / `KIND_COV_COND` before the taken arm: at word 0 the condition is still to be
/// tested (`addr`), in the fall-through arm (`4..fall_end`) it was not taken (`addr + 4`).
/// `KIND_BEFORE` / `KIND_COV_BEFORE`: at the `b` back the next instruction, else the instruction
/// itself. `KIND_FAR` / `KIND_COV_FAR`: the branch or call itself. Otherwise the branch was
/// taken: `target`.
pub fn shown_a64(addr: u64, kind: u8, copy: u64, target: u64, off: u64) -> u64 {
    match kind {
        KIND_COND | KIND_COV_COND => {
            let fall_end = if kind == KIND_COV_COND || copy > 8 + A64_COUNT {
                A64_COND_FALL_COV
            } else {
                8
            };
            if off < fall_end {
                addr.wrapping_add(off.min(4))
            } else {
                target
            }
        }
        KIND_BEFORE | KIND_COV_BEFORE | KIND_CMPLOG => {
            if off >= copy && off - copy == 4 {
                addr.wrapping_add(4)
            } else {
                addr
            }
        }
        KIND_FAR | KIND_COV_FAR => addr,
        _ => target,
    }
}

/// Where a stop at `off` bytes into the trampoline of a site lands in the original program: the
/// address a signal frame, a record or a message shows. `addr`, `len`, `kind` and `copy` are
/// the site's; `target` the original target of a `KIND_JUMP` / `KIND_COV_JUMP` site. For
/// `KIND_COV_BEFORE` (`SITE_TRAP == NO_TRAP`), callers should pass `tramp_len` as `trap` (or use
/// `shown_x86`, which handles `NO_TRAP` automatically).
pub fn shown(addr: u64, len: u64, kind: u8, copy: u64, trap: u64, target: u64, off: u64) -> u64 {
    if matches!(kind, KIND_JUMP | KIND_COV_JUMP) {
        target
    } else if off < trap && trap - off <= 5 {
        addr.wrapping_add(len)
    } else if off >= copy && off < trap {
        let rel = if len == 0 {
            0
        } else {
            (off - copy).min(len - 1)
        };
        addr.wrapping_add(rel)
    } else {
        addr
    }
}

/// x86_64 `shown` helper that also accepts raw `SITE_TRAP` (`NO_TRAP` for `KIND_COV_*`) and
/// `SITE_TRAMP_LEN`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn shown_x86(
    addr: u64,
    len: u64,
    kind: u8,
    copy: u64,
    trap: u64,
    tramp_len: u64,
    target: u64,
    off: u64,
) -> u64 {
    let end = if trap == NO_TRAP as u64 {
        tramp_len
    } else {
        trap
    };
    shown(addr, len, kind, copy, end, target, off)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_in_a_trampoline_shows_the_original_place() {
        // KIND_BEFORE: count (0..10), copy of a 7-byte instruction (10..17), jmp next (17..22),
        // trap (22..24), jmp row (24..26).
        let s = |off| shown(0x1000, 7, KIND_BEFORE, 10, 22, 0, off);
        assert_eq!(s(0), 0x1000);
        assert_eq!(s(10), 0x1000);
        assert_eq!(s(17), 0x1007);
        assert_eq!(s(22), 0x1000);
        assert_eq!(s(24), 0x1000);
        // A group of 2 + 2 + 2 bytes whose last, `js rel8`, is `js rel32` in the copy: copies
        // at 10, 12 and 14 (to 20), jmp next (20..25), trap (25..27).
        let g = |off| shown(0x1000, 6, KIND_BEFORE, 10, 25, 0, off);
        assert_eq!(g(10), 0x1000);
        assert_eq!(g(12), 0x1002);
        assert_eq!(g(14), 0x1004);
        assert_eq!(g(20), 0x1006);
        assert_eq!(g(25), 0x1000);
        assert_eq!(shown(0x1000, 5, KIND_JUMP, 0, 15, 0x900, 17), 0x900);
        // KIND_COV_JUMP & KIND_COV_BEFORE (NO_TRAP):
        assert_eq!(
            shown_x86(
                0x1000,
                5,
                KIND_COV_JUMP,
                NO_COPY as u64,
                NO_TRAP as u64,
                21,
                0x1200,
                16
            ),
            0x1200
        );
        // KIND_COV_BEFORE: cov (0..16), copy of 7-byte insn (16..23), jmp next (23..28).
        let cb = |off| shown_x86(0x1000, 7, KIND_COV_BEFORE, 16, NO_TRAP as u64, 28, 0, off);
        assert_eq!((cb(0), cb(16), cb(23)), (0x1000, 0x1000, 0x1007));
    }

    #[test]
    fn a_stop_in_an_arm64_trampoline_shows_the_original_place() {
        // KIND_COND (no cov): cond (0), b back (4), count (8..36), b target (36), ldp, udf, b row.
        let c = |off| shown_a64(0x1000, KIND_COND, 36, 0x900, off);
        assert_eq!(
            (c(0), c(4), c(8), c(36), c(44)),
            (0x1000, 0x1004, 0x900, 0x900, 0x900)
        );
        // KIND_COND (with cov): cond (0), fall cov_only (4..68), b back (68), count_cov (72..124), b target (124).
        let cc = |off| shown_a64(0x1000, KIND_COND, 124, 0x900, off);
        assert_eq!(
            (cc(0), cc(4), cc(68), cc(72), cc(124)),
            (0x1000, 0x1004, 0x1004, 0x900, 0x900)
        );
        // KIND_COV_COND (forward cov-only): cond (0), fall cov_only (4..68), b back (68), taken cov_only (72..136), b target (136).
        let fc = |off| shown_a64(0x1000, KIND_COV_COND, 136, 0x1200, off);
        assert_eq!(
            (fc(0), fc(4), fc(68), fc(72), fc(136)),
            (0x1000, 0x1004, 0x1004, 0x1200, 0x1200)
        );
        // KIND_BEFORE: count (0..28), copy (28), b back (32), ldp, udf (40), b row.
        let b = |off| shown_a64(0x1000, KIND_BEFORE, 28, 0, off);
        assert_eq!(
            (b(0), b(28), b(32), b(40)),
            (0x1000, 0x1000, 0x1004, 0x1000)
        );
        assert_eq!(shown_a64(0x1000, KIND_JUMP, 28, 0x900, 32), 0x900);
        assert_eq!(shown_a64(0x1000, KIND_COV_JUMP, 64, 0x1200, 64), 0x1200);
        assert_eq!(shown_a64(0x1000, KIND_FAR, 28, 0, 48), 0x1000);
        assert_eq!(shown_a64(0x1000, KIND_COV_FAR, 64, 0, 64), 0x1000);
    }

    #[test]
    fn coverage_slots_and_scan_rows_round_trip() {
        let sha = [0x42u8; 32];
        let base = coverage_base(&sha);
        assert!(base < COVERAGE_SIZE as u32);
        assert_eq!(coverage_slot(&sha, 0), base);
        assert_eq!(coverage_slot(&sha, 1), (base + 1) & COVERAGE_MASK);
        assert_eq!(coverage_slot(&sha, COVERAGE_SIZE as u32), base);
        let row = pack_scan(0x1234_5678, 4);
        assert_eq!(scan_off(row), 0x1234_5678);
        assert_eq!(scan_kind(row), 4);
        let rej = pack_scan(0x1000, SCAN_REJECTED);
        assert_eq!(scan_off(rej), 0x1000);
        assert_eq!(scan_kind(rej), SCAN_REJECTED);
    }

    #[test]
    fn cmplog_layout_and_token_decoding() {
        assert_eq!(CMPLOG_MAP, 0x7fee_0000);
        assert_eq!(CMPLOG_SIZE, 65536);
        assert_eq!(CMPLOG_MAX_ENTRIES, 1023);
        assert_eq!(
            a64_cmplog_kind(A64_TRAP_CMPLOG_MEMCMP),
            Some(CMPLOG_KIND_MEMCMP)
        );
        assert_eq!(
            a64_cmplog_kind(A64_TRAP_CMPLOG_STRCMP),
            Some(CMPLOG_KIND_STRCMP)
        );
        assert_eq!(
            a64_cmplog_kind(A64_TRAP_CMPLOG_STRNCMP),
            Some(CMPLOG_KIND_STRNCMP)
        );
        assert_eq!(a64_cmplog_kind(A64_TRAP), None);
        assert_eq!(
            shown_a64(0x730, KIND_CMPLOG, A64_CMPLOG_PREFIX, 0, 0),
            0x730
        );
        assert_eq!(
            shown_a64(
                0x730,
                KIND_CMPLOG,
                A64_CMPLOG_PREFIX,
                0,
                A64_CMPLOG_PREFIX + 4
            ),
            0x734
        );

        let mut buf = [0u8; CMPLOG_HEADER_BYTES + 2 * CMPLOG_ENTRY_BYTES];
        // count = 2
        buf[4..8].copy_from_slice(&2u32.to_le_bytes());
        // Entry 0: differing "TOKEN1" vs "xxxxxx"
        let e0 = CMPLOG_HEADER_BYTES;
        buf[e0] = CMPLOG_KIND_MEMCMP;
        buf[e0 + 1] = 6;
        buf[e0 + 2] = 6;
        buf[e0 + 8..e0 + 14].copy_from_slice(b"TOKEN1");
        buf[e0 + 36..e0 + 42].copy_from_slice(b"xxxxxx");
        // Entry 1: equal strings (must be skipped)
        let e1 = CMPLOG_HEADER_BYTES + CMPLOG_ENTRY_BYTES;
        buf[e1] = CMPLOG_KIND_STRCMP;
        buf[e1 + 1] = 4;
        buf[e1 + 2] = 4;
        buf[e1 + 8..e1 + 12].copy_from_slice(b"SAME");
        buf[e1 + 36..e1 + 40].copy_from_slice(b"SAME");

        let mut seen = [0usize; 2];
        let mut n = 0usize;
        for_each_cmplog_token(&buf, |tok| {
            seen[n] = tok.len();
            if n == 0 {
                assert_eq!(tok, b"TOKEN1");
            } else {
                assert_eq!(tok, b"xxxxxx");
            }
            n += 1;
        });
        assert_eq!(n, 2);
        assert_eq!(seen, [6, 6]);
    }

    #[test]
    fn shown_handles_extreme_offsets_and_zero_len() {
        assert_eq!(shown(0x1000, 7, KIND_BEFORE, 10, 22, 0, u64::MAX), 0x1000);
        assert_eq!(shown(0x1000, 0, KIND_BEFORE, 10, 22, 0, 12), 0x1000);
        assert_eq!(shown(u64::MAX, 4, KIND_BEFORE, 10, 22, 0, 17), 3);
        assert_eq!(shown_a64(u64::MAX, KIND_COND, 0, 0, 4), 3);
        assert_eq!(shown_a64(0x1000, KIND_BEFORE, u64::MAX - 2, 0, 1), 0x1000);
    }
}
