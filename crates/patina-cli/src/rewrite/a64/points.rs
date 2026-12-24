//! Switch points on arm64 (DESIGN 2.6): every instruction is one word and `b` reaches ±128 MiB,
//! so every site's count goes in place, on the site itself: its word becomes `b T` (`bl T` for a
//! call, so the link register holds the program's own return address) and nothing but that
//! word changes. There is no interior boundary, so no group.
//!
//! ```text
//! site                          in the text      trampoline T
//! bl  f        (backward)       bl T             count; b f                     KIND_JUMP
//! b   L        (backward)       b  T             count; b L                     KIND_JUMP
//! b.cond, cbz, cbnz, tbz, tbnz  b  T             <same cond> C; b next          KIND_COND
//!              (backward)                        C: count; b L     (taken path only)
//! br  xN, braa...               b  T             count; br xN; b next           KIND_BEFORE
//! cas, swp, ldadd... (LSE)      b  T             count; <the atomic>; b next     KIND_BEFORE
//!
//! count:  stp  x16, x17, [sp, #-32]!     two scratch registers, saved below the stack pointer
//!         movz x16, #CELL >> 16, lsl 16  the cell (below 4 GiB, low 16 bits zero)
//!         ldr  x17, [x16]
//!         sub  x17, x17, #1              neither `sub` nor `cbz` writes the flags
//!         str  x17, [x16]
//!         cbz  x17, S
//!         ldp  x16, x17, [sp], #32
//! row:    ...
//! S:      ldp  x16, x17, [sp], #32       restored before the trap: a point sees the program's
//!         udf  #A64_TRAP                 registers exactly
//!         b    row
//! ```
//!
//! The save slot is 32 to 16 bytes below the stack pointer: Linux arm64 has no red zone (the
//! kernel writes a signal frame right below it), but Go keeps its caller's frame pointer in the
//! 8 bytes just below, which the slot leaves alone. A copied instruction runs after the
//! registers are restored; none is PC-relative (a conditional branch is re-aimed), and no
//! landing pad (`bti`, `paciasp`) is ever a site. No site is inside an exclusive pair (after a
//! load-exclusive, up to its store and retry, `proto::step`'s rule), nor a branch into one:
//! the count's stores would clear the exclusive monitor. Nor is any site on the way from a
//! failed store-exclusive back to its load: a store-exclusive fails now and then with no other
//! writer, and the program goes round once more, which a count there would count. Nor is any
//! word whose address code takes: it may read it.
//!
//! The save slot needs the stack pointer 16-byte aligned (Linux checks it on every access
//! through it): a loop that runs with it misaligned, which no compiler emits, gets `SIGBUS`.

use super::code::{Code, ADDR, PAIR, PROVEN, RETRY, TAINT};
use super::insn::{self, Flow, Ind, PcRel, X16};
use crate::rewrite::elf;
use crate::rewrite::plan::{CovSite, Site, CELL, NO_ALT_SLOT, PAGE};
use proto::plan::{
    coverage_slot, is_cmplog_kind, is_cov_only_kind, A64_CMPLOG_PREFIX, A64_CMPLOG_PREFIX_WORDS,
    A64_COND_FALL_COV, A64_COUNT, A64_COUNT_COV, A64_COV_ONLY, A64_TRAP, A64_TRAP_CMPLOG_MEMCMP,
    A64_TRAP_CMPLOG_STRCMP, A64_TRAP_CMPLOG_STRNCMP, CMPLOG_KIND_MEMCMP, CMPLOG_KIND_STRCMP,
    CMPLOG_KIND_STRNCMP, CMPLOG_MAP, COVERAGE_MAP, KIND_BEFORE, KIND_CMPLOG, KIND_COND,
    KIND_COV_COND, KIND_COV_FAR, KIND_COV_JUMP, KIND_FAR, KIND_JUMP, NO_TRAP,
};

pub use crate::rewrite::class::Class;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    InPlace,
    /// In a span a refusal tainted, or a word whose address code takes.
    Tainted,
    /// Inside an exclusive pair, a branch into one, or on the way back from a failed store.
    Exclusive,
    /// Out of reach of its trampoline (a `b` reaches ±128 MiB).
    Far,
}

pub const OUTCOMES: [&str; 5] = ["found", "in-place", "tainted", "exclusive", "far"];

impl Outcome {
    pub fn index(self) -> usize {
        match self {
            Outcome::InPlace => 1,
            Outcome::Tainted => 2,
            Outcome::Exclusive => 3,
            Outcome::Far => 4,
        }
    }
}

pub struct Choice {
    pub class: Class,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the tests find sites by address")
    )]
    pub addr: u64,
    pub outcome: Outcome,
}

/// The site class of the word `w` at `a`; when `coverage` is true, forward direct branches
/// and calls receive coverage-only kinds (`KIND_COV_JUMP` / `KIND_COV_COND`, no `CELL` decrement).
/// Direct branches/calls into `sdk_ranges` (`.text.patina_sdk*`) are skipped.
pub fn classify_with(
    a: u64,
    w: u32,
    coverage: bool,
    sdk_ranges: &[(u64, u64)],
) -> Option<(Class, u8)> {
    match insn::flow(a, w) {
        Flow::Direct { target, link } => {
            if elf::in_ranges(sdk_ranges, target) {
                return None;
            }
            let back = target <= a;
            if !back && !coverage {
                return None;
            }
            let class = if link {
                Class::BackCall
            } else {
                Class::BackBranch
            };
            let kind = if back { KIND_JUMP } else { KIND_COV_JUMP };
            Some((class, kind))
        }
        Flow::Cond {
            target,
            hinted: false,
        } => {
            if elf::in_ranges(sdk_ranges, target) {
                return None;
            }
            let back = target <= a;
            if !back && !coverage {
                return None;
            }
            let kind = if back { KIND_COND } else { KIND_COV_COND };
            Some((Class::BackBranch, kind))
        }
        Flow::Indirect(Ind::Jump) => Some((Class::IndirectJump, KIND_BEFORE)),
        Flow::Plain if insn::atomic(w) => Some((Class::Atomic, KIND_BEFORE)),
        _ => None,
    }
}

/// The count's words, at `t` (the start of the count), its `cbz` aimed at `s`.
pub fn count(t: u64, s: u64) -> [u32; 7] {
    [
        0xa9be_47f0, // stp x16, x17, [sp, #-32]!
        insn::movz_hi(X16, CELL),
        0xf940_0211, // ldr x17, [x16]
        0xd100_0631, // sub x17, x17, #1
        0xf900_0211, // str x17, [x16]
        insn::cbz_x17(t.wrapping_add(20), s),
        RESTORE,
    ]
}

/// The count's words with saturating edge-coverage increment at `cov_addr`
/// (`COVERAGE_MAP + slot`, 20-bit slot in 1 MiB map; 0 extra insns via `movz`/`movk`).
pub fn count_cov(t: u64, s: u64, cov_addr: u64) -> [u32; 13] {
    [
        0xa9be_47f0, // stp x16, x17, [sp, #-32]!
        insn::movz_hi16(X16, cov_addr),
        insn::movk_lo16(X16, cov_addr),
        0x3940_0211, // ldrb w17, [x16]
        0x1100_0631, // add w17, w17, #1
        0x4b51_2231, // sub w17, w17, w17, lsr #8 (saturates at 255, S=0 preserves NZCV)
        0x3900_0211, // strb w17, [x16]
        insn::movz_hi(X16, CELL),
        0xf940_0211, // ldr x17, [x16]
        0xd100_0631, // sub x17, x17, #1
        0xf900_0211, // str x17, [x16]
        insn::cbz_x17(t.wrapping_add(44), s),
        RESTORE,
    ]
}

/// Zero-stack coverage-only stub (16 words = 64 bytes): saturating edge increment at `cov_addr`,
/// preserving all registers, `TPIDR_EL0`, and NZCV flags, with NO `CELL` decrement, NO trap,
/// and ZERO writes below `sp`.
///
/// Uses `TPIDR_EL0` as a 6-instruction temporary while spilling `x16`/`x17` to the `CELL`
/// page (`CELL + 16`, `CELL + 24`) and restoring `TPIDR_EL0` from `CELL + 8` (`tls_shadow`,
/// kept synced by `patina-rt` on every guest entry and `SiteKind::SetTls` trap).
pub fn cov_only(cov_addr: u64) -> [u32; 16] {
    [
        0xd51b_d050,                    // msr  tpidr_el0, x16
        insn::movz_hi(X16, CELL),       // movz x16, #CELL>>16, lsl #16
        0xf900_0a11,                    // str  x17, [x16, #16]
        0xd53b_d051,                    // mrs  x17, tpidr_el0
        0xf900_0e11,                    // str  x17, [x16, #24]
        0xf940_0611,                    // ldr  x17, [x16, #8]
        0xd51b_d051,                    // msr  tpidr_el0, x17
        insn::movz_hi16(X16, cov_addr), // movz x16, #cov_hi, lsl #16
        insn::movk_lo16(X16, cov_addr), // movk x16, #cov_lo
        0x3940_0211,                    // ldrb w17, [x16]
        0x1100_0631,                    // add  w17, w17, #1
        0x4b51_2231,                    // sub  w17, w17, w17, lsr #8
        0x3900_0211,                    // strb w17, [x16]
        insn::movz_hi(X16, CELL),       // movz x16, #CELL>>16, lsl #16
        0xf940_0a11,                    // ldr  x17, [x16, #16]
        0xf940_0e10,                    // ldr  x16, [x16, #24]
    ]
}

/// Zero-stack, GPR/NZCV-preserving Runtime CmpLog prefix (15 words = 60 bytes):
/// saves `x16`/`x17` via `TPIDR_EL0` + `CELL+{8,16,24}`, checks `CMPLOG_MAP.traps < 1024`
/// (`lsr #10; cbnz +8`, zero NZCV writes), executes `udf #trap_word` (`A64_TRAP_CMPLOG_*`),
/// and restores `x16`/`x17`. Guarantees 100% guest GPR, stack, `TPIDR_EL0`, and NZCV parity.
pub fn cmplog_stub(trap_word: u32) -> [u32; 15] {
    [
        0xd51b_d050,                    // msr  tpidr_el0, x16
        insn::movz_hi(X16, CELL),       // movz x16, #CELL>>16, lsl #16
        0xf900_0a11,                    // str  x17, [x16, #16]
        0xd53b_d051,                    // mrs  x17, tpidr_el0
        0xf900_0e11,                    // str  x17, [x16, #24]
        0xf940_0611,                    // ldr  x17, [x16, #8]
        0xd51b_d051,                    // msr  tpidr_el0, x17
        insn::movz_hi(X16, CMPLOG_MAP), // movz x16, #CMPLOG_MAP>>16, lsl #16
        0xb940_0211,                    // ldr  w17, [x16]
        0x530a_7e31,                    // lsr  w17, w17, #10 (traps >= 1024?)
        0x3500_0051,                    // cbnz w17, +8 (skip udf when full)
        trap_word,                      // udf  #0x7075..#0x7077
        insn::movz_hi(X16, CELL),       // movz x16, #CELL>>16, lsl #16
        0xf940_0a11,                    // ldr  x17, [x16, #16]
        0xf940_0e10,                    // ldr  x16, [x16, #24]
    ]
}

/// Stack-allocated trampoline word buffer (max trampoline is `KIND_COV_COND` = 35 words <= 40),
/// avoiding millions of per-site heap allocations on large binaries.
pub(super) struct TrampBuf {
    words: [u32; 40],
    len: usize,
}

impl TrampBuf {
    #[inline]
    fn new() -> Self {
        Self {
            words: [0; 40],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, w: u32) {
        self.words[self.len] = w;
        self.len += 1;
    }

    #[inline]
    fn extend_slice(&mut self, s: &[u32]) {
        self.words[self.len..self.len + s.len()].copy_from_slice(s);
        self.len += s.len();
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[u32] {
        &self.words[..self.len]
    }
}

/// `ldp x16, x17, [sp], #32`.
pub const RESTORE: u32 = 0xa8c2_47f0;

/// Where trampolines go: from `after` (a page past the image) upward; with `before`, the
/// sites below its split address get theirs below its end (a page at or before the image's
/// start), downward, the highest site nearest.
#[derive(Clone, Copy)]
pub struct Place {
    pub after: u64,
    pub before: Option<(u64, u64)>,
}

/// Every site in address order with what became of it; the plan's site rows (in order of
/// their trampolines), patched words and the trampolines' span: `tramp` from `tramp_vaddr`
/// (a multiple of the page size; below the image when there are trampolines before it).
pub struct Emitted {
    pub choices: Vec<Choice>,
    pub sites: Vec<Site>,
    pub patched: Vec<(u64, [u8; 4])>,
    pub tramp_vaddr: u64,
    pub tramp: Vec<u8>,
    /// Host-only coverage site table (populated when `cov_sha.is_some()`, sorted by `addr`).
    pub cov_sites: Vec<CovSite>,
}

/// `far(site, target)`: whether a call or jump to `target` may go through `x16` (`KIND_FAR`)
/// when a `b` from its trampoline does not reach.
#[cfg_attr(not(test), allow(dead_code))]
pub fn emit(code: &Code, place: Place, far: &dyn Fn(u64, u64) -> bool) -> Emitted {
    emit_with_cmplog(code, place, None, &[], &[], far)
}

#[allow(dead_code)]
pub fn emit_with(
    code: &Code,
    place: Place,
    cov_sha: Option<&[u8; 32]>,
    sdk_ranges: &[(u64, u64)],
    far: &dyn Fn(u64, u64) -> bool,
) -> Emitted {
    emit_with_cmplog(code, place, cov_sha, sdk_ranges, &[], far)
}

pub fn emit_with_cmplog(
    code: &Code,
    place: Place,
    cov_sha: Option<&[u8; 32]>,
    sdk_ranges: &[(u64, u64)],
    cmplog_entries: &[(u64, u8)],
    far: &dyn Fn(u64, u64) -> bool,
) -> Emitted {
    let coverage = cov_sha.is_some();
    let mut choices = vec![];
    // (choice_idx, addr, word, kind, target_or_trap, taken_cov_addr, fall_cov_addr)
    // For `KIND_CMPLOG`, `choice_idx == usize::MAX` and `target_or_trap == Some(trap_word as u64)`.
    type TodoEntry = (usize, u64, u32, u8, Option<u64>, Option<u64>, Option<u64>);
    let mut todo: Vec<TodoEntry> = vec![];
    let mut next_ord = 0u32;
    let mut alloc_cov = |sha: Option<&[u8; 32]>| -> Option<u64> {
        let sha = sha?;
        let slot = coverage_slot(sha, next_ord);
        next_ord = next_ord.wrapping_add(1);
        Some(COVERAGE_MAP + slot as u64)
    };
    for (a, w) in code.proven() {
        let Some((class, kind)) = classify_with(a, w, coverage, sdk_ranges) else {
            continue;
        };
        let target = match insn::flow(a, w) {
            Flow::Direct { target, .. } | Flow::Cond { target, .. } => Some(target),
            _ => None,
        };
        // A word whose address code takes (`adr`, an `adrp` pair) may be read through it.
        let outcome = if code.flags(a) & (TAINT | ADDR) != 0 {
            Outcome::Tainted
        } else if code.flags(a) & (PAIR | RETRY) != 0
            || target.is_some_and(|t| code.flags(t) & PAIR != 0)
        {
            Outcome::Exclusive
        } else {
            let fall_cov = if matches!(kind, KIND_COND | KIND_COV_COND) {
                alloc_cov(cov_sha)
            } else {
                None
            };
            let taken_cov = alloc_cov(cov_sha);
            todo.push((choices.len(), a, w, kind, target, taken_cov, fall_cov));
            Outcome::InPlace
        };
        choices.push(Choice {
            class,
            addr: a,
            outcome,
        });
    }
    // Optional Runtime CmpLog hooks on compare-function entries (`.plt` stubs or static defs).
    for &(entry_va, cmp_kind) in cmplog_entries {
        let trap_word = match cmp_kind {
            CMPLOG_KIND_MEMCMP => A64_TRAP_CMPLOG_MEMCMP,
            CMPLOG_KIND_STRCMP => A64_TRAP_CMPLOG_STRCMP,
            CMPLOG_KIND_STRNCMP => A64_TRAP_CMPLOG_STRNCMP,
            _ => continue,
        };
        let mut a = entry_va;
        if code.word(a).is_some_and(insn::landing_pad) {
            a = a.wrapping_add(4);
        }
        let Some(w) = code.word(a) else { continue };
        let fl = code.flags(a);
        if fl & PROVEN == 0
            || fl & (TAINT | ADDR | PAIR | RETRY) != 0
            || insn::flow(a, w) != Flow::Plain
            || insn::atomic(w)
            || insn::landing_pad(w)
        {
            continue;
        }
        if !matches!(insn::pc_rel(a, w), None | Some(PcRel::Page { .. })) {
            continue;
        }
        if todo.iter().any(|x| x.1 == a) {
            continue;
        }
        todo.push((
            usize::MAX,
            a,
            w,
            KIND_CMPLOG,
            Some(trap_word as u64),
            None,
            None,
        ));
    }
    let split = place.before.map_or(0, |(_, s)| s);
    let mut made: Vec<(u64, TrampBuf, Site, u32, Option<CovSite>)> = Vec::with_capacity(todo.len());
    let mut make = |at: &mut u64,
                    up: bool,
                    &(i, a, w, kind, target, taken_cov, fall_cov): &(
        usize,
        u64,
        u32,
        u8,
        Option<u64>,
        Option<u64>,
        Option<u64>,
    )| {
        if kind == KIND_CMPLOG {
            let n = words(KIND_CMPLOG, false) * 4;
            let t = if up { *at } else { at.wrapping_sub(n) };
            if let Some((buf, site, patch)) = trampoline_cmplog(a, w, target.unwrap() as u32, t) {
                *at = if up { t + n } else { t };
                made.push((t, buf, site, patch, None));
            }
            return;
        }
        let far_kind = if kind == KIND_COV_JUMP {
            KIND_COV_FAR
        } else {
            KIND_FAR
        };
        let fits = |t: u64, far_row: bool| {
            trampoline_with_buf(
                a,
                w,
                if far_row { far_kind } else { kind },
                target,
                t,
                taken_cov,
                fall_cov,
            )
        };
        let far_ok =
            matches!(kind, KIND_JUMP | KIND_COV_JUMP) && target.is_some_and(|to| far(a, to));
        let mut got = None;
        for far_row in [false, true] {
            if far_row && !far_ok {
                break;
            }
            let k = if far_row { far_kind } else { kind };
            let n = words(k, taken_cov.is_some()) * 4;
            let t = if up { *at } else { at.wrapping_sub(n) };
            if let Some(x) = fits(t, far_row) {
                got = Some((t, n, x));
                break;
            }
        }
        match got {
            Some((t, n, (ws, site, patch))) => {
                *at = if up { t + n } else { t };
                let cov_site = taken_cov.map(|tc| CovSite {
                    addr: a,
                    slot: (tc - COVERAGE_MAP) as u32,
                    alt_slot: fall_cov.map_or(NO_ALT_SLOT, |fc| (fc - COVERAGE_MAP) as u32),
                });
                made.push((t, ws, site, patch, cov_site));
            }
            None => {
                if i < choices.len() {
                    choices[i].outcome = Outcome::Far;
                }
            }
        }
    };
    // Place compute sites closest to the image first, then coverage-only / cmplog sites, so
    // forward coverage trampolines never push a compute site out of ±128 MiB reach.
    let mut at = place.after;
    for aux_pass in [false, true] {
        for x in todo
            .iter()
            .filter(|x| x.1 >= split && (is_cov_only_kind(x.3) || is_cmplog_kind(x.3)) == aux_pass)
        {
            make(&mut at, true, x);
        }
    }
    let hi = at.next_multiple_of(PAGE);
    let mut lo = place.after;
    if let Some((end, _)) = place.before {
        let mut at = end;
        for aux_pass in [false, true] {
            for x in todo
                .iter()
                .filter(|x| {
                    x.1 < split && (is_cov_only_kind(x.3) || is_cmplog_kind(x.3)) == aux_pass
                })
                .rev()
            {
                make(&mut at, false, x);
            }
        }
        lo = at & !(PAGE - 1);
        made.sort_unstable_by_key(|m| m.0.wrapping_sub(lo));
    }
    let n_made = made.len();
    let mut e = Emitted {
        choices,
        sites: Vec::with_capacity(n_made),
        patched: Vec::with_capacity(n_made),
        tramp_vaddr: lo,
        tramp: vec![0; hi.wrapping_sub(lo) as usize],
        cov_sites: Vec::with_capacity(if coverage { n_made } else { 0 }),
    };
    for (t, ws, mut site, patch, cov_site) in made {
        let o = t.wrapping_sub(lo) as usize;
        for (k, &w) in ws.as_slice().iter().enumerate() {
            e.tramp[o + 4 * k..o + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
        }
        site.tramp = o as u32;
        e.patched.push((site.addr, patch.to_le_bytes()));
        e.sites.push(site);
        if let Some(cs) = cov_site {
            e.cov_sites.push(cs);
        }
    }
    e.patched.sort_unstable_by_key(|p| p.0);
    e.cov_sites.sort_unstable_by_key(|c| c.addr);
    e
}

/// Words of a trampoline of `kind`.
fn words(kind: u8, coverage: bool) -> u64 {
    let cov_w = proto::plan::A64_COV_ONLY_WORDS;
    match kind {
        KIND_CMPLOG => A64_CMPLOG_PREFIX_WORDS + 2,
        KIND_COV_JUMP => cov_w + 1,
        KIND_COV_FAR => cov_w + 3,
        KIND_COV_COND => (cov_w + 2) + cov_w + 1,
        _ => {
            let row = match kind {
                KIND_BEFORE => 2,
                KIND_FAR => 3,
                _ => 1,
            };
            let cond = if kind == KIND_COND {
                if coverage {
                    cov_w + 2
                } else {
                    2
                }
            } else {
                0
            };
            let cnt = if coverage { 13 } else { 7 };
            cond + cnt + row + 3
        }
    }
}

/// Build a `KIND_CMPLOG` trampoline at `t` for a plain (or `adrp`) instruction `w` at `a`.
fn trampoline_cmplog(a: u64, w: u32, trap_word: u32, t: u64) -> Option<(TrampBuf, Site, u32)> {
    let mut out = TrampBuf::new();
    out.extend_slice(&cmplog_stub(trap_word));
    let r = t.wrapping_add(A64_CMPLOG_PREFIX);
    let copied = match insn::pc_rel(a, w) {
        None => w,
        Some(PcRel::Page { page, rd }) => insn::adrp(rd, r, page)?,
        _ => return None,
    };
    out.push(copied);
    out.push(insn::b(r.wrapping_add(4), a + 4, false)?);
    debug_assert_eq!(out.len as u64, words(KIND_CMPLOG, false));
    let patch = insn::b(a, t, false)?;
    let site = Site {
        addr: a,
        len: 4,
        kind: KIND_CMPLOG,
        tramp: 0,
        tramp_len: 4 * out.len as u16,
        trap: NO_TRAP,
        copy: A64_CMPLOG_PREFIX as u16,
    };
    Some((out, site, patch))
}

/// The trampoline at `t` for the site `w` at `a` of `kind`: its words, its row, and the word
/// that replaces the site. None when a branch would not reach.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn trampoline(
    a: u64,
    w: u32,
    kind: u8,
    target: Option<u64>,
    t: u64,
) -> Option<(Vec<u32>, Site, u32)> {
    trampoline_with_buf(a, w, kind, target, t, None, None)
        .map(|(b, s, p)| (b.as_slice().to_vec(), s, p))
}

#[cfg(test)]
#[allow(dead_code)]
pub(super) fn trampoline_with(
    a: u64,
    w: u32,
    kind: u8,
    target: Option<u64>,
    t: u64,
    taken_cov: Option<u64>,
    fall_cov: Option<u64>,
) -> Option<(Vec<u32>, Site, u32)> {
    trampoline_with_buf(a, w, kind, target, t, taken_cov, fall_cov)
        .map(|(b, s, p)| (b.as_slice().to_vec(), s, p))
}

fn trampoline_with_buf(
    a: u64,
    w: u32,
    kind: u8,
    target: Option<u64>,
    t: u64,
    taken_cov: Option<u64>,
    fall_cov: Option<u64>,
) -> Option<(TrampBuf, Site, u32)> {
    let mut out = TrampBuf::new();
    if matches!(kind, KIND_COND | KIND_COV_COND) {
        if let Some(fall_addr) = fall_cov {
            out.push(insn::cond_to(w, t, t.wrapping_add(A64_COND_FALL_COV))?);
            out.extend_slice(&cov_only(fall_addr));
            out.push(insn::b(t.wrapping_add(4 + A64_COV_ONLY), a + 4, false)?);
        } else {
            out.push(insn::cond_to(w, t, t.wrapping_add(8))?);
            out.push(insn::b(t.wrapping_add(4), a + 4, false)?);
        }
    }
    let c = t.wrapping_add(4 * out.len as u64);
    let cov_only_site = is_cov_only_kind(kind);
    let r = c.wrapping_add(if cov_only_site {
        A64_COV_ONLY
    } else if taken_cov.is_some() {
        A64_COUNT_COV
    } else {
        A64_COUNT
    });
    let mut row = [0u32; 3];
    let row_len = match kind {
        KIND_BEFORE => {
            row[0] = w;
            row[1] = insn::b(r.wrapping_add(4), a + 4, false)?;
            2
        }
        KIND_FAR | KIND_COV_FAR => {
            let to = target?;
            row[0] = insn::adrp(X16, r, to)?;
            row[1] = insn::add_lo12(X16, X16, to);
            row[2] = insn::br(X16);
            3
        }
        _ => {
            row[0] = insn::b(r, target?, false)?;
            1
        }
    };
    let trap = if cov_only_site {
        out.extend_slice(&cov_only(taken_cov?));
        out.extend_slice(&row[..row_len]);
        NO_TRAP
    } else {
        let s = r.wrapping_add(4 * row_len as u64);
        if let Some(cov_addr) = taken_cov {
            out.extend_slice(&count_cov(c, s, cov_addr));
        } else {
            out.extend_slice(&count(c, s));
        }
        out.extend_slice(&row[..row_len]);
        out.extend_slice(&[RESTORE, A64_TRAP, insn::b(s.wrapping_add(8), r, false)?]);
        s.wrapping_add(4).wrapping_sub(t) as u16
    };
    debug_assert_eq!(out.len as u64, words(kind, taken_cov.is_some()));
    let link = matches!(insn::flow(a, w), Flow::Direct { link: true, .. });
    let patch = insn::b(a, t, link)?;
    let site = Site {
        addr: a,
        len: 4,
        kind,
        tramp: 0,
        tramp_len: 4 * out.len as u16,
        trap,
        copy: r.wrapping_sub(t) as u16,
    };
    Some((out, site, patch))
}
