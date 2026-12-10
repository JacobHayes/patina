//! Static auto-dictionary extraction and runtime CmpLog token decoding:
//! builds a compact, deterministic, priority-ranked set of fuzzing dictionary tokens
//! (`2..=32` bytes, capped at `MAX_TOKENS = 128` per image) from an ELF binary during plan
//! creation and stores it host-only in Plan v3 (`PLAN_FLAG_DICT`).
//!
//! Priority tiers (preserved in output order — NEVER alphabetically re-sorted):
//! 1. `.rodata` literals loaded right before a comparison call (`memcmp`, `strcmp`, `strncmp`,
//!    `bcmp`, etc., including `.plt` stubs) and printable ASCII constants compared by `cmp`/`subs`.
//! 2. Clean non-trivial binary constants compared by `cmp`/`subs` (filtering out small ints,
//!    powers of 2, repeated-byte/nibble masks, page-aligned offsets, and pointer-like noise).
//! 3. Multi-part (`movz`+`movk`) 4/8-byte printable ASCII magic constants.
//! 4. Clean short printable `.rodata` identifiers/keywords/delimiters (`2..=16` bytes, no spaces).
//! 5. Remaining clean `.rodata` strings (`<= 24` bytes) and clean non-trivial `cmp` immediates.

use super::elf::{self, Elf};
use std::collections::HashSet;

pub const MIN_TOKEN_LEN: usize = 2;
pub const MAX_TOKEN_LEN: usize = 32;
pub const MAX_TOKENS: usize = 128;

/// Soft per-tier cap while scanning large binaries (prevents millions of discarded `Vec<u8>`
/// allocations on 10+ MB `.text` images).
const TIER_SCAN_CAP: usize = 512;

/// Decode runtime CmpLog tokens (`2..=CMPLOG_VAL_MAX` bytes, deduplicated in arrival order,
/// capped at `MAX_TOKENS`) from a raw 64 KiB `CMPLOG_MAP` snapshot (`BatchWorker::cmplog_bytes`).
#[allow(dead_code)]
pub fn parse_cmplog_tokens(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out: Vec<Vec<u8>> = Vec::new();
    proto::plan::for_each_cmplog_token(buf, |tok| {
        if out.len() >= MAX_TOKENS {
            return;
        }
        if !seen.contains(tok) {
            let v = tok.to_vec();
            seen.insert(v.clone());
            out.push(v);
        }
    });
    out
}

#[derive(Default)]
struct Buckets {
    tier1_cmp_str: Vec<Vec<u8>>,
    tier2_cmp_bin: Vec<Vec<u8>>,
    tier3_ascii_imm: Vec<Vec<u8>>,
    tier4_rodata_short: Vec<Vec<u8>>,
    tier5_other: Vec<Vec<u8>>,
}

/// Extract a deterministic, deduplicated, priority-ranked static auto-dictionary from `elf`
/// (highest-signal tokens first, capped at `MAX_TOKENS = 128`).
pub fn extract(elf: &Elf) -> Vec<Vec<u8>> {
    let rodata = elf.rodata_sections();
    let cmp_targets = elf.compare_call_targets();
    let mut b = Buckets::default();

    match elf.machine {
        elf::EM_AARCH64 => extract_a64(elf, &rodata, &cmp_targets, &mut b),
        #[cfg(target_arch = "x86_64")]
        elf::EM_X86_64 => extract_x86(elf, &rodata, &cmp_targets, &mut b),
        _ => {}
    }

    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(MAX_TOKENS);
    for bucket in [
        b.tier1_cmp_str,
        b.tier2_cmp_bin,
        b.tier3_ascii_imm,
        b.tier4_rodata_short,
        b.tier5_other,
    ] {
        for tok in bucket {
            if out.len() >= MAX_TOKENS {
                return out;
            }
            if (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&tok.len()) && seen.insert(tok.clone()) {
                out.push(tok);
            }
        }
    }
    out
}

fn rodata_slice<'a>(rodata: &[(u64, &'a [u8])], va: u64) -> Option<&'a [u8]> {
    let i = rodata.partition_point(|&(a, _)| a <= va).checked_sub(1)?;
    let (base, bytes) = rodata[i];
    let off = (va - base) as usize;
    (off < bytes.len()).then(|| &bytes[off..])
}

/// True if every byte in `s` is printable ASCII (`0x20..=0x7e`) and `s` is not trivial whitespace
/// or single-byte repetition (`"   "`, `"AAAA"`, `"----"`, `"0000"`).
fn is_clean_printable(s: &[u8]) -> bool {
    if s.len() < MIN_TOKEN_LEN || !s.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return false;
    }
    let first = s[0];
    if s.iter().all(|&b| b == first) {
        return false;
    }
    let non_space = s.iter().filter(|&&b| b != b' ').count();
    non_space >= 2
}

/// True if `tok` looks like noisy runtime/compiler/debug/path metadata rather than a grammar token.
fn is_noise_string(tok: &[u8]) -> bool {
    if tok.contains(&b'%') || tok.contains(&b'\\') {
        return true;
    }
    // File paths, source refs, extensions.
    for pat in [
        b"src/" as &[u8],
        b"/home/",
        b"/usr/",
        b"/lib/",
        b"/etc/",
        b"/tmp/",
        b"/proc/",
        b"/dev/",
        b".rs",
        b".c",
        b".h",
        b".so",
        b"GLIBC_",
        b"GCC:",
        b"_ITM_",
        b"__gmon",
        b"__cxa_",
        b"__libc_",
        b"rustc",
        b"core::",
        b"alloc::",
        b"std::",
        b"panicked",
        b"assertion",
        b"fatal ",
        b"error:",
        b"http://",
        b"https://",
    ] {
        if tok.windows(pat.len()).any(|w| w == pat) {
            return true;
        }
    }
    // Reject long prose / log sentences (multiple spaces).
    let spaces = tok.iter().filter(|&&b| b == b' ').count();
    if spaces >= 3 || (spaces >= 1 && tok.len() > 20) {
        return true;
    }
    // Reject strings without any alphanumeric or common delimiter character.
    let has_useful = tok.iter().any(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'/' | b':'
                    | b'='
                    | b'{'
                    | b'}'
                    | b'['
                    | b']'
                    | b'<'
                    | b'>'
                    | b'|'
                    | b'@'
                    | b'$'
                    | b'#'
                    | b'.'
                    | b','
                    | b';'
            )
    });
    !has_useful
}

/// Extract a clean printable NUL-terminated token from `.rodata` (strict filtering for non-compare
/// references; looser `cmp_call` mode still rejects format strings and obvious noise).
fn cstr_token(s: &[u8], cmp_call: bool) -> Option<&[u8]> {
    let max_len = if cmp_call { MAX_TOKEN_LEN } else { 24 };
    let mut n = 0;
    while n < s.len() && n < max_len {
        let b = s[n];
        if b == 0 {
            break;
        }
        if !(0x20..=0x7e).contains(&b) {
            return None;
        }
        n += 1;
    }
    if n < MIN_TOKEN_LEN || (n == max_len && s.get(n) != Some(&0)) {
        return None;
    }
    let tok = &s[..n];
    if !is_clean_printable(tok) {
        return None;
    }
    if cmp_call {
        if tok.contains(&b'%') {
            return None;
        }
        return Some(tok);
    }
    if is_noise_string(tok) {
        return None;
    }
    Some(tok)
}

/// Convert an integer immediate of `width` bytes into its trimmed little-endian byte representation
/// (`2..=8` bytes), returning `None` if trivial, masked, repeated-byte, page-aligned, or pointer-like.
fn imm_bytes(v: u64, width: usize) -> Option<([u8; 8], usize, bool)> {
    if v < 0x100 || v == u64::MAX || v == u32::MAX as u64 || v == u16::MAX as u64 {
        return None;
    }
    if v.is_power_of_two() || v.wrapping_add(1).is_power_of_two() {
        return None;
    }
    if v & 0xfff == 0 {
        return None;
    }
    let bytes = v.to_le_bytes();
    let mut len = width.clamp(2, 8);
    while len > 2 && bytes[len - 1] == 0 {
        len -= 1;
    }
    let slice = &bytes[..len];
    // Reject all-identical bytes (e.g. 0x1111, 0x2222, 0x3333, 0x4444, 0xaaaa).
    if slice.iter().all(|&b| b == slice[0]) {
        return None;
    }
    let ascii = is_clean_printable(slice);
    if !ascii {
        // Reject pointer-like or huge bitmask values unless they are printable ASCII magic.
        if v >= (1u64 << 40) {
            return None;
        }
        // Reject simple low-byte-zero values like 0x2200, 0x1000, 0x8000.
        if slice[0] == 0 {
            return None;
        }
        // Reject tiny 12-bit/16-bit non-ASCII arithmetic constants (< 0x1000) unless printable.
        if v < 0x1000 {
            return None;
        }
    }
    Some((bytes, len, ascii))
}

fn push_rodata_candidate(b: &mut Buckets, slice: &[u8]) {
    if b.tier4_rodata_short.len() >= TIER_SCAN_CAP && b.tier5_other.len() >= TIER_SCAN_CAP {
        return;
    }
    let Some(tok) = cstr_token(slice, false) else {
        return;
    };
    if tok.len() <= 16 && !tok.contains(&b' ') {
        if b.tier4_rodata_short.len() < TIER_SCAN_CAP {
            b.tier4_rodata_short.push(tok.to_vec());
        }
    } else if b.tier5_other.len() < TIER_SCAN_CAP {
        b.tier5_other.push(tok.to_vec());
    }
}

fn extract_a64(elf: &Elf, rodata: &[(u64, &[u8])], cmp_targets: &[u64], b: &mut Buckets) {
    use super::a64::insn::{self, Flow, PcRel};

    for t in &elf.text {
        let bytes = elf.bytes(t);
        let mut adrp_reg: [Option<(u64, u64)>; 32] = [None; 32];
        // (pc, value, byte_width, has_movk)
        let mut mov_reg: [Option<(u64, u64, usize, bool)>; 32] = [None; 32];
        let mut recent_ro: Vec<(u64, u64)> = Vec::with_capacity(64);
        let mut recent_len: Option<(u64, usize)> = None;

        for (k, &chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let pc = t.addr + 4 * k as u64;
            let w = u32::from_le_bytes(chunk);

            // 1a. `cmp` / `cmn` immediate: `sf op 1 100010 sh imm12 Rn Rd=31`
            if w & 0x3f80_0000 == 0x3100_0000
                && (w & 0x1f) == 31
                && b.tier5_other.len() < TIER_SCAN_CAP
            {
                let sh = (w >> 22) & 1;
                let imm = ((w >> 10) & 0xfff) as u64;
                let val = if sh != 0 { imm << 12 } else { imm };
                if let Some((arr, len, ascii)) = imm_bytes(val, if sh != 0 { 4 } else { 2 }) {
                    if ascii && b.tier1_cmp_str.len() < TIER_SCAN_CAP {
                        b.tier1_cmp_str.push(arr[..len].to_vec());
                    } else if b.tier5_other.len() < TIER_SCAN_CAP {
                        b.tier5_other.push(arr[..len].to_vec());
                    }
                }
            }

            // 1b. `cmp` register (shifted or extended): `subs wzr/xzr, Rn, Rm`
            //     shifted:  `sf 1 1 01011 shift 0 Rm imm6 Rn 11111` -> mask 0x7f20_001f == 0x6b00_001f
            //     extended: `sf 1 1 01011 00    1 Rm opt  Rn 11111` -> mask 0x7fe0_001f == 0x6b20_001f
            if (w & 0x7f20_001f) == 0x6b00_001f || (w & 0x7fe0_001f) == 0x6b20_001f {
                let rn = ((w >> 5) & 0x1f) as usize;
                let rm = ((w >> 16) & 0x1f) as usize;
                for r in [rn, rm] {
                    if let Some((mpc, val, width, _)) = mov_reg[r] {
                        if pc.saturating_sub(mpc) <= 64 {
                            if let Some((arr, len, ascii)) = imm_bytes(val, width) {
                                if ascii {
                                    if b.tier1_cmp_str.len() < TIER_SCAN_CAP {
                                        b.tier1_cmp_str.push(arr[..len].to_vec());
                                    }
                                } else if b.tier2_cmp_bin.len() < TIER_SCAN_CAP {
                                    b.tier2_cmp_bin.push(arr[..len].to_vec());
                                }
                            }
                            mov_reg[r] = None;
                        }
                    }
                }
            }

            // 2. `movz` / `movk` 16/32/64-bit constants:
            //    movz: `sf 10 100101 hw imm16 Rd` -> mask `0x7f80_0000 == 0x5280_0000`
            //    movk: `sf 11 100101 hw imm16 Rd` -> mask `0x7f80_0000 == 0x7280_0000`
            let op_mov = w & 0x7f80_0000;
            if op_mov == 0x5280_0000 || op_mov == 0x7280_0000 {
                let rd = (w & 0x1f) as usize;
                let hw = (w >> 21) & 3;
                let imm16 = ((w >> 5) & 0xffff) as u64;
                if op_mov == 0x5280_0000 {
                    let val = imm16 << (hw * 16);
                    let width = ((hw + 1) * 2) as usize;
                    mov_reg[rd] = Some((pc, val, width, false));
                    if rd == 2
                        && hw == 0
                        && (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&(imm16 as usize))
                    {
                        recent_len = Some((pc, imm16 as usize));
                    }
                } else if let Some((prev_pc, prev_val, prev_w, _)) = mov_reg[rd] {
                    if pc.saturating_sub(prev_pc) <= 32 {
                        let shift = hw * 16;
                        let val = (prev_val & !(0xffffu64 << shift)) | (imm16 << shift);
                        let width = prev_w.max(((hw + 1) * 2) as usize);
                        mov_reg[rd] = Some((pc, val, width, true));
                        // Promote 4/8-byte printable ASCII `movz`+`movk` magics into tier 3
                        // (will still be promoted to tier 1 if immediately checked by `cmp`).
                        if width >= 4 && b.tier3_ascii_imm.len() < TIER_SCAN_CAP {
                            if let Some((arr, len, true)) = imm_bytes(val, width) {
                                b.tier3_ascii_imm.push(arr[..len].to_vec());
                            }
                        }
                    }
                }
            }

            // 3. `adrp` / `add` / `adr` references into `.rodata`
            match insn::pc_rel(pc, w) {
                Some(PcRel::Page { page, rd }) => {
                    adrp_reg[rd as usize] = Some((pc, page));
                }
                Some(PcRel::Addr(va)) => {
                    if let Some(slice) = rodata_slice(rodata, va) {
                        recent_ro.push((pc, va));
                        push_rodata_candidate(b, slice);
                    }
                }
                _ => {
                    if w & 0xff80_0000 == 0x9100_0000 {
                        let rn = ((w >> 5) & 0x1f) as usize;
                        if let Some((apc, page)) = adrp_reg[rn] {
                            if pc.saturating_sub(apc) <= 64 {
                                let imm = ((w >> 10) & 0xfff) as u64;
                                let imm = if (w >> 22) & 1 != 0 { imm << 12 } else { imm };
                                let va = page.wrapping_add(imm);
                                if let Some(slice) = rodata_slice(rodata, va) {
                                    recent_ro.push((pc, va));
                                    push_rodata_candidate(b, slice);
                                }
                            }
                        }
                    }
                }
            }

            // 4. Direct call to a comparison function (including `.plt` stubs): promote recent
            //    `.rodata` loads to Tier 1.
            if let Flow::Direct { target, link: true } = insn::flow(pc, w) {
                if cmp_targets.binary_search(&target).is_ok()
                    && b.tier1_cmp_str.len() < TIER_SCAN_CAP
                {
                    let exact_len = recent_len
                        .filter(|&(lpc, _)| pc.saturating_sub(lpc) <= 48)
                        .map(|(_, l)| l);
                    for &(rpc, va) in recent_ro.iter().rev() {
                        if pc.saturating_sub(rpc) > 64 {
                            break;
                        }
                        if let Some(slice) = rodata_slice(rodata, va) {
                            if let Some(len) = exact_len {
                                if slice.len() >= len
                                    && slice[..len].iter().any(|&x| x != 0 && x != 0xff)
                                {
                                    b.tier1_cmp_str.push(slice[..len].to_vec());
                                }
                            }
                            if let Some(tok) = cstr_token(slice, true) {
                                b.tier1_cmp_str.push(tok.to_vec());
                            }
                        }
                    }
                }
            }

            if recent_ro.len() > 64 {
                recent_ro.drain(..32);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn extract_x86(elf: &Elf, rodata: &[(u64, &[u8])], cmp_targets: &[u64], b: &mut Buckets) {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

    for t in &elf.text {
        let mut dec = Decoder::with_ip(64, elf.bytes(t), t.addr, DecoderOptions::NONE);
        let mut recent_ro: Vec<(u64, u64)> = Vec::with_capacity(64);
        let mut recent_len: Option<(u64, usize)> = None;
        while dec.can_decode() {
            let ins = dec.decode();
            if ins.is_invalid() {
                continue;
            }
            let pc = ins.ip();
            match ins.mnemonic() {
                Mnemonic::Cmp => {
                    for k in 0..ins.op_count() {
                        let (val, width) = match ins.op_kind(k) {
                            OpKind::Immediate16 => (ins.immediate(k), 2),
                            OpKind::Immediate32 | OpKind::Immediate32to64 => (ins.immediate(k), 4),
                            OpKind::Immediate64 => (ins.immediate(k), 8),
                            _ => continue,
                        };
                        if let Some((arr, len, ascii)) = imm_bytes(val, width) {
                            if ascii && b.tier1_cmp_str.len() < TIER_SCAN_CAP {
                                b.tier1_cmp_str.push(arr[..len].to_vec());
                            } else if !ascii && b.tier2_cmp_bin.len() < TIER_SCAN_CAP {
                                b.tier2_cmp_bin.push(arr[..len].to_vec());
                            }
                        }
                    }
                }
                Mnemonic::Mov => {
                    for k in 0..ins.op_count() {
                        let (val, width) = match ins.op_kind(k) {
                            OpKind::Immediate32 | OpKind::Immediate32to64 => {
                                let v = ins.immediate(k);
                                if matches!(ins.op0_register(), Register::RDX | Register::EDX)
                                    && (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&(v as usize))
                                {
                                    recent_len = Some((pc, v as usize));
                                }
                                (v, 4)
                            }
                            OpKind::Immediate64 => (ins.immediate(k), 8),
                            _ => continue,
                        };
                        if width >= 4 && b.tier3_ascii_imm.len() < TIER_SCAN_CAP {
                            if let Some((arr, len, true)) = imm_bytes(val, width) {
                                b.tier3_ascii_imm.push(arr[..len].to_vec());
                            }
                        }
                    }
                }
                Mnemonic::Lea if ins.is_ip_rel_memory_operand() => {
                    let va = ins.ip_rel_memory_address();
                    if let Some(slice) = rodata_slice(rodata, va) {
                        recent_ro.push((pc, va));
                        push_rodata_candidate(b, slice);
                    }
                }
                _ => {}
            }
            if ins.flow_control() == FlowControl::Call && ins.op0_kind() == OpKind::NearBranch64 {
                let target = ins.near_branch_target();
                if cmp_targets.binary_search(&target).is_ok()
                    && b.tier1_cmp_str.len() < TIER_SCAN_CAP
                {
                    let exact_len = recent_len
                        .filter(|&(lpc, _)| pc.saturating_sub(lpc) <= 48)
                        .map(|(_, l)| l);
                    for &(rpc, va) in recent_ro.iter().rev() {
                        if pc.saturating_sub(rpc) > 64 {
                            break;
                        }
                        if let Some(slice) = rodata_slice(rodata, va) {
                            if let Some(len) = exact_len {
                                if slice.len() >= len
                                    && slice[..len].iter().any(|&x| x != 0 && x != 0xff)
                                {
                                    b.tier1_cmp_str.push(slice[..len].to_vec());
                                }
                            }
                            if let Some(tok) = cstr_token(slice, true) {
                                b.tier1_cmp_str.push(tok.to_vec());
                            }
                        }
                    }
                }
            }
            if recent_ro.len() > 64 {
                recent_ro.drain(..32);
            }
        }
    }
}
