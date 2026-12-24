//! Language-agnostic function-start recovery for stripped binaries without `.eh_frame` or
//! relative relocations (Option A, issue #29).
//!
//! Starting from already-known anchors (`e_entry`, `.dynsym`/`.symtab`, `.eh_frame`, relative
//! relocations), walks reachable basic blocks and tracks constant `.text` addresses loaded into
//! registers within each basic block:
//!
//! 1. **Known callback ABI sites**: resolves `.rela.plt` (`JUMP_SLOT`), `.rela.dyn` (`GLOB_DAT`),
//!    and defined symbols for standard C/POSIX callback registrars (`__libc_start_main`,
//!    `pthread_create`, `thrd_create`, `atexit`, `__cxa_atexit`, `on_exit`, `pthread_once`,
//!    `pthread_key_create`, `qsort`, `qsort_r`, `bsearch`, `signal`, `bsd_signal`, `sysv_signal`)
//!    and promotes the callback argument register when it holds a valid `.text` address.
//! 2. **Same-block constant indirect calls/jumps**: promotes targets of `blr xN`/`br xN` (arm64)
//!    or `call rN`/`jmp rN` (x86_64) when `rN` was loaded from a constant `.text` address in the
//!    same basic block (e.g., arm64 Go's `main -> adrp+add+blr runtime.rt0_go`).
//!
//! Runs inside `Elf::parse_hashed`, so both the rewriter and the independent verifier see the
//! exact same anchors.
//!
//! Known limitations: callbacks stored in a struct (e.g., `sigaction`) and glibc's statically
//! linked `atexit` wrapper (which tail-calls `__cxa_atexit` and leaves no `atexit` symbol or
//! relocation in a stripped binary) are not recovered. Musl, dynamic, or unstripped `atexit`
//! calls and direct `__cxa_atexit` calls are recovered.

use super::{in_ranges, u16_at, u32_at, u64_at, Elf, Section, EM_AARCH64, EM_X86_64};
use std::collections::HashMap;

/// Callback argument indices (SysV x86_64 / AAPCS64 integer argument positions 0..=5) for known
/// C/POSIX runtime functions that take code pointers as arguments.
fn callback_arg_indices(sym_name: &str) -> Option<&'static [usize]> {
    let base = sym_name.split('@').next().unwrap_or(sym_name);
    match base {
        "__libc_start_main" => Some(&[0, 3, 4]),
        "pthread_create" => Some(&[2]),
        "thrd_create" => Some(&[1]),
        "atexit" | "__cxa_atexit" | "on_exit" => Some(&[0]),
        "pthread_once" | "pthread_key_create" => Some(&[1]),
        "qsort" | "qsort_r" => Some(&[3]),
        "bsearch" => Some(&[4]),
        "signal" | "bsd_signal" | "sysv_signal" | "__sysv_signal" => Some(&[1]),
        _ => None,
    }
}

struct CallbackTables {
    /// GOT slot virtual address -> callback argument indices (`JUMP_SLOT` / `GLOB_DAT`).
    got: HashMap<u64, &'static [usize]>,
    /// Direct call target virtual address (PLT stub or defined symbol) -> callback argument indices.
    direct: HashMap<u64, &'static [usize]>,
}

/// Resolve GOT slots and PLT/symbol entry addresses for known callback-taking functions.
fn resolve_callback_tables(elf: &Elf, secs: &[Section]) -> CallbackTables {
    let mut got: HashMap<u64, &'static [usize]> = HashMap::new();
    let mut direct: HashMap<u64, &'static [usize]> = HashMap::new();

    // 1. Defined symbols in .symtab / .dynsym (static binaries & internal wrappers).
    for s in secs {
        if !matches!(s.typ, 2 | 11) {
            continue;
        }
        let Some(strtab) = secs.get(s.link as usize) else {
            continue;
        };
        for k in 0..s.size / 24 {
            let o = s.off + k * 24;
            let (Ok(name_off), Ok(shndx), Ok(val)) = (
                u32_at(elf.data, o),
                u16_at(elf.data, o + 6),
                u64_at(elf.data, o + 8),
            ) else {
                continue;
            };
            if shndx == 0 || val == 0 || !elf.in_text(val) {
                continue;
            }
            let info = elf.data[o + 4];
            if !matches!(info & 0xf, 2 | 10) {
                continue;
            }
            if let Some(name) = cstr_at(elf.data, strtab.off.saturating_add(name_off as usize)) {
                if let Some(args) = callback_arg_indices(&name) {
                    direct.insert(val, args);
                }
            }
        }
    }

    // 2. Dynamic relocations: JUMP_SLOT and GLOB_DAT.
    let (jump_slot, glob_dat): (u64, u64) = if elf.machine == EM_AARCH64 {
        (1026, 1025)
    } else {
        (7, 6)
    };
    for s in secs {
        if s.typ != 4 || s.size < 24 {
            continue;
        }
        let Some(symtab) = secs.get(s.link as usize) else {
            continue;
        };
        let Some(strtab) = secs.get(symtab.link as usize) else {
            continue;
        };
        for k in 0..s.size / 24 {
            let o = s.off + k * 24;
            let (Ok(r_off), Ok(r_info)) = (u64_at(elf.data, o), u64_at(elf.data, o + 8)) else {
                continue;
            };
            let r_type = r_info & 0xffff_ffff;
            if r_type != jump_slot && r_type != glob_dat {
                continue;
            }
            let sym_idx = (r_info >> 32) as usize;
            let sym_off = symtab.off.saturating_add(sym_idx.saturating_mul(24));
            let Ok(name_off) = u32_at(elf.data, sym_off) else {
                continue;
            };
            if let Some(name) = cstr_at(elf.data, strtab.off.saturating_add(name_off as usize)) {
                if let Some(args) = callback_arg_indices(&name) {
                    got.insert(r_off, args);
                }
            }
        }
    }

    // 3. Map `.plt*` stubs to their GOT slots so direct `call foo@plt` / `bl foo@plt` matches.
    if !got.is_empty() {
        let shstr = secs
            .get(u16_at(elf.data, 0x3e).unwrap_or(0) as usize)
            .map(|s| s.off);
        for s in secs {
            if s.typ != 1 || s.flags & 6 != 6 || s.size == 0 || s.off + s.size > elf.data.len() {
                continue;
            }
            let sec_name = shstr
                .and_then(|t| elf.data.get(t.saturating_add(s.name as usize)..))
                .map(|n| &n[..n.iter().position(|&b| b == 0).unwrap_or(n.len())])
                .unwrap_or(b"");
            if !sec_name.starts_with(b".plt") {
                continue;
            }
            let bytes = &elf.data[s.off..s.off + s.size];
            if elf.machine == EM_AARCH64 {
                let nwords = bytes.len() / 4;
                let word = |idx: usize| -> u32 {
                    let o = idx * 4;
                    u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]])
                };
                for k in 0..nwords {
                    let w = word(k);
                    if w & 0x9f00_001f != 0x9000_0010 {
                        continue;
                    }
                    let pc = s.addr + 4 * k as u64;
                    let imm21 =
                        (((((w >> 5) & 0x7_ffff) << 2 | ((w >> 29) & 3)) as i64) << 43) >> 43;
                    let page = (pc & !0xfff).wrapping_add((imm21 << 12) as u64);
                    for j in 1..=2 {
                        if k + j >= nwords {
                            break;
                        }
                        let nw = word(k + j);
                        let got_va = if nw & 0xffc0_03ff == 0xf940_0211 {
                            Some(page.wrapping_add((((nw >> 10) & 0xfff) as u64) << 3))
                        } else if nw & 0xff80_03ff == 0x9100_0210 {
                            let imm = ((nw >> 10) & 0xfff) as u64;
                            let imm = if (nw >> 22) & 1 != 0 { imm << 12 } else { imm };
                            Some(page.wrapping_add(imm))
                        } else {
                            None
                        };
                        if let Some(va) = got_va {
                            if let Some(&args) = got.get(&va) {
                                let entry = if k > 0 && word(k - 1) == 0xd503_245f {
                                    pc - 4
                                } else {
                                    pc
                                };
                                direct.insert(entry, args);
                                break;
                            }
                        }
                    }
                }
            } else if elf.machine == EM_X86_64 {
                let mut i = 0;
                while i + 6 <= bytes.len() {
                    if bytes[i] == 0xff && bytes[i + 1] == 0x25 {
                        let disp = i32::from_le_bytes([
                            bytes[i + 2],
                            bytes[i + 3],
                            bytes[i + 4],
                            bytes[i + 5],
                        ]);
                        let pc = s.addr + i as u64;
                        let got_va = (pc + 6).wrapping_add(disp as i64 as u64);
                        if let Some(&args) = got.get(&got_va) {
                            // Step back over an optional `bnd` prefix (`0xf2`) and `endbr64`
                            // (`f3 0f 1e fa`) used in IBT/CET `.plt.sec` stubs.
                            let mut entry_off = i;
                            if entry_off >= 1 && bytes[entry_off - 1] == 0xf2 {
                                entry_off -= 1;
                            }
                            if entry_off >= 4
                                && bytes[entry_off - 4..entry_off] == [0xf3, 0x0f, 0x1e, 0xfa]
                            {
                                entry_off -= 4;
                            }
                            direct.insert(s.addr + entry_off as u64, args);
                            i += 6;
                            continue;
                        }
                    }
                    i += 1;
                }
            }
        }
    }

    CallbackTables { got, direct }
}

fn cstr_at(data: &[u8], off: usize) -> Option<String> {
    let raw = data.get(off..)?;
    let end = raw.iter().position(|&b| b == 0)?;
    (end > 0).then(|| String::from_utf8_lossy(&raw[..end]).into_owned())
}

/// Run Option A discovery starting from `seed_anchors` (already filtered to `elf.in_text`).
pub(super) fn discover(elf: &Elf, secs: &[Section], seed_anchors: &[u64]) -> Vec<u64> {
    let tables = resolve_callback_tables(elf, secs);
    match elf.machine {
        EM_AARCH64 => discover_a64(elf, seed_anchors, &tables),
        #[cfg(target_arch = "x86_64")]
        EM_X86_64 => discover_x86(elf, seed_anchors, &tables),
        #[cfg(not(target_arch = "x86_64"))]
        EM_X86_64 => vec![],
        _ => vec![],
    }
}

#[derive(Clone, Copy)]
enum A64Val {
    Page(u64),
    Addr(u64),
    Got(u64),
}

fn discover_a64(elf: &Elf, seed_anchors: &[u64], tables: &CallbackTables) -> Vec<u64> {
    use crate::rewrite::a64::insn::{self, Flow, Ind};

    let mut visited: Vec<Vec<bool>> = elf.text.iter().map(|t| vec![false; t.len / 4]).collect();
    let find = |a: u64| -> Option<(usize, usize)> {
        if !a.is_multiple_of(4) {
            return None;
        }
        let i = elf.text.partition_point(|t| t.addr <= a).checked_sub(1)?;
        let t = &elf.text[i];
        let o = a.wrapping_sub(t.addr);
        ((o / 4) < (t.len / 4) as u64).then_some((i, (o / 4) as usize))
    };
    let has_asm_data = !elf.asm_data.is_empty();
    let valid_target = |a: u64| -> bool {
        a.is_multiple_of(4) && elf.in_text(a) && (!has_asm_data || !in_ranges(&elf.asm_data, a))
    };

    let mut work: Vec<u64> = seed_anchors.to_vec();
    let mut callback_anchors: Vec<u64> = vec![];

    while let Some(mut a) = work.pop() {
        let Some((i, mut k)) = find(a) else {
            continue;
        };
        let nwords = visited[i].len();
        let bytes = elf.bytes(&elf.text[i]);
        let vis = &mut visited[i];
        let mut regs: [Option<A64Val>; 31] = [None; 31];
        while k < nwords {
            if vis[k] || (has_asm_data && in_ranges(&elf.asm_data, a)) {
                break;
            }
            let w = u32::from_le_bytes(bytes[4 * k..4 * k + 4].try_into().unwrap());
            let fl = insn::flow(a, w);
            if fl == Flow::Refused {
                break;
            }
            vis[k] = true;

            match fl {
                Flow::Direct { target, link } => {
                    if link {
                        if let Some(&arg_indices) = tables.direct.get(&target) {
                            for &idx in arg_indices {
                                if let Some(A64Val::Addr(cb)) = regs[idx] {
                                    if valid_target(cb) {
                                        callback_anchors.push(cb);
                                        work.push(cb);
                                    }
                                }
                            }
                        }
                        if valid_target(target) {
                            work.push(target);
                        }
                        // Clear caller-saved registers x0..=x18, x30.
                        regs[..19].fill(None);
                        regs[30] = None;
                    } else {
                        // Tail call to a known callback registrar (e.g., `b pthread_create@plt`).
                        if let Some(&arg_indices) = tables.direct.get(&target) {
                            for &idx in arg_indices {
                                if let Some(A64Val::Addr(cb)) = regs[idx] {
                                    if valid_target(cb) {
                                        callback_anchors.push(cb);
                                        work.push(cb);
                                    }
                                }
                            }
                        }
                        if valid_target(target) {
                            work.push(target);
                        }
                        break;
                    }
                }
                Flow::Cond { target, .. } => {
                    if valid_target(target) {
                        work.push(target);
                    }
                }
                Flow::Indirect(ind) => {
                    let rn = ((w >> 5) & 0x1f) as usize;
                    if matches!(ind, Ind::Call | Ind::Jump) && rn < 31 {
                        match regs[rn] {
                            Some(A64Val::Addr(target)) if valid_target(target) => {
                                callback_anchors.push(target);
                                work.push(target);
                            }
                            Some(A64Val::Got(got_va)) => {
                                if let Some(&arg_indices) = tables.got.get(&got_va) {
                                    for &idx in arg_indices {
                                        if let Some(A64Val::Addr(cb)) = regs[idx] {
                                            if valid_target(cb) {
                                                callback_anchors.push(cb);
                                                work.push(cb);
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if ind == Ind::Call {
                        regs[..19].fill(None);
                        regs[30] = None;
                    } else {
                        break;
                    }
                }
                Flow::Trap | Flow::Refused => break,
                Flow::Plain => {
                    update_a64_regs(a, w, &mut regs);
                }
            }
            k += 1;
            a += 4;
        }
    }

    callback_anchors.sort_unstable();
    callback_anchors.dedup();
    callback_anchors
}

fn update_a64_regs(pc: u64, w: u32, regs: &mut [Option<A64Val>; 31]) {
    use crate::rewrite::a64::insn::{self, PcRel};

    // Hints, NOP, barriers: no GP register writes.
    if w & 0xffff_e000 == 0xd503_2000 {
        return;
    }
    // `adr` / `adrp`
    if let Some(pcr) = insn::pc_rel(pc, w) {
        let rd = (w & 0x1f) as usize;
        match pcr {
            PcRel::Page { page, .. } => {
                if rd < 31 {
                    regs[rd] = Some(A64Val::Page(page));
                }
                return;
            }
            PcRel::Addr(addr) => {
                if rd < 31 {
                    regs[rd] = Some(A64Val::Addr(addr));
                }
                return;
            }
            PcRel::Read { .. } => {
                if rd < 31 {
                    regs[rd] = None;
                }
                return;
            }
        }
    }
    // `add xd, xn, #imm12[, lsl #12]`
    if w & 0xff80_0000 == 0x9100_0000 {
        let rd = (w & 0x1f) as usize;
        let rn = ((w >> 5) & 0x1f) as usize;
        if rd < 31 {
            let imm = ((w >> 10) & 0xfff) as u64;
            let imm = if (w >> 22) & 1 != 0 { imm << 12 } else { imm };
            regs[rd] = if rn < 31 {
                match regs[rn] {
                    Some(A64Val::Page(page)) => Some(A64Val::Addr(page.wrapping_add(imm))),
                    _ => None,
                }
            } else {
                None
            };
        }
        return;
    }
    // `ldr xd, [xn, #imm12*8]` (64-bit unsigned immediate load, e.g., GOT load)
    if w & 0xffc0_0000 == 0xf940_0000 {
        let rd = (w & 0x1f) as usize;
        let rn = ((w >> 5) & 0x1f) as usize;
        if rd < 31 {
            let off = (((w >> 10) & 0xfff) as u64) << 3;
            regs[rd] = if rn < 31 {
                match regs[rn] {
                    Some(A64Val::Page(page)) => Some(A64Val::Got(page.wrapping_add(off))),
                    _ => None,
                }
            } else {
                None
            };
        }
        return;
    }
    // `mov xd, xm` (`orr xd, xzr, xm`)
    if w & 0xffe0_ffe0 == 0xaa00_03e0 {
        let rd = (w & 0x1f) as usize;
        let rm = ((w >> 16) & 0x1f) as usize;
        if rd < 31 {
            regs[rd] = if rm < 31 { regs[rm] } else { None };
        }
        return;
    }
    // Load/store pair (`stp` / `ldp`): bit 29..25 = 1010x, bit 27 = 1, bit 26 = V.
    if w & 0x3a00_0000 == 0x2800_0000 {
        let is_simd = (w >> 26) & 1 != 0;
        let is_load = (w >> 22) & 1 != 0;
        let rn = ((w >> 5) & 0x1f) as usize;
        let wb = ((w >> 23) & 3) != 2 && ((w >> 23) & 3) != 0;
        if wb && rn < 31 {
            regs[rn] = None;
        }
        if is_load && !is_simd {
            let rt = (w & 0x1f) as usize;
            let rt2 = ((w >> 10) & 0x1f) as usize;
            if rt < 31 {
                regs[rt] = None;
            }
            if rt2 < 31 {
                regs[rt2] = None;
            }
        }
        return;
    }
    // Unsigned-immediate / unscaled single-register store (`str`/`strb`/`strh`/`stur`):
    // `size 111 V 01 00 ...` or `size 111 V 00 00 ...` (opc == 00).
    if w & 0x3b00_0000 == 0x3900_0000 && (w >> 22) & 3 == 0 {
        return;
    }
    if w & 0x3b20_0000 == 0x3800_0000 && (w >> 22) & 3 == 0 {
        let rn = ((w >> 5) & 0x1f) as usize;
        let wb = (w >> 10) & 3 != 0 && (w >> 10) & 3 != 2;
        if wb && rn < 31 {
            regs[rn] = None;
        }
        return;
    }
    // Any other instruction in the A64 Loads & Stores group (`op0 = x1x0`: pre/post-indexed
    // `ldr`, `ldxp`, `stxr`, LSE atomics, etc.) may write a base, second-target, or status
    // register outside `w & 0x1f`; conservatively drop all tracked registers.
    if (w >> 25) & 0b0101 == 0b0100 {
        regs.fill(None);
        return;
    }
    // Conservative fallback: any other instruction clears its `rd` field (`w & 0x1f`).
    let rd = (w & 0x1f) as usize;
    if rd < 31 {
        regs[rd] = None;
    }
}

#[cfg(target_arch = "x86_64")]
fn discover_x86(elf: &Elf, seed_anchors: &[u64], tables: &CallbackTables) -> Vec<u64> {
    use iced_x86::{
        Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
        OpAccess, OpKind, Register,
    };

    fn gp_index(r: Register) -> Option<usize> {
        match r.full_register() {
            Register::RAX => Some(0),
            Register::RCX => Some(1),
            Register::RDX => Some(2),
            Register::RBX => Some(3),
            Register::RSP => Some(4),
            Register::RBP => Some(5),
            Register::RSI => Some(6),
            Register::RDI => Some(7),
            Register::R8 => Some(8),
            Register::R9 => Some(9),
            Register::R10 => Some(10),
            Register::R11 => Some(11),
            Register::R12 => Some(12),
            Register::R13 => Some(13),
            Register::R14 => Some(14),
            Register::R15 => Some(15),
            _ => None,
        }
    }

    // SysV AMD64 integer argument register indices into `regs[16]`.
    const SYSV_ARGS: [usize; 6] = [7, 6, 2, 1, 8, 9]; // RDI, RSI, RDX, RCX, R8, R9
    const CALLER_SAVED: [usize; 9] = [0, 1, 2, 6, 7, 8, 9, 10, 11];

    let mut visited: Vec<Vec<bool>> = elf.text.iter().map(|t| vec![false; t.len]).collect();
    let find = |a: u64| -> Option<(usize, usize)> {
        let i = elf.text.partition_point(|t| t.addr <= a).checked_sub(1)?;
        let t = &elf.text[i];
        let o = a.wrapping_sub(t.addr) as usize;
        (o < t.len).then_some((i, o))
    };

    let mut decoders: Vec<Decoder<'_>> = elf
        .text
        .iter()
        .map(|t| Decoder::with_ip(64, elf.bytes(t), t.addr, DecoderOptions::NONE))
        .collect();
    let mut info_factory = InstructionInfoFactory::new();

    let mut work: Vec<u64> = seed_anchors.to_vec();
    let mut callback_anchors: Vec<u64> = vec![];

    let record_callbacks = |arg_indices: &[usize],
                            regs: &[Option<u64>; 16],
                            callback_anchors: &mut Vec<u64>,
                            work: &mut Vec<u64>| {
        for &idx in arg_indices {
            if let Some(&reg_idx) = SYSV_ARGS.get(idx) {
                if let Some(cb) = regs[reg_idx] {
                    if elf.in_text(cb) {
                        callback_anchors.push(cb);
                        work.push(cb);
                    }
                }
            }
        }
    };

    while let Some(mut a) = work.pop() {
        let Some((i, mut o)) = find(a) else {
            continue;
        };
        let sec_len = elf.text[i].len;
        let vis = &mut visited[i];
        let d = &mut decoders[i];
        if d.set_position(o).is_err() {
            continue;
        }
        d.set_ip(a);
        let mut regs: [Option<u64>; 16] = [None; 16];
        while o < sec_len {
            if vis[o] {
                break;
            }
            let ins: Instruction = d.decode();
            let ilen = ins.len();
            if ins.is_invalid() || o + ilen > sec_len {
                break;
            }
            vis[o] = true;

            match ins.flow_control() {
                FlowControl::Call => {
                    if ins.op0_kind() == OpKind::NearBranch64 {
                        let target = ins.near_branch_target();
                        if let Some(&arg_indices) = tables.direct.get(&target) {
                            record_callbacks(arg_indices, &regs, &mut callback_anchors, &mut work);
                        }
                        if elf.in_text(target) {
                            work.push(target);
                        }
                    }
                    for &r in &CALLER_SAVED {
                        regs[r] = None;
                    }
                }
                FlowControl::IndirectCall => {
                    if ins.is_ip_rel_memory_operand() {
                        let got_va = ins.ip_rel_memory_address();
                        if let Some(&arg_indices) = tables.got.get(&got_va) {
                            record_callbacks(arg_indices, &regs, &mut callback_anchors, &mut work);
                        }
                    } else if ins.op0_kind() == OpKind::Register {
                        if let Some(r) = gp_index(ins.op0_register()) {
                            if let Some(target) = regs[r] {
                                if elf.in_text(target) {
                                    callback_anchors.push(target);
                                    work.push(target);
                                }
                            }
                        }
                    }
                    for &r in &CALLER_SAVED {
                        regs[r] = None;
                    }
                }
                FlowControl::UnconditionalBranch => {
                    if ins.op0_kind() == OpKind::NearBranch64 {
                        let target = ins.near_branch_target();
                        if let Some(&arg_indices) = tables.direct.get(&target) {
                            record_callbacks(arg_indices, &regs, &mut callback_anchors, &mut work);
                        }
                        if elf.in_text(target) {
                            work.push(target);
                        }
                    }
                    break;
                }
                FlowControl::IndirectBranch => {
                    if ins.is_ip_rel_memory_operand() {
                        let got_va = ins.ip_rel_memory_address();
                        if let Some(&arg_indices) = tables.got.get(&got_va) {
                            record_callbacks(arg_indices, &regs, &mut callback_anchors, &mut work);
                        }
                    } else if ins.op0_kind() == OpKind::Register {
                        if let Some(r) = gp_index(ins.op0_register()) {
                            if let Some(target) = regs[r] {
                                if elf.in_text(target) {
                                    callback_anchors.push(target);
                                    work.push(target);
                                }
                            }
                        }
                    }
                    break;
                }
                FlowControl::ConditionalBranch => {
                    if ins.op0_kind() == OpKind::NearBranch64 {
                        let target = ins.near_branch_target();
                        if elf.in_text(target) {
                            work.push(target);
                        }
                    }
                }
                FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                _ if ins.mnemonic() == Mnemonic::Hlt => break,
                _ => {
                    // Track constant address loads into GP registers; clear any other written GP.
                    let mut handled = false;
                    if ins.mnemonic() == Mnemonic::Lea && ins.op0_kind() == OpKind::Register {
                        if let Some(rd) = gp_index(ins.op0_register()) {
                            if ins.is_ip_rel_memory_operand() {
                                regs[rd] = Some(ins.ip_rel_memory_address());
                                handled = true;
                            } else if elf.exec
                                && ins.memory_base() == Register::None
                                && ins.memory_index() == Register::None
                                && !matches!(ins.segment_prefix(), Register::FS | Register::GS)
                            {
                                regs[rd] = Some(ins.memory_displacement64());
                                handled = true;
                            }
                        }
                    } else if ins.mnemonic() == Mnemonic::Mov && ins.op0_kind() == OpKind::Register
                    {
                        if let Some(rd) = gp_index(ins.op0_register()) {
                            match ins.op1_kind() {
                                OpKind::Immediate32
                                | OpKind::Immediate32to64
                                | OpKind::Immediate64
                                    if elf.exec =>
                                {
                                    regs[rd] = Some(ins.immediate(1));
                                    handled = true;
                                }
                                OpKind::Register => {
                                    regs[rd] = gp_index(ins.op1_register()).and_then(|rs| regs[rs]);
                                    handled = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    if !handled {
                        let info = info_factory.info(&ins);
                        for ur in info.used_registers() {
                            if matches!(
                                ur.access(),
                                OpAccess::Write
                                    | OpAccess::CondWrite
                                    | OpAccess::ReadWrite
                                    | OpAccess::ReadCondWrite
                            ) {
                                if let Some(rd) = gp_index(ur.register()) {
                                    regs[rd] = None;
                                }
                            }
                        }
                    }
                }
            }
            o += ilen;
            a += ilen as u64;
        }
    }

    callback_anchors.sort_unstable();
    callback_anchors.dedup();
    callback_anchors
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ELF64 with `.plt`, `.text`, `.dynsym`, `.dynstr`, `.rela.plt`, `.shstrtab`.
    #[allow(clippy::too_many_arguments)]
    fn build_cb_elf(
        machine: u16,
        entry: u64,
        plt_va: u64,
        plt_bytes: &[u8],
        text_va: u64,
        text_bytes: &[u8],
        relocs: &[(&str, u64, u64)], // (sym_name, r_offset, r_type)
    ) -> Vec<u8> {
        let mut dynstr = vec![0u8];
        let mut dynsym = vec![0u8; 24]; // STN_UNDEF
        let mut rela = vec![];
        for (idx, &(name, r_off, r_type)) in relocs.iter().enumerate() {
            let name_off = dynstr.len() as u32;
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
            let mut sym = [0u8; 24];
            sym[0..4].copy_from_slice(&name_off.to_le_bytes());
            sym[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
            dynsym.extend_from_slice(&sym);

            let sym_idx = (idx + 1) as u64;
            let r_info = (sym_idx << 32) | (r_type & 0xffff_ffff);
            rela.extend_from_slice(&r_off.to_le_bytes());
            rela.extend_from_slice(&r_info.to_le_bytes());
            rela.extend_from_slice(&0u64.to_le_bytes());
        }

        let mut shstr = vec![0u8];
        let mut add_sh = |s: &[u8]| -> u32 {
            let o = shstr.len() as u32;
            shstr.extend_from_slice(s);
            shstr.push(0);
            o
        };
        let n_plt = add_sh(b".plt");
        let n_text = add_sh(b".text");
        let n_dynsym = add_sh(b".dynsym");
        let n_dynstr = add_sh(b".dynstr");
        let n_rela = add_sh(b".rela.plt");
        let n_shstr = add_sh(b".shstrtab");

        let phoff = 64usize;
        let phnum = 1usize;
        let mut buf = vec![0u8; phoff + phnum * 56];
        let align16 = |b: &mut Vec<u8>| {
            let rem = b.len() % 16;
            if rem != 0 {
                b.resize(b.len() + 16 - rem, 0);
            }
        };

        align16(&mut buf);
        let plt_off = buf.len();
        buf.extend_from_slice(plt_bytes);

        let text_pad = (text_va - plt_va) as usize - plt_bytes.len();
        buf.resize(buf.len() + text_pad, 0);
        let text_off = buf.len();
        buf.extend_from_slice(text_bytes);
        let load_filesz = buf.len() - plt_off;

        align16(&mut buf);
        let dynsym_off = buf.len();
        buf.extend_from_slice(&dynsym);
        let dynstr_off = buf.len();
        buf.extend_from_slice(&dynstr);
        align16(&mut buf);
        let rela_off = buf.len();
        buf.extend_from_slice(&rela);
        let shstr_off = buf.len();
        buf.extend_from_slice(&shstr);

        align16(&mut buf);
        let shoff = buf.len();

        let make_shdr =
            |name: u32, typ: u32, flags: u64, addr: u64, off: usize, size: usize, link: u32| {
                let mut s = [0u8; 64];
                s[0..4].copy_from_slice(&name.to_le_bytes());
                s[4..8].copy_from_slice(&typ.to_le_bytes());
                s[8..16].copy_from_slice(&flags.to_le_bytes());
                s[16..24].copy_from_slice(&addr.to_le_bytes());
                s[24..32].copy_from_slice(&(off as u64).to_le_bytes());
                s[32..40].copy_from_slice(&(size as u64).to_le_bytes());
                s[0x28..0x2c].copy_from_slice(&link.to_le_bytes());
                s
            };
        // 0: null, 1: .plt, 2: .text, 3: .dynsym (link=4), 4: .dynstr, 5: .rela.plt (link=3), 6: .shstrtab
        let shdrs = [
            [0u8; 64],
            make_shdr(n_plt, 1, 6, plt_va, plt_off, plt_bytes.len(), 0),
            make_shdr(n_text, 1, 6, text_va, text_off, text_bytes.len(), 0),
            make_shdr(n_dynsym, 11, 2, 0, dynsym_off, dynsym.len(), 4),
            make_shdr(n_dynstr, 3, 2, 0, dynstr_off, dynstr.len(), 0),
            make_shdr(n_rela, 4, 2, 0, rela_off, rela.len(), 3),
            make_shdr(n_shstr, 3, 0, 0, shstr_off, shstr.len(), 0),
        ];
        for s in &shdrs {
            buf.extend_from_slice(s);
        }

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&entry.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
        buf[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        buf[0x38..0x3a].copy_from_slice(&(phnum as u16).to_le_bytes());
        buf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        buf[0x3c..0x3e].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
        buf[0x3e..0x40].copy_from_slice(&6u16.to_le_bytes());

        // Single executable PT_LOAD covering .plt .. .text
        let p = phoff;
        buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[p + 8..p + 16].copy_from_slice(&(plt_off as u64).to_le_bytes());
        buf[p + 0x10..p + 0x18].copy_from_slice(&plt_va.to_le_bytes());
        buf[p + 0x20..p + 0x28].copy_from_slice(&(load_filesz as u64).to_le_bytes());
        buf[p + 0x28..p + 0x30].copy_from_slice(&(load_filesz as u64).to_le_bytes());
        buf[p + 0x30..p + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        buf
    }

    #[test]
    fn a64_recovers_libc_start_main_pthread_and_indirect_blr_targets() {
        use crate::rewrite::a64::insn;
        let plt_va = 0x40_1000u64;
        let text_va = 0x40_1100u64;
        let got_lsm = 0x41_0000u64;
        let got_pth = 0x41_0008u64;

        // Two PLT stubs: __libc_start_main@plt at plt_va, pthread_create@plt at plt_va+0x10.
        let mut plt = vec![0u8; 0x20];
        let put_w =
            |b: &mut [u8], off: usize, w: u32| b[off..off + 4].copy_from_slice(&w.to_le_bytes());
        // Stub 0 (plt_va): adrp x16, got_lsm; ldr x17, [x16, #0]; br x17
        put_w(&mut plt, 0, insn::adrp(16, plt_va, got_lsm).unwrap());
        put_w(&mut plt, 4, 0xf940_0211); // ldr x17, [x16, #0]
        put_w(&mut plt, 8, insn::br(17));
        // Stub 1 (plt_va+0x10): adrp x16, got_pth; ldr x17, [x16, #8]; br x17
        put_w(
            &mut plt,
            0x10,
            insn::adrp(16, plt_va + 0x10, got_pth).unwrap(),
        );
        put_w(&mut plt, 0x14, 0xf940_0611); // ldr x17, [x16, #8]
        put_w(&mut plt, 0x18, insn::br(17));

        let start_va = text_va;
        let main_va = text_va + 0x40;
        let thr_va = text_va + 0x80;
        let ind_va = text_va + 0xc0;

        let mut text = vec![0u8; 0x100];
        // _start: adrp x0, main_va; add x0, x0, lo12; bl __libc_start_main@plt; ret
        put_w(&mut text, 0x00, insn::adrp(0, start_va, main_va).unwrap());
        put_w(&mut text, 0x04, insn::add_lo12(0, 0, main_va));
        put_w(
            &mut text,
            0x08,
            insn::b(start_va + 8, plt_va, true).unwrap(),
        );
        put_w(&mut text, 0x0c, 0xd65f_03c0);

        // main: adrp x2, thr_va; stp x29, x30, [sp, #-16]!; add x2, x2, lo12; bl pthread_create@plt;
        //       adrp x2, ind_va; add x2, x2, lo12; blr x2; ret
        put_w(&mut text, 0x40, insn::adrp(2, main_va, thr_va).unwrap());
        put_w(&mut text, 0x44, 0xa9bf_7bfd); // stp x29, x30, [sp, #-16]! (interleaved!)
        put_w(&mut text, 0x48, insn::add_lo12(2, 2, thr_va));
        put_w(
            &mut text,
            0x4c,
            insn::b(main_va + 0x0c, plt_va + 0x10, true).unwrap(),
        );
        put_w(
            &mut text,
            0x50,
            insn::adrp(2, main_va + 0x10, ind_va).unwrap(),
        );
        put_w(&mut text, 0x54, insn::add_lo12(2, 2, ind_va));
        put_w(&mut text, 0x58, 0xd63f_0040); // blr x2
        put_w(&mut text, 0x5c, 0xd65f_03c0);

        // thr & ind: ret
        put_w(&mut text, 0x80, 0xd65f_03c0);
        put_w(&mut text, 0xc0, 0xd65f_03c0);

        let img = build_cb_elf(
            EM_AARCH64,
            start_va,
            plt_va,
            &plt,
            text_va,
            &text,
            &[
                ("__libc_start_main@GLIBC_2.34", got_lsm, 1026),
                ("pthread_create@GLIBC_2.34", got_pth, 1026),
            ],
        );
        let elf = Elf::parse(&img).expect("parse synthetic arm64 callback ELF");
        assert!(
            elf.anchors.contains(&main_va),
            "main recovered via __libc_start_main"
        );
        assert!(
            elf.anchors.contains(&thr_va),
            "thr recovered via pthread_create"
        );
        assert!(
            elf.anchors.contains(&ind_va),
            "ind recovered via adrp+add+blr"
        );
        assert_eq!(elf.callback_anchors, 3);
    }

    #[test]
    fn a64_unhandled_load_store_clears_stale_registers() {
        use crate::rewrite::a64::insn;
        let plt_va = 0x40_1000u64;
        let text_va = 0x40_1100u64;
        let plt = vec![0u8; 0x10];
        let start_va = text_va;
        let fake1_va = text_va + 0x40;
        let fake2_va = text_va + 0x80;

        let mut text = vec![0u8; 0xc0];
        let put_w =
            |b: &mut [u8], off: usize, w: u32| b[off..off + 4].copy_from_slice(&w.to_le_bytes());

        // Block 1: load fake1_va into x2, then post-indexed `ldr x1, [x2], #8` mutates x2,
        // then `blr x2`. Must NOT promote fake1_va.
        put_w(&mut text, 0x00, insn::adrp(2, start_va, fake1_va).unwrap());
        put_w(&mut text, 0x04, insn::add_lo12(2, 2, fake1_va));
        put_w(&mut text, 0x08, 0xf840_8441); // ldr x1, [x2], #8
        put_w(&mut text, 0x0c, 0xd63f_0040); // blr x2

        // Block 2: load fake2_va into x2, then `stxr w2, x1, [x3]` writes status into x2
        // (Rs in bits 20:16, not Rt in bits 4:0), then `blr x2`. Must NOT promote fake2_va.
        put_w(
            &mut text,
            0x10,
            insn::adrp(2, start_va + 0x10, fake2_va).unwrap(),
        );
        put_w(&mut text, 0x14, insn::add_lo12(2, 2, fake2_va));
        put_w(&mut text, 0x18, 0xc802_7c61); // stxr w2, x1, [x3]
        put_w(&mut text, 0x1c, 0xd63f_0040); // blr x2
        put_w(&mut text, 0x20, 0xd65f_03c0); // ret

        put_w(&mut text, 0x40, 0xd65f_03c0);
        put_w(&mut text, 0x80, 0xd65f_03c0);

        let img = build_cb_elf(EM_AARCH64, start_va, plt_va, &plt, text_va, &text, &[]);
        let elf = Elf::parse(&img).expect("parse synthetic arm64 stale-reg ELF");
        assert!(
            !elf.anchors.contains(&fake1_va),
            "post-indexed ldr must clear base register x2"
        );
        assert!(
            !elf.anchors.contains(&fake2_va),
            "stxr must clear status register x2"
        );
        assert_eq!(elf.callback_anchors, 0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_recovers_pthread_create_via_endbr64_bnd_plt_stub() {
        let plt_va = 0x40_1000u64;
        let text_va = 0x40_1100u64;
        let got_pth = 0x41_0000u64;

        // IBT/CET `.plt.sec`-style stub: `endbr64; bnd jmp qword ptr [rip + disp32]`
        // `f3 0f 1e fa f2 ff 25 <disp32>` (11 bytes, next RIP = plt_va + 11).
        let mut plt = vec![0x90u8; 0x10];
        plt[0..4].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa]);
        plt[4] = 0xf2;
        plt[5] = 0xff;
        plt[6] = 0x25;
        let plt_disp = (got_pth as i64 - (plt_va + 11) as i64) as i32;
        plt[7..11].copy_from_slice(&plt_disp.to_le_bytes());

        let start_va = text_va;
        let thr_va = text_va + 0x40;
        let mut text = vec![0x90u8; 0x80];
        // _start:
        //   ba <thr_va as u32>           ; mov edx, thr_va (arg2 for pthread_create)
        //   e8 <plt_va - (start_va+10)>  ; call pthread_create@plt
        //   c3                           ; ret
        text[0] = 0xba;
        text[1..5].copy_from_slice(&(thr_va as u32).to_le_bytes());
        text[5] = 0xe8;
        let call_rel = (plt_va as i64 - (start_va + 10) as i64) as i32;
        text[6..10].copy_from_slice(&call_rel.to_le_bytes());
        text[10] = 0xc3;
        text[0x40] = 0xc3; // thr: ret

        let img = build_cb_elf(
            EM_X86_64,
            start_va,
            plt_va,
            &plt,
            text_va,
            &text,
            &[("pthread_create@GLIBC_2.34", got_pth, 7)], // R_X86_64_JUMP_SLOT
        );
        let elf = Elf::parse(&img).expect("parse synthetic x86_64 bnd-PLT ELF");
        assert!(
            elf.anchors.contains(&thr_va),
            "thr recovered via endbr64+bnd pthread_create@plt"
        );
        assert_eq!(elf.callback_anchors, 1);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_recovers_libc_start_main_via_got_glob_dat_call() {
        let plt_va = 0x40_1000u64;
        let text_va = 0x40_1100u64;
        let got_lsm = 0x41_0000u64;
        let plt = vec![0x90u8; 0x10];

        let start_va = text_va;
        let main_va = text_va + 0x40;
        let mut text = vec![0x90u8; 0x80];
        // _start:
        //   bf <main_va as u32>           ; mov edi, main_va (5 bytes)
        //   ff 15 <got_lsm - (start+11)>  ; call qword ptr [rip + disp32] (6 bytes)
        //   c3                            ; ret
        text[0] = 0xbf;
        text[1..5].copy_from_slice(&(main_va as u32).to_le_bytes());
        text[5] = 0xff;
        text[6] = 0x15;
        let disp = (got_lsm as i64 - (start_va + 11) as i64) as i32;
        text[7..11].copy_from_slice(&disp.to_le_bytes());
        text[11] = 0xc3;
        text[0x40] = 0xc3; // main: ret

        let img = build_cb_elf(
            EM_X86_64,
            start_va,
            plt_va,
            &plt,
            text_va,
            &text,
            &[("__libc_start_main@GLIBC_2.34", got_lsm, 6)], // R_X86_64_GLOB_DAT
        );
        let elf = Elf::parse(&img).expect("parse synthetic x86_64 GOT-call ELF");
        assert!(
            elf.anchors.contains(&main_va),
            "main recovered via GOT __libc_start_main"
        );
        assert_eq!(elf.callback_anchors, 1);
    }
}
