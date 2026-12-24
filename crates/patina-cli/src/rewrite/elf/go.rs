//! Function starts from Go's `.gopclntab` (`runtime/symtab.go`, `cmd/link/internal/ld/pcln.go`).
//!
//! Supports:
//! - Go 1.20–1.25 directly via `pcHeader.textStart` (or its `R_*_RELATIVE` relocation in PIE,
//!   including `.data.rel.ro.gopclntab` for internal PIE and `.gopclntab` merged into
//!   `.data.rel.ro` for external PIE).
//! - Go 1.26+ (where `pcHeader.textStart == 0`) without hardcoding `runtime.moduledata` word
//!   indices: bounded Go slice-header matching `(ftab_va, nfunc + 1, nfunc + 1)` with a nearby
//!   `pcHeader` pointer and exact `(minpc, maxpc)` span `(base + first_off, base + end_off)`,
//!   applying `R_*_RELATIVE` addends when resolving PIE module pointers.
//!
//! Never fails silently: if `.gopclntab` carries a recognized Go magic but function starts
//! cannot be recovered, returns a [`GoWarning`] surfaced in `result.json`.

use super::{u32_at, u64_at, Elf, Section, EM_AARCH64};
use std::collections::HashMap;
use std::ops::Range;

/// Go 1.20+ `.gopclntab` magic (`runtime/symtab.go`).
const GO_MAGIC_120: u32 = 0xffff_fff1;
/// Pre-Go 1.20 `.gopclntab` magics (Go 1.18–1.19, 1.16–1.17, 1.2–1.15).
const GO_LEGACY_MAGICS: [u32; 3] = [0xffff_fff0, 0xffff_fffa, 0xffff_fffb];

/// Fixed prefix size of `runtime._func` in Go 1.20+.
const FUNC_SIZE: usize = 44;

/// Bounded backward word window before `(ftab_va, n+1, n+1)` to find `moduledata.pcHeader`.
const MODULE_BACK_WORDS: usize = 32;
/// Bounded forward word window after `(ftab_va, n+1, n+1)` to find `(minpc, maxpc)`.
const MODULE_FWD_WORDS: usize = 16;

/// Candidate ELF sections that may hold `runtime.firstmoduledata`.
const MODULE_SECTIONS: [&[u8]; 3] = [b".go.module", b".noptrdata", b".data.rel.ro"];

const R_X86_64_RELATIVE: u64 = 8;
const R_AARCH64_RELATIVE: u64 = 1027;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoWarning {
    UnsupportedMagic(u32),
    SectionLayout,
    MalformedTable,
    TextStartUnresolved,
    TextStartAmbiguous,
}

impl GoWarning {
    pub fn count_key(self) -> &'static str {
        match self {
            Self::UnsupportedMagic(_) => "go-pclntab-warn.unsupported-magic",
            Self::SectionLayout => "go-pclntab-warn.section-layout",
            Self::MalformedTable => "go-pclntab-warn.malformed-table",
            Self::TextStartUnresolved => "go-pclntab-warn.text-start-unresolved",
            Self::TextStartAmbiguous => "go-pclntab-warn.text-start-ambiguous",
        }
    }

    pub fn count_val(self) -> u64 {
        match self {
            Self::UnsupportedMagic(m) => m as u64,
            _ => 1,
        }
    }

    /// Decode a warning entry from `plan.counts` into a human-readable diagnostic for
    /// `result.json` and `patina __rewrite`.
    pub fn from_count(key: &str, val: u64) -> Option<String> {
        let msg = match key {
            "go-pclntab-warn.unsupported-magic" => {
                format!(
                    "go .gopclntab: unsupported pclntab magic {val:#010x} (requires Go 1.20+)"
                )
            }
            "go-pclntab-warn.section-layout" => {
                "go .gopclntab: unexpected ELF section layout; skipping Go function starts".into()
            }
            "go-pclntab-warn.malformed-table" => {
                "go .gopclntab: malformed Go 1.20+ pcHeader or functab; skipping Go function starts"
                    .into()
            }
            "go-pclntab-warn.text-start-unresolved" => {
                "go .gopclntab: failed to resolve textStart (pcHeader.textStart == 0 and no matching moduledata)"
                    .into()
            }
            "go-pclntab-warn.text-start-ambiguous" => {
                "go .gopclntab: ambiguous textStart candidates; skipping Go function starts".into()
            }
            _ => return None,
        };
        Some(msg)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoPclntab {
    Absent,
    Ok(Vec<u64>),
    Warning(GoWarning),
}

struct ParsedTable {
    header_text: u64,
    pcln_off: u64,
    entryoffs: Vec<u32>,
    end_off: u64,
}

fn is_file_backed(elf: &Elf, s: &Section) -> bool {
    if s.typ != 1 || s.flags & 2 == 0 || s.size == 0 {
        return false;
    }
    let Some(end_va) = s.addr.checked_add(s.size as u64 - 1) else {
        return false;
    };
    elf.file_offset(s.addr) == Some(s.off) && elf.file_offset(end_va) == Some(s.off + s.size - 1)
}

/// Collect `R_*_RELATIVE` relocations (`r_offset -> r_addend`) from allocated `SHT_RELA`
/// sections. Empty for `ET_EXEC` images without dynamic relative relocations.
fn collect_relative_relocs(elf: &Elf, secs: &[Section]) -> HashMap<u64, u64> {
    let mut map = HashMap::new();
    let rel_type = if elf.machine == EM_AARCH64 {
        R_AARCH64_RELATIVE
    } else {
        R_X86_64_RELATIVE
    };
    for s in secs {
        if s.typ != 4 || s.flags & 2 == 0 || s.size < 24 {
            continue;
        }
        for k in 0..s.size / 24 {
            let o = s.off + k * 24;
            let (Ok(r_off), Ok(r_info), Ok(r_add)) = (
                u64_at(elf.data, o),
                u64_at(elf.data, o + 8),
                u64_at(elf.data, o + 16),
            ) else {
                break;
            };
            if (r_info & 0xffff_ffff) == rel_type && (r_add as i64) >= 0 {
                map.insert(r_off, r_add);
            }
        }
    }
    map
}

/// Find an embedded Go 1.20+ `pcHeader` inside `.data.rel.ro` (used by externally linked PIE
/// binaries built with Go 1.20–1.25 where the linker merges `.gopclntab` into `.data.rel.ro`).
fn find_embedded_in_relro(
    sec_bytes: &[u8],
    sec_addr: u64,
    quantum: u8,
) -> Result<Option<(u64, ParsedTable)>, GoWarning> {
    let needle = [0xf1, 0xff, 0xff, 0xff, 0, 0, quantum, 8];
    let mut found: Option<(u64, ParsedTable)> = None;
    let mut off = 0usize;
    while off + 72 <= sec_bytes.len() {
        if sec_bytes[off..off + 8] == needle {
            if let Ok(table) = parse_table(&sec_bytes[off..], quantum) {
                let Some(va) = sec_addr.checked_add(off as u64) else {
                    return Err(GoWarning::SectionLayout);
                };
                if found.is_some() {
                    return Err(GoWarning::TextStartAmbiguous);
                }
                found = Some((va, table));
            }
        }
        off += 8;
    }
    Ok(found)
}

pub(super) fn starts<'s>(
    elf: &Elf,
    secs: &'s [Section],
    find: impl Fn(&[u8]) -> Option<&'s Section>,
) -> GoPclntab {
    let quantum: u8 = if elf.machine == EM_AARCH64 { 4 } else { 1 };

    let (pcln_addr, table) = if let Some(pcln) =
        find(b".gopclntab").or_else(|| find(b".data.rel.ro.gopclntab"))
    {
        let Some(pcln_bytes) = elf.data.get(pcln.off..pcln.off.saturating_add(pcln.size)) else {
            return GoPclntab::Absent;
        };
        let Ok(magic) = u32_at(pcln_bytes, 0) else {
            return GoPclntab::Absent;
        };
        if GO_LEGACY_MAGICS.contains(&magic) {
            return GoPclntab::Warning(GoWarning::UnsupportedMagic(magic));
        }
        if magic != GO_MAGIC_120 {
            return GoPclntab::Absent;
        }
        if !is_file_backed(elf, pcln) || pcln.flags & 4 != 0 {
            return GoPclntab::Warning(GoWarning::SectionLayout);
        }
        match parse_table(pcln_bytes, quantum) {
            Ok(t) => (pcln.addr, t),
            Err(w) => return GoPclntab::Warning(w),
        }
    } else if let Some(relro) = find(b".data.rel.ro") {
        if !is_file_backed(elf, relro) || relro.flags & 4 != 0 {
            return GoPclntab::Absent;
        }
        let relro_bytes = &elf.data[relro.off..relro.off + relro.size];
        match find_embedded_in_relro(relro_bytes, relro.addr, quantum) {
            Ok(Some(found)) => found,
            Ok(None) => return GoPclntab::Absent,
            Err(w) => return GoPclntab::Warning(w),
        }
    } else {
        return GoPclntab::Absent;
    };

    let Some(text) = find(b".text") else {
        return GoPclntab::Warning(GoWarning::SectionLayout);
    };
    if !is_file_backed(elf, text) || text.flags & 4 == 0 {
        return GoPclntab::Warning(GoWarning::SectionLayout);
    }
    let Some(text_end) = text.addr.checked_add(text.size as u64) else {
        return GoPclntab::Warning(GoWarning::SectionLayout);
    };
    let text_range = text.addr..text_end;

    let relocs = if elf.exec {
        HashMap::new()
    } else {
        collect_relative_relocs(elf, secs)
    };

    let mut module_slices: Vec<(u64, &[u8])> = Vec::new();
    for &sec_name in &MODULE_SECTIONS {
        if let Some(s) = find(sec_name) {
            if is_file_backed(elf, s) && s.flags & 4 == 0 {
                module_slices.push((s.addr, &elf.data[s.off..s.off + s.size]));
            }
        }
    }

    finish(
        &table,
        pcln_addr,
        &module_slices,
        &relocs,
        quantum as u64,
        &text_range,
    )
}

fn finish(
    table: &ParsedTable,
    pcln_addr: u64,
    module_slices: &[(u64, &[u8])],
    relocs: &HashMap<u64, u64>,
    quantum: u64,
    text: &Range<u64>,
) -> GoPclntab {
    let base = match resolve_text_start(table, pcln_addr, module_slices, relocs, quantum, text) {
        Ok(b) => b,
        Err(w) => return GoPclntab::Warning(w),
    };
    let pcs = table
        .entryoffs
        .iter()
        .map(|&off| base + off as u64)
        .collect();
    GoPclntab::Ok(pcs)
}

fn parse_table(data: &[u8], quantum: u8) -> Result<ParsedTable, GoWarning> {
    if data.len() < 72 || data[..8] != [0xf1, 0xff, 0xff, 0xff, 0, 0, quantum, 8] {
        return Err(GoWarning::MalformedTable);
    }
    let nfunc = u64_at(data, 8).map_err(|_| GoWarning::MalformedTable)?;
    let n = usize::try_from(nfunc).map_err(|_| GoWarning::MalformedTable)?;
    let header_text = u64_at(data, 24).map_err(|_| GoWarning::MalformedTable)?;
    let pcln_off = u64_at(data, 64).map_err(|_| GoWarning::MalformedTable)?;
    let pcln_off_usize = usize::try_from(pcln_off).map_err(|_| GoWarning::MalformedTable)?;
    let entries = data
        .get(pcln_off_usize..)
        .ok_or(GoWarning::MalformedTable)?;
    let index_bytes = n
        .checked_mul(8)
        .and_then(|v| v.checked_add(4))
        .ok_or(GoWarning::MalformedTable)?;
    if pcln_off < 72 || n == 0 || index_bytes > entries.len() {
        return Err(GoWarning::MalformedTable);
    }

    let end_off = u32_at(entries, n * 8).map_err(|_| GoWarning::MalformedTable)? as u64;
    let mut entryoffs = Vec::with_capacity(n);
    let mut next_func = index_bytes;
    for i in 0..n {
        let pc = u32_at(entries, i * 8).map_err(|_| GoWarning::MalformedTable)?;
        let func = u32_at(entries, i * 8 + 4).map_err(|_| GoWarning::MalformedTable)? as usize;
        let next_pc = u32_at(entries, (i + 1) * 8).map_err(|_| GoWarning::MalformedTable)?;
        if !pc.is_multiple_of(quantum as u32)
            || pc >= next_pc
            || !func.is_multiple_of(4)
            || func < next_func
            || func
                .checked_add(FUNC_SIZE)
                .is_none_or(|e| e > entries.len())
            || u32_at(entries, func).map_err(|_| GoWarning::MalformedTable)? != pc
        {
            return Err(GoWarning::MalformedTable);
        }
        next_func = func + FUNC_SIZE;
        entryoffs.push(pc);
    }

    Ok(ParsedTable {
        header_text,
        pcln_off,
        entryoffs,
        end_off,
    })
}

fn valid_base(base: u64, end_off: u64, quantum: u64, text: &Range<u64>) -> bool {
    base.is_multiple_of(quantum)
        && base >= text.start
        && base.checked_add(end_off).is_some_and(|e| e <= text.end)
}

fn resolve_text_start(
    table: &ParsedTable,
    pcln_addr: u64,
    module_slices: &[(u64, &[u8])],
    relocs: &HashMap<u64, u64>,
    quantum: u64,
    text: &Range<u64>,
) -> Result<u64, GoWarning> {
    // 1. Go 1.20–1.25: prefer an R_*_RELATIVE relocation on pcHeader.textStart (for PIE),
    //    else use the file word directly.
    let header_text = pcln_addr
        .checked_add(24)
        .and_then(|va| relocs.get(&va).copied())
        .filter(|&v| v != 0)
        .unwrap_or(table.header_text);
    if header_text != 0 {
        return valid_base(header_text, table.end_off, quantum, text)
            .then_some(header_text)
            .ok_or(GoWarning::MalformedTable);
    }

    // 2. Go 1.26+ (pcHeader.textStart == 0): bounded Go slice-header matching for
    //    `moduledata.ftab = (ftab_va, nfunc + 1, nfunc + 1)` with nearby `pcHeader`
    //    pointer and exact `(minpc, maxpc)` delta — no hardcoded moduledata word indices.
    let first_off = table.entryoffs[0] as u64;
    if let Some(ftab_va) = pcln_addr.checked_add(table.pcln_off) {
        let mut bases = Vec::new();
        for &(sec_addr, sec) in module_slices {
            find_bases_in_module_section(
                sec_addr,
                sec,
                relocs,
                pcln_addr,
                ftab_va,
                table.entryoffs.len() as u64 + 1,
                first_off,
                table.end_off,
                quantum,
                text,
                &mut bases,
            );
        }
        bases.sort_unstable();
        bases.dedup();
        match bases.as_slice() {
            [base] => return Ok(*base),
            [_, _, ..] => return Err(GoWarning::TextStartAmbiguous),
            [] => {}
        }
    }

    Err(GoWarning::TextStartUnresolved)
}

#[allow(clippy::too_many_arguments)]
fn find_bases_in_module_section(
    sec_addr: u64,
    sec: &[u8],
    relocs: &HashMap<u64, u64>,
    pcln_addr: u64,
    ftab_va: u64,
    ftab_len: u64,
    first_off: u64,
    end_off: u64,
    quantum: u64,
    text: &Range<u64>,
    out: &mut Vec<u64>,
) {
    let words = sec.as_chunks::<8>().0;
    if words.len() < 5 {
        return;
    }
    let word = |idx: usize| -> u64 {
        if !relocs.is_empty() {
            if let Some(va) = sec_addr.checked_add((idx as u64) * 8) {
                if let Some(&addend) = relocs.get(&va) {
                    return addend;
                }
            }
        }
        u64::from_le_bytes(words[idx])
    };
    for i in 0..=words.len() - 3 {
        if word(i) != ftab_va || word(i + 1) != ftab_len || word(i + 2) != ftab_len {
            continue;
        }
        // Confirm this slice header sits inside the moduledata for this `.gopclntab`.
        let back_lo = i.saturating_sub(MODULE_BACK_WORDS);
        let has_pcheader = (back_lo..i).any(|k| word(k) == pcln_addr);
        if !has_pcheader {
            continue;
        }
        // Locate `(minpc, maxpc)` within a bounded forward window after `ftab`.
        let fwd_lo = i + 3;
        let fwd_hi = (fwd_lo + MODULE_FWD_WORDS).min(words.len().saturating_sub(1));
        for j in fwd_lo..fwd_hi {
            let minpc = word(j);
            let maxpc = word(j + 1);
            let Some(base) = minpc.checked_sub(first_off) else {
                continue;
            };
            if valid_base(base, end_off, quantum, text) && maxpc == base + end_off {
                out.push(base);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pclntab(quantum: u8, header_text: u64) -> Vec<u8> {
        let mut data = vec![0u8; 72 + 112];
        data[..8].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0, 0, quantum, 8]);
        data[8..16].copy_from_slice(&2u64.to_le_bytes()); // nfunc = 2
        data[24..32].copy_from_slice(&header_text.to_le_bytes());
        data[64..72].copy_from_slice(&72u64.to_le_bytes()); // pclnOffset = 72
        let table = &mut data[72..];
        // entry 0: pc = 0, func = 24
        table[0..4].copy_from_slice(&0u32.to_le_bytes());
        table[4..8].copy_from_slice(&24u32.to_le_bytes());
        // entry 1: pc = 16, func = 68
        table[8..12].copy_from_slice(&16u32.to_le_bytes());
        table[12..16].copy_from_slice(&68u32.to_le_bytes());
        // sentinel: end_off = 32
        table[16..20].copy_from_slice(&32u32.to_le_bytes());
        // _func[0].entryOff = 0 at offset 24
        table[24..28].copy_from_slice(&0u32.to_le_bytes());
        // _func[1].entryOff = 16 at offset 68
        table[68..72].copy_from_slice(&16u32.to_le_bytes());
        data
    }

    fn make_moduledata(
        pcln_addr: u64,
        ftab_va: u64,
        nfunc: u64,
        base: u64,
        end_off: u64,
        pad_before_ftab: usize,
        pad_after_ftab: usize,
    ) -> Vec<u8> {
        let mut words = Vec::new();
        words.push(pcln_addr);
        words.extend(std::iter::repeat_n(0xdead_beefu64, pad_before_ftab));
        words.push(ftab_va);
        words.push(nfunc + 1);
        words.push(nfunc + 1);
        words.extend(std::iter::repeat_n(0xcafe_babeu64, pad_after_ftab));
        words.push(base); // minpc (first_off == 0)
        words.push(base + end_off); // maxpc
        words.push(base); // text
        words.push(base + end_off + 16); // etext
        words.into_iter().flat_map(u64::to_le_bytes).collect()
    }

    fn parse_direct(
        data: &[u8],
        pcln_addr: u64,
        module_slices: &[(u64, &[u8])],
        relocs: &HashMap<u64, u64>,
        quantum: u8,
        text: Range<u64>,
    ) -> GoPclntab {
        let table = match parse_table(data, quantum) {
            Ok(t) => t,
            Err(w) => return GoPclntab::Warning(w),
        };
        finish(
            &table,
            pcln_addr,
            module_slices,
            relocs,
            quantum as u64,
            &text,
        )
    }

    #[test]
    fn go_120_to_125_uses_header_text_directly_without_moduledata() {
        let data = make_pclntab(1, 0x1100);
        let relocs = HashMap::new();
        assert_eq!(
            parse_direct(&data, 0x4000, &[], &relocs, 1, 0x1000..0x1300),
            GoPclntab::Ok(vec![0x1100, 0x1110])
        );
    }

    #[test]
    fn go_120_to_125_pie_prefers_relative_relocation_for_text_start() {
        // File word is 0 (as on x86_64 RELA PIE); R_*_RELATIVE addend at pcln_addr + 24 holds textStart.
        let data = make_pclntab(1, 0);
        let mut relocs = HashMap::new();
        relocs.insert(0x4000 + 24, 0x1100);
        assert_eq!(
            parse_direct(&data, 0x4000, &[], &relocs, 1, 0x1000..0x1300),
            GoPclntab::Ok(vec![0x1100, 0x1110])
        );
    }

    #[test]
    fn external_pie_finds_embedded_pcheader_in_data_rel_ro() {
        let mut relro = vec![0xaa; 64];
        relro.extend_from_slice(&make_pclntab(4, 0x1100));
        relro.extend_from_slice(&[0xbb; 32]);
        let (va, table) = find_embedded_in_relro(&relro, 0x8000, 4)
            .expect("scan ok")
            .expect("found embedded pcHeader");
        assert_eq!(va, 0x8040);
        assert_eq!(table.header_text, 0x1100);
        assert_eq!(table.entryoffs, vec![0, 16]);
    }

    #[test]
    fn go_126_slice_header_survives_shifted_moduledata_fields() {
        let data = make_pclntab(1, 0);
        let relocs = HashMap::new();
        for (before, after) in [(3, 0), (15, 1), (25, 5), (30, 10)] {
            let md = make_moduledata(0x4000, 0x4000 + 72, 2, 0x1100, 32, before, after);
            assert_eq!(
                parse_direct(&data, 0x4000, &[(0x9000, &md)], &relocs, 1, 0x1000..0x1300),
                GoPclntab::Ok(vec![0x1100, 0x1110]),
                "failed for field shift before={before}, after={after}"
            );
        }
    }

    #[test]
    fn go_126_pie_resolves_zeroed_moduledata_pointers_via_relative_relocs() {
        let data = make_pclntab(1, 0);
        // Simulate x86_64 external PIE where pointer words in moduledata are 0 in the file
        // and carried by R_*_RELATIVE relocations.
        let mut md = make_moduledata(0, 0, 2, 0, 0, 15, 1);
        // Zero out minpc/maxpc/text/etext in file bytes too.
        let md_addr = 0x9000u64;
        let mut relocs = HashMap::new();
        relocs.insert(md_addr, 0x4000); // pcHeader
        relocs.insert(md_addr + 16 * 8, 0x4000 + 72); // ftab.ptr
        relocs.insert(md_addr + 20 * 8, 0x1100); // minpc
        relocs.insert(md_addr + 21 * 8, 0x1120); // maxpc
                                                 // Ensure file bytes for those pointers are indeed zero.
        for &idx in &[0usize, 16, 20, 21] {
            md[idx * 8..(idx + 1) * 8].copy_from_slice(&0u64.to_le_bytes());
        }
        assert_eq!(
            parse_direct(&data, 0x4000, &[(md_addr, &md)], &relocs, 1, 0x1000..0x1300),
            GoPclntab::Ok(vec![0x1100, 0x1110])
        );
    }

    #[test]
    fn go_126_missing_moduledata_emits_unresolved_warning() {
        let data = make_pclntab(1, 0);
        let relocs = HashMap::new();
        assert_eq!(
            parse_direct(&data, 0x4000, &[], &relocs, 1, 0x1000..0x1300),
            GoPclntab::Warning(GoWarning::TextStartUnresolved)
        );
    }

    #[test]
    fn arm64_requires_aligned_starts() {
        let mut data = make_pclntab(4, 0x1100);
        let relocs = HashMap::new();
        assert_eq!(
            parse_direct(&data, 0x4000, &[], &relocs, 4, 0x1000..0x1300),
            GoPclntab::Ok(vec![0x1100, 0x1110])
        );
        // Unaligned entryoff 17 on arm64 must be rejected with a warning.
        data[72 + 8..72 + 12].copy_from_slice(&17u32.to_le_bytes());
        data[72 + 68..72 + 72].copy_from_slice(&17u32.to_le_bytes());
        assert_eq!(
            parse_direct(&data, 0x4000, &[], &relocs, 4, 0x1000..0x1300),
            GoPclntab::Warning(GoWarning::MalformedTable)
        );
    }

    #[test]
    fn emits_warning_on_ambiguous_or_corrupt_metadata() {
        let data = make_pclntab(1, 0);
        let relocs = HashMap::new();
        let md1 = make_moduledata(0x4000, 0x4000 + 72, 2, 0x1100, 32, 15, 1);
        let md2 = make_moduledata(0x4000, 0x4000 + 72, 2, 0x1200, 32, 15, 1);
        assert_eq!(
            parse_direct(
                &data,
                0x4000,
                &[(0x9000, &md1), (0xa000, &md2)],
                &relocs,
                1,
                0x1000..0x1300,
            ),
            GoPclntab::Warning(GoWarning::TextStartAmbiguous)
        );
        for cut in 8..data.len() {
            assert_eq!(
                parse_direct(
                    &data[..cut],
                    0x4000,
                    &[(0x9000, &md1)],
                    &relocs,
                    1,
                    0x1000..0x1300
                ),
                GoPclntab::Warning(GoWarning::MalformedTable)
            );
        }
        let bad_hdr = make_pclntab(1, 0x1100);
        assert_eq!(
            parse_direct(&bad_hdr, 0x4000, &[], &relocs, 1, 0x1000..0x1110),
            GoPclntab::Warning(GoWarning::MalformedTable)
        );
    }

    #[test]
    fn warning_count_roundtrips_to_diagnostic_message() {
        for w in [
            GoWarning::UnsupportedMagic(0xffff_fff0),
            GoWarning::SectionLayout,
            GoWarning::MalformedTable,
            GoWarning::TextStartUnresolved,
            GoWarning::TextStartAmbiguous,
        ] {
            let msg = GoWarning::from_count(w.count_key(), w.count_val())
                .expect("warning count must decode");
            assert!(msg.starts_with("go .gopclntab:"), "{msg}");
        }
        assert!(GoWarning::from_count("patches", 42).is_none());
    }
}
