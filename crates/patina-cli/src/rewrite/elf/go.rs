//! Function starts from Go's `.gopclntab` (`runtime/symtab.go`, `cmd/link/internal/ld/pcln.go`).
//!
//! Supports Go 1.20–1.25 directly via `pcHeader.textStart` and Go 1.26+ (where
//! `pcHeader.textStart == 0`) without hardcoding `runtime.moduledata` word indices:
//!
//! 1. Direct `pcHeader.textStart` (Go 1.20–1.25).
//! 2. Bounded Go slice-header matching `(ftab_va, nfunc + 1, nfunc + 1)` with a nearby
//!    `pcHeader` pointer and exact `(minpc, maxpc)` span `(base + first_off, base + end_off)`.
//! 3. Anchor cross-checking fallback against already-proven ELF `FUNC` starts
//!    (`base = anchor - entryoff`, requiring at least two matching anchors and zero
//!    mismatches inside `[base, base + end_off)`).
//!
//! Never fails silently: if `.gopclntab` carries a recognized Go magic but function starts
//! cannot be recovered, returns a [`GoWarning`] surfaced in `result.json`.

use super::{u32_at, u64_at, Elf, Section, EM_AARCH64};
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
                "go .gopclntab: failed to resolve textStart (pcHeader.textStart == 0 and no matching moduledata or anchor consensus)"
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

pub(super) fn starts<'s>(
    elf: &Elf,
    known_anchors: &[u64],
    find: impl Fn(&[u8]) -> Option<&'s Section>,
) -> GoPclntab {
    let Some(pcln) = find(b".gopclntab") else {
        return GoPclntab::Absent;
    };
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
    let quantum: u8 = if elf.machine == EM_AARCH64 { 4 } else { 1 };

    let mut module_slices: Vec<&[u8]> = Vec::new();
    for &sec_name in &MODULE_SECTIONS {
        if let Some(s) = find(sec_name) {
            if is_file_backed(elf, s) && s.flags & 4 == 0 {
                module_slices.push(&elf.data[s.off..s.off + s.size]);
            }
        }
    }

    parse(
        pcln_bytes,
        pcln.addr,
        &module_slices,
        known_anchors,
        quantum,
        text_range,
    )
}

fn parse(
    data: &[u8],
    pcln_addr: u64,
    module_slices: &[&[u8]],
    known_anchors: &[u64],
    quantum: u8,
    text: Range<u64>,
) -> GoPclntab {
    let table = match parse_table(data, quantum) {
        Ok(t) => t,
        Err(w) => return GoPclntab::Warning(w),
    };

    let base = match resolve_text_start(
        &table,
        pcln_addr,
        module_slices,
        known_anchors,
        quantum as u64,
        &text,
    ) {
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
    module_slices: &[&[u8]],
    known_anchors: &[u64],
    quantum: u64,
    text: &Range<u64>,
) -> Result<u64, GoWarning> {
    // 1. Go 1.20–1.25: pcHeader.textStart is populated directly.
    if table.header_text != 0 {
        return valid_base(table.header_text, table.end_off, quantum, text)
            .then_some(table.header_text)
            .ok_or(GoWarning::MalformedTable);
    }

    // 2. Go 1.26+ (pcHeader.textStart == 0): bounded Go slice-header matching for
    //    `moduledata.ftab = (ftab_va, nfunc + 1, nfunc + 1)` with nearby `pcHeader`
    //    pointer and exact `(minpc, maxpc)` delta — no hardcoded moduledata word indices.
    let first_off = table.entryoffs[0] as u64;
    if let Some(ftab_va) = pcln_addr.checked_add(table.pcln_off) {
        let mut bases = Vec::new();
        for &sec in module_slices {
            find_bases_in_module_section(
                sec,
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

    // 3. Fallback: anchor cross-checking against already-proven ELF FUNC starts.
    resolve_by_anchors(
        known_anchors,
        &table.entryoffs,
        table.end_off,
        quantum,
        text,
    )
}

#[allow(clippy::too_many_arguments)]
fn find_bases_in_module_section(
    sec: &[u8],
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
    let word = |idx: usize| u64::from_le_bytes(words[idx]);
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

fn resolve_by_anchors(
    known_anchors: &[u64],
    entryoffs: &[u32],
    end_off: u64,
    quantum: u64,
    text: &Range<u64>,
) -> Result<u64, GoWarning> {
    let Some(max_base) = text.end.checked_sub(end_off) else {
        return Err(GoWarning::TextStartUnresolved);
    };
    if max_base < text.start {
        return Err(GoWarning::TextStartUnresolved);
    }

    let mut candidates = Vec::new();
    for &anchor in known_anchors {
        if anchor < text.start || anchor >= text.end {
            continue;
        }
        let min_off = anchor.saturating_sub(max_base);
        let max_off = anchor - text.start;
        let Ok(min_off_u32) = u32::try_from(min_off) else {
            continue;
        };
        let max_off_u32 = u32::try_from(max_off).unwrap_or(u32::MAX);
        let lo = entryoffs.partition_point(|&o| o < min_off_u32);
        let hi = entryoffs.partition_point(|&o| o <= max_off_u32);
        for &off in &entryoffs[lo..hi] {
            let base = anchor - off as u64;
            if valid_base(base, end_off, quantum, text) {
                candidates.push(base);
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();

    let mut matched = Vec::new();
    for base in candidates {
        let range_end = base + end_off;
        let lo = known_anchors.partition_point(|&a| a < base);
        let hi = known_anchors.partition_point(|&a| a < range_end);
        let in_range = &known_anchors[lo..hi];
        if in_range.len() < 2 {
            continue;
        }
        if in_range
            .iter()
            .all(|&a| entryoffs.binary_search(&((a - base) as u32)).is_ok())
        {
            matched.push(base);
        }
    }

    match matched.as_slice() {
        [base] => Ok(*base),
        [_, _, ..] => Err(GoWarning::TextStartAmbiguous),
        [] => Err(GoWarning::TextStartUnresolved),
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

    #[test]
    fn go_120_to_125_uses_header_text_directly_without_moduledata() {
        let data = make_pclntab(1, 0x1100);
        // No moduledata and no known anchors needed when pcHeader.textStart != 0.
        assert_eq!(
            parse(&data, 0x4000, &[], &[], 1, 0x1000..0x1300),
            GoPclntab::Ok(vec![0x1100, 0x1110])
        );
    }

    #[test]
    fn go_126_slice_header_survives_shifted_moduledata_fields() {
        let data = make_pclntab(1, 0);
        // Test different field shifts before and after ftab (not tied to word indices 13..23).
        for (before, after) in [(3, 0), (15, 1), (25, 5), (30, 10)] {
            let md = make_moduledata(0x4000, 0x4000 + 72, 2, 0x1100, 32, before, after);
            assert_eq!(
                parse(&data, 0x4000, &[&md], &[], 1, 0x1000..0x1300),
                GoPclntab::Ok(vec![0x1100, 0x1110]),
                "failed for field shift before={before}, after={after}"
            );
        }
    }

    #[test]
    fn go_126_anchor_crosscheck_fallback_resolves_without_moduledata() {
        let data = make_pclntab(1, 0);
        // C anchors before runtime.text (0x1000, 0x1040) plus two Go anchors (0x1100, 0x1110).
        let anchors = [0x1000, 0x1040, 0x1100, 0x1110];
        assert_eq!(
            parse(&data, 0x4000, &[], &anchors, 1, 0x1000..0x1300),
            GoPclntab::Ok(vec![0x1100, 0x1110])
        );
    }

    #[test]
    fn go_126_anchor_fallback_rejects_spurious_single_c_anchor_and_warns() {
        let data = make_pclntab(1, 0);
        // Only a single C _start anchor at text.start — must NOT guess base == text.start!
        assert_eq!(
            parse(&data, 0x4000, &[], &[0x1000], 1, 0x1000..0x1300),
            GoPclntab::Warning(GoWarning::TextStartUnresolved)
        );
    }

    #[test]
    fn arm64_requires_aligned_starts() {
        let mut data = make_pclntab(4, 0x1100);
        assert_eq!(
            parse(&data, 0x4000, &[], &[], 4, 0x1000..0x1300),
            GoPclntab::Ok(vec![0x1100, 0x1110])
        );
        // Unaligned entryoff 17 on arm64 must be rejected with a warning.
        data[72 + 8..72 + 12].copy_from_slice(&17u32.to_le_bytes());
        data[72 + 68..72 + 72].copy_from_slice(&17u32.to_le_bytes());
        assert_eq!(
            parse(&data, 0x4000, &[], &[], 4, 0x1000..0x1300),
            GoPclntab::Warning(GoWarning::MalformedTable)
        );
    }

    #[test]
    fn emits_warning_on_ambiguous_or_corrupt_metadata() {
        let data = make_pclntab(1, 0);
        // Two conflicting moduledata records -> Ambiguous warning.
        let md1 = make_moduledata(0x4000, 0x4000 + 72, 2, 0x1100, 32, 15, 1);
        let md2 = make_moduledata(0x4000, 0x4000 + 72, 2, 0x1200, 32, 15, 1);
        assert_eq!(
            parse(&data, 0x4000, &[&md1, &md2], &[], 1, 0x1000..0x1300),
            GoPclntab::Warning(GoWarning::TextStartAmbiguous)
        );
        // Truncated table -> MalformedTable warning.
        for cut in 8..data.len() {
            assert_eq!(
                parse(&data[..cut], 0x4000, &[&md1], &[], 1, 0x1000..0x1300),
                GoPclntab::Warning(GoWarning::MalformedTable)
            );
        }
        // Out-of-bounds header_text -> MalformedTable warning.
        let bad_hdr = make_pclntab(1, 0x1100);
        assert_eq!(
            parse(&bad_hdr, 0x4000, &[], &[], 1, 0x1000..0x1110),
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
