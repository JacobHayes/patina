//! Function starts from Go's 1.20-format pcHeader, moduledata and functab
//! (runtime/symtab.go, cmd/link/internal/ld/pcln.go). Accept a complete table
//! or contribute nothing. No function names, inferred extents or relocations.

use super::{u32_at, u64_at, Elf, Section, EM_AARCH64};
use std::ops::Range;

pub(super) fn starts<'s>(
    elf: &Elf,
    find: impl Fn(&[u8]) -> Option<&'s Section>,
) -> Option<Vec<u64>> {
    if !elf.exec {
        return None;
    }
    let pcln = find(b".gopclntab")?;
    let module = find(b".go.module").or_else(|| find(b".noptrdata"))?;
    let text = find(b".text")?;
    // Only ordinary, file-backed sections at their link-time addresses.
    for s in [pcln, module, text] {
        if s.typ != 1
            || s.flags & 2 == 0
            || s.size == 0
            || elf.file_offset(s.addr)? != s.off
            || elf.file_offset(s.addr.checked_add(s.size as u64 - 1)?)? != s.off + s.size - 1
        {
            return None;
        }
    }
    if text.flags & 4 == 0 || (pcln.flags | module.flags) & 4 != 0 {
        return None;
    }
    let bytes = |s: &Section| &elf.data[s.off..s.off + s.size];
    let quantum = if elf.machine == EM_AARCH64 { 4 } else { 1 };
    parse(
        bytes(pcln),
        pcln.addr,
        bytes(module),
        quantum,
        text.addr..text.addr.checked_add(text.size as u64)?,
    )
}

fn parse(
    data: &[u8],
    addr: u64,
    modules: &[u8],
    quantum: u8,
    text: Range<u64>,
) -> Option<Vec<u64>> {
    if data.get(..8)? != [0xf1, 0xff, 0xff, 0xff, 0, 0, quantum, 8] {
        return None;
    }
    let n = u64_at(data, 8).ok()? as usize;
    let header_text = u64_at(data, 24).ok()?;
    let table = u64_at(data, 64).ok()?;
    let entries = data.get(table as usize..)?;
    if table < 72 || n == 0 || n > entries.len() / 8 {
        return None;
    }
    // n pairs (entry offset, _func offset), then just the exclusive end PC.
    let first = u32_at(entries, 0).ok()? as u64;
    let end = u32_at(entries, n * 8).ok()? as u64;

    // Go 1.26 stopped storing textStart in pcHeader. For external links
    // runtime.text can start *after* ELF .text. Locate a unique moduledata
    // by its pointers to this header and table; never guess the base.
    let ftab = addr.checked_add(table)?;
    let mut matches = modules.as_chunks::<8>().0.windows(24).filter_map(|m| {
        // pcHeader, five slices, ftab slice (includes sentinel), findfunctab,
        // minpc, maxpc, text, etext. The last two slices share a start.
        if m[0] != addr.to_le_bytes() {
            return None;
        }
        let word = |i: usize| u64::from_le_bytes(m[i]);
        let base = word(22);
        (word(13) == ftab
            && word(14) == word(15)
            && word(16) == ftab
            && word(17) == n as u64 + 1
            && word(17) == word(18)
            && word(20) == base.checked_add(first)?
            && word(21) == base.checked_add(end)?
            && word(21) <= word(23)
            && (header_text == 0 || header_text == base))
            .then_some((base, word(14) as usize))
    });
    let (base, size) = matches.next()?;
    let entries = entries.get(..size)?;
    if matches.next().is_some()
        || !base.is_multiple_of(quantum as u64)
        || base < text.start
        || base.checked_add(end)? > text.end
    {
        return None;
    }

    // Every _func must follow the index, be distinct and repeat the entry PC.
    // Gaps between entries need not be executable: add starts only.
    const FUNC_SIZE: usize = 44; // fixed prefix of runtime._func
    let mut pcs = Vec::new();
    let mut next_func = n * 8 + 4;
    for i in 0..n {
        let pc = u32_at(entries, i * 8).ok()?;
        let func = u32_at(entries, i * 8 + 4).ok()? as usize;
        if !pc.is_multiple_of(quantum as u32)
            || pc >= u32_at(entries, (i + 1) * 8).ok()?
            || !func.is_multiple_of(4)
            || func < next_func
            || func + FUNC_SIZE > entries.len()
            || u32_at(entries, func).ok()? != pc
        {
            return None;
        }
        next_func = func + FUNC_SIZE;
        pcs.push(base + pc as u64);
    }
    Some(pcs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Vec<u8>, Vec<u8>) {
        let mut data = vec![0; 72 + 112];
        data[..8].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8]);
        data[8] = 2;
        data[64] = 72;
        let table = &mut data[72..];
        table[4] = 24;
        table[8] = 16;
        table[12] = 68;
        table[16] = 32;
        table[68] = 16;
        let mut m = [0u64; 24];
        m[0] = 0x4000;
        m[13] = 0x4000 + 72;
        m[14] = 112;
        m[15] = 112;
        m[16] = m[13];
        m[17] = 3;
        m[18] = 3;
        m[20] = 0x1100;
        m[21] = 0x1120;
        m[22] = 0x1100;
        m[23] = 0x1130;
        (data, m.into_iter().flat_map(u64::to_le_bytes).collect())
    }

    #[test]
    fn external_text_base_with_and_without_header_text() {
        let (mut data, m) = fixture();
        for base in [0u64, 0x1100] {
            data[24..32].copy_from_slice(&base.to_le_bytes());
            assert_eq!(
                parse(&data, 0x4000, &m, 1, 0x1000..0x1300),
                Some(vec![0x1100, 0x1110])
            );
        }
    }

    #[test]
    fn arm64_requires_aligned_starts() {
        let (mut data, m) = fixture();
        data[6] = 4;
        assert!(parse(&data, 0x4000, &m, 4, 0x1000..0x1300).is_some());
        data[72 + 8] = 17;
        data[72 + 68] = 17;
        assert!(parse(&data, 0x4000, &m, 4, 0x1000..0x1300).is_none());
    }

    #[test]
    fn no_partial_anchors_on_bad_metadata() {
        let (data, m) = fixture();
        let read = |d: &[u8], md: &[u8]| parse(d, 0x4000, md, 1, 0x1000..0x1300);
        for cut in 0..data.len() {
            assert!(read(&data[..cut], &m).is_none());
        }
        for offset in [0, 6, 7, 8, 24, 64, 72 + 8, 72 + 12, 72 + 16, 72 + 68] {
            let mut bad = data.clone();
            bad[offset] = 0xff;
            assert!(read(&bad, &m).is_none(), "accepted corruption at {offset}");
        }
        assert!(read(&data, &[]).is_none());
        assert!(read(&data, &m.repeat(2)).is_none());
        assert!(parse(&data, 0x4000, &m, 1, 0x1000..0x1110).is_none());
    }
}
