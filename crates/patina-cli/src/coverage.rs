//! Relative coverage computation, `coverage.bin` sidecar persistence, DWARF `.debug_line`
//! decoding, and `patina inspect coverage` reporting (per-image, per-symbol, per-source-file,
//! and diff-targeted coverage across single runs or sweeps).

use crate::cli::{Args, Res};
use crate::result::ImageCoverageReport;
use crate::rewrite::cache::CoverageImage;
use crate::rewrite::elf::Elf;
use crate::rewrite::NO_ALT_SLOT;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Sidecar filename written to a run directory when `--coverage` is active.
pub const COVERAGE_BIN_NAME: &str = "coverage.bin";
const COVERAGE_BIN_MAGIC: &[u8; 8] = b"PATCOV\0\x01";

/// Persisted per-image site hit counts from `coverage.bin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageSiteHits {
    pub path: String,
    pub sha256: String,
    /// `(link_vaddr, saturating_hits)` sorted by `link_vaddr`.
    pub sites: Vec<(u64, u8)>,
}

/// Compute per-image and aggregate relative coverage (`sites_hit / instrumented_sites`) directly
/// from the raw 1 MiB coverage bitmap and the `Planner`'s coverage-instrumented image list.
pub fn compute_image_coverage(
    buf: &[u8],
    images: &[CoverageImage],
) -> (u64, u64, u64, Vec<ImageCoverageReport>) {
    let mut total_sites = 0u64;
    let mut total_sites_hit = 0u64;
    let mut total_edges = 0u64;
    let mut out = Vec::with_capacity(images.len());
    for img in images {
        let instrumented_sites = img.sites.len() as u64;
        let mut sites_hit = 0u64;
        let mut instrumented_edges = 0u64;
        let mut edges_hit = 0u64;
        for s in img.sites.iter() {
            let h0 = buf.get(s.slot as usize).copied().unwrap_or(0);
            instrumented_edges += 1;
            if h0 != 0 {
                edges_hit += 1;
            }
            let h1 = if s.alt_slot != NO_ALT_SLOT {
                instrumented_edges += 1;
                let h = buf.get(s.alt_slot as usize).copied().unwrap_or(0);
                if h != 0 {
                    edges_hit += 1;
                }
                h
            } else {
                0
            };
            if h0 != 0 || h1 != 0 {
                sites_hit += 1;
            }
        }
        total_sites += instrumented_sites;
        total_sites_hit += sites_hit;
        total_edges += instrumented_edges;
        out.push(ImageCoverageReport {
            path: img.path.clone(),
            sha256: img.sha256.clone(),
            instrumented_sites,
            sites_hit,
            instrumented_edges,
            edges_hit,
        });
    }
    (total_sites, total_sites_hit, total_edges, out)
}

/// Write `RUNDIR/coverage.bin` with exact per-image `(vaddr, hits)` site records for offline
/// `patina inspect coverage` resolution (independent of the plan cache).
pub fn write_coverage_bin(dir: &Path, buf: &[u8], images: &[CoverageImage]) -> Res<()> {
    if images.is_empty() {
        return Ok(());
    }
    let total_sites: usize = images.iter().map(|i| i.sites.len()).sum();
    let mut out = Vec::with_capacity(12 + images.len() * 80 + total_sites * 9);
    out.extend_from_slice(COVERAGE_BIN_MAGIC);
    out.extend_from_slice(&(images.len() as u32).to_le_bytes());
    for img in images {
        let pb = img.path.as_bytes();
        let sb = img.sha256.as_bytes();
        out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        out.extend_from_slice(pb);
        out.extend_from_slice(&(sb.len() as u32).to_le_bytes());
        out.extend_from_slice(sb);
        out.extend_from_slice(&(img.sites.len() as u32).to_le_bytes());
        for s in img.sites.iter() {
            let h0 = buf.get(s.slot as usize).copied().unwrap_or(0);
            let h1 = if s.alt_slot != NO_ALT_SLOT {
                buf.get(s.alt_slot as usize).copied().unwrap_or(0)
            } else {
                0
            };
            let hits = h0.saturating_add(h1);
            out.extend_from_slice(&s.addr.to_le_bytes());
            out.push(hits);
        }
    }
    fs::write(dir.join(COVERAGE_BIN_NAME), &out)
        .map_err(|e| format!("write {COVERAGE_BIN_NAME}: {e}"))
}

/// Read `coverage.bin` back into per-image site hit lists.
pub fn read_coverage_bin(path: &Path) -> Res<Vec<ImageSiteHits>> {
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    decode_coverage_bin(&data)
}

fn decode_coverage_bin(data: &[u8]) -> Res<Vec<ImageSiteHits>> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Res<&[u8]> {
        let end = pos
            .checked_add(n)
            .ok_or_else(|| "coverage.bin: length overflow".to_string())?;
        let slice = data
            .get(*pos..end)
            .ok_or_else(|| "coverage.bin: truncated".to_string())?;
        *pos = end;
        Ok(slice)
    };
    if take(&mut pos, 8)? != COVERAGE_BIN_MAGIC {
        return Err("coverage.bin: bad magic or version".into());
    }
    let n_images = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(n_images.min(256));
    for _ in 0..n_images {
        let plen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let path = String::from_utf8_lossy(take(&mut pos, plen)?).into_owned();
        let slen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let sha256 = String::from_utf8_lossy(take(&mut pos, slen)?).into_owned();
        let n_sites = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let raw = take(&mut pos, n_sites.saturating_mul(9))?;
        let mut sites = Vec::with_capacity(n_sites);
        for chunk in raw.as_chunks::<9>().0 {
            let addr = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let hits = chunk[8];
            sites.push((addr, hits));
        }
        out.push(ImageSiteHits {
            path,
            sha256,
            sites,
        });
    }
    Ok(out)
}

// ============================================================================
// Pure-Rust DWARF `.debug_line` decoder (v2, v3, v4, v5)
// ============================================================================

/// Address-to-source-file map decoded from an ELF's `.debug_line` section.
#[derive(Default)]
pub struct LineTable {
    files: Vec<String>,
    /// Sorted by `start` asc: `(start_vaddr, end_vaddr_exclusive, file_idx)`.
    ranges: Vec<(u64, u64, u32)>,
}

impl LineTable {
    /// Decode `.debug_line` (plus `.debug_line_str` / `.debug_str` for DWARF v5) from `elf`.
    /// Returns an empty `LineTable` if the binary is stripped or has no uncompressed `.debug_line`.
    pub fn from_elf(elf: &Elf<'_>) -> Self {
        let Some(debug_line) = elf.section_data(".debug_line") else {
            return Self::default();
        };
        let debug_line_str = elf.section_data(".debug_line_str").unwrap_or(&[]);
        let debug_str = elf.section_data(".debug_str").unwrap_or(&[]);
        Self::parse(debug_line, debug_line_str, debug_str)
    }

    pub fn parse(debug_line: &[u8], debug_line_str: &[u8], debug_str: &[u8]) -> Self {
        let mut table = Self::default();
        let mut file_intern: HashMap<String, u32> = HashMap::new();
        let mut pos = 0usize;
        while pos + 4 <= debug_line.len() {
            let initial = u32::from_le_bytes(debug_line[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let (is_64, unit_len) = if initial == 0xffff_ffff {
                if pos + 8 > debug_line.len() {
                    break;
                }
                let l = u64::from_le_bytes(debug_line[pos..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                (true, l)
            } else {
                (false, initial as usize)
            };
            if unit_len == 0
                || pos
                    .checked_add(unit_len)
                    .is_none_or(|e| e > debug_line.len())
            {
                break;
            }
            let unit = &debug_line[pos..pos + unit_len];
            pos += unit_len;
            let _ = decode_line_unit(
                unit,
                is_64,
                debug_line_str,
                debug_str,
                &mut table.files,
                &mut file_intern,
                &mut table.ranges,
            );
        }
        table.ranges.sort_unstable_by_key(|r| (r.0, r.1));
        table
    }

    /// Look up the source file path covering link-time virtual address `vaddr`.
    pub fn lookup(&self, vaddr: u64) -> Option<&str> {
        let idx = self.ranges.partition_point(|r| r.0 <= vaddr);
        if idx == 0 {
            return None;
        }
        let (start, end, fidx) = self.ranges[idx - 1];
        if vaddr >= start && vaddr < end {
            self.files.get(fidx as usize).map(String::as_str)
        } else {
            None
        }
    }
}

struct DwarfCursor<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> DwarfCursor<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self { d, pos: 0 }
    }
    fn rem(&self) -> usize {
        self.d.len().saturating_sub(self.pos)
    }
    fn u8(&mut self) -> Option<u8> {
        let b = *self.d.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn i8(&mut self) -> Option<i8> {
        self.u8().map(|b| b as i8)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.take(2)?;
        Some(u16::from_le_bytes(s.try_into().unwrap()))
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.take(4)?;
        Some(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.take(8)?;
        Some(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.d.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn cstr(&mut self) -> Option<&'a str> {
        let rest = self.d.get(self.pos..)?;
        let nul = rest.iter().position(|&b| b == 0)?;
        let s = std::str::from_utf8(&rest[..nul]).ok()?;
        self.pos += nul + 1;
        Some(s)
    }
    fn uleb128(&mut self) -> Option<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            val |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(val);
            }
            shift += 7;
        }
        None
    }
    fn sleb128(&mut self) -> Option<i64> {
        let mut val = 0i64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            val |= ((b & 0x7f) as i64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    val |= !0i64 << shift;
                }
                return Some(val);
            }
        }
        None
    }
    fn offset(&mut self, is_64: bool) -> Option<u64> {
        if is_64 {
            self.u64()
        } else {
            self.u32().map(u64::from)
        }
    }
}

fn cstr_at(sec: &[u8], off: u64) -> Option<String> {
    let rest = sec.get(off as usize..)?;
    let nul = rest.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&rest[..nul]).into_owned())
}

fn join_dwarf_path(dir: Option<&str>, file: &str) -> String {
    if file.starts_with('/') {
        return file.to_string();
    }
    match dir {
        Some(d) if !d.is_empty() && d != "." => {
            if d.ends_with('/') {
                format!("{d}{file}")
            } else {
                format!("{d}/{file}")
            }
        }
        _ => file.to_string(),
    }
}

fn decode_v5_form_str_or_u64(
    r: &mut DwarfCursor<'_>,
    form: u64,
    is_64: bool,
    debug_line_str: &[u8],
    debug_str: &[u8],
) -> Option<(Option<String>, Option<u64>)> {
    match form {
        0x08 => Some((Some(r.cstr()?.to_string()), None)), // DW_FORM_string
        0x0e => {
            // DW_FORM_strp
            let off = r.offset(is_64)?;
            Some((cstr_at(debug_str, off), None))
        }
        0x1f => {
            // DW_FORM_line_strp
            let off = r.offset(is_64)?;
            Some((cstr_at(debug_line_str, off), None))
        }
        0x0b => Some((None, Some(r.u8()? as u64))), // DW_FORM_data1
        0x05 => Some((None, Some(r.u16()? as u64))), // DW_FORM_data2
        0x06 => Some((None, Some(r.u32()? as u64))), // DW_FORM_data4
        0x07 => Some((None, Some(r.u64()?))),       // DW_FORM_data8
        0x1e => {
            // DW_FORM_data16 (MD5)
            r.take(16)?;
            Some((None, None))
        }
        0x0f => Some((None, Some(r.uleb128()?))), // DW_FORM_udata
        0x0d => Some((None, Some(r.sleb128()? as u64))), // DW_FORM_sdata
        0x1d => {
            // DW_FORM_strp_sup
            r.offset(is_64)?;
            Some((None, None))
        }
        0x09 => {
            // DW_FORM_block
            let n = r.uleb128()? as usize;
            r.take(n)?;
            Some((None, None))
        }
        _ => None,
    }
}

fn decode_line_unit(
    unit: &[u8],
    is_64: bool,
    debug_line_str: &[u8],
    debug_str: &[u8],
    all_files: &mut Vec<String>,
    file_intern: &mut HashMap<String, u32>,
    ranges: &mut Vec<(u64, u64, u32)>,
) -> Option<()> {
    let mut r = DwarfCursor::new(unit);
    let version = r.u16()?;
    if !(2..=5).contains(&version) {
        return None;
    }
    let addr_size = if version >= 5 {
        let a = r.u8()?;
        let _seg_sel_size = r.u8()?;
        a
    } else {
        8
    };
    let header_len = r.offset(is_64)? as usize;
    let header_end = r.pos.checked_add(header_len)?;
    if header_end > unit.len() {
        return None;
    }
    let min_insn_len = r.u8()? as u64;
    let max_ops_per_insn = if version >= 4 { r.u8()? as u64 } else { 1 };
    if min_insn_len == 0 || max_ops_per_insn == 0 {
        return None;
    }
    let default_is_stmt = r.u8()? != 0;
    let line_base = r.i8()? as i64;
    let line_range = r.u8()? as u64;
    let opcode_base = r.u8()?;
    let mut std_opcode_lens = Vec::with_capacity(opcode_base as usize);
    std_opcode_lens.push(0u8);
    for _ in 1..opcode_base {
        std_opcode_lens.push(r.u8()?);
    }

    let mut dirs: Vec<String> = Vec::new();
    let mut cu_files: Vec<String> = Vec::new();
    if version >= 5 {
        let dir_fmt_cnt = r.u8()? as usize;
        let mut dir_fmts = Vec::with_capacity(dir_fmt_cnt);
        for _ in 0..dir_fmt_cnt {
            dir_fmts.push((r.uleb128()?, r.uleb128()?));
        }
        let dir_cnt = r.uleb128()? as usize;
        for _ in 0..dir_cnt {
            let mut path = String::new();
            for &(content, form) in &dir_fmts {
                let (s, _) =
                    decode_v5_form_str_or_u64(&mut r, form, is_64, debug_line_str, debug_str)?;
                if content == 1 {
                    if let Some(p) = s {
                        path = p;
                    }
                }
            }
            dirs.push(path);
        }
        let file_fmt_cnt = r.u8()? as usize;
        let mut file_fmts = Vec::with_capacity(file_fmt_cnt);
        for _ in 0..file_fmt_cnt {
            file_fmts.push((r.uleb128()?, r.uleb128()?));
        }
        let file_cnt = r.uleb128()? as usize;
        for _ in 0..file_cnt {
            let mut name = String::new();
            let mut dir_idx = 0usize;
            for &(content, form) in &file_fmts {
                let (s, u) =
                    decode_v5_form_str_or_u64(&mut r, form, is_64, debug_line_str, debug_str)?;
                match content {
                    1 => {
                        if let Some(p) = s {
                            name = p;
                        }
                    }
                    2 => {
                        if let Some(idx) = u {
                            dir_idx = idx as usize;
                        }
                    }
                    _ => {}
                }
            }
            let full = join_dwarf_path(dirs.get(dir_idx).map(String::as_str), &name);
            cu_files.push(full);
        }
    } else {
        // DWARF v2-v4: directory index 0 is compilation dir (implicit), 1.. are listed.
        dirs.push(String::new());
        while r.pos < header_end {
            let d = r.cstr()?;
            if d.is_empty() {
                break;
            }
            dirs.push(d.to_string());
        }
        // DWARF v2-v4: file index is 1-based; index 0 unused.
        cu_files.push(String::new());
        while r.pos < header_end {
            let name = r.cstr()?;
            if name.is_empty() {
                break;
            }
            let dir_idx = r.uleb128()? as usize;
            let _mtime = r.uleb128()?;
            let _size = r.uleb128()?;
            let full = join_dwarf_path(dirs.get(dir_idx).map(String::as_str), name);
            cu_files.push(full);
        }
    }

    r.pos = header_end;
    let mut address = 0u64;
    let mut op_index = 0u64;
    let mut file_id = 1u64;
    let mut _line = 1i64;
    let mut _is_stmt = default_is_stmt;
    let mut prev: Option<(u64, u64)> = None; // (addr, file_id)

    let mut intern_file = |fid: u64, cu_files: &[String]| -> Option<u32> {
        let path = cu_files.get(fid as usize)?;
        if path.is_empty() {
            return None;
        }
        if let Some(&idx) = file_intern.get(path) {
            return Some(idx);
        }
        let idx = all_files.len() as u32;
        all_files.push(path.clone());
        file_intern.insert(path.clone(), idx);
        Some(idx)
    };

    let mut emit_row =
        |prev: &mut Option<(u64, u64)>, addr: u64, fid: u64, end_seq: bool, cu_files: &[String]| {
            if let Some((pa, pf)) = *prev {
                if addr > pa {
                    if let Some(fidx) = intern_file(pf, cu_files) {
                        ranges.push((pa, addr, fidx));
                    }
                }
            }
            *prev = if end_seq { None } else { Some((addr, fid)) };
        };

    let advance_pc = |address: &mut u64, op_index: &mut u64, op_adv: u64| {
        if max_ops_per_insn == 1 {
            *address = address.wrapping_add(op_adv.wrapping_mul(min_insn_len));
        } else {
            let sum = op_index.wrapping_add(op_adv);
            *address = address.wrapping_add((sum / max_ops_per_insn).wrapping_mul(min_insn_len));
            *op_index = sum % max_ops_per_insn;
        }
    };

    while r.rem() > 0 {
        let op = r.u8()?;
        if op == 0 {
            let ext_len = r.uleb128()? as usize;
            let ext_end = r.pos.checked_add(ext_len)?;
            if ext_end > unit.len() || ext_len == 0 {
                break;
            }
            let sub = r.u8()?;
            match sub {
                1 => {
                    // DW_LNE_end_sequence
                    emit_row(&mut prev, address, file_id, true, &cu_files);
                    address = 0;
                    op_index = 0;
                    file_id = 1;
                    _line = 1;
                    _is_stmt = default_is_stmt;
                }
                2 => {
                    // DW_LNE_set_address
                    address = match addr_size {
                        8 => r.u64()?,
                        4 => r.u32()? as u64,
                        _ => break,
                    };
                    op_index = 0;
                }
                3 => {
                    // DW_LNE_define_file
                    let name = r.cstr()?;
                    let dir_idx = r.uleb128()? as usize;
                    let _mtime = r.uleb128()?;
                    let _size = r.uleb128()?;
                    let full = join_dwarf_path(dirs.get(dir_idx).map(String::as_str), name);
                    cu_files.push(full);
                }
                _ => {}
            }
            r.pos = ext_end;
        } else if op < opcode_base {
            match op {
                1 => emit_row(&mut prev, address, file_id, false, &cu_files), // DW_LNS_copy
                2 => {
                    let adv = r.uleb128()?;
                    advance_pc(&mut address, &mut op_index, adv);
                }
                3 => {
                    _line = _line.wrapping_add(r.sleb128()?);
                }
                4 => {
                    file_id = r.uleb128()?;
                }
                5 => {
                    let _col = r.uleb128()?;
                }
                6 => {
                    _is_stmt = !_is_stmt;
                }
                7 => {} // DW_LNS_set_basic_block
                8 => {
                    // DW_LNS_const_add_pc
                    if let Some(adv) =
                        (255u64.saturating_sub(opcode_base as u64)).checked_div(line_range)
                    {
                        advance_pc(&mut address, &mut op_index, adv);
                    }
                }
                9 => {
                    // DW_LNS_fixed_advance_pc
                    let adv = r.u16()? as u64;
                    address = address.wrapping_add(adv);
                    op_index = 0;
                }
                10 | 11 => {} // set_prologue_end / set_epilogue_begin
                12 => {
                    let _isa = r.uleb128()?;
                }
                other => {
                    let nargs = std_opcode_lens.get(other as usize).copied().unwrap_or(0);
                    for _ in 0..nargs {
                        let _ = r.uleb128()?;
                    }
                }
            }
        } else if let Some(op_adv) = ((op - opcode_base) as u64).checked_div(line_range) {
            let adj = (op - opcode_base) as u64;
            let line_inc = line_base + (adj % line_range) as i64;
            advance_pc(&mut address, &mut op_index, op_adv);
            _line = _line.wrapping_add(line_inc);
            emit_row(&mut prev, address, file_id, false, &cu_files);
        }
    }
    Some(())
}

// ============================================================================
// Unified diff & pattern filtering helpers
// ============================================================================

/// Extract changed target file paths from a unified diff (`+++ b/<path>` or `+++ <path>`).
pub fn parse_diff_files(diff_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in diff_text.lines() {
        let Some(rest) = line.strip_prefix("+++ ") else {
            continue;
        };
        let path_part = rest.split('\t').next().unwrap_or(rest).trim();
        if path_part.is_empty() || path_part == "/dev/null" {
            continue;
        }
        let cleaned = path_part
            .strip_prefix("b/")
            .or_else(|| path_part.strip_prefix("./"))
            .unwrap_or(path_part)
            .to_string();
        if seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    out
}

fn wildcard_match(pat: &str, text: &str) -> bool {
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(sp) = star {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn matches_file_pattern(pat: &str, file_path: &str) -> bool {
    if pat.contains('*') {
        let base = Path::new(file_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file_path);
        wildcard_match(pat, file_path) || wildcard_match(pat, base)
    } else {
        let norm_pat = pat.strip_prefix("./").unwrap_or(pat);
        file_path == norm_pat
            || file_path.ends_with(&format!("/{norm_pat}"))
            || file_path.contains(norm_pat)
    }
}

fn matches_symbol_pattern(pat: &str, sym: &str) -> bool {
    if pat.contains('*') {
        wildcard_match(pat, sym)
    } else {
        sym.contains(pat)
    }
}

// ============================================================================
// `patina inspect coverage` report types & entry point
// ============================================================================

#[derive(Clone, Debug, Serialize)]
pub struct ImageCoverageEntry {
    pub path: String,
    pub sha256: String,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: f64,
    pub host_elf_resolved: bool,
    pub has_symbols: bool,
    pub has_dwarf_lines: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SymbolCoverageEntry {
    pub image: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileCoverageEntry {
    pub file: String,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct TargetedCoverageSummary {
    pub file_patterns: Vec<String>,
    pub symbol_patterns: Vec<String>,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CoverageInspectReport {
    pub path: String,
    pub runs: usize,
    pub map_size: u64,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted: Option<TargetedCoverageSummary>,
    pub images: Vec<ImageCoverageEntry>,
    pub symbols: Vec<SymbolCoverageEntry>,
    pub files: Vec<FileCoverageEntry>,
}

fn pct(hit: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        ((hit as f64 / total as f64) * 10_000.0).round() / 100.0
    }
}

/// Host path resolver from a run's `run.json` (mirrors `guest_profile::SymbolCache`).
struct HostPathResolver {
    program_guest: Option<String>,
    program_host: Option<PathBuf>,
    machine_progs: Vec<(String, PathBuf)>,
    mounts: Vec<(String, PathBuf)>,
}

impl HostPathResolver {
    fn from_run_json(run_json: &Value) -> Self {
        let program_guest = run_json["program"]["guest"].as_str().map(str::to_string);
        let program_host = run_json["program"]["host"].as_str().map(PathBuf::from);
        let mut machine_progs = Vec::new();
        if let Some(arr) = run_json["machine_programs"].as_array() {
            for m in arr {
                if let (Some(g), Some(h)) = (m["guest"].as_str(), m["host"].as_str()) {
                    machine_progs.push((g.to_string(), PathBuf::from(h)));
                }
            }
        }
        let mut mounts = Vec::new();
        if let Some(arr) = run_json["config"]["mounts"].as_array() {
            for m in arr {
                if let (Some(src), Some(dst)) = (m["src"].as_str(), m["dst"].as_str()) {
                    mounts.push((dst.to_string(), PathBuf::from(src)));
                }
            }
        }
        Self {
            program_guest,
            program_host,
            machine_progs,
            mounts,
        }
    }

    fn resolve(&self, guest_path: &str) -> Option<PathBuf> {
        if self.program_guest.as_deref() == Some(guest_path) {
            if let Some(h) = &self.program_host {
                if h.is_file() {
                    return Some(h.clone());
                }
            }
        }
        for (g, h) in &self.machine_progs {
            if g == guest_path && h.is_file() {
                return Some(h.clone());
            }
        }
        for (dst, src) in &self.mounts {
            if let Some(rest) = guest_path.strip_prefix(&format!("{dst}/")) {
                let c = src.join(rest);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
        let direct = Path::new(guest_path);
        if direct.is_file() {
            return Some(direct.to_path_buf());
        }
        for (prefix, repl) in [("/lib/", "/usr/lib/"), ("/lib64/", "/usr/lib64/")] {
            if let Some(rest) = guest_path.strip_prefix(prefix) {
                let c = Path::new(repl).join(rest);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
        None
    }
}

fn discover_run_dirs(path: &Path) -> Res<Vec<PathBuf>> {
    if !path.is_dir() {
        return Err(format!("{}: not a directory", path.display()));
    }
    if path.join("result.json").is_file() || path.join(COVERAGE_BIN_NAME).is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut out = Vec::new();
    let search_roots = if path.join("runs").is_dir() {
        vec![path.join("runs"), path.to_path_buf()]
    } else {
        vec![path.to_path_buf()]
    };
    for root in search_roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir()
                && (p.join("result.json").is_file() || p.join(COVERAGE_BIN_NAME).is_file())
            {
                out.push(p);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out.sort();
    if out.is_empty() {
        return Err(format!(
            "{}: no run directories with result.json or {COVERAGE_BIN_NAME} found",
            path.display()
        ));
    }
    Ok(out)
}

fn lookup_symbol(symbols: &[(u64, u64, String)], vaddr: u64) -> Option<&str> {
    if symbols.is_empty() {
        return None;
    }
    let idx = symbols.partition_point(|(addr, _, _)| *addr <= vaddr);
    if idx == 0 {
        return None;
    }
    let (saddr, ssize, ref sname) = symbols[idx - 1];
    let within = if ssize > 0 {
        vaddr < saddr.saturating_add(ssize)
    } else {
        vaddr.saturating_sub(saddr) < 64 * 1024
    };
    within.then_some(sname.as_str())
}

/// Entry point for `patina inspect coverage PATH [options]`.
pub fn inspect_coverage(args: &Args) -> Res<ExitCode> {
    let usage = "usage: patina inspect coverage PATH [--format text|json] [--out FILE] [--by image|symbol|file] [--filter-file PAT]... [--filter-symbol PAT]... [--diff FILE]";
    if args.positional.len() != 1 {
        return Err(usage.into());
    }
    let path = PathBuf::from(&args.positional[0]);
    let format = args.last("--format").unwrap_or("text");
    if !matches!(format, "text" | "json") {
        return Err(format!("--format: expected text or json, got {format}"));
    }
    let by = args.last("--by");
    if let Some(b) = by {
        if !matches!(b, "image" | "symbol" | "file") {
            return Err(format!("--by: expected image, symbol, or file, got {b}"));
        }
    }
    let out_path = args.last("--out");

    let mut file_patterns: Vec<String> = Vec::new();
    for raw in args.all("--filter-file") {
        for part in raw.split(',') {
            let s = part.trim();
            if !s.is_empty() {
                file_patterns.push(s.to_string());
            }
        }
    }
    if let Some(diff_path) = args.last("--diff") {
        let diff_text = if diff_path == "-" {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| format!("read stdin diff: {e}"))?;
            s
        } else {
            fs::read_to_string(diff_path).map_err(|e| format!("read --diff {diff_path}: {e}"))?
        };
        for f in parse_diff_files(&diff_text) {
            if !file_patterns.contains(&f) {
                file_patterns.push(f);
            }
        }
    }
    let mut symbol_patterns: Vec<String> = Vec::new();
    for raw in args.all("--filter-symbol") {
        for part in raw.split(',') {
            let s = part.trim();
            if !s.is_empty() {
                symbol_patterns.push(s.to_string());
            }
        }
    }

    let report = build_coverage_report(&path, &file_patterns, &symbol_patterns)?;
    let rendered = if format == "json" {
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n"
    } else {
        format_text_report(&report, by)
    };
    if let Some(dst) = out_path {
        fs::write(dst, rendered).map_err(|e| format!("write {dst}: {e}"))?;
    } else {
        print!("{rendered}");
    }
    Ok(ExitCode::SUCCESS)
}

pub fn build_coverage_report(
    path: &Path,
    file_patterns: &[String],
    symbol_patterns: &[String],
) -> Res<CoverageInspectReport> {
    let run_dirs = discover_run_dirs(path)?;
    // Merge site hits per (path, sha256) across all runs in the campaign.
    // Value: (path, sha256, BTreeMap<vaddr, hits>, Option<HostPathResolver>)
    type MergedImageSites = (BTreeMap<u64, u8>, Option<PathBuf>);
    let mut merged: BTreeMap<(String, String), MergedImageSites> = BTreeMap::new();
    let mut fallback_images: BTreeMap<(String, String), (u64, u64)> = BTreeMap::new();
    let mut runs_with_cov = 0usize;

    for rdir in &run_dirs {
        let run_json: Value = fs::read_to_string(rdir.join("run.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null);
        let resolver = HostPathResolver::from_run_json(&run_json);

        let bin_path = rdir.join(COVERAGE_BIN_NAME);
        if bin_path.is_file() {
            let imgs = read_coverage_bin(&bin_path)?;
            if !imgs.is_empty() {
                runs_with_cov += 1;
            }
            for img in imgs {
                let host = resolver.resolve(&img.path);
                let img_path = img.path.clone();
                let entry = merged
                    .entry((img.path, img.sha256))
                    .or_insert_with(|| (BTreeMap::new(), host));
                if entry.1.is_none() {
                    entry.1 = resolver.resolve(&img_path);
                }
                for (addr, hits) in img.sites {
                    let slot = entry.0.entry(addr).or_insert(0);
                    *slot = (*slot).max(hits);
                }
            }
        } else if let Ok(s) = fs::read_to_string(rdir.join("result.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&s) {
                if let Some(arr) = v["coverage"]["images"].as_array() {
                    if !arr.is_empty() {
                        runs_with_cov += 1;
                    }
                    for item in arr {
                        let p = item["path"].as_str().unwrap_or("").to_string();
                        let sha = item["sha256"].as_str().unwrap_or("").to_string();
                        let inst = item["instrumented_sites"].as_u64().unwrap_or(0);
                        let hit = item["sites_hit"].as_u64().unwrap_or(0);
                        let e = fallback_images.entry((p, sha)).or_insert((inst, 0));
                        e.0 = e.0.max(inst);
                        e.1 = e.1.max(hit);
                    }
                }
            }
        }
    }

    let has_filters = !file_patterns.is_empty() || !symbol_patterns.is_empty();
    let mut total_sites = 0u64;
    let mut total_hits = 0u64;
    let mut targeted_sites = 0u64;
    let mut targeted_hits = 0u64;
    let mut images_out = Vec::new();
    let mut sym_agg: BTreeMap<(String, String), (Option<String>, u64, u64)> = BTreeMap::new();
    let mut file_agg: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    if merged.is_empty() && !fallback_images.is_empty() {
        for ((img_path, sha), (inst, hit)) in fallback_images {
            total_sites += inst;
            total_hits += hit;
            images_out.push(ImageCoverageEntry {
                path: img_path,
                sha256: sha,
                instrumented_sites: inst,
                sites_hit: hit,
                site_coverage_pct: pct(hit, inst),
                host_elf_resolved: false,
                has_symbols: false,
                has_dwarf_lines: false,
            });
        }
    } else {
        for ((img_path, sha), (sites_map, host_opt)) in &merged {
            let elf_bytes = host_opt.as_ref().and_then(|h| fs::read(h).ok());
            let elf = elf_bytes.as_deref().and_then(|b| Elf::parse(b).ok());
            let symbols = elf.as_ref().map(|e| e.symbols()).unwrap_or_default();
            let lines = elf.as_ref().map(LineTable::from_elf).unwrap_or_default();
            let has_symbols = !symbols.is_empty();
            let has_dwarf_lines = !lines.ranges.is_empty();
            let mod_name = Path::new(img_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(img_path)
                .to_string();

            let inst = sites_map.len() as u64;
            let mut hit = 0u64;
            for (&addr, &h) in sites_map {
                let is_hit = h > 0;
                if is_hit {
                    hit += 1;
                }
                let sym_name = lookup_symbol(&symbols, addr)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("{mod_name}+{addr:#x}"));
                let file_name = lines.lookup(addr).map(str::to_string);

                let file_ok = file_patterns.is_empty()
                    || file_name
                        .as_deref()
                        .is_some_and(|f| file_patterns.iter().any(|p| matches_file_pattern(p, f)));
                let sym_ok = symbol_patterns.is_empty()
                    || symbol_patterns
                        .iter()
                        .any(|p| matches_symbol_pattern(p, &sym_name));
                let matched = file_ok && sym_ok;

                if has_filters && matched {
                    targeted_sites += 1;
                    if is_hit {
                        targeted_hits += 1;
                    }
                }
                if !has_filters || matched {
                    let se = sym_agg
                        .entry((mod_name.clone(), sym_name))
                        .or_insert_with(|| (file_name.clone(), 0, 0));
                    if se.0.is_none() {
                        se.0 = file_name.clone();
                    }
                    se.1 += 1;
                    if is_hit {
                        se.2 += 1;
                    }
                    if let Some(f) = file_name {
                        let fe = file_agg.entry(f).or_insert((0, 0));
                        fe.0 += 1;
                        if is_hit {
                            fe.1 += 1;
                        }
                    }
                }
            }
            total_sites += inst;
            total_hits += hit;
            images_out.push(ImageCoverageEntry {
                path: img_path.clone(),
                sha256: sha.clone(),
                instrumented_sites: inst,
                sites_hit: hit,
                site_coverage_pct: pct(hit, inst),
                host_elf_resolved: elf.is_some(),
                has_symbols,
                has_dwarf_lines,
            });
        }
    }

    let mut symbols_out: Vec<SymbolCoverageEntry> = sym_agg
        .into_iter()
        .map(|((image, symbol), (file, inst, hit))| SymbolCoverageEntry {
            image,
            symbol,
            file,
            instrumented_sites: inst,
            sites_hit: hit,
            site_coverage_pct: pct(hit, inst),
        })
        .collect();
    symbols_out.sort_by(|a, b| {
        b.instrumented_sites
            .cmp(&a.instrumented_sites)
            .then_with(|| a.symbol.cmp(&b.symbol))
    });

    let mut files_out: Vec<FileCoverageEntry> = file_agg
        .into_iter()
        .map(|(file, (inst, hit))| FileCoverageEntry {
            file,
            instrumented_sites: inst,
            sites_hit: hit,
            site_coverage_pct: pct(hit, inst),
        })
        .collect();
    files_out.sort_by(|a, b| {
        b.instrumented_sites
            .cmp(&a.instrumented_sites)
            .then_with(|| a.file.cmp(&b.file))
    });

    let targeted = has_filters.then(|| TargetedCoverageSummary {
        file_patterns: file_patterns.to_vec(),
        symbol_patterns: symbol_patterns.to_vec(),
        instrumented_sites: targeted_sites,
        sites_hit: targeted_hits,
        site_coverage_pct: pct(targeted_hits, targeted_sites),
    });

    Ok(CoverageInspectReport {
        path: path.display().to_string(),
        runs: runs_with_cov.max(run_dirs.len()),
        map_size: proto::plan::COVERAGE_SIZE,
        instrumented_sites: total_sites,
        sites_hit: total_hits,
        site_coverage_pct: pct(total_hits, total_sites),
        targeted,
        images: images_out,
        symbols: symbols_out,
        files: files_out,
    })
}

fn format_text_report(r: &CoverageInspectReport, by: Option<&str>) -> String {
    let mut s = String::new();
    s.push_str(&format!("Patina Relative Coverage ({})\n", r.path));
    s.push_str(&format!(
        "  runs: {}   sites hit: {} / {} ({:.2}%)   bitmap: {} slots\n",
        r.runs, r.sites_hit, r.instrumented_sites, r.site_coverage_pct, r.map_size
    ));
    if let Some(t) = &r.targeted {
        s.push_str(&format!(
            "  targeted: {} / {} ({:.2}%)",
            t.sites_hit, t.instrumented_sites, t.site_coverage_pct
        ));
        if !t.file_patterns.is_empty() {
            s.push_str(&format!("   files=[{}]", t.file_patterns.join(", ")));
        }
        if !t.symbol_patterns.is_empty() {
            s.push_str(&format!("   symbols=[{}]", t.symbol_patterns.join(", ")));
        }
        s.push('\n');
    }

    let show_images = by.is_none() || by == Some("image");
    let show_files = by.is_none() || by == Some("file");
    let show_symbols = by.is_none() || by == Some("symbol");

    if show_images && !r.images.is_empty() {
        s.push_str("\nImages\n");
        for img in &r.images {
            s.push_str(&format!(
                "  {:>6.2}%  {:>6} / {:<6}  {}\n",
                img.site_coverage_pct, img.sites_hit, img.instrumented_sites, img.path
            ));
        }
    }

    if show_files && !r.files.is_empty() {
        let limit = if by == Some("file") {
            r.files.len()
        } else {
            25.min(r.files.len())
        };
        s.push_str(&format!(
            "\nSource Files (showing {limit} of {})\n",
            r.files.len()
        ));
        for f in &r.files[..limit] {
            s.push_str(&format!(
                "  {:>6.2}%  {:>6} / {:<6}  {}\n",
                f.site_coverage_pct, f.sites_hit, f.instrumented_sites, f.file
            ));
        }
    }

    if show_symbols && !r.symbols.is_empty() {
        let limit = if by == Some("symbol") {
            r.symbols.len()
        } else {
            25.min(r.symbols.len())
        };
        s.push_str(&format!(
            "\nSymbols (showing {limit} of {})\n",
            r.symbols.len()
        ));
        for sym in &r.symbols[..limit] {
            if let Some(ref f) = sym.file {
                s.push_str(&format!(
                    "  {:>6.2}%  {:>6} / {:<6}  {} ({})\n",
                    sym.site_coverage_pct, sym.sites_hit, sym.instrumented_sites, sym.symbol, f
                ));
            } else {
                s.push_str(&format!(
                    "  {:>6.2}%  {:>6} / {:<6}  {}\n",
                    sym.site_coverage_pct, sym.sites_hit, sym.instrumented_sites, sym.symbol
                ));
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rewrite::CovSite;
    use std::sync::Arc;

    #[test]
    fn compute_image_coverage_counts_single_and_dual_edge_sites() {
        let mut buf = vec![0u8; proto::plan::COVERAGE_SIZE as usize];
        buf[10] = 3;
        buf[21] = 1; // alt_slot hit on dual-edge arm64 site
        let img = CoverageImage {
            path: "/bin/app".into(),
            sha256: "ab".repeat(32),
            sites: Arc::new(vec![
                CovSite {
                    addr: 0x1000,
                    slot: 10,
                    alt_slot: NO_ALT_SLOT,
                },
                CovSite {
                    addr: 0x1010,
                    slot: 11,
                    alt_slot: NO_ALT_SLOT,
                },
                CovSite {
                    addr: 0x1020,
                    slot: 20,
                    alt_slot: 21,
                },
            ]),
        };
        let (ts, th, te, imgs) = compute_image_coverage(&buf, &[img]);
        assert_eq!((ts, th, te), (3, 2, 4));
        assert_eq!(imgs.len(), 1);
        assert_eq!(imgs[0].instrumented_sites, 3);
        assert_eq!(imgs[0].sites_hit, 2);
        assert_eq!(imgs[0].instrumented_edges, 4);
        assert_eq!(imgs[0].edges_hit, 2);
    }

    #[test]
    fn coverage_bin_round_trips() {
        let mut buf = vec![0u8; 64];
        buf[5] = 7;
        buf[6] = 2;
        let img = CoverageImage {
            path: "/bin/demo".into(),
            sha256: "deadbeef".into(),
            sites: Arc::new(vec![
                CovSite {
                    addr: 0x401000,
                    slot: 5,
                    alt_slot: 6,
                },
                CovSite {
                    addr: 0x401020,
                    slot: 9,
                    alt_slot: NO_ALT_SLOT,
                },
            ]),
        };
        let dir = std::env::temp_dir().join(format!("patina-cov-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        write_coverage_bin(&dir, &buf, &[img]).unwrap();
        let read = read_coverage_bin(&dir.join(COVERAGE_BIN_NAME)).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].path, "/bin/demo");
        assert_eq!(read[0].sha256, "deadbeef");
        assert_eq!(read[0].sites, vec![(0x401000, 9), (0x401020, 0)]);
    }

    #[test]
    fn dwarf_v4_debug_line_decodes_ranges() {
        // Minimal DWARF v4 .debug_line unit:
        // dir[1] = "src", file[1] = ("main.c", dir=1)
        // program: set_address(0x1000), copy, advance_pc(0x20), copy, advance_pc(0x10), end_sequence
        let mut hdr = vec![
            1,            // min_insn_len
            1,            // max_ops_per_insn
            1,            // default_is_stmt
            (-5i8) as u8, // line_base
            14,           // line_range
            13,           // opcode_base
        ];
        hdr.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // std_opcode_lens
        hdr.extend_from_slice(b"src\0\0"); // include_directories
        hdr.extend_from_slice(b"main.c\0"); // file[1] name
        hdr.extend_from_slice(&[1, 0, 0]); // dir_idx=1, mtime=0, size=0
        hdr.push(0); // end of file_names

        let mut prog = Vec::new();
        // DW_LNE_set_address 0x1000 (len=9, sub=2, addr=0x1000)
        prog.extend_from_slice(&[0, 9, 2]);
        prog.extend_from_slice(&0x1000u64.to_le_bytes());
        prog.push(1); // DW_LNS_copy
        prog.extend_from_slice(&[2, 0x20]); // DW_LNS_advance_pc 0x20
        prog.push(1); // DW_LNS_copy
        prog.extend_from_slice(&[2, 0x10]); // DW_LNS_advance_pc 0x10
        prog.extend_from_slice(&[0, 1, 1]); // DW_LNE_end_sequence

        let mut unit = Vec::new();
        let unit_len = 2 + 4 + hdr.len() + prog.len();
        unit.extend_from_slice(&(unit_len as u32).to_le_bytes());
        unit.extend_from_slice(&4u16.to_le_bytes()); // DWARF v4
        unit.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        unit.extend_from_slice(&hdr);
        unit.extend_from_slice(&prog);

        let lt = LineTable::parse(&unit, &[], &[]);
        assert_eq!(lt.lookup(0x0fff), None);
        assert_eq!(lt.lookup(0x1000), Some("src/main.c"));
        assert_eq!(lt.lookup(0x102f), Some("src/main.c"));
        assert_eq!(lt.lookup(0x1030), None);
    }

    #[test]
    fn parse_diff_extracts_changed_files() {
        let diff = "\
diff --git a/src/raft.rs b/src/raft.rs
--- a/src/raft.rs
+++ b/src/raft.rs
@@ -1,3 +1,4 @@
+fn new_fn() {}
diff --git a/src/old.rs b/src/old.rs
--- a/src/old.rs
+++ /dev/null
diff --git a/lib/wal.c b/lib/wal.c
--- /dev/null
+++ b/lib/wal.c\t2026-01-01
";
        assert_eq!(
            parse_diff_files(diff),
            vec!["src/raft.rs".to_string(), "lib/wal.c".to_string()]
        );
    }
}
