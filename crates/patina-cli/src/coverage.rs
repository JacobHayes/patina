//! Relative coverage computation, compact `coverage.bin` persistence, `gimli` DWARF `.debug_line`
//! decoding (with `DW_AT_comp_dir` join and compressed section support), and
//! `patina inspect coverage` reporting (per-image, per-symbol, per-source-file, and diff-targeted
//! coverage across single runs or sweeps).

use crate::cli::{Args, Res};
use crate::result::ImageCoverageReport;
use crate::rewrite::cache::{glob_match, CoverageImage};
use crate::rewrite::elf::Elf;
use crate::rewrite::NO_ALT_SLOT;
use gimli::{EndianSlice, LittleEndian};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Sidecar filename written to a run or sweep directory when `--coverage` is active.
pub const COVERAGE_BIN_NAME: &str = "coverage.bin";
/// Temporary filename used for atomic sweep `coverage.bin` checkpoints.
pub const COVERAGE_BIN_TMP_NAME: &str = "coverage.bin.tmp";
const COVERAGE_BIN_MAGIC: &[u8; 8] = b"PATCOV\0\x02";

/// Precomputed compact slot-kind table for O(non-zero words) bitmap scanning on a single image.
///
/// Built once when a plan is cached. Every image whose slots occupy a non-self-overlapping
/// contiguous span of length `<= COVERAGE_SIZE` with adjacent dual-edge slots (`|a - b| == 1`)
/// uses this table to scan the 1 MiB bitmap in `u64` chunks (~10 µs for a 200k-site binary)
/// instead of walking every `CovSite` struct per execution.
#[derive(Clone, Debug)]
pub struct FastSlotMap {
    base: u32,
    /// Per-offset slot kind relative to `base` (mod `COVERAGE_SIZE`):
    /// `0` = unused, `1` = single-edge site, `2` = dual-edge first slot (`partner = slot + 1`),
    /// `3` = dual-edge second slot (`partner = slot - 1`).
    kind: Vec<u8>,
    instrumented_edges: u64,
}

impl FastSlotMap {
    /// Build a `FastSlotMap` if `sites` has no self-collisions and every dual-edge site uses
    /// adjacent slots modulo `COVERAGE_SIZE`. Returns `None` otherwise (falling back to the
    /// general `sites.iter()` scan).
    pub fn build(sites: &[crate::rewrite::CovSite]) -> Option<Self> {
        let cap = proto::plan::COVERAGE_SIZE as usize;
        let mask = proto::plan::COVERAGE_MASK;
        if sites.is_empty() {
            return None;
        }
        // Choose `base` as the earliest slot of the first site (sites are sorted by addr and
        // ordinals are assigned sequentially, so `rel = (slot - base) & mask` is compact).
        let s0 = &sites[0];
        let base = if s0.alt_slot != NO_ALT_SLOT && s0.alt_slot.wrapping_add(1) & mask == s0.slot {
            s0.alt_slot
        } else {
            s0.slot
        };
        let mut max_rel = 0usize;
        let mut edges = 0u64;
        for s in sites {
            let r0 = (s.slot.wrapping_sub(base) & mask) as usize;
            max_rel = max_rel.max(r0);
            edges += 1;
            if s.alt_slot != NO_ALT_SLOT {
                let r1 = (s.alt_slot.wrapping_sub(base) & mask) as usize;
                max_rel = max_rel.max(r1);
                edges += 1;
                if r0.abs_diff(r1) != 1 {
                    return None;
                }
            }
        }
        let span = max_rel + 1;
        if span > cap {
            return None;
        }
        let mut kind = vec![0u8; span];
        for s in sites {
            let r0 = (s.slot.wrapping_sub(base) & mask) as usize;
            if s.alt_slot == NO_ALT_SLOT {
                if kind[r0] != 0 {
                    return None;
                }
                kind[r0] = 1;
            } else {
                let r1 = (s.alt_slot.wrapping_sub(base) & mask) as usize;
                let (lo, hi) = if r0 < r1 { (r0, r1) } else { (r1, r0) };
                if kind[lo] != 0 || kind[hi] != 0 {
                    return None;
                }
                kind[lo] = 2;
                kind[hi] = 3;
            }
        }
        Some(Self {
            base,
            kind,
            instrumented_edges: edges,
        })
    }

    /// Count `(sites_hit, edges_hit)` by scanning `buf` in `u64` chunks over `[base, base + span)`.
    pub fn count_hits(&self, buf: &[u8]) -> (u64, u64) {
        let cap = proto::plan::COVERAGE_SIZE as usize;
        if buf.len() < cap {
            return (0, 0);
        }
        let mask = proto::plan::COVERAGE_MASK as usize;
        let base = self.base as usize;
        let span = self.kind.len();
        let first_len = span.min(cap - base);
        let second_len = span - first_len;

        let mut sites_hit = 0u64;
        let mut edges_hit = 0u64;

        let mut scan_seg = |buf_start: usize, rel_start: usize, len: usize| {
            let slice = &buf[buf_start..buf_start + len];
            let (chunks, rem) = slice.as_chunks::<8>();
            for (ci, chunk) in chunks.iter().enumerate() {
                if u64::from_ne_bytes(*chunk) == 0 {
                    continue;
                }
                let off = ci * 8;
                for (bi, &v) in chunk.iter().enumerate() {
                    if v == 0 {
                        continue;
                    }
                    let rel = rel_start + off + bi;
                    match self.kind[rel] {
                        1 | 2 => {
                            edges_hit += 1;
                            sites_hit += 1;
                        }
                        3 => {
                            edges_hit += 1;
                            let prev_slot = (buf_start + off + bi).wrapping_sub(1) & mask;
                            if buf[prev_slot] == 0 {
                                sites_hit += 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
            let tail_off = chunks.len() * 8;
            for (bi, &v) in rem.iter().enumerate() {
                if v == 0 {
                    continue;
                }
                let rel = rel_start + tail_off + bi;
                match self.kind[rel] {
                    1 | 2 => {
                        edges_hit += 1;
                        sites_hit += 1;
                    }
                    3 => {
                        edges_hit += 1;
                        let prev_slot = (buf_start + tail_off + bi).wrapping_sub(1) & mask;
                        if buf[prev_slot] == 0 {
                            sites_hit += 1;
                        }
                    }
                    _ => {}
                }
            }
        };

        scan_seg(base, 0, first_len);
        if second_len > 0 {
            scan_seg(0, first_len, second_len);
        }
        (sites_hit, edges_hit)
    }
}

/// Aggregate and per-image relative coverage statistics for one run.
#[derive(Clone, Debug, Default)]
pub struct CoverageStats {
    pub total_sites: u64,
    pub total_sites_hit: u64,
    pub total_edges: u64,
    /// Exact count of 1 MiB bitmap slots shared by more than one instrumented edge across all
    /// images in the run (including intra-image wrap-around if an image exceeds 1,048,576 edges).
    pub slot_collisions: u64,
    pub images: Vec<ImageCoverageReport>,
}

/// Compute exact count of bitmap slots occupied by >1 edge across `images`.
pub fn count_slot_collisions(images: &[CoverageImage]) -> u64 {
    // Fast O(1) path: a single image with a validated `FastSlotMap` has 0 self-collisions.
    if images.len() == 1 && images[0].fast_slots.is_some() {
        return 0;
    }
    if images.is_empty() {
        return 0;
    }
    // Fast interval check when all images have `FastSlotMap` and their ranges are disjoint.
    if images.iter().all(|i| i.fast_slots.is_some()) {
        let cap = proto::plan::COVERAGE_SIZE as usize;
        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(images.len() * 2);
        for img in images {
            let fs = img.fast_slots.as_ref().unwrap();
            let base = fs.base as usize;
            let span = fs.kind.len();
            if base + span <= cap {
                ranges.push((base, base + span));
            } else {
                ranges.push((base, cap));
                ranges.push((0, (base + span) - cap));
            }
        }
        ranges.sort_unstable();
        let disjoint = ranges.windows(2).all(|w| w[0].1 <= w[1].0);
        if disjoint {
            return 0;
        }
    }
    let cap = proto::plan::COVERAGE_SIZE as usize;
    let mut seen = vec![0u8; cap];
    let mut collisions = 0u64;
    for img in images {
        for s in img.sites.iter() {
            let i0 = (s.slot as usize) & (cap - 1);
            if seen[i0] == 1 {
                collisions += 1;
            }
            seen[i0] = seen[i0].saturating_add(1);
            if s.alt_slot != NO_ALT_SLOT {
                let i1 = (s.alt_slot as usize) & (cap - 1);
                if seen[i1] == 1 {
                    collisions += 1;
                }
                seen[i1] = seen[i1].saturating_add(1);
            }
        }
    }
    collisions
}

/// Compute per-image and aggregate relative coverage (`sites_hit / instrumented_sites`) directly
/// from the raw 1 MiB coverage bitmap and the `Planner`'s coverage-instrumented image list.
pub fn compute_image_coverage(buf: &[u8], images: &[CoverageImage]) -> CoverageStats {
    let mut total_sites = 0u64;
    let mut total_sites_hit = 0u64;
    let mut total_edges = 0u64;
    let mut out = Vec::with_capacity(images.len());
    for img in images {
        let instrumented_sites = img.sites.len() as u64;
        let (sites_hit, edges_hit, instrumented_edges) = if let Some(fs) = img.fast_slots.as_ref() {
            let (sh, eh) = fs.count_hits(buf);
            (sh, eh, fs.instrumented_edges)
        } else {
            let mut sh = 0u64;
            let mut eh = 0u64;
            let mut ie = 0u64;
            for s in img.sites.iter() {
                let h0 = buf.get(s.slot as usize).copied().unwrap_or(0);
                ie += 1;
                if h0 != 0 {
                    eh += 1;
                }
                let h1 = if s.alt_slot != NO_ALT_SLOT {
                    ie += 1;
                    let h = buf.get(s.alt_slot as usize).copied().unwrap_or(0);
                    if h != 0 {
                        eh += 1;
                    }
                    h
                } else {
                    0
                };
                if h0 != 0 || h1 != 0 {
                    sh += 1;
                }
            }
            (sh, eh, ie)
        };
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
    let slot_collisions = count_slot_collisions(images);
    CoverageStats {
        total_sites,
        total_sites_hit,
        total_edges,
        slot_collisions,
        images: out,
    }
}

/// Persisted per-image site hit counts from `coverage.bin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageSiteHits {
    pub path: String,
    pub sha256: String,
    /// `(link_vaddr, saturating_hits)` sorted by `link_vaddr`.
    pub sites: Vec<(u64, u8)>,
}

/// Parsed contents of a `coverage.bin` file (either a single run or a sweep union).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageBin {
    pub runs: u32,
    /// Relative run directory IDs (e.g. `"seed-1"`, `"seed-1/2-a"`) already merged into this
    /// sweep union, used to prevent double-counting on resume or post-SIGKILL inspection.
    /// Empty for single-run `coverage.bin` files.
    pub included_runs: BTreeSet<String>,
    pub images: Vec<ImageSiteHits>,
}

fn push_uleb128(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> Res<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let &b = data
            .get(*pos)
            .ok_or_else(|| "coverage.bin: truncated uleb128".to_string())?;
        *pos += 1;
        if shift >= 64 {
            return Err("coverage.bin: uleb128 overflow".into());
        }
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn encode_coverage_bin(
    runs: u32,
    included_runs: &BTreeSet<String>,
    images: &[ImageSiteHits],
) -> Vec<u8> {
    let total_sites: usize = images.iter().map(|i| i.sites.len()).sum();
    let inc_bytes: usize = included_runs.iter().map(|s| 4 + s.len()).sum();
    let mut out = Vec::with_capacity(20 + inc_bytes + images.len() * 88 + total_sites * 3);
    out.extend_from_slice(COVERAGE_BIN_MAGIC);
    out.extend_from_slice(&runs.to_le_bytes());
    out.extend_from_slice(&(included_runs.len() as u32).to_le_bytes());
    for id in included_runs {
        let b = id.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&(images.len() as u32).to_le_bytes());
    for img in images {
        let pb = img.path.as_bytes();
        let sb = img.sha256.as_bytes();
        out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        out.extend_from_slice(pb);
        out.extend_from_slice(&(sb.len() as u32).to_le_bytes());
        out.extend_from_slice(sb);
        out.extend_from_slice(&(img.sites.len() as u32).to_le_bytes());
        if let Some(&(first_addr, _)) = img.sites.first() {
            out.extend_from_slice(&first_addr.to_le_bytes());
            let mut prev = first_addr;
            for &(addr, hits) in &img.sites {
                let delta = addr.saturating_sub(prev);
                push_uleb128(&mut out, delta);
                out.push(hits);
                prev = addr;
            }
        }
    }
    out
}

/// Write `RUNDIR/coverage.bin` with compact delta-encoded per-image `(vaddr, hits)` records.
pub fn write_coverage_bin(dir: &Path, buf: &[u8], images: &[CoverageImage]) -> Res<()> {
    if images.is_empty() {
        return Ok(());
    }
    let records: Vec<ImageSiteHits> = images
        .iter()
        .map(|img| {
            let sites = img
                .sites
                .iter()
                .map(|s| {
                    let h0 = buf.get(s.slot as usize).copied().unwrap_or(0);
                    let h1 = if s.alt_slot != NO_ALT_SLOT {
                        buf.get(s.alt_slot as usize).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    (s.addr, h0.saturating_add(h1))
                })
                .collect();
            ImageSiteHits {
                path: img.path.clone(),
                sha256: img.sha256.clone(),
                sites,
            }
        })
        .collect();
    let empty_runs = BTreeSet::new();
    let bytes = encode_coverage_bin(1, &empty_runs, &records);
    fs::write(dir.join(COVERAGE_BIN_NAME), bytes)
        .map_err(|e| format!("write {}: {e}", dir.join(COVERAGE_BIN_NAME).display()))
}

/// Read `coverage.bin` back into a `CoverageBin`.
pub fn read_coverage_bin(path: &Path) -> Res<CoverageBin> {
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_coverage_bin(&data, path)
}

fn parse_coverage_bin(data: &[u8], path: &Path) -> Res<CoverageBin> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Res<&[u8]> {
        let end = pos
            .checked_add(n)
            .ok_or_else(|| format!("{}: length overflow", path.display()))?;
        let s = data
            .get(*pos..end)
            .ok_or_else(|| format!("{}: truncated", path.display()))?;
        *pos = end;
        Ok(s)
    };
    if take(&mut pos, 8)? != COVERAGE_BIN_MAGIC {
        return Err(format!("{}: bad magic or version", path.display()));
    }
    let runs = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap());
    let n_inc = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
    let mut included_runs = BTreeSet::new();
    for _ in 0..n_inc {
        let ilen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let id = String::from_utf8(take(&mut pos, ilen)?.to_vec())
            .map_err(|e| format!("{}: bad run id utf8: {e}", path.display()))?;
        included_runs.insert(id);
    }
    let n_img = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
    let mut images = Vec::with_capacity(n_img.min(256));
    for _ in 0..n_img {
        let plen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let img_path = String::from_utf8(take(&mut pos, plen)?.to_vec())
            .map_err(|e| format!("{}: bad image path utf8: {e}", path.display()))?;
        let slen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let sha256 = String::from_utf8(take(&mut pos, slen)?.to_vec())
            .map_err(|e| format!("{}: bad sha256 utf8: {e}", path.display()))?;
        let ns = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let mut sites = Vec::with_capacity(ns.min(1 << 20));
        if ns > 0 {
            let mut addr = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
            for _ in 0..ns {
                let delta = read_uleb128(data, &mut pos)?;
                addr = addr.saturating_add(delta);
                let hits = take(&mut pos, 1)?[0];
                sites.push((addr, hits));
            }
        }
        images.push(ImageSiteHits {
            path: img_path,
            sha256,
            sites,
        });
    }
    Ok(CoverageBin {
        runs,
        included_runs,
        images,
    })
}

type ImageKey = (String, String);
type MergedImageMap = HashMap<ImageKey, (String, String, BTreeMap<u64, u8>)>;
type SymAggEntry = (String, String, Option<String>, u64, u64);

/// Incremental union of per-run `coverage.bin` files accumulated during a `patina sweep`,
/// periodically checkpointed atomically to `SWEEP_DIR/coverage.bin` before pruning per-run
/// sidecars so `--keep fail` / `--keep none` stay compact and SIGKILL-safe.
#[derive(Default)]
pub struct SweepCoverageUnion {
    runs: u32,
    included_runs: BTreeSet<String>,
    images: MergedImageMap,
    order: Vec<ImageKey>,
}

impl SweepCoverageUnion {
    /// Load any existing `SWEEP_DIR/coverage.bin` when resuming a sweep.
    ///
    /// Returns an empty union only when `coverage.bin` does not exist; unreadable or corrupt
    /// files return an error rather than being silently dropped.
    pub fn load_existing(dir: &Path) -> Res<Self> {
        let mut u = Self::default();
        u.merge_dir(dir, None)?;
        Ok(u)
    }

    /// Whether `run_id` (relative path under the sweep directory) is already merged into this union.
    pub fn contains_run(&self, run_id: &str) -> bool {
        self.included_runs.contains(run_id)
    }

    /// Merge `dir/coverage.bin` (if present) into the sweep union.
    ///
    /// Returns `Ok(false)` if `run_id` is already included or if `dir/coverage.bin` does not
    /// exist (`NotFound`). Returns `Err` on any other I/O or decode failure.
    pub fn merge_dir(&mut self, dir: &Path, run_id: Option<&str>) -> Res<bool> {
        if let Some(id) = run_id {
            if self.included_runs.contains(id) {
                return Ok(false);
            }
        }
        let p = dir.join(COVERAGE_BIN_NAME);
        let data = match fs::read(&p) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("read {}: {e}", p.display())),
        };
        let bin = parse_coverage_bin(&data, &p)?;
        self.runs = self.runs.saturating_add(bin.runs);
        self.included_runs.extend(bin.included_runs);
        if let Some(id) = run_id {
            self.included_runs.insert(id.to_string());
        }
        for img in bin.images {
            let key = (img.sha256.clone(), img.path.clone());
            if !self.images.contains_key(&key) {
                self.order.push(key.clone());
            }
            let entry = self
                .images
                .entry(key)
                .or_insert_with(|| (img.path, img.sha256, BTreeMap::new()));
            for (addr, hits) in img.sites {
                let slot = entry.2.entry(addr).or_insert(0);
                *slot = slot.saturating_add(hits);
            }
        }
        Ok(true)
    }

    /// Atomically persist the unioned sweep coverage to `dir/coverage.bin` (no-op if empty).
    pub fn write_to(&self, dir: &Path) -> Res<()> {
        if self.runs == 0 || self.order.is_empty() {
            return Ok(());
        }
        let images: Vec<ImageSiteHits> = self
            .order
            .iter()
            .filter_map(|k| self.images.get(k))
            .map(|(path, sha256, map)| ImageSiteHits {
                path: path.clone(),
                sha256: sha256.clone(),
                sites: map.iter().map(|(&a, &h)| (a, h)).collect(),
            })
            .collect();
        let bytes = encode_coverage_bin(self.runs, &self.included_runs, &images);
        let tmp = dir.join(COVERAGE_BIN_TMP_NAME);
        let dst = dir.join(COVERAGE_BIN_NAME);
        fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &dst)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), dst.display()))
    }
}

// ---------------------------------------------------------------------------
// DWARF `.debug_line` + `DW_AT_comp_dir` decoder via `gimli`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct LineRange {
    lo: u64,
    hi: u64,
    file: String,
    line: u32,
}

#[derive(Clone, Debug, Default)]
pub struct LineTable {
    ranges: Vec<LineRange>,
}

/// Status of DWARF line information for an ELF image.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LineInfoStatus {
    Ok,
    Missing,
    Error(String),
}

impl LineTable {
    /// Load and decode `.debug_line` (joined with CU `DW_AT_comp_dir` from `.debug_info` when
    /// available) from an ELF binary using `gimli`. Transparently handles compressed sections
    /// (`-gz=zlib` / `-gz=zstd`) and surfaces decode errors instead of swallowing them.
    fn from_elf(elf: &Elf<'_>) -> (Self, LineInfoStatus) {
        let load = |name: &str| -> Result<Option<Cow<'_, [u8]>>, String> { elf.section_data(name) };
        let debug_line_bytes = match load(".debug_line") {
            Ok(Some(b)) => b,
            Ok(None) => return (Self::default(), LineInfoStatus::Missing),
            Err(e) => return (Self::default(), LineInfoStatus::Error(e)),
        };
        let debug_line_str_bytes = match load(".debug_line_str") {
            Ok(Some(b)) => b,
            Ok(None) => Cow::Borrowed(&[][..]),
            Err(e) => return (Self::default(), LineInfoStatus::Error(e)),
        };
        let debug_str_bytes = match load(".debug_str") {
            Ok(Some(b)) => b,
            Ok(None) => Cow::Borrowed(&[][..]),
            Err(e) => return (Self::default(), LineInfoStatus::Error(e)),
        };
        let debug_info_bytes = load(".debug_info").ok().flatten();
        let debug_abbrev_bytes = load(".debug_abbrev").ok().flatten();

        let debug_line = gimli::DebugLine::new(&debug_line_bytes, LittleEndian);
        let debug_line_str = gimli::DebugLineStr::new(&debug_line_str_bytes, LittleEndian);
        let debug_str = gimli::DebugStr::new(&debug_str_bytes, LittleEndian);

        // Map `stmt_list` offset -> `DW_AT_comp_dir` from `.debug_info` so relative DWARF file
        // paths join cleanly against the compilation directory.
        let mut comp_dirs: HashMap<usize, String> = HashMap::new();
        if let (Some(info_b), Some(abbrev_b)) = (&debug_info_bytes, &debug_abbrev_bytes) {
            let debug_info = gimli::DebugInfo::new(info_b, LittleEndian);
            let debug_abbrev = gimli::DebugAbbrev::new(abbrev_b, LittleEndian);
            let mut units = debug_info.units();
            while let Ok(Some(hdr)) = units.next() {
                let Ok(abbrevs) = hdr.abbreviations(&debug_abbrev) else {
                    continue;
                };
                let mut entries = hdr.entries(&abbrevs);
                let Ok(Some((_, root))) = entries.next_dfs() else {
                    continue;
                };
                let stmt_list = root
                    .attr_value(gimli::DW_AT_stmt_list)
                    .ok()
                    .flatten()
                    .and_then(|v| match v {
                        gimli::AttributeValue::DebugLineRef(off) => Some(off.0),
                        gimli::AttributeValue::Udata(u) => Some(u as usize),
                        _ => None,
                    });
                let comp_dir = root
                    .attr_value(gimli::DW_AT_comp_dir)
                    .ok()
                    .flatten()
                    .and_then(|v| attr_to_string(v, &debug_str, &debug_line_str));
                if let (Some(off), Some(dir)) = (stmt_list, comp_dir) {
                    comp_dirs.insert(off, dir);
                }
            }
        }

        match Self::parse_gimli(
            &debug_line_bytes,
            debug_line,
            &debug_str,
            &debug_line_str,
            &comp_dirs,
        ) {
            Ok(tbl) if tbl.ranges.is_empty() => (tbl, LineInfoStatus::Missing),
            Ok(tbl) => (tbl, LineInfoStatus::Ok),
            Err(e) => (Self::default(), LineInfoStatus::Error(e)),
        }
    }

    fn parse_gimli(
        debug_line_bytes: &[u8],
        debug_line: gimli::DebugLine<EndianSlice<'_, LittleEndian>>,
        debug_str: &gimli::DebugStr<EndianSlice<'_, LittleEndian>>,
        debug_line_str: &gimli::DebugLineStr<EndianSlice<'_, LittleEndian>>,
        comp_dirs: &HashMap<usize, String>,
    ) -> Result<Self, String> {
        let mut ranges = Vec::new();
        let mut offset = 0usize;
        let section_len = debug_line_bytes.len();
        let base_ptr = debug_line_bytes.as_ptr() as usize;
        while offset < section_len {
            let comp_dir = comp_dirs.get(&offset).map(|s| s.as_str());
            let comp_dir_slice = comp_dir.map(|s| EndianSlice::new(s.as_bytes(), LittleEndian));
            let program = debug_line
                .program(gimli::DebugLineOffset(offset), 8, comp_dir_slice, None)
                .map_err(|e| format!("DWARF .debug_line at offset {offset:#x}: {e}"))?;
            let unit_end = program.header().raw_program_buf().slice().as_ptr() as usize
                + program.header().raw_program_buf().len()
                - base_ptr;

            let mut rows = program.rows();
            let mut prev: Option<(u64, String, u32)> = None;
            while let Some((header, row)) = rows
                .next_row()
                .map_err(|e| format!("DWARF .debug_line row decode at {offset:#x}: {e}"))?
            {
                let addr = row.address();
                if let Some((pa, pf, pl)) = prev.take() {
                    if addr > pa && !pf.is_empty() {
                        ranges.push(LineRange {
                            lo: pa,
                            hi: addr,
                            file: pf,
                            line: pl,
                        });
                    }
                }
                if !row.end_sequence() {
                    let file = row
                        .file(header)
                        .and_then(|fe| {
                            format_dwarf_path(header, fe, comp_dir, debug_str, debug_line_str)
                        })
                        .unwrap_or_default();
                    let line = row.line().map_or(0, |l| l.get() as u32);
                    prev = Some((addr, file, line));
                }
            }
            if unit_end <= offset {
                break;
            }
            offset = unit_end;
        }
        ranges.sort_by_key(|r| (r.lo, r.hi));
        Ok(Self { ranges })
    }

    pub fn lookup(&self, addr: u64) -> Option<(&str, u32)> {
        let i = self.ranges.partition_point(|r| r.lo <= addr);
        if i == 0 {
            return None;
        }
        let r = &self.ranges[i - 1];
        (addr < r.hi).then_some((r.file.as_str(), r.line))
    }
}

fn attr_to_string(
    val: gimli::AttributeValue<EndianSlice<'_, LittleEndian>>,
    debug_str: &gimli::DebugStr<EndianSlice<'_, LittleEndian>>,
    debug_line_str: &gimli::DebugLineStr<EndianSlice<'_, LittleEndian>>,
) -> Option<String> {
    let slice = match val {
        gimli::AttributeValue::String(s) => s,
        gimli::AttributeValue::DebugStrRef(off) => debug_str.get_str(off).ok()?,
        gimli::AttributeValue::DebugLineStrRef(off) => debug_line_str.get_str(off).ok()?,
        _ => return None,
    };
    Some(String::from_utf8_lossy(slice.slice()).into_owned())
}

fn format_dwarf_path(
    header: &gimli::LineProgramHeader<EndianSlice<'_, LittleEndian>>,
    fe: &gimli::FileEntry<EndianSlice<'_, LittleEndian>>,
    comp_dir: Option<&str>,
    debug_str: &gimli::DebugStr<EndianSlice<'_, LittleEndian>>,
    debug_line_str: &gimli::DebugLineStr<EndianSlice<'_, LittleEndian>>,
) -> Option<String> {
    let name = attr_to_string(fe.path_name(), debug_str, debug_line_str)?;
    if name.starts_with('/') {
        return Some(clean_path(&name));
    }
    let dir = fe
        .directory(header)
        .and_then(|d| attr_to_string(d, debug_str, debug_line_str));
    let combined = match (comp_dir, dir.as_deref()) {
        (_, Some(d)) if d.starts_with('/') => format!("{d}/{name}"),
        (Some(cd), Some(d)) if !d.is_empty() && d != "." => format!("{cd}/{d}/{name}"),
        (Some(cd), _) if !cd.is_empty() => format!("{cd}/{name}"),
        (None, Some(d)) if !d.is_empty() && d != "." => format!("{d}/{name}"),
        _ => name,
    };
    Some(clean_path(&combined))
}

/// Normalize `.` and `..` path components without touching the filesystem.
fn clean_path(p: &str) -> String {
    let abs = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|&last| last != "..") {
                    parts.pop();
                } else if !abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

// ---------------------------------------------------------------------------
// Unified diff parsing & path/symbol matching
// ---------------------------------------------------------------------------

/// Extract changed target file paths (`+++ b/<path>`) from a unified diff (`git diff`).
pub fn parse_diff_files(diff_text: &str) -> Vec<String> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    for line in diff_text.lines() {
        let Some(rest) = line.strip_prefix("+++ ") else {
            continue;
        };
        let path = rest.split('\t').next().unwrap_or(rest).trim();
        if path == "/dev/null" || path.is_empty() {
            continue;
        }
        let cleaned = path
            .strip_prefix("b/")
            .or_else(|| path.strip_prefix("a/"))
            .unwrap_or(path)
            .trim_start_matches("./");
        let cleaned = clean_path(cleaned);
        if !cleaned.is_empty() && seen.insert(cleaned.clone()) {
            files.push(cleaned);
        }
    }
    files
}

/// Match a source file path against a pattern on whole path components (or glob via `glob_match`).
///
/// For example:
/// - `main.c` matches `main.c`, `src/main.c`, `/repo/src/main.c`, and does NOT match `domain.c`.
/// - `src/main.c` matches `src/main.c` and `/repo/src/main.c`, and does NOT match `other/main.c`.
/// - `*.c` / `src/*.rs` use glob matching against both the full path and any component suffix.
fn file_matches(file: &str, pat: &str) -> bool {
    let norm_file = clean_path(file);
    let norm_pat = clean_path(pat);
    if norm_pat.is_empty() {
        return false;
    }
    if norm_pat.contains('*') {
        if glob_match(&norm_pat, &norm_file) {
            return true;
        }
        // Also allow globbing against trailing path component suffixes (e.g. `src/*.c` on `/repo/src/a.c`).
        for (idx, _) in norm_file.match_indices('/') {
            if glob_match(&norm_pat, &norm_file[idx + 1..]) {
                return true;
            }
        }
        return false;
    }
    if norm_file == norm_pat {
        return true;
    }
    // Whole-component suffix match: `norm_file` ends with `/<norm_pat>`.
    norm_file
        .strip_suffix(norm_pat.as_str())
        .is_some_and(|prefix| prefix.ends_with('/'))
}

fn symbol_matches(sym: &str, pat: &str) -> bool {
    if pat.contains('*') {
        glob_match(pat, sym)
    } else {
        sym == pat || sym.contains(pat)
    }
}

// ---------------------------------------------------------------------------
// Offline ELF symbol + DWARF resolution & `patina inspect coverage`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct ImageRow {
    pub path: String,
    pub sha256: String,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: Option<f64>,
    pub line_info: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SymbolRow {
    pub image: String,
    pub symbol: String,
    pub addr: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileRow {
    pub file: String,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CoverageInspectReport {
    pub runs: usize,
    pub map_size: u64,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub site_coverage_pct: Option<f64>,
    pub images: Vec<ImageRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<SymbolRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_files: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_sites: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_sites_hit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_coverage_pct: Option<Option<f64>>,
}

fn pct_opt(hit: u64, total: u64) -> Option<f64> {
    if total == 0 {
        None
    } else {
        Some(((hit as f64 / total as f64) * 10000.0).round() / 100.0)
    }
}

fn fmt_pct(p: Option<f64>) -> String {
    match p {
        Some(v) => format!("{v:.2}%"),
        None => "n/a".to_string(),
    }
}

struct ResolvedImage {
    syms: Vec<(u64, u64, String)>, // (lo, hi, name) sorted by lo
    lines: LineTable,
    line_status: LineInfoStatus,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn resolve_elf(path: &str, expected_sha256: &str) -> Result<ResolvedImage, String> {
    let bytes = fs::read(path).map_err(|e| format!("{path}: cannot read binary: {e}"))?;
    if !expected_sha256.is_empty() {
        let actual = sha256_hex(&bytes);
        if actual != expected_sha256 {
            return Err(format!(
                "{path}: sha256 mismatch (coverage was captured for {expected_sha256}, binary on disk is {actual}); refusing symbol/file attribution for rebuilt or modified binary"
            ));
        }
    }
    let elf = Elf::parse(&bytes).map_err(|e| format!("{path}: invalid ELF: {e}"))?;
    let mut syms: Vec<(u64, u64, String)> = elf
        .symbols()
        .into_iter()
        .filter(|(_, size, name)| *size > 0 && !name.is_empty())
        .map(|(vaddr, size, name)| (vaddr, vaddr.saturating_add(size), name))
        .collect();
    syms.sort_by_key(|s| (s.0, std::cmp::Reverse(s.1)));
    let (lines, line_status) = LineTable::from_elf(&elf);
    Ok(ResolvedImage {
        syms,
        lines,
        line_status,
    })
}

fn lookup_sym(syms: &[(u64, u64, String)], addr: u64) -> Option<(u64, &str)> {
    let i = syms.partition_point(|s| s.0 <= addr);
    for s in syms[..i].iter().rev() {
        if addr < s.1 {
            return Some((s.0, s.2.as_str()));
        }
        if addr.saturating_sub(s.0) > (1 << 20) {
            break;
        }
    }
    None
}

/// Discover and load `coverage.bin` files under `roots`.
///
/// - If a root itself holds `coverage.bin` (single run dir or sweep dir with checkpointed
///   `SWEEP_DIR/coverage.bin`), load it. For a sweep dir (`sweep.json` present), also scan
///   child run directories via `crate::report::collect` and merge any completed runs whose
///   relative path is not yet in `included_runs` (e.g. runs finished after the last checkpoint
///   before a `SIGKILL`), avoiding double-counting.
/// - Otherwise use `crate::report::collect` to find nested run directories (`seed-N`,
///   `seed-N/CASE`, etc.) and report any run directories that lacked `coverage.bin`.
fn collect_coverage_bins(roots: &[PathBuf]) -> Res<(Vec<CoverageBin>, usize)> {
    let mut bins = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut missing = 0usize;
    for root in roots {
        let direct = root.join(COVERAGE_BIN_NAME);
        if direct.is_file() {
            if seen_paths.insert(direct.clone()) {
                let bin = read_coverage_bin(&direct)?;
                let included = bin.included_runs.clone();
                bins.push(bin);
                // A sweep directory may have completed child runs that were not yet merged into
                // the last checkpoint (e.g. after SIGKILL). Merge only those not in `included`.
                if root.join(crate::sweep::SWEEP_FILE).is_file() {
                    let runs = crate::report::collect(std::slice::from_ref(root))?;
                    for r in runs {
                        let rel = r.dir.strip_prefix(root).unwrap_or(&r.dir).to_string_lossy();
                        if included.contains(rel.as_ref()) {
                            continue;
                        }
                        let p = r.dir.join(COVERAGE_BIN_NAME);
                        if p.is_file() {
                            if seen_paths.insert(p.clone()) {
                                bins.push(read_coverage_bin(&p)?);
                            }
                        } else {
                            missing += 1;
                        }
                    }
                }
            }
            continue;
        }
        if root.join("result.json").is_file() {
            missing += 1;
            continue;
        }
        let runs = crate::report::collect(std::slice::from_ref(root))?;
        for r in runs {
            let p = r.dir.join(COVERAGE_BIN_NAME);
            if p.is_file() {
                if seen_paths.insert(p.clone()) {
                    bins.push(read_coverage_bin(&p)?);
                }
            } else {
                missing += 1;
            }
        }
    }
    Ok((bins, missing))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Image,
    Symbol,
    File,
}

pub struct InspectOptions {
    pub dirs: Vec<PathBuf>,
    pub by: GroupBy,
    pub filter_files: Vec<String>,
    pub filter_symbols: Vec<String>,
    pub diff_files: Option<Vec<String>>,
}

pub fn build_coverage_report(opts: &InspectOptions) -> Res<CoverageInspectReport> {
    let (bins, missing_bins) = collect_coverage_bins(&opts.dirs)?;
    if bins.is_empty() {
        return Err(
            "no coverage.bin found in the given path(s); run with --coverage enabled".into(),
        );
    }

    let mut warnings: Vec<String> = Vec::new();
    if missing_bins > 0 {
        warnings.push(format!(
            "{missing_bins} run director{} lacked coverage.bin and {} excluded from the union",
            if missing_bins == 1 { "y" } else { "ies" },
            if missing_bins == 1 { "was" } else { "were" }
        ));
    }

    let mut total_runs = 0usize;
    // Keyed by `(sha256, path)` -> `(path, sha256, BTreeMap<addr, saturating_hits>)`.
    let mut merged: MergedImageMap = HashMap::new();
    let mut order: Vec<ImageKey> = Vec::new();

    for bin in bins {
        total_runs += bin.runs as usize;
        for img in bin.images {
            let key = (img.sha256.clone(), img.path.clone());
            if !merged.contains_key(&key) {
                order.push(key.clone());
            }
            let entry = merged
                .entry(key)
                .or_insert_with(|| (img.path, img.sha256, BTreeMap::new()));
            for (addr, hits) in img.sites {
                let slot = entry.2.entry(addr).or_insert(0);
                *slot = slot.saturating_add(hits);
            }
        }
    }

    let needs_elf = opts.by != GroupBy::Image
        || !opts.filter_files.is_empty()
        || !opts.filter_symbols.is_empty()
        || opts.diff_files.is_some();

    let mut image_rows = Vec::new();
    // Key symbols by `(image_idx, sym_addr)` so same-named `static` functions in different TUs
    // stay distinct rows.
    let mut sym_agg: HashMap<(usize, u64), SymAggEntry> = HashMap::new();
    let mut file_agg: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut total_sites = 0u64;
    let mut total_sites_hit = 0u64;
    let mut targeted_sites = 0u64;
    let mut targeted_sites_hit = 0u64;

    for (img_idx, key) in order.iter().enumerate() {
        let (path, sha256, site_map) = &merged[key];
        let img_sites = site_map.len() as u64;
        let img_hit = site_map.values().filter(|&&h| h > 0).count() as u64;
        total_sites += img_sites;
        total_sites_hit += img_hit;

        let resolved = if needs_elf {
            Some(resolve_elf(path, sha256)?)
        } else {
            None
        };

        let line_info_str = match resolved.as_ref().map(|r| &r.line_status) {
            Some(LineInfoStatus::Ok) => "ok".to_string(),
            Some(LineInfoStatus::Missing) => {
                if opts.by == GroupBy::File
                    || !opts.filter_files.is_empty()
                    || opts.diff_files.is_some()
                {
                    warnings.push(format!(
                        "{path}: no DWARF .debug_line info found (compile with -g for source-file attribution)"
                    ));
                }
                "missing".to_string()
            }
            Some(LineInfoStatus::Error(e)) => {
                warnings.push(format!("{path}: DWARF line info unreadable ({e})"));
                format!("error: {e}")
            }
            None => "unchecked".to_string(),
        };

        image_rows.push(ImageRow {
            path: path.clone(),
            sha256: sha256.clone(),
            instrumented_sites: img_sites,
            sites_hit: img_hit,
            site_coverage_pct: pct_opt(img_hit, img_sites),
            line_info: line_info_str,
        });

        let Some(res) = resolved else {
            continue;
        };

        for (&addr, &hits) in site_map {
            let hit = u64::from(hits > 0);
            let sym_opt = lookup_sym(&res.syms, addr);
            let file_opt = res.lines.lookup(addr).map(|(f, _)| f);

            let matches_diff = match &opts.diff_files {
                Some(df) => file_opt.is_some_and(|f| df.iter().any(|p| file_matches(f, p))),
                None => true,
            };
            let matches_file_filter = if opts.filter_files.is_empty() {
                true
            } else {
                file_opt.is_some_and(|f| opts.filter_files.iter().any(|p| file_matches(f, p)))
            };
            let matches_sym_filter = if opts.filter_symbols.is_empty() {
                true
            } else {
                sym_opt
                    .is_some_and(|(_, s)| opts.filter_symbols.iter().any(|p| symbol_matches(s, p)))
            };

            if !(matches_diff && matches_file_filter && matches_sym_filter) {
                continue;
            }
            targeted_sites += 1;
            targeted_sites_hit += hit;

            let (sym_addr, sym_name) = match sym_opt {
                Some((sa, sn)) => (sa, sn),
                None => (0, "<unknown>"),
            };
            let s_entry = sym_agg.entry((img_idx, sym_addr)).or_insert_with(|| {
                (
                    path.clone(),
                    sym_name.to_string(),
                    file_opt.map(|f| f.to_string()),
                    0,
                    0,
                )
            });
            if s_entry.2.is_none() {
                s_entry.2 = file_opt.map(|f| f.to_string());
            }
            s_entry.3 += 1;
            s_entry.4 += hit;

            if let Some(f) = file_opt {
                let f_entry = file_agg.entry(f.to_string()).or_insert((0, 0));
                f_entry.0 += 1;
                f_entry.1 += hit;
            }
        }
    }

    let mut symbols: Vec<SymbolRow> = sym_agg
        .into_iter()
        .map(
            |((_, addr), (image, symbol, file, instrumented_sites, sites_hit))| SymbolRow {
                image,
                symbol,
                addr,
                file,
                instrumented_sites,
                sites_hit,
                site_coverage_pct: pct_opt(sites_hit, instrumented_sites),
            },
        )
        .collect();
    symbols.sort_by(|a, b| {
        b.sites_hit
            .cmp(&a.sites_hit)
            .then_with(|| b.instrumented_sites.cmp(&a.instrumented_sites))
            .then_with(|| a.symbol.cmp(&b.symbol))
            .then_with(|| a.addr.cmp(&b.addr))
    });

    let mut files: Vec<FileRow> = file_agg
        .into_iter()
        .map(|(file, (instrumented_sites, sites_hit))| FileRow {
            file,
            instrumented_sites,
            sites_hit,
            site_coverage_pct: pct_opt(sites_hit, instrumented_sites),
        })
        .collect();
    files.sort_by(|a, b| {
        b.sites_hit
            .cmp(&a.sites_hit)
            .then_with(|| b.instrumented_sites.cmp(&a.instrumented_sites))
            .then_with(|| a.file.cmp(&b.file))
    });

    let has_filter = opts.diff_files.is_some()
        || !opts.filter_files.is_empty()
        || !opts.filter_symbols.is_empty();

    Ok(CoverageInspectReport {
        runs: total_runs,
        map_size: proto::plan::COVERAGE_SIZE,
        instrumented_sites: total_sites,
        sites_hit: total_sites_hit,
        site_coverage_pct: pct_opt(total_sites_hit, total_sites),
        images: image_rows,
        symbols: if opts.by == GroupBy::Symbol || !opts.filter_symbols.is_empty() {
            symbols
        } else {
            Vec::new()
        },
        files: if opts.by == GroupBy::File
            || opts.diff_files.is_some()
            || !opts.filter_files.is_empty()
        {
            files
        } else {
            Vec::new()
        },
        warnings,
        diff_files: opts.diff_files.clone(),
        targeted_sites: has_filter.then_some(targeted_sites),
        targeted_sites_hit: has_filter.then_some(targeted_sites_hit),
        targeted_coverage_pct: has_filter.then(|| pct_opt(targeted_sites_hit, targeted_sites)),
    })
}

fn format_text(rep: &CoverageInspectReport, by: GroupBy) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "Relative Coverage ({} run{}, {} bitmap slots)\n",
        rep.runs,
        if rep.runs == 1 { "" } else { "s" },
        rep.map_size
    ));
    s.push_str(&format!(
        "  total: {} / {} sites hit ({})\n",
        rep.sites_hit,
        rep.instrumented_sites,
        fmt_pct(rep.site_coverage_pct)
    ));
    if let (Some(th), Some(ts), Some(tp)) = (
        rep.targeted_sites_hit,
        rep.targeted_sites,
        rep.targeted_coverage_pct,
    ) {
        s.push_str(&format!(
            "  targeted: {th} / {ts} sites hit ({})\n",
            fmt_pct(tp)
        ));
    }
    for w in &rep.warnings {
        s.push_str(&format!("  warning: {w}\n"));
    }

    match by {
        GroupBy::Image => {
            s.push_str("\nImages\n");
            for img in &rep.images {
                s.push_str(&format!(
                    "  {:>6} / {:<6} ({:>7})  {}\n",
                    img.sites_hit,
                    img.instrumented_sites,
                    fmt_pct(img.site_coverage_pct),
                    img.path
                ));
            }
        }
        GroupBy::Symbol => {
            s.push_str("\nSymbols\n");
            for sym in &rep.symbols {
                let loc = sym
                    .file
                    .as_deref()
                    .map(|f| format!("  [{f}]"))
                    .unwrap_or_default();
                s.push_str(&format!(
                    "  {:>6} / {:<6} ({:>7})  {}{loc}\n",
                    sym.sites_hit,
                    sym.instrumented_sites,
                    fmt_pct(sym.site_coverage_pct),
                    sym.symbol
                ));
            }
        }
        GroupBy::File => {
            s.push_str("\nSource Files\n");
            for f in &rep.files {
                s.push_str(&format!(
                    "  {:>6} / {:<6} ({:>7})  {}\n",
                    f.sites_hit,
                    f.instrumented_sites,
                    fmt_pct(f.site_coverage_pct),
                    f.file
                ));
            }
        }
    }
    s
}

/// CLI entrypoint for `patina inspect coverage`.
pub fn inspect_coverage(args: &Args) -> Res<ExitCode> {
    let dirs: Vec<PathBuf> = if args.positional.is_empty() {
        vec![PathBuf::from("patina-out/run")]
    } else {
        args.positional.iter().map(PathBuf::from).collect()
    };
    let format = args.last("--format").unwrap_or("text");
    if !matches!(format, "text" | "json") {
        return Err(format!(
            "unknown --format {format:?} (expected text or json)"
        ));
    }
    let diff_files = match args.last("--diff") {
        Some("-") => {
            let mut text = String::new();
            io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("read --diff -: {e}"))?;
            Some(parse_diff_files(&text))
        }
        Some(path) => {
            let text = fs::read_to_string(path).map_err(|e| format!("read --diff {path}: {e}"))?;
            Some(parse_diff_files(&text))
        }
        None => None,
    };
    let default_by = if diff_files.is_some() || !args.all("--filter-file").is_empty() {
        GroupBy::File
    } else if !args.all("--filter-symbol").is_empty() {
        GroupBy::Symbol
    } else {
        GroupBy::Image
    };
    let by = match args.last("--by") {
        Some("image") => GroupBy::Image,
        Some("symbol") => GroupBy::Symbol,
        Some("file") => GroupBy::File,
        Some(other) => {
            return Err(format!(
                "unknown --by {other:?} (expected image, symbol, or file)"
            ))
        }
        None => default_by,
    };
    let opts = InspectOptions {
        dirs,
        by,
        filter_files: args.all("--filter-file").to_vec(),
        filter_symbols: args.all("--filter-symbol").to_vec(),
        diff_files,
    };
    let rep = build_coverage_report(&opts)?;
    let rendered = match format {
        "json" => {
            serde_json::to_string_pretty(&rep)
                .map_err(|e| format!("serialize coverage report: {e}"))?
                + "\n"
        }
        _ => format_text(&rep, by),
    };
    if let Some(out) = args.last("--out") {
        fs::write(out, rendered).map_err(|e| format!("write {out}: {e}"))?;
    } else {
        print!("{rendered}");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rewrite::CovSite;
    use std::sync::Arc;

    #[test]
    fn compute_image_coverage_fast_and_general_match() {
        let mut buf = vec![0u8; proto::plan::COVERAGE_SIZE as usize];
        buf[100] = 3;
        buf[101] = 0;
        buf[102] = 0;
        buf[103] = 5;
        buf[104] = 1;
        let sites = vec![
            CovSite {
                addr: 0x1000,
                slot: 100,
                alt_slot: NO_ALT_SLOT,
            },
            CovSite {
                addr: 0x1010,
                slot: 101,
                alt_slot: NO_ALT_SLOT,
            },
            CovSite {
                addr: 0x1020,
                slot: 102,
                alt_slot: 103,
            },
            CovSite {
                addr: 0x1030,
                slot: 104,
                alt_slot: NO_ALT_SLOT,
            },
        ];
        let fast = FastSlotMap::build(&sites).expect("contiguous sites build FastSlotMap");
        let img_fast = CoverageImage {
            path: "/bin/demo".into(),
            sha256: "abc".into(),
            sites: Arc::new(sites.clone()),
            fast_slots: Some(Arc::new(fast)),
        };
        let img_slow = CoverageImage {
            path: "/bin/demo".into(),
            sha256: "abc".into(),
            sites: Arc::new(sites),
            fast_slots: None,
        };
        let sf = compute_image_coverage(&buf, &[img_fast]);
        let ss = compute_image_coverage(&buf, &[img_slow]);
        assert_eq!(sf.total_sites, 4);
        assert_eq!(sf.total_sites_hit, 3);
        assert_eq!(sf.total_edges, 5);
        assert_eq!(sf.slot_collisions, 0);
        assert_eq!(sf.images, ss.images);
    }

    #[test]
    fn count_slot_collisions_detects_cross_image_overlap() {
        let s1 = vec![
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
        ];
        let s2 = vec![
            CovSite {
                addr: 0x2000,
                slot: 11,
                alt_slot: NO_ALT_SLOT,
            },
            CovSite {
                addr: 0x2010,
                slot: 12,
                alt_slot: NO_ALT_SLOT,
            },
        ];
        let img1 = CoverageImage {
            path: "/a".into(),
            sha256: "1".into(),
            fast_slots: FastSlotMap::build(&s1).map(Arc::new),
            sites: Arc::new(s1),
        };
        let img2 = CoverageImage {
            path: "/b".into(),
            sha256: "2".into(),
            fast_slots: FastSlotMap::build(&s2).map(Arc::new),
            sites: Arc::new(s2),
        };
        assert_eq!(count_slot_collisions(&[img1, img2]), 1);
    }

    #[test]
    fn coverage_bin_round_trips_and_unions() {
        let tmp = std::env::temp_dir().join(format!("patina-covbin-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let r1 = tmp.join("r1");
        let r2 = tmp.join("r2");
        fs::create_dir_all(&r1).unwrap();
        fs::create_dir_all(&r2).unwrap();

        let sites = Arc::new(vec![
            CovSite {
                addr: 0x401000,
                slot: 5,
                alt_slot: NO_ALT_SLOT,
            },
            CovSite {
                addr: 0x401020,
                slot: 6,
                alt_slot: 7,
            },
        ]);
        let img = CoverageImage {
            path: "/app/bin".into(),
            sha256: "deadbeef".into(),
            sites,
            fast_slots: None,
        };
        let mut buf1 = vec![0u8; 32];
        buf1[5] = 4;
        write_coverage_bin(&r1, &buf1, std::slice::from_ref(&img)).unwrap();

        let mut buf2 = vec![0u8; 32];
        buf2[7] = 2;
        write_coverage_bin(&r2, &buf2, &[img]).unwrap();

        let mut union = SweepCoverageUnion::default();
        assert!(union.merge_dir(&r1, Some("r1")).unwrap());
        assert!(!union.merge_dir(&r1, Some("r1")).unwrap()); // idempotent: no double-count
        assert!(union.merge_dir(&r2, Some("r2")).unwrap());
        union.write_to(&tmp).unwrap();

        let got = read_coverage_bin(&tmp.join(COVERAGE_BIN_NAME)).unwrap();
        assert_eq!(got.runs, 2);
        assert_eq!(
            got.included_runs,
            BTreeSet::from(["r1".to_string(), "r2".to_string()])
        );
        assert_eq!(got.images.len(), 1);
        assert_eq!(got.images[0].sites, vec![(0x401000, 4), (0x401020, 2)]);

        // Reloading and re-merging an already-included run must be a no-op.
        let mut resumed = SweepCoverageUnion::load_existing(&tmp).unwrap();
        assert!(!resumed.merge_dir(&r1, Some("r1")).unwrap());
        assert_eq!(resumed.runs, 2);

        // Corrupt coverage.bin must return Err (never silently swallowed).
        let bad = tmp.join("bad");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join(COVERAGE_BIN_NAME), b"corrupt").unwrap();
        assert!(SweepCoverageUnion::load_existing(&bad).is_err());
        assert!(resumed.merge_dir(&bad, Some("bad")).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_diff_and_whole_component_file_matching() {
        let diff = "\
diff --git a/src/main.c b/src/main.c
--- a/src/main.c
+++ b/src/main.c
@@ -1 +1 @@
-a
+b
diff --git a/old.c b/old.c
--- a/old.c
+++ /dev/null
";
        assert_eq!(parse_diff_files(diff), vec!["src/main.c"]);

        let del_only = "\
diff --git a/gone.c b/gone.c
--- a/gone.c
+++ /dev/null
";
        assert!(parse_diff_files(del_only).is_empty());

        // Whole path component matching: `main.c` must NEVER match `domain.c`.
        assert!(file_matches("main.c", "main.c"));
        assert!(file_matches("src/main.c", "main.c"));
        assert!(file_matches("/repo/src/main.c", "src/main.c"));
        assert!(!file_matches("domain.c", "main.c"));
        assert!(!file_matches("src/domain.c", "main.c"));
        assert!(!file_matches("other/main.c", "src/main.c"));
        assert!(file_matches("/repo/src/foo.rs", "src/*.rs"));
    }
}
