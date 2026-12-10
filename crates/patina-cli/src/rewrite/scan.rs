//! Baked instruction-scan verdicts: runs the exact `proto::insn` rule at
//! plan-build time on the ELF's executable sections/segments and stores sorted 8-byte
//! `(file_off << 8) | kind` rows in Plan v3 (`PLAN_FLAG_SCANS`), so `patina-rt` applies
//! them in O(k) from job 1 without re-scanning every executable page at startup.

use super::elf::{self, Elf};
use proto::plan::{pack_scan, scan_off, SCAN_REJECTED};

/// Compute baked instruction-scan verdicts for `elf` on the host architecture.
/// Returns `(has_scans, rows)` where `rows` are sorted by `file_off` and deduplicated.
/// When cross-planning an ELF for a non-host architecture, returns `(false, vec![])`
/// so `PLAN_FLAG_SCANS` is left unset and the runtime falls back cleanly to `scan_exec`.
pub fn bake(elf: &Elf) -> (bool, Vec<u64>) {
    match elf.machine {
        #[cfg(target_arch = "aarch64")]
        elf::EM_AARCH64 => (true, bake_a64(elf)),
        #[cfg(target_arch = "x86_64")]
        elf::EM_X86_64 => (true, bake_x86(elf)),
        _ => (false, vec![]),
    }
}

#[cfg(target_arch = "aarch64")]
fn bake_a64(elf: &Elf) -> Vec<u64> {
    let mut out = vec![];
    for (off, len) in elf.exec_file_ranges() {
        let s = (off + 3) & !3;
        let e = (off + len) & !3;
        if s >= e || e > elf.data.len() {
            continue;
        }
        let words: Vec<u32> = elf.data[s..e]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        proto::insn::sites(&words, s as u64, |i, r| {
            let k = r.map_or(SCAN_REJECTED, |k| k as u8);
            out.push(pack_scan((s + 4 * i) as u64, k));
        });
    }
    out.sort_unstable_by_key(|&r| scan_off(r));
    out.dedup_by_key(|r| scan_off(*r));
    out
}

#[cfg(target_arch = "x86_64")]
fn bake_x86(elf: &Elf) -> Vec<u64> {
    let mut anchor_offs: Vec<usize> = elf
        .anchors
        .iter()
        .filter_map(|&a| elf.file_offset(a))
        .collect();
    anchor_offs.sort_unstable();
    anchor_offs.dedup();

    let mut out = vec![];
    for (_va, off, filesz) in elf.exec_loads() {
        let end = off.saturating_add(filesz).min(elf.data.len());
        if off >= end {
            continue;
        }
        let seg = &elf.data[off..end];
        let seg_anchors: Vec<usize> = anchor_offs
            .iter()
            .copied()
            .filter(|&o| o >= off && o < end)
            .map(|o| o - off)
            .collect();
        proto::insn::candidates(seg, |cand| {
            let idx = seg_anchors.partition_point(|&a| a <= cand);
            let start = idx.checked_sub(1).map_or(0, |k| seg_anchors[k]);
            match proto::insn::confirm(seg, start, cand) {
                proto::insn::Verdict::Real(site) => {
                    if let Some(k) = site.kind {
                        out.push(pack_scan((off + site.op) as u64, k as u8));
                    } else {
                        out.push(pack_scan((off + cand) as u64, SCAN_REJECTED));
                    }
                }
                proto::insn::Verdict::Inside { .. } | proto::insn::Verdict::Skipped => {
                    out.push(pack_scan((off + cand) as u64, SCAN_REJECTED));
                }
            }
        });
    }
    out.sort_unstable_by_key(|&r| scan_off(r));
    out.dedup_by_key(|r| scan_off(*r));
    out
}
