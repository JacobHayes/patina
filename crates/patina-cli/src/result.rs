//! The run directory's two documents: `run.json` (the request) and `result.json` (the
//! answer, schema `patina.result/v3`), and the human summary of a result.

use crate::cli::Res;
use crate::outcome::{classify, Classified, Outcome, Verdict};
use serde_json::{json, Value};
use std::path::Path;

pub const RESULT_SCHEMA: &str = "patina.result/v3";
pub const RUN_SCHEMA: &str = "patina.run/v1";

/// What a chain of boots produced.
#[derive(Clone, Debug)]
pub struct RunEnd {
    pub verdict: Verdict,
    pub seed: u64,
    pub boots: u64,
    pub digest: String,
    pub traps: u64,
    pub switches: u64,
    pub refused: Vec<String>,
    /// Paths the guest tried to run or open that the sandbox lacks and the host has
    /// (`launch::not_in_sandbox`).
    pub missing: Vec<Value>,
    pub wall_ms: u64,
    /// Blocking I/O counters: parks, re-attempts, spurious re-attempts, blocking calls
    /// completed, of which parked at least once.
    pub io: [u64; 5],
    /// One object per crash.
    pub crashes: Vec<Value>,
    /// What was done to the program (`attribution::faults_json`): the resolved plan, eligible
    /// and injected calls per class, the total and the last injected events.
    pub faults: Value,
    /// Instruction channels.
    pub insn: InsnCounts,
    /// Network wire counters, `NET_NAMES` order, summed over boots
    /// (`peak_queued` and `sup_hwm_kb` are maxima).
    pub net: [u64; NET_FIELDS],
    /// AF_UNIX sockets sent in SCM_RIGHTS, summed over boots.
    pub unix_sockets: u64,
    /// The size of each sandbox tmpfs (`[run] disk-mb`) and the file calls a full one answered
    /// `ENOSPC`, summed over boots.
    pub tmpfs: [u64; 2],
    /// The most bytes the shadow store held (`proto::oplog::Shadows`; the largest over
    /// boots): what the operation log holds of the work files mapped shared.
    pub shadow_bytes: u64,
    /// The SDK's site table, folded over boots.
    pub sdk: SdkReport,
    /// Pause points and spin probes.
    pub sched: SchedCounts,
    /// Compute points.
    pub compute: ComputeCounts,
    /// With `--check`, what the checker said (`not-run` when the run did not end ok).
    pub check: Option<crate::check::Verdict>,
    /// Host-side temporal/safety rule evaluation summary (`--rules` or inline guest rules).
    pub rules: Option<crate::rules::RulesReport>,
    /// Passive SDK rule events/registrations dropped when the boundary log reached `LOG_MAX`.
    pub passive_sdk_dropped: u64,
    /// Exit statuses that end the run `ok` (`--ok-exit`).
    pub ok_exit: Vec<crate::config::OkExit>,
    /// With load-time points: what the plans did.
    pub rewrite: Option<RewriteReport>,
    /// With `--crash`, the operation log's self-check: Err with the first difference when
    /// replaying the log does not give the live tree (a Patina defect, reported next to the
    /// program's own outcome, never instead of it). None when it did not run.
    pub self_check: Option<Result<(), String>>,
    /// A run with machines: each machine and the scripted network (`machines_json`).
    pub machines: Option<Value>,
    /// A run whose test called `patina ctl settle`: where it stopped the faults, sequence
    /// number and virtual time ns.
    pub settle: Option<[u64; 2]>,
    /// A run with a `ready` probe: when each machine was first ready (`ready_json`).
    pub ready: Option<Value>,
    /// Coarse phase profiling: planner warm span (populated only when `PATINA_PROFILE` is on).
    pub planner_span: Option<crate::profile::Span>,
    /// Coarse phase profiling: per-boot timings (populated only when `PATINA_PROFILE` is on).
    pub profile_boots: Vec<crate::profile::BootTiming>,
    /// With `--coverage`: black-box ELF edge-coverage bitmap summary.
    pub coverage: Option<CoverageReport>,
}

/// Per-image relative coverage breakdown (`sites_hit / instrumented_sites`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageCoverageReport {
    pub path: String,
    pub sha256: String,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub instrumented_edges: u64,
    pub edges_hit: u64,
}

/// Black-box ELF edge-coverage summary collected from the 1 MiB bitmap (`--coverage`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoverageReport {
    pub edges_hit: u64,
    pub total_hits: u64,
    pub edge_hashes: Vec<u64>,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    pub instrumented_edges: u64,
    pub slot_collisions: u64,
    pub images: Vec<ImageCoverageReport>,
}

/// `result.json`'s `ready`: each machine (main first) and the virtual time, in ms as the
/// machines' `at_ms`, it was first ready: its probe's pass, or its start without one (null:
/// never).
pub fn ready_json(names: &[String], ns: &[u64]) -> Value {
    let m: serde_json::Map<String, Value> = names
        .iter()
        .zip(ns)
        .map(|(n, &t)| {
            let v = if t == 0 {
                Value::Null
            } else {
                json!(t / 1_000_000)
            };
            (n.clone(), v)
        })
        .collect();
    Value::Object(m)
}

/// `result.json`'s `machines`: each machine (main first) with its address, its first process and
/// how that ended (`running` when the run ended first), and the scripted network: cuts and heals
/// served, connection directions a cut held, and the links still cut at the end.
pub fn machines_json(t: &proto::machine::MachineTab) -> Value {
    let name = |k: usize| String::from_utf8_lossy(t.name(k)).into_owned();
    let list: Vec<Value> = (0..t.count())
        .map(|k| {
            let mut v = json!({"name": name(k), "address": format!("10.0.0.{}", k + 1)});
            if k > 0 {
                let s = t.status[k];
                v["pid"] = json!(t.first_pid[k]);
                v["end"] = if t.first_pid[k] == 0 {
                    json!("not started")
                } else if s == proto::machine::RUNNING {
                    json!("running")
                } else if s & 0x7f == 0 {
                    json!({"exit": (s >> 8) & 0xff})
                } else {
                    json!({"signal": s & 0x7f})
                };
                // Each time it went down (kills, its command's ends) and the restarts.
                let boots = t.boots[k] as usize;
                v["boots"] = json!(boots);
                let downs: Vec<Value> = t.boot[k][..boots.min(proto::machine::BOOTS_MAX)]
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| b.how != 0)
                    .map(|(i, b)| {
                        let mut d = json!({
                            "boot": i + 1,
                            "how": proto::machine::down_name(b.how),
                            "at_ms": b.end_ns / 1_000_000,
                            "up_ms": b.end_ns.saturating_sub(b.start_ns) / 1_000_000,
                            "down_ms": if b.down_ns == 0 { Value::Null } else { json!(b.down_ns / 1_000_000) },
                        });
                        if b.point != 0 {
                            d["point"] = json!(b.point);
                        }
                        match b.how {
                            proto::machine::DOWN_EXIT | proto::machine::DOWN_FAILED => d["exit"] = json!(b.value),
                            proto::machine::DOWN_SIGNAL => d["signal"] = json!(b.value),
                            _ => {}
                        }
                        d
                    })
                    .collect();
                if !downs.is_empty() {
                    v["downs"] = json!(downs);
                }
                // With crashes at its crash points: those each boot passed (the first's are
                // what `crash-at=N@NAME` counts, and `--crash-points` tries).
                let c = &t.faults[k].cfg;
                if c.crash_kind != proto::faults::CRASH_NONE || c.crash_at != 0 {
                    let p: Vec<u64> = t.boot[k][..boots.min(proto::machine::BOOTS_MAX)]
                        .iter()
                        .map(|b| b.points)
                        .collect();
                    v["crash_points"] = json!(p);
                }
            }
            // Main's one boot beside other machines is not in the boot table.
            let boots = (t.boots[k] as usize).clamp(1, proto::machine::BOOTS_MAX);
                // Its pauses (the seed's and the script's), and the virtual time it spent
                // paused in all.
                if t.pauses[k] > 0 {
                    let n = (t.pauses[k] as usize).min(proto::machine::PAUSES_MAX);
                    let p: Vec<Value> = t.pause[k][..n]
                        .iter()
                        .map(|p| {
                            json!({
                                "by": if p.by == proto::machine::BY_SEED { "seed" } else { "script" },
                                "at_ms": p.from_ns / 1_000_000,
                                "ms": if p.to_ns == 0 { Value::Null } else { json!((p.to_ns - p.from_ns) / 1_000_000) },
                                "end": proto::machine::pause_end_name(p.end),
                            })
                        })
                        .collect();
                    v["pauses"] = json!(t.pauses[k]);
                    v["pause"] = json!(p);
                    v["paused_ms"] = json!(t.paused_ns[k] / 1_000_000);
                }
                // Its realtime clock: the offset at the end, each boot's skew, the steps.
                let skewed = t.conf[k].skew_max_ns > 0;
                if skewed || t.clock_sets[k] > 0 {
                    let ms = |ns: u64| json!(ns as i64 / 1_000_000);
                    let mut c = json!({
                        "offset_ms": ms(t.clock_off[k]),
                        "steps": t.clock_sets[k],
                        "stepped_ms": ms(t.clock_stepped[k]),
                    });
                    if skewed {
                        c["skew_ms"] = t.boot[k][..boots]
                            .iter()
                            .map(|b| ms(b.skew_ns))
                            .collect();
                        c["reads"] = json!(t.clock_reads[k].load(std::sync::atomic::Ordering::Relaxed));
                    }
                    v["clock"] = c;
                }
            v
        })
        .collect();
    let mut cut = vec![];
    for a in 0..t.count() {
        for b in 0..t.count() {
            if t.cut_at_end[a] & (1 << b) != 0 {
                cut.push(json!([name(a), name(b)]));
            }
        }
    }
    let bits = |b: u64| -> Vec<String> {
        (0..t.count())
            .filter(|k| b & (1 << k) != 0)
            .map(name)
            .collect()
    };
    // Virtual time as events and `faults.recent` give it.
    let ms = |ns: u64| ns / 1_000_000;
    let parts: Vec<Value> = t.parts[..(t.parts_n as usize).min(proto::machine::PARTS_MAX)]
        .iter()
        .map(|p| {
            let mut v = json!({
                "n": p.n,
                "shape": proto::machine::shape_name(p.shape),
                "a": bits(p.a),
                "b": bits(p.b),
                "from_ms": ms(p.from_ns),
                "to_ms": if p.to_ns == 0 { Value::Null } else { json!(ms(p.to_ns)) },
                "acted": p.acted != 0,
            });
            if p.shape == proto::machine::SHAPE_BRIDGE {
                let all = (1u64 << t.count()) - 1;
                v["bridge"] = json!(bits(p.bridge & all));
            }
            v
        })
        .collect();
    let mut v = json!({
        "list": list,
        "net": {"cuts": t.cuts, "heals": t.heals, "held": t.held, "cut_at_end": cut},
        // What the link faults had a chance at, on the links they act on (`NetCfg::links`).
        "faulted_links": {
            "connections": t.elig[proto::machine::ELIG_CONNECTIONS],
            "chunks": t.elig[proto::machine::ELIG_CHUNKS],
            "fins": t.elig[proto::machine::ELIG_FINS],
            "sends": t.elig[proto::machine::ELIG_SENDS],
            "datagrams": t.elig[proto::machine::ELIG_DATAGRAMS],
        },
    });
    if t.ended_by > 0 {
        v["ended_by"] = json!(name(t.ended_by as usize - 1));
    }
    if (0..t.count()).any(|k| t.conf[k].skew_max_ns > 0) {
        let sum = |c: &[std::sync::atomic::AtomicU64]| -> u64 {
            c.iter()
                .map(|x| x.load(std::sync::atomic::Ordering::Relaxed))
                .sum()
        };
        v["clock_reads"] = json!(sum(&t.clock_reads));
        v["clock_reads_offset"] = json!(sum(&t.clock_reads_off));
    }
    if t.parts_n > 0 {
        v["partitions"] = json!(parts);
        v["partitions_drawn"] = json!(t.parts_n);
        v["partitions_acted"] = json!(t.parts_acted);
    }
    v
}

/// The partition a run with machines ended in, if one was in force (`in force at the end:
/// partition N SHAPE {A} | {B} since t=Tms`), else the last one the run had (`last partition:
/// ... t=T1..T2ms`).
pub fn partition_line(machines: &Value) -> Option<String> {
    let p = machines["partitions"].as_array()?.last()?;
    let side = |k: &str| {
        let v: Vec<&str> = p[k]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
            .collect();
        format!("{{{}}}", v.join(","))
    };
    let arrow = if p["shape"] == "oneway" { "->" } else { "|" };
    let what = format!(
        "partition {} {} {} {arrow} {}",
        p["n"],
        p["shape"].as_str().unwrap_or(""),
        side("a"),
        side("b"),
    );
    Some(if p["to_ms"].is_null() {
        format!("in force at the end: {what} since t={}ms", p["from_ms"])
    } else {
        format!(
            "last partition: {what} at t={}..{}ms",
            p["from_ms"], p["to_ms"]
        )
    })
}

/// `result.json`'s `rewrite`: each file the runtime asked a plan for (`rewrite::cache`), and
/// the runtime's counts (`proto::ctl::PLAN_NAMES`), summed over boots.
#[derive(Clone, Debug)]
pub struct RewriteReport {
    pub images: Vec<Value>,
    pub plans: [u64; proto::ctl::PLAN_FIELDS],
    /// The run's longest walk (drawn per seed).
    pub walk: u64,
}

/// Compute points (`proto::ctl::ComputeStats`), summed over boots, and the run's mean gap.
#[derive(Clone, Debug, Default)]
pub struct ComputeCounts {
    pub hellos: u64,
    pub events: u64,
    pub switches: u64,
    pub deadline_stops: u64,
    pub gap: u64,
    /// The image table (`proto::ctl::ComputeTab`), folded over boots.
    pub images: ComputeImages,
}

/// The images that said `COMPUTE_HELLO`, in the order they first did, and the starts of
/// images the table had no room for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComputeImages {
    pub images: Vec<ComputeImage>,
    pub dropped: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeImage {
    /// The guest path (its end, after `...`, when longer than the table keeps).
    pub path: String,
    /// The table's key: a hash of the whole path (two cut paths may print alike).
    pub key: u64,
    pub kinds: u64,
    pub starts: u64,
}

/// `proto::sdk::COMPUTE_*` bits by name.
const COMPUTE_KIND_NAMES: [(u64, &str); 4] = [
    (proto::sdk::COMPUTE_EDGE, "edge"),
    (proto::sdk::COMPUTE_ACCESS, "access"),
    (proto::sdk::COMPUTE_COMPARE, "compare"),
    (proto::sdk::COMPUTE_LINE, "line"),
];

impl ComputeImages {
    pub fn read(t: &proto::ctl::ComputeTab) -> ComputeImages {
        ComputeImages {
            images: t
                .used()
                .iter()
                .map(|e| ComputeImage {
                    path: format!(
                        "{}{}",
                        if e.cut() { "..." } else { "" },
                        String::from_utf8_lossy(e.tail())
                    ),
                    key: e.key,
                    kinds: e.kinds,
                    starts: e.starts,
                })
                .collect(),
            dropped: t.dropped,
        }
    }

    /// Fold a later boot in: starts add, kinds join.
    pub fn add(&mut self, b: ComputeImages) {
        for x in b.images {
            match self
                .images
                .iter_mut()
                .find(|y| y.key == x.key && y.path == x.path)
            {
                Some(y) => {
                    y.kinds |= x.kinds;
                    y.starts += x.starts;
                }
                None => self.images.push(x),
            }
        }
        self.dropped += b.dropped;
    }
}

impl ComputeImage {
    fn json(&self) -> Value {
        json!({"path": self.path, "kinds": kind_names(self.kinds), "starts": self.starts})
    }
}

/// A kind name's place in `COMPUTE_KIND_NAMES` (unknown names last).
pub fn kind_rank(name: &str) -> usize {
    COMPUTE_KIND_NAMES
        .iter()
        .position(|(_, n)| *n == name)
        .unwrap_or(usize::MAX)
}

fn kind_names(kinds: u64) -> Vec<&'static str> {
    COMPUTE_KIND_NAMES
        .iter()
        .filter(|(b, _)| kinds & b != 0)
        .map(|(_, n)| *n)
        .collect()
}

impl ComputeCounts {
    /// `result.json`'s `compute`: only when an image said hello or events were counted, so a
    /// run of stock programs has the same `result.json` as before compute points existed.
    fn json(&self) -> Option<Value> {
        if self.hellos == 0 && self.events == 0 {
            return None;
        }
        Some(json!({
            "images": self.images.images.iter().map(ComputeImage::json).collect::<Vec<_>>(),
            "images_dropped": self.images.dropped,
            "events": self.events,
            "switches": self.switches,
            "deadline_stops": self.deadline_stops,
            "gap": self.gap,
            "charge_ns": proto::compute::CHARGE_NS,
        }))
    }
}

/// The scheduling points beyond traps: `pause` sites patched, and the counters of
/// `proto::ctl::SCHED_NAMES`, summed over boots.
#[derive(Clone, Debug, Default)]
pub struct SchedCounts {
    pub pause_sites: u64,
    pub stats: [u64; proto::ctl::SCHED_FIELDS],
}

impl SchedCounts {
    pub fn get(&self, name: &str) -> u64 {
        proto::ctl::SCHED_NAMES
            .iter()
            .position(|n| *n == name)
            .map(|i| self.stats[i])
            .unwrap_or(0)
    }
}

pub const NET_FIELDS: usize = 16;
pub const NET_NAMES: [&str; NET_FIELDS] = [
    "connections",
    "bytes",
    "chunks",
    "resets",
    "blacked_out",
    "refused",
    "timeouts",
    "unknown_opts",
    "peak_queued",
    "sup_hwm_kb",
    "steps",
    "fins",
    "sends",
    "datagrams",
    "dgram_delivered",
    "dgram_lost",
];

pub fn net_read(c: &proto::wire::NetCounters) -> [u64; NET_FIELDS] {
    use std::sync::atomic::Ordering::Relaxed;
    [
        c.connections.load(Relaxed),
        c.bytes.load(Relaxed),
        c.chunks.load(Relaxed),
        c.resets.load(Relaxed),
        c.blacked_out.load(Relaxed),
        c.refused.load(Relaxed),
        c.timeouts.load(Relaxed),
        c.unknown_opts.load(Relaxed),
        c.peak_queued.load(Relaxed),
        c.sup_hwm_kb.load(Relaxed),
        c.steps.load(Relaxed),
        c.fins.load(Relaxed),
        c.sends.load(Relaxed),
        c.datagrams.load(Relaxed),
        c.dgram_delivered.load(Relaxed),
        c.dgram_lost.load(Relaxed),
    ]
}

pub fn net_add(a: &mut [u64; NET_FIELDS], b: &[u64; NET_FIELDS]) {
    for (i, (x, y)) in a.iter_mut().zip(b).enumerate() {
        if NET_NAMES[i] == "peak_queued" || NET_NAMES[i] == "sup_hwm_kb" {
            *x = (*x).max(*y);
        } else {
            *x += y;
        }
    }
}

/// Instruction-channel counters, as in `proto::ctl::InsnCtl`, summed over boots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InsnCounts {
    /// By `proto::insn::SiteKind`: [unused, rdrand, rdseed, rdpid, pause] on x86_64, [unused,
    /// rndr, rndrrs, pacga, pause] on arm64.
    pub patched: [u64; 6],
    /// By `proto::ctl::INSN_*`.
    pub emulated: [u64; 5],
    pub unscanned_exec_mappings: u64,
    pub rejected_sites: u64,
    /// `rdpid` sites on x86_64, `pacga` sites on arm64: counted, not patched.
    pub counted_sites: u64,
    pub scanned_mappings: u64,
    pub scanned_bytes: u64,
    pub reused_mappings: u64,
    pub table_full: u64,
    pub rwx_exec_mappings: u64,
}

impl InsnCounts {
    pub fn read(c: &proto::ctl::InsnCtl) -> InsnCounts {
        use std::sync::atomic::Ordering::Relaxed;
        let mut o = InsnCounts::default();
        for (a, b) in o.patched.iter_mut().zip(&c.patched) {
            *a = b.load(Relaxed);
        }
        for (a, b) in o.emulated.iter_mut().zip(&c.emulated) {
            *a = b.load(Relaxed);
        }
        o.unscanned_exec_mappings = c.unscanned_exec_mappings.load(Relaxed);
        o.rejected_sites = c.rejected_sites.load(Relaxed);
        o.counted_sites = c.counted_sites.load(Relaxed);
        o.scanned_mappings = c.scanned_mappings.load(Relaxed);
        o.scanned_bytes = c.scanned_bytes.load(Relaxed);
        o.reused_mappings = c.reused_mappings.load(Relaxed);
        o.table_full = c.table_full.load(Relaxed);
        o.rwx_exec_mappings = c.rwx_exec_mappings.load(Relaxed);
        o
    }
    pub fn add(&mut self, b: &InsnCounts) {
        for (x, y) in self.patched.iter_mut().zip(b.patched) {
            *x += y;
        }
        for (x, y) in self.emulated.iter_mut().zip(b.emulated) {
            *x += y;
        }
        self.unscanned_exec_mappings += b.unscanned_exec_mappings;
        self.rejected_sites += b.rejected_sites;
        self.counted_sites += b.counted_sites;
        self.scanned_mappings += b.scanned_mappings;
        self.scanned_bytes += b.scanned_bytes;
        self.reused_mappings += b.reused_mappings;
        self.table_full += b.table_full;
        self.rwx_exec_mappings += b.rwx_exec_mappings;
    }
    fn json(&self) -> Value {
        let em: serde_json::Map<String, Value> = proto::ctl::INSN_NAMES
            .iter()
            .zip(self.emulated)
            .map(|(n, v)| (n.to_string(), json!(v)))
            .collect();
        // The names of the patched kinds and of the counted one, per architecture.
        #[cfg(target_arch = "x86_64")]
        let (patched, counted) = (["rdrand", "rdseed"], "rdpid_sites");
        #[cfg(target_arch = "aarch64")]
        let (patched, counted) = (["rndr", "rndrrs"], "pacga_sites");
        let sites = json!({ patched[0]: self.patched[1], patched[1]: self.patched[2], "pause": self.patched[4] });
        json!({
            "patched_sites": sites,
            "emulated": em,
            "scan": {
                "mappings": self.scanned_mappings,
                "bytes": self.scanned_bytes,
                "reused_mappings": self.reused_mappings,
                "rejected_sites": self.rejected_sites,
                counted: self.counted_sites,
                "table_full": self.table_full,
                "rwx_exec_mappings": self.rwx_exec_mappings,
            },
        })
    }
}

fn named<const N: usize>(names: &[&str; N], v: &[u64; N]) -> Value {
    Value::Object(
        names
            .iter()
            .zip(v)
            .map(|(n, x)| (n.to_string(), json!(x)))
            .collect(),
    )
}

/// `result.json` for a finished run, with the outcome given (a replay or verify may
/// override the run's own).
pub fn result_json(e: &RunEnd, c: &Classified) -> Value {
    let v = &e.verdict;
    let preemptions = e.sched.get("spin_yields") + e.compute.switches;
    let mut counters = json!({
        "io": named(&["parks", "reattempts", "spurious", "blocking_done", "blocking_parked"], &e.io),
        "net": named(&NET_NAMES, &e.net),
        "insn": e.insn.json(),
    });
    counters["sched"] = named(&proto::ctl::SCHED_NAMES, &e.sched.stats);
    let mut r = json!({
        "schema": RESULT_SCHEMA,
        "outcome": c.outcome.name(),
        "stop": c.stop,
        "message": c.message,
        "exit": c.outcome.exit(),
        "guest": if v.class.starts_with("machine-") {
            json!({ "exit": null, "signal": null })
        } else {
            json!({ "exit": v.exit_status, "signal": v.signal })
        },
        "seed": e.seed,
        "digest": e.digest,
        "boots": e.boots,
        "crashes": e.crashes,
        "faults": e.faults,
        "sdk": e.sdk.json(),
        "refused": e.refused,
        "missing": e.missing,
        "tmpfs": { "bytes": e.tmpfs[0], "enospc": e.tmpfs[1] },
        "shadow_bytes": e.shadow_bytes,
        "labels": {
            "unscanned_exec_mappings": e.insn.unscanned_exec_mappings,
            "unix_sockets_in_flight": e.unix_sockets,
        },
        "sched": {
            "traps": e.traps,
            "switches": e.switches,
            "mode": if e.rewrite.is_some() { "points" } else { "traps" },
            "pause_sites": e.sched.pause_sites,
            "pause_points": e.sched.get("pause_points"),
            "preemptions": preemptions,
        },
        "counters": counters,
        "signature": null,
        "wall_ms": e.wall_ms,
    });
    match &e.self_check {
        Some(Ok(())) => r["self_check"] = json!({"verdict": "pass"}),
        Some(Err(d)) => r["self_check"] = json!({"verdict": "fail", "detail": d}),
        None => {}
    }
    r["exit"] = run_exit(c.outcome, &r).into();
    if let Some(cp) = e.compute.json() {
        r["compute"] = cp;
    }
    if let Some(w) = &e.rewrite {
        let mut v = named(&proto::ctl::PLAN_NAMES, &w.plans);
        v["walk_max"] = json!(w.walk);
        v["images"] = json!(w.images);
        r["rewrite"] = v;
    }
    if let Some(k) = &e.check {
        r["check"] = serde_json::to_value(k).unwrap();
    }
    if let Some(rules) = &e.rules {
        r["rules"] = rules.json();
    }
    if let Some(v) = &e.ready {
        r["ready"] = v.clone();
    }
    if let Some([seq, ns]) = e.settle {
        r["settle"] = json!({"seq": seq, "vclock_ns": ns});
    }
    if let Some(cov) = &e.coverage {
        let pct = |hit: u64, total: u64| -> f64 {
            if total == 0 {
                0.0
            } else {
                ((hit as f64 / total as f64) * 10_000.0).round() / 100.0
            }
        };
        let mut cov_obj = json!({
            "edges_hit": cov.edges_hit,
            "total_hits": cov.total_hits,
            "edge_hashes": cov.edge_hashes,
            "map_size": proto::plan::COVERAGE_SIZE,
            "instrumented_sites": cov.instrumented_sites,
            "sites_hit": cov.sites_hit,
            "instrumented_edges": cov.instrumented_edges,
            "slot_collisions": cov.slot_collisions,
            "site_coverage_pct": pct(cov.sites_hit, cov.instrumented_sites),
        });
        if !cov.images.is_empty() {
            let imgs: Vec<Value> = cov
                .images
                .iter()
                .map(|img| {
                    json!({
                        "path": img.path,
                        "sha256": img.sha256,
                        "instrumented_sites": img.instrumented_sites,
                        "sites_hit": img.sites_hit,
                        "instrumented_edges": img.instrumented_edges,
                        "edges_hit": img.edges_hit,
                        "site_coverage_pct": pct(img.sites_hit, img.instrumented_sites),
                    })
                })
                .collect();
            cov_obj["images"] = Value::Array(imgs);
        }
        r["coverage"] = cov_obj;
    }
    if let Some(n) = &e.machines {
        r["machines"] = n.clone();
        // A machine's own end ended the run: which machine, which of its boots, and how.
        if let Some(name) = n["ended_by"]
            .as_str()
            .filter(|_| v.class.starts_with("machine-"))
        {
            let boots = n["list"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|x| x["name"] == name)
                .and_then(|x| x["boots"].as_u64())
                .unwrap_or(1);
            r["machine_end"] = json!({
                "machine": name,
                "boot": boots.max(1),
                "exit": v.exit_status,
                "signal": v.signal,
            });
        }
    }
    // `PACGA` reads a key the kernel redraws at every exec and that cannot be turned off: a
    // program that executes it differs run to run, so its sites are a label.
    if cfg!(target_arch = "aarch64") {
        r["labels"]["pacga_sites"] = json!(e.insn.counted_sites);
    }
    r["instrumentation"] = instrumentation_json(e, &r);
    r
}

/// Thresholds for surfacing a planned image's unreached `.text` as a notable scheduling-coverage
/// gap on stdout: either >=20% dark (and >=16 KiB) or >=256 KiB dark in absolute terms.
pub const DARK_WARN_PCT: f64 = 20.0;
pub const DARK_WARN_BYTES: u64 = 16 * 1024;
pub const DARK_WARN_ABS_BYTES: u64 = 256 * 1024;

/// Whether an image's `cpuid_unpatched` count is actionable to surface on CLI stdout:
/// `cpuid_unpatched` is an upper bound on `0f a2` byte patterns left in dark/tainted code.
/// Non-system (guest) executables and libraries surface `cpuid_unpatched > 0` once >=5% of `.text`
/// is dark (or `image_dark_notable`), catching small stripped binaries and moderate dark regions
/// without tripping on incidental `0f a2` bytes in nearly-fully-reached unstripped binaries.
/// System images under `/usr/`, `/lib/`, `/lib64/`, `/bin/`, `/sbin/` require `image_dark_notable`.
/// Every image's exact count is always recorded in `result.json`.
pub fn image_cpuid_notable(i: &Value) -> bool {
    if i["cpuid_unpatched"].as_u64().unwrap_or(0) == 0 {
        return false;
    }
    let p = i["path"].as_str().unwrap_or("");
    let system = p.starts_with("/usr/")
        || p.starts_with("/lib/")
        || p.starts_with("/lib64/")
        || p.starts_with("/bin/")
        || p.starts_with("/sbin/");
    if system {
        image_dark_notable(i)
    } else {
        i["dark_pct"].as_f64().unwrap_or(0.0) >= 5.0 || image_dark_notable(i)
    }
}

/// Machine-readable instrumentation coverage and remaining host-dependence summary for
/// `result.json` (`"instrumentation"`). Answers separately: where Patina could switch threads,
/// what could still depend on the host (potential gaps, distinct from refused operations and
/// observed divergences), and what level of verification was performed.
pub fn instrumentation_json(e: &RunEnd, r: &Value) -> Value {
    let pct = |a: u64, b: u64| {
        if b == 0 {
            0.0
        } else {
            (1000.0 * a as f64 / b as f64).round() / 10.0
        }
    };
    let w = &r["rewrite"];
    let images = w["images"].as_array().map_or(&[][..], |a| a.as_slice());
    let mut planned_images: u64 = 0;
    let mut unplanned_images: Vec<Value> = vec![];
    let mut text_bytes: u64 = 0;
    let mut dark_bytes: u64 = 0;
    let mut tainted_bytes: u64 = 0;
    let mut cpuid_patched: u64 = 0;
    let mut cpuid_unpatched: u64 = 0;
    let mut cpuid_unpatched_notable: u64 = 0;
    let mut cpuid_unpatched_images: Vec<Value> = vec![];

    for img in images {
        let status = img["status"].as_str().unwrap_or("");
        if status == "planned" {
            planned_images += 1;
            let tb = img["text_bytes"].as_u64().unwrap_or(0);
            let db = img["dark_bytes"].as_u64().unwrap_or(0);
            let tnb = img["tainted_bytes"].as_u64().unwrap_or(0);
            let cp = img["cpuid_patched"].as_u64().unwrap_or(0);
            let cu = img["cpuid_unpatched"].as_u64().unwrap_or(0);
            text_bytes += tb;
            dark_bytes += db;
            tainted_bytes += tnb;
            cpuid_patched += cp;
            cpuid_unpatched += cu;
            if cu > 0 {
                let notable = image_cpuid_notable(img);
                if notable {
                    cpuid_unpatched_notable += cu;
                }
                cpuid_unpatched_images.push(json!({
                    "path": img["path"],
                    "cpuid_unpatched": cu,
                    "dark_bytes": db + tnb,
                    "dark_pct": img["dark_pct"],
                    "notable": notable,
                }));
            }
        } else if status != "data" {
            let mut u = json!({
                "path": img["path"],
                "status": status,
            });
            if let Some(why) = img["why"].as_str().filter(|s| !s.is_empty()) {
                u["why"] = json!(why);
            }
            unplanned_images.push(u);
        }
    }

    let total_dark = dark_bytes + tainted_bytes;
    let rebuilt_images = e.compute.images.images.len() as u64;
    let tsc_emulated = e.insn.emulated[0] + e.insn.emulated[1];
    let counted_key = if cfg!(target_arch = "aarch64") {
        "pacga_sites"
    } else {
        "rdpid_sites"
    };

    let mut suggested_vary: Vec<&'static str> = vec![];
    if cpuid_unpatched_notable > 0 || (cfg!(target_arch = "x86_64") && e.insn.counted_sites > 0) {
        suggested_vary.push("cpu");
    }
    if e.insn.unscanned_exec_mappings > 0 || e.insn.rwx_exec_mappings > 0 {
        suggested_vary.push("cpu,aslr");
    }
    if cfg!(target_arch = "aarch64") && e.insn.counted_sites > 0 {
        suggested_vary.push("repeat");
    }

    let mut host_dep = json!({
        "tsc_emulated": tsc_emulated,
        "cpuid_patched": cpuid_patched,
        "cpuid_unpatched": cpuid_unpatched,
        "cpuid_unpatched_images": cpuid_unpatched_images,
        "unscanned_exec_mappings": e.insn.unscanned_exec_mappings,
        "rwx_exec_mappings": e.insn.rwx_exec_mappings,
        "rejected_insn_sites": e.insn.rejected_sites,
        "insn_table_full": e.insn.table_full,
        "refused_count": e.refused.len(),
        "suggested_vary": suggested_vary,
    });
    host_dep[counted_key] = json!(e.insn.counted_sites);

    json!({
        "scheduling": {
            "mode": if e.rewrite.is_some() { "points" } else { "traps" },
            "rebuilt_images": rebuilt_images,
            "planned_images": planned_images,
            "unplanned_images": unplanned_images,
            "text_bytes": text_bytes,
            "dark_bytes": total_dark,
            "tainted_bytes": tainted_bytes,
            "dark_pct": pct(total_dark, text_bytes),
            "unplanned_mappings": w["unplanned"].as_u64().unwrap_or(0),
            "dropped_plans": w["dropped"].as_u64().unwrap_or(0),
            "restored_plans": w["restored"].as_u64().unwrap_or(0),
        },
        "host_dependence": host_dep,
        "verification": {
            "level": "run",
        },
    })
}

/// Did the run's operation-log self-check fail (`result.json`'s `self_check`)?
pub fn self_check_failed(r: &Value) -> bool {
    r["self_check"]["verdict"] == "fail"
}

/// A run's exit status: its outcome's, and at least 2 when the self-check failed: the outcome
/// stands, and the run still says that Patina found a defect of its own.
pub fn run_exit(outcome: Outcome, r: &Value) -> u8 {
    if self_check_failed(r) {
        outcome.exit().max(2)
    } else {
        outcome.exit()
    }
}

/// A result without a run (a request that could not be carried out).
pub fn error_json(outcome: Outcome, stop: &str, message: &str) -> Value {
    json!({
        "schema": RESULT_SCHEMA,
        "outcome": outcome.name(),
        "stop": stop,
        "message": message,
        "exit": outcome.exit(),
    })
}

pub fn write_json(path: &Path, v: &Value) -> Result<(), String> {
    let mut s = serde_json::to_string_pretty(v).unwrap();
    s.push('\n');
    std::fs::write(path, s).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn read_json(path: &Path) -> Result<Value, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))
}

/// The host facts `run.json` records (not inputs: a replay elsewhere may differ in them).
pub fn host_facts() -> Value {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    // x86_64 names the model; arm64 gives the implementer and part numbers. Only the first
    // CPU's block is read: the kernel makes each CPU's as it is read.
    let info = first_cpu_block();
    let field = |k: &str| {
        info.lines()
            .find(|l| l.split(':').next().is_some_and(|f| f.trim() == k))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
    };
    let cpu = field("model name")
        .or_else(|| {
            Some(format!(
                "implementer {} part {}",
                field("CPU implementer")?,
                field("CPU part")?
            ))
        })
        .unwrap_or_default();
    json!({ "kernel": kernel, "cpu": cpu, "arch": std::env::consts::ARCH })
}

/// `/proc/cpuinfo` up to the end of its first CPU's block (arm64 kernels end every block with
/// the model fields).
fn first_cpu_block() -> String {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open("/proc/cpuinfo") else {
        return String::new();
    };
    let mut info = vec![];
    let mut buf = [0u8; 4096];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        info.extend_from_slice(&buf[..n]);
        if let Some(i) = info.windows(2).position(|w| w == b"\n\n") {
            info.truncate(i + 1);
            break;
        }
    }
    String::from_utf8_lossy(&info).into_owned()
}

/// This patina build: its version and the SHA-256 of its own binary. `run.json` and
/// `sweep.json` record it; a recorded run is re-executed only by the same build. Hashing the
/// binary costs more than a short run, so the hash is kept in `CACHE/build` under the
/// binary's file identity (device, inode, size, change time), which any rewrite changes.
pub fn build() -> Res<&'static str> {
    use std::os::unix::fs::MetadataExt;
    static B: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(b) = B.get() {
        return Ok(b);
    }
    let exe = std::env::current_exe().map_err(|e| format!("patina binary: {e}"))?;
    let m = std::fs::metadata(&exe).map_err(|e| format!("patina binary: {e}"))?;
    let key = format!(
        "{} {} {} {}.{}",
        m.dev(),
        m.ino(),
        m.size(),
        m.ctime(),
        m.ctime_nsec()
    );
    let cache = crate::launch::cache_dir().join("build");
    let cached = std::fs::read_to_string(&cache).ok().and_then(|t| {
        let (k, h) = t.rsplit_once(' ')?;
        (k == key && h.len() == 64).then(|| h.to_string())
    });
    let hash = match cached {
        Some(h) => h,
        None => {
            let h = crate::config::sha256_file(&exe)?;
            // Best effort; a torn read of it fails the length check and hashes again.
            let _ = std::fs::create_dir_all(crate::launch::cache_dir())
                .and_then(|_| std::fs::write(&cache, format!("{key} {h}")));
            h
        }
    };
    let b = format!("{} {hash}", env!("CARGO_PKG_VERSION"));
    Ok(B.get_or_init(|| b))
}

/// Refuse a run (its `run.json`, read from `at`) made by another patina build: a run repeats
/// only under the build that made it.
pub fn same_build(run: &Value, at: &Path) -> Res<()> {
    let this = build()?;
    if run["patina"] == this {
        return Ok(());
    }
    let short = |b: &str| match b.split_once(' ') {
        Some((v, h)) => format!("{v} ({})", h.chars().take(12).collect::<String>()),
        None => b.to_string(),
    };
    // A run.json from before 0.8.0 records only the version.
    let was = run["patina"]
        .as_str()
        .or(run["version"].as_str())
        .unwrap_or("?");
    Err(format!(
        "{}: made by patina {}, this is patina {}; replay it with that build (install.sh --version {}) or run the seed again with this one",
        at.display(),
        short(was),
        short(this),
        was.split(' ').next().unwrap_or("?")
    ))
}

/// `run.json`: the request, with the fault plan resolved from the seed (`faults`).
pub fn run_json(o: &crate::config::Opts) -> Res<Value> {
    let cfg = &o.cfg;
    let mut v = json!({
        "schema": RUN_SCHEMA,
        "patina": build()?,
        "seed": cfg.seed,
        "config": cfg,
        "faults": o.plan.json(),
        "program": o.program,
        "host": host_facts(),
        "inputs": crate::inputs::fingerprints(o),
    });
    // Each machine's program, as `program` (`cfg.machines` order).
    if !o.machine_programs.is_empty() {
        v["machine_programs"] = json!(o.machine_programs);
    }
    Ok(v)
}

/// The run's outcome: its own, or for a run that ended ok, the checker's finding or error.
/// A conditional `--ok-exit` status counts when one of its fault classes injected in the run.
pub fn classified(e: &RunEnd) -> Classified {
    let fired = crate::report::fired(&json!({"faults": e.faults, "sdk": e.sdk.json()}));
    let met = |o: &&crate::config::OkExit| o.when.iter().any(|c| fired.contains(c));
    let ok: Vec<u8> = e
        .ok_exit
        .iter()
        .filter(|o| o.when.is_empty() || met(o))
        .map(|o| o.status)
        .collect();
    let mut own = classify(&e.verdict, &ok);
    if own.stop == "ok-exit" {
        if let Some(o) = e.ok_exit.iter().filter(met).find(|o| {
            Some(i64::from(o.status)) == e.verdict.exit_status
                && !e
                    .ok_exit
                    .iter()
                    .any(|u| u.when.is_empty() && u.status == o.status)
        }) {
            let why: Vec<&String> = o.when.iter().filter(|c| fired.contains(*c)).collect();
            own.message = format!(
                "the program exited {}, a status --ok-exit allows when {} injected",
                o.status,
                why.iter()
                    .map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    let own = with_sdk_violation(own, &e.sdk);
    let own = with_rules(own, e.rules.as_ref());
    with_check(own, e.check.as_ref())
}

/// Promote an otherwise `ok` run (or clean non-zero guest exit) to `violation` when SDK
/// `always()` / `unreachable()` recorded a failure (e.g. under `--sdk-always=record`).
/// Crashes, timeouts, liveness failures, and internal errors are preserved.
pub fn with_sdk_violation(own: Classified, sdk: &SdkReport) -> Classified {
    let promotable =
        own.outcome == Outcome::Ok || (own.outcome == Outcome::Failure && own.stop == "exit");
    if !promotable {
        return own;
    }
    let failed_site = sdk.sites.iter().find(|s| s.failed > 0);
    if sdk.violation.is_none() && sdk.violations == 0 && failed_site.is_none() {
        return own;
    }
    let msg = if let Some((l, d)) = &sdk.violation {
        if d.is_empty() {
            l.clone()
        } else {
            format!("{l}: {d}")
        }
    } else if let Some(s) = failed_site {
        s.label.clone()
    } else {
        "SDK always assertion failed".to_string()
    };
    Classified::new(Outcome::Violation, "always", msg)
}

/// Apply host-side temporal/safety rule evaluation to an otherwise `ok` run.
pub fn with_rules(own: Classified, rules: Option<&crate::rules::RulesReport>) -> Classified {
    match (rules, own.outcome) {
        (Some(rep), Outcome::Ok) => {
            if let Some(v) = rep.first_violation() {
                let msg = if v.detail.is_empty() {
                    format!("{} (at t={}ms)", v.id, v.at_ns / 1_000_000)
                } else {
                    format!("{}: {} (at t={}ms)", v.id, v.detail, v.at_ns / 1_000_000)
                };
                Classified::new(Outcome::Violation, "rule", msg)
            } else if let Some(err) = rep.errors.first() {
                Classified::new(Outcome::Error, "rule", err.clone())
            } else {
                own
            }
        }
        _ => own,
    }
}

/// A run's outcome given its own and its checker's verdict.
pub fn with_check(own: Classified, check: Option<&crate::check::Verdict>) -> Classified {
    use crate::check::Kind;
    match (check, own.outcome) {
        (Some(k), Outcome::Ok) => match k.verdict {
            Kind::Fail => Classified::new(Outcome::Violation, "check", k.line()),
            Kind::Error | Kind::Pending => Classified::new(
                Outcome::Error,
                "check",
                k.message.clone().unwrap_or_default(),
            ),
            Kind::Pass | Kind::NotJudged | Kind::NotRun => own,
        },
        _ => own,
    }
}

/// Lines of the guest's stderr the summary shows at most, and characters of each.
const STDERR_LINES: usize = 12;
const LINE_MAX: usize = 240;

/// The human summary: the outcome line, the guest's exit; when the run is not ok, the tail of
/// the guest's stderr (with its panic or assertion line) and the faults injected; the calls
/// refused (each answered with an errno the guest may have handled silently); the run
/// directory and how to replay it. `--format json` prints `result.json`, which holds all of it
/// but stderr (in `boot-K/stderr`).
pub fn print_human(r: &Value, dir: &Path) {
    let s = |k: &str| r[k].as_str().unwrap_or("").to_string();
    println!("{} ({}): {}", s("outcome"), s("stop"), s("message"));
    if self_check_failed(r) {
        println!(
            "self-check failed (a Patina defect; the outcome above is the program's own): {}",
            r["self_check"]["detail"].as_str().unwrap_or("")
        );
    }
    let g = &r["guest"];
    if let Some(x) = g["exit"].as_i64() {
        match g["signal"].as_i64() {
            Some(sig) => println!("guest: killed by {}", crate::outcome::signal_name(sig)),
            None => println!("guest: exit {x}"),
        }
    }
    // Under load-time points with no rebuilt image the compute counts are the points':
    // their line says all of it.
    let rebuilt = r["compute"]["images"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
        || r["compute"]["images_dropped"].as_u64().unwrap_or(0) > 0;
    if let Some(l) = compute_line(&r["compute"]).filter(|_| rebuilt || r["rewrite"].is_null()) {
        println!("{l}");
    }
    // Load-time points are the default: their line only when a file or mapping went without
    // them, or left substantial dark code (result.json's `rewrite` and `instrumentation` have
    // the counts of every run).
    if let Some(l) =
        rewrite_line(&r["rewrite"], &r["compute"]).filter(|_| rewrite_notable(&r["rewrite"]))
    {
        println!("{l}");
    }
    if let Some(l) = host_dependence_line(r) {
        println!("{l}");
    }
    if let (Some(seq), Some(ns)) = (
        r["settle"]["seq"].as_u64(),
        r["settle"]["vclock_ns"].as_u64(),
    ) {
        println!("settled: seq {seq} t={}ms", ns / 1_000_000);
    }
    if let Some(on) = r["faults"]["on"].as_array() {
        let names: Vec<&str> = on.iter().filter_map(|n| n.as_str()).collect();
        match names.is_empty() {
            true => println!("faults on: none: every machine has faults = false"),
            false => println!("faults on: {}", names.join(", ")),
        }
    }
    if let Some(l) = machines_line(&r["machines"]) {
        println!("{l}");
    }
    let ok = r["outcome"] == "ok";
    if let Some(p) = partition_line(&r["machines"]).filter(|_| !ok) {
        println!("{p}");
    }
    // A machine never ready: its stderr, where its probe's runner wrote what the probe last
    // said beside the machine's own output (`ready`).
    let unready: Vec<(&String, std::path::PathBuf)> =
        match (r["stop"].as_str(), r["ready"].as_object()) {
            (Some("ready"), Some(m)) => m
                .iter()
                .filter(|(_, v)| v.is_null())
                .map(|(n, _)| {
                    let d = if n == "main" {
                        dir.to_path_buf()
                    } else {
                        dir.join("machine").join(n)
                    };
                    (n, d.join("boot-1").join("stderr"))
                })
                .collect(),
            _ => vec![],
        };
    for (name, path) in &unready {
        let text = String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned();
        let lines: Vec<&str> = text.lines().collect();
        let first = lines.len().saturating_sub(STDERR_LINES);
        println!("{name} stderr ({} lines, {}):", lines.len(), path.display());
        for l in &lines[first..] {
            println!("  {}", l.chars().take(LINE_MAX).collect::<String>());
        }
    }
    if !ok && unready.is_empty() {
        let boot = r["boots"].as_u64().unwrap_or(1).max(1);
        let path = dir.join(format!("boot-{boot}")).join("stderr");
        let text = std::fs::read(&path)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        if !lines.is_empty() {
            let from = lines.len().saturating_sub(STDERR_LINES);
            let cut = |l: &str| l.chars().take(LINE_MAX).collect::<String>();
            println!(
                "guest stderr ({}, {}):",
                if from > 0 {
                    format!("last {STDERR_LINES} of {} lines", lines.len())
                } else {
                    format!("{} lines", lines.len())
                },
                path.display()
            );
            // The panic or assertion line, when it scrolled out of the tail.
            if let Some(i) = lines[..from]
                .iter()
                .position(|l| crate::signature::guest_line(l).is_some())
            {
                println!("  {}", cut(lines[i]));
                println!("  ...");
            }
            for l in &lines[from..] {
                println!("  {}", cut(l));
            }
        }
    }
    // The faults done to the program: per class, then the last few under a finding.
    let injected = r["faults"]["injected"].as_u64().unwrap_or(0);
    if injected > 0 {
        let per: Vec<String> = r["faults"]["counts"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| {
                let n = v["injected"].as_u64().unwrap_or(0);
                (n > 0).then(|| format!("{k} {n}"))
            })
            .collect();
        println!("faults injected: {injected} ({})", per.join(", "));
        let recent = r["faults"]["recent"].as_array().map_or(&[][..], |v| v);
        if r["exit"] == 1 && !recent.is_empty() {
            println!("last injected:");
            for f in &recent[recent.len().saturating_sub(5)..] {
                println!("  {}", crate::launcher::attribution::line(f));
            }
        }
    }
    if let Some(l) = refused_line(r) {
        println!("{l}");
    }
    for m in r["missing"].as_array().into_iter().flatten() {
        println!("{}", missing_line(m));
    }
    if let Some(l) = tmpfs_line(r) {
        println!("{l}");
    }
    if let Some(rules) = r["rules"].as_object() {
        let total = rules["outcomes"].as_array().map_or(0, |a| a.len());
        let viol = rules["violated"].as_array().map_or(0, |a| a.len());
        let unreached = rules["unreached"].as_array().map_or(0, |a| a.len());
        let events = rules["events_observed"].as_u64().unwrap_or(0);
        let zero_schemas: Vec<&str> = rules
            .get("schema_counts")
            .and_then(|v| v.as_object())
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| (v.as_u64() == Some(0)).then_some(k.as_str()))
            .collect();
        if zero_schemas.is_empty() {
            println!(
                "rules: {total} evaluated ({events} events): {viol} violated, {unreached} unreached"
            );
        } else {
            println!(
                "rules: {total} evaluated ({events} events): {viol} violated, {unreached} unreached; unemitted schemas: {}",
                zero_schemas.join(", ")
            );
        }
    }
    let check = &r["check"];
    if check.is_object() && check["verdict"] != "not-run" {
        match check["verdict"].as_str() {
            Some("pass") => println!("check: pass"),
            Some("not-judged") => println!(
                "check: not judged: {}",
                check["detail"].as_str().unwrap_or("")
            ),
            _ => {}
        }
        println!(
            "checker output: {}",
            dir.join(crate::check::OUTPUT).display()
        );
    }
    println!("run directory: {}", dir.display());
    println!("replay: patina replay {}", dir.display());
    if r["exit"] == 1 {
        println!("explain: patina inspect story {}", dir.display());
    }
}

/// Images a summary line names; the rest are counted (the JSON has them all).
pub const IMAGES_SHOWN: usize = 4;

/// `path (edges, accesses)` for the first `IMAGES_SHOWN` images of a `compute.images` list
/// (report.json's or result.json's), with `; N starts` when an image started more than once,
/// then `and N more` naming `full`, where the rest are.
pub fn compute_images(images: &Value, full: &str) -> String {
    let all = images.as_array().map_or(&[][..], |v| v);
    let mut l: Vec<String> = all
        .iter()
        .take(IMAGES_SHOWN)
        .map(|i| {
            let kinds: Vec<String> = i["kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|k| k.as_str())
                .map(|k| match k {
                    "access" => "accesses".to_string(),
                    k => format!("{k}s"),
                })
                .collect();
            let starts = match i["starts"].as_u64() {
                Some(n) if n > 1 => format!("; {n} starts"),
                _ => String::new(),
            };
            let what = format!("{}{starts}", kinds.join(", "));
            let what = what.trim_start_matches("; ");
            match what {
                "" => i["path"].as_str().unwrap_or("").to_string(),
                w => format!("{} ({w})", i["path"].as_str().unwrap_or("")),
            }
        })
        .collect();
    if all.len() > IMAGES_SHOWN {
        l.push(format!("and {} more ({full})", all.len() - IMAGES_SHOWN));
    }
    l.join(", ")
}

/// The `patina run` line for result.json's `compute`, or nothing when no image said hello:
/// which images, the events counted, the points that switched or met a deadline, the mean
/// gap in force.
pub fn compute_line(c: &Value) -> Option<String> {
    let images = c["images"].as_array()?;
    let n = |k: &str| c[k].as_u64().unwrap_or(0);
    let mut s = format!(
        "compute points: {}",
        compute_images(&c["images"], "result.json")
    );
    if images.is_empty() && n("images_dropped") > 0 {
        s.push_str("(none listed)");
    } else if images.is_empty() {
        // load-time points alone: no image was built with them.
        s.push_str("none built in");
    }
    if n("images_dropped") > 0 {
        s.push_str(&format!(
            ", and {} not listed (the table holds {} images)",
            plural(n("images_dropped"), "more start"),
            proto::ctl::IMAGES_MAX
        ));
    }
    s.push_str(&format!("; {} events", big(n("events"))));
    match n("gap") {
        0 => s.push_str(", switches off (compute-gap=0)"),
        g => s.push_str(&format!(
            ", {}, mean gap {}",
            plural(n("switches"), "switch"),
            commas(g)
        )),
    }
    if n("deadline_stops") > 0 {
        s.push_str(&format!(
            ", {}",
            plural(n("deadline_stops"), "deadline stop")
        ));
    }
    Some(s)
}

/// The `patina run` line for result.json's `rewrite` (load-time points): points taken, the
/// switches that walked on, and per image rewritten the share of its sites patched and of its text left dark.
/// `machines: primary 10.0.0.2 running, backup 10.0.0.3 exit 1; net: 2 cuts, 2 heals, 1 held,
/// none cut at the end` (a run with machines; each machine's output is in `machine/NAME/boot-K/`).
pub fn machines_line(n: &Value) -> Option<String> {
    let list = n["list"].as_array()?;
    let machines: Vec<String> = list
        .iter()
        .skip(1)
        .map(|v| {
            let end = &v["end"];
            let downs = v["downs"].as_array().map_or(&[][..], |d| d.as_slice());
            let boots = v["boots"].as_u64().unwrap_or(1);
            // Down at the end: its last boot ended (a kill, or an `ok-exit` exit).
            let last = downs.last().filter(|d| d["boot"].as_u64() == Some(boots));
            let end = if let Some(d) = last.filter(|d| d["exit"].is_null() && d["signal"].is_null())
            {
                format!("down ({})", d["how"].as_str().unwrap_or("?"))
            } else if let Some(x) = end["exit"].as_u64() {
                format!("exit {x}")
            } else if let Some(sig) = end["signal"].as_i64() {
                format!("killed by {}", crate::outcome::signal_name(sig))
            } else {
                end.as_str().unwrap_or("running").to_string()
            };
            let restarts = match downs.len() {
                0 => String::new(),
                n => format!(
                    " after {n} down{}, {boots} boot{}",
                    if n == 1 { "" } else { "s" },
                    if boots == 1 { "" } else { "s" }
                ),
            };
            format!(
                "{} {} {end}{restarts}",
                v["name"].as_str().unwrap_or("?"),
                v["address"].as_str().unwrap_or("?")
            )
        })
        .collect();
    let net = &n["net"];
    let cut = net["cut_at_end"].as_array().map_or(0, |a| a.len());
    let parts = match n["partitions_drawn"].as_u64() {
        Some(p) => format!("; {p} partitions drawn"),
        None => String::new(),
    };
    // A run whose links nothing cut says only its machines.
    let quiet = cut == 0
        && parts.is_empty()
        && ["cuts", "heals", "held"]
            .iter()
            .all(|k| net[*k].as_u64().unwrap_or(0) == 0);
    if quiet {
        return Some(format!("machines: {}", machines.join(", ")));
    }
    Some(format!(
        "machines: {}; net: {} cuts, {} heals, {} held, {}{parts}",
        machines.join(", "),
        net["cuts"],
        net["heals"],
        net["held"],
        if cut == 0 {
            "none cut at the end".to_string()
        } else {
            format!("{cut} links cut at the end")
        }
    ))
}

/// Whether a planned image left substantial executable `.text` dark or tainted.
pub fn image_dark_notable(i: &Value) -> bool {
    if i["status"] != "planned" {
        return false;
    }
    let dark = i["dark_bytes"].as_u64().unwrap_or(0) + i["tainted_bytes"].as_u64().unwrap_or(0);
    let pct = i["dark_pct"].as_f64().unwrap_or(0.0);
    dark >= DARK_WARN_ABS_BYTES || (pct >= DARK_WARN_PCT && dark >= DARK_WARN_BYTES)
}

/// Whether a run's load-time points left something without them: a file without a plan, an
/// executable mapping left unpatched, a plan dropped or put back in part, an image with
/// substantial dark `.text`, or an interpreter's line points taking over.
pub fn rewrite_notable(w: &Value) -> bool {
    let n = |k: &str| w[k].as_u64().unwrap_or(0);
    w["images"]
        .as_array()
        .is_some_and(|a| a.iter().any(|i| !image_covered(i) || image_dark_notable(i)))
        || ["unplanned", "dropped", "restored", "lines"]
            .iter()
            .any(|k| n(k) > 0)
}

/// Whether a result.json `rewrite.images` entry left no code of its file without points: it was
/// planned, or it holds no code (`data`: no executable segment).
pub fn image_covered(i: &Value) -> bool {
    i["status"] == "planned" || i["status"] == "data"
}

pub fn rewrite_line(w: &Value, compute: &Value) -> Option<String> {
    let images = w["images"].as_array()?;
    let n = |k: &str| w[k].as_u64().unwrap_or(0);
    let mut s = format!("load-time points: {} taken", commas(n("points")));
    let mut about = vec![];
    if let Some(g) = compute["gap"].as_u64() {
        about.push(match g {
            0 => "switches off (compute-gap=0)".to_string(),
            g => format!("mean gap {}", commas(g)),
        });
    }
    if n("walks") > 0 {
        about.push(format!("{} after a walk", commas(n("walks"))));
    }
    if !about.is_empty() {
        s.push_str(&format!(" ({})", about.join(", ")));
    }
    let planned = images.iter().filter(|i| i["status"] == "planned").count();
    s.push_str(&format!("; {} rewritten", plural(planned as u64, "file")));
    let none: Vec<String> = images
        .iter()
        .filter(|i| !image_covered(i))
        .map(|i| {
            let name = i["path"].as_str().unwrap_or("");
            format!(
                "{} ({})",
                name.rsplit('/').next().unwrap_or(name),
                i["status"].as_str().unwrap_or("")
            )
        })
        .collect();
    if !none.is_empty() {
        let shown = none.len().min(IMAGES_SHOWN);
        s.push_str(&format!(
            "; without a plan, so switching only at system calls: {}",
            none[..shown].join(", ")
        ));
        if none.len() > shown {
            s.push_str(&format!(" and {} more in result.json", none.len() - shown));
        }
    }
    let dark_imgs: Vec<String> = images
        .iter()
        .filter(|i| image_dark_notable(i))
        .map(|i| {
            let name = i["path"].as_str().unwrap_or("");
            let base = name.rsplit('/').next().unwrap_or(name);
            let bytes =
                i["dark_bytes"].as_u64().unwrap_or(0) + i["tainted_bytes"].as_u64().unwrap_or(0);
            format!(
                "{base} ({:.1}%, {} B dark)",
                i["dark_pct"].as_f64().unwrap_or(0.0),
                commas(bytes)
            )
        })
        .collect();
    if !dark_imgs.is_empty() {
        let shown = dark_imgs.len().min(IMAGES_SHOWN);
        s.push_str(&format!(
            "; unreached .text (switching only at system calls/spin hints): {}",
            dark_imgs[..shown].join(", ")
        ));
        if dark_imgs.len() > shown {
            s.push_str(&format!(
                " and {} more in result.json",
                dark_imgs.len() - shown
            ));
        }
    }
    if n("unplanned") > 0 {
        s.push_str(&format!(
            "; {} unpatched (JIT, shared or unplanned memory: no points there)",
            plural(n("unplanned"), "executable mapping event")
        ));
    }
    if n("dropped") > 0 {
        s.push_str(&format!(
            "; {} dropped (the program wrote, moved or unmapped its text)",
            plural(n("dropped"), "plan")
        ));
    }
    if n("lines") > 0 {
        s.push_str(&format!(
            "; off in {} whose interpreter switches at its lines (python3 -m patina)",
            plural(n("lines"), "process")
        ));
    }
    if n("rebuilt") > 0 {
        s.push_str(&format!(
            "; off in {} rebuilt with compute points (their hooks are their points)",
            plural(n("rebuilt"), "image")
        ));
    }
    if n("restored") > 0 {
        s.push_str(&format!(
            "; {} put back part of a plan (the rest keeps its points)",
            plural(n("restored"), "change")
        ));
    }
    Some(s)
}

/// One concise line naming potential remaining host-dependence gaps observed in a run, or
/// nothing when none were seen. Distinguishes uncertain byte-pattern upper bounds (such as
/// `cpuid_unpatched`) from observed divergences and refused syscalls.
pub fn host_dependence_line(r: &Value) -> Option<String> {
    let hd = &r["instrumentation"]["host_dependence"];
    if !hd.is_object() {
        return None;
    }
    let n = |k: &str| hd[k].as_u64().unwrap_or(0);
    let mut parts: Vec<String> = vec![];

    let notable_cpuid_imgs: Vec<&Value> = hd["cpuid_unpatched_images"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["notable"].as_bool().unwrap_or(true))
        .collect();
    let cu: u64 = notable_cpuid_imgs
        .iter()
        .map(|i| i["cpuid_unpatched"].as_u64().unwrap_or(0))
        .sum();
    if cu > 0 {
        let imgs: Vec<String> = notable_cpuid_imgs
            .iter()
            .take(IMAGES_SHOWN)
            .map(|i| {
                let p = i["path"].as_str().unwrap_or("");
                let base = p.rsplit('/').next().unwrap_or(p);
                format!(
                    "{base} ({}, {:.1}% dark)",
                    i["cpuid_unpatched"].as_u64().unwrap_or(0),
                    i["dark_pct"].as_f64().unwrap_or(0.0)
                )
            })
            .collect();
        let detail = if imgs.is_empty() {
            String::new()
        } else {
            format!(": {}", imgs.join(", "))
        };
        parts.push(format!(
            "{} (upper bound in dark/tainted code{detail})",
            plural(cu, "unpatched cpuid candidate")
        ));
    }

    let unscanned = n("unscanned_exec_mappings");
    if unscanned > 0 {
        parts.push(format!(
            "{} (JIT/shared; host instructions unpatched there)",
            plural(unscanned, "unscanned executable mapping event")
        ));
    }

    let rwx = n("rwx_exec_mappings");
    if rwx > 0 {
        parts.push(plural(rwx, "RWX executable mapping event"));
    }

    let full = n("insn_table_full");
    if full > 0 {
        parts.push(format!(
            "{} dropped (instruction patch table full)",
            plural(full, "site")
        ));
    }
    let rdpid = n("rdpid_sites");
    if rdpid > 0 {
        parts.push(plural(rdpid, "unpatched rdpid site"));
    }
    let pacga = n("pacga_sites");
    if pacga > 0 {
        parts.push(plural(pacga, "unpatched pacga site"));
    }

    if parts.is_empty() {
        return None;
    }

    let mut line = format!("host-dependence: {}", parts.join("; "));
    let vary_list: Vec<&str> = hd["suggested_vary"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .collect();
    if !vary_list.is_empty() {
        let cmds: Vec<String> = vary_list
            .iter()
            .map(|v| format!("patina verify --vary {v} -- <program>"))
            .collect();
        line.push_str(&format!("; check: {}", cmds.join(" or ")));
    }
    Some(line)
}

fn plural(n: u64, word: &str) -> String {
    let es = if word.ends_with("ch") || word.ends_with('s') {
        "es"
    } else {
        "s"
    };
    format!("{} {word}{}", commas(n), if n == 1 { "" } else { es })
}

/// 1,234,567
fn commas(n: u64) -> String {
    let d = n.to_string();
    let mut s = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i).is_multiple_of(3) {
            s.push(',');
        }
        s.push(c);
    }
    s
}

/// Below a million with commas, else 48.2 M or 3.1 G.
fn big(n: u64) -> String {
    match n {
        0..=999_999 => commas(n),
        1_000_000..=999_949_999 => format!("{:.1} M", n as f64 / 1e6),
        _ => format!("{:.1} G", n as f64 / 1e9),
    }
}

/// The hint for a sandbox tmpfs the guest filled, or nothing.
pub fn tmpfs_line(r: &Value) -> Option<String> {
    let n = r["tmpfs"]["enospc"].as_u64().filter(|&n| n > 0)?;
    let b = r["tmpfs"]["bytes"].as_u64().unwrap_or(0);
    Some(format!(
        "sandbox tmpfs full: {n} file call{} answered ENOSPC; /work, /tmp and copied mounts hold {} each ([run] disk-mb)",
        if n == 1 { "" } else { "s" },
        if b.is_multiple_of(1 << 20) {
            format!("{} MiB", b >> 20)
        } else {
            format!("{b} bytes")
        }
    ))
}

/// The hint for one path the guest could not find in the sandbox (`launch::not_in_sandbox`).
pub fn missing_line(m: &Value) -> String {
    let s = |k: &str| m[k].as_str().unwrap_or("");
    if s("name").is_empty() {
        format!(
            "not in the sandbox: {} (the host has it): add --mount {d}:{d}",
            s("path"),
            d = s("mount")
        )
    } else {
        format!(
            "not in the sandbox: {}, run by name (the host's is {}, outside the guest's PATH): add --mount {d}:{d} and run {}",
            s("name"),
            s("host"),
            s("host"),
            d = s("mount")
        )
    }
}

/// One line naming what the run refused, or nothing. Calls the table answers `ENOSYS` (a
/// kernel without them; libraries probe for them and fall back) are left out; `result.json`'s
/// `refused` has them all.
pub fn refused_line(r: &Value) -> Option<String> {
    let probe = |n: &str| {
        proto::table::known().any(|row| row.name == n && row.class == proto::table::Class::Deny(38))
    };
    let names: Vec<&str> = r["refused"]
        .as_array()?
        .iter()
        .filter_map(|x| x.as_str())
        .filter(|n| !probe(n))
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "refused: {} (unsupported; the guest got an error code)",
            names.join(", ")
        )
    })
}

/// The SDK's site table and violation (`proto::sdk::SdkTab`), folded over boots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SdkReport {
    /// Sorted by label, then kind.
    pub sites: Vec<SdkSite>,
    pub dropped: u64,
    /// Total failing assertion reports (`KIND_ALWAYS` with `cond == 0` or `KIND_UNREACHABLE`).
    pub violations: u64,
    /// The failed `always`: (label, detail).
    pub violation: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdkSite {
    pub kind: u8,
    pub label: String,
    pub location: String,
    pub evaluated: u64,
    pub held: u64,
    pub failed: u64,
    pub value: i64,
}

impl SdkReport {
    /// The table as the runtime left it, with labels and locations made checkout-free
    /// (`signature::checkout_free`): a label built from a source path names the same site in
    /// every checkout.
    pub fn read(t: &proto::sdk::SdkTab) -> SdkReport {
        let s = |b: &[u8]| crate::signature::checkout_free(&String::from_utf8_lossy(b));
        let mut r = SdkReport {
            sites: t
                .used()
                .iter()
                .map(|x| SdkSite {
                    kind: x.kind,
                    label: s(x.label()),
                    location: s(x.loc()),
                    evaluated: x.evaluated,
                    held: x.held,
                    failed: x.failed,
                    value: x.value,
                })
                .collect(),
            dropped: t.dropped,
            violations: t.violations,
            violation: t
                .violation_parts()
                .map(|(l, d)| (s(l), String::from_utf8_lossy(d).into_owned())),
        };
        r.sites
            .sort_by(|a, b| (&a.label, a.kind).cmp(&(&b.label, b.kind)));
        r
    }

    /// Fold a later boot in: counts add, a knob keeps its last value.
    pub fn add(&mut self, b: SdkReport) {
        for x in b.sites {
            match self
                .sites
                .iter_mut()
                .find(|y| y.kind == x.kind && y.label == x.label)
            {
                Some(y) => {
                    y.evaluated += x.evaluated;
                    y.held += x.held;
                    y.failed += x.failed;
                    if x.evaluated > 0 {
                        y.value = x.value;
                    }
                    if y.location.is_empty() {
                        y.location = x.location;
                    }
                }
                None => self.sites.push(x),
            }
        }
        self.sites
            .sort_by(|a, b| (&a.label, a.kind).cmp(&(&b.label, b.kind)));
        self.dropped += b.dropped;
        self.violations += b.violations;
        if self.violation.is_none() {
            self.violation = b.violation;
        }
    }

    /// `{"sites":[{"kind","label","location","evaluated","held"[,"failed"][,"value"]}],
    /// "violation":{"label","detail"}|null,"dropped"[,"violations"]}`. `evaluated` counts reports
    /// (an SDK reports a passing assertion once per process image) or a point's evaluations;
    /// `held` counts reports whose condition held, hits of a `reachable`, firings of a point or
    /// delay.
    pub fn json(&self) -> Value {
        let sites: Vec<Value> = self
            .sites
            .iter()
            .map(|x| {
                let mut o = json!({
                    "kind": proto::sdk::kind_name(x.kind),
                    "label": x.label,
                    "location": if x.location.is_empty() { Value::Null } else { x.location.clone().into() },
                    "evaluated": x.evaluated,
                    "held": x.held,
                });
                if x.failed > 0 {
                    o["failed"] = x.failed.into();
                }
                if x.kind == proto::sdk::KIND_KNOB && x.evaluated > 0 {
                    o["value"] = x.value.into();
                }
                o
            })
            .collect();
        let mut out = json!({
            "sites": sites,
            "violation": self.violation.as_ref().map(|(l, d)| json!({"label": l, "detail": d})),
            "dropped": self.dropped,
        });
        if self.violations > 0 {
            out["violations"] = self.violations.into();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stub_run_end(verdict: Verdict, sdk: SdkReport) -> RunEnd {
        RunEnd {
            verdict,
            seed: 1,
            boots: 1,
            digest: "00".into(),
            traps: 0,
            switches: 0,
            refused: vec![],
            missing: vec![],
            wall_ms: 1,
            io: [0; 5],
            crashes: vec![],
            faults: json!({"plan": {}, "counts": {}}),
            insn: InsnCounts::default(),
            net: [0; NET_FIELDS],
            unix_sockets: 0,
            tmpfs: [0; 2],
            shadow_bytes: 0,
            sdk,
            sched: SchedCounts::default(),
            compute: ComputeCounts::default(),
            check: None,
            rules: None,
            passive_sdk_dropped: 0,
            ok_exit: vec![],
            rewrite: None,
            self_check: None,
            machines: None,
            settle: None,
            ready: None,
            planner_span: None,
            profile_boots: vec![],
            coverage: None,
        }
    }

    #[test]
    fn classified_promotes_clean_exit_with_recorded_sdk_violation() {
        let mut sdk = SdkReport {
            sites: vec![SdkSite {
                kind: proto::sdk::KIND_ALWAYS,
                label: "inv_monotonic".into(),
                location: "app.rs:42".into(),
                evaluated: 5,
                held: 4,
                failed: 1,
                value: 0,
            }],
            dropped: 0,
            violations: 1,
            violation: Some(("inv_monotonic".into(), "expected a <= b".into())),
        };
        let ok_verdict = Verdict {
            class: "ok".into(),
            exit_status: Some(0),
            signal: None,
            detail: String::new(),
        };
        let end = stub_run_end(ok_verdict.clone(), sdk.clone());
        let c = classified(&end);
        assert_eq!(c.outcome, Outcome::Violation);
        assert_eq!(c.stop, "always");
        assert_eq!(c.message, "inv_monotonic: expected a <= b");

        // Even if only per-site `failed > 0` is populated, clean exit still promotes to Violation.
        sdk.violation = None;
        sdk.violations = 0;
        let end_site_only = stub_run_end(ok_verdict.clone(), sdk);
        let c2 = classified(&end_site_only);
        assert_eq!(c2.outcome, Outcome::Violation);
        assert_eq!(c2.stop, "always");
        assert_eq!(c2.message, "inv_monotonic");

        // Non-zero clean exit after a recorded SDK violation also promotes to Violation
        // (e.g. guests that call `patina_always(ok, ...)` and then `exit(1)` under record mode).
        let fail_verdict = Verdict {
            class: "failed".into(),
            exit_status: Some(1),
            signal: None,
            detail: String::new(),
        };
        let end_fail = stub_run_end(fail_verdict, end.sdk.clone());
        let c_fail = classified(&end_fail);
        assert_eq!(c_fail.outcome, Outcome::Violation);
        assert_eq!(c_fail.stop, "always");
        assert_eq!(c_fail.message, "inv_monotonic: expected a <= b");

        // Without any recorded violations, clean exit remains Outcome::Ok.
        let clean = stub_run_end(ok_verdict, SdkReport::default());
        assert_eq!(classified(&clean).outcome, Outcome::Ok);
    }

    #[test]
    fn classified_preserves_crash_outcome_when_sdk_violation_also_recorded() {
        let sdk = SdkReport {
            sites: vec![SdkSite {
                kind: proto::sdk::KIND_ALWAYS,
                label: "inv_monotonic".into(),
                location: String::new(),
                evaluated: 2,
                held: 1,
                failed: 1,
                value: 0,
            }],
            dropped: 0,
            violations: 1,
            violation: Some(("inv_monotonic".into(), "bad state".into())),
        };
        let crash_verdict = Verdict {
            class: "failed".into(),
            exit_status: Some(139),
            signal: Some(11),
            detail: String::new(),
        };
        let end = stub_run_end(crash_verdict, sdk);
        let c = classified(&end);
        assert_eq!(c.outcome, Outcome::Crash);
        assert_eq!(end.sdk.violations, 1);
        assert!(end.sdk.violation.is_some());
    }

    #[test]
    fn instrumentation_surfaces_stripped_vs_unstripped_and_rwx_gaps() {
        let ok = Verdict {
            class: "ok".into(),
            exit_status: Some(0),
            signal: None,
            detail: String::new(),
        };
        // Unstripped binary: low dark %, 0 unpatched cpuid, 0 unscanned/RWX -> clean CLI output.
        let mut clean_end = stub_run_end(ok.clone(), SdkReport::default());
        clean_end.insn.emulated[0] = 12;
        clean_end.rewrite = Some(RewriteReport {
            images: vec![json!({
                "path": "/guest/symbols",
                "status": "planned",
                "text_bytes": 100_000,
                "dark_bytes": 2_000,
                "tainted_bytes": 0,
                "dark_pct": 2.0,
                "cpuid_patched": 3,
                "cpuid_unpatched": 0,
            })],
            plans: [0; proto::ctl::PLAN_FIELDS],
            walk: 64,
        });
        let clean_r = result_json(&clean_end, &classified(&clean_end));
        assert_eq!(
            clean_r["instrumentation"]["scheduling"]["dark_bytes"],
            2_000
        );
        assert_eq!(clean_r["instrumentation"]["scheduling"]["dark_pct"], 2.0);
        assert_eq!(
            clean_r["instrumentation"]["host_dependence"]["tsc_emulated"],
            12
        );
        assert_eq!(
            clean_r["instrumentation"]["host_dependence"]["cpuid_unpatched"],
            0
        );
        assert_eq!(
            clean_r["instrumentation"]["host_dependence"]["suggested_vary"],
            json!([])
        );
        assert_eq!(clean_r["instrumentation"]["verification"]["level"], "run");
        assert!(!rewrite_notable(&clean_r["rewrite"]));
        assert!(host_dependence_line(&clean_r).is_none());

        // Large binary with <20% dark but >=256 KiB absolute dark bytes: still notable on stdout.
        let mut large_end = stub_run_end(ok.clone(), SdkReport::default());
        large_end.rewrite = Some(RewriteReport {
            images: vec![json!({
                "path": "/guest/bigapp",
                "status": "planned",
                "text_bytes": 10_000_000,
                "dark_bytes": 300_000,
                "tainted_bytes": 0,
                "dark_pct": 3.0,
                "cpuid_patched": 1,
                "cpuid_unpatched": 1,
            })],
            plans: [0; proto::ctl::PLAN_FIELDS],
            walk: 64,
        });
        let large_r = result_json(&large_end, &classified(&large_end));
        assert!(rewrite_notable(&large_r["rewrite"]));
        assert!(host_dependence_line(&large_r).is_some());

        // Small non-system guest binary with unpatched cpuid below DARK_WARN_BYTES still surfaces
        // on CLI stdout and suggests `--vary cpu`; low-dark system library stays quiet on stdout.
        let mut small_cpuid = stub_run_end(ok.clone(), SdkReport::default());
        small_cpuid.rewrite = Some(RewriteReport {
            images: vec![
                json!({
                    "path": "/guest/small_cpuid",
                    "status": "planned",
                    "text_bytes": 20_000,
                    "dark_bytes": 2_000,
                    "tainted_bytes": 0,
                    "dark_pct": 10.0,
                    "cpuid_patched": 0,
                    "cpuid_unpatched": 1,
                }),
                json!({
                    "path": "/usr/lib/x86_64-linux-gnu/libc.so.6",
                    "status": "planned",
                    "text_bytes": 1_000_000,
                    "dark_bytes": 20_000,
                    "tainted_bytes": 0,
                    "dark_pct": 2.0,
                    "cpuid_patched": 2,
                    "cpuid_unpatched": 1,
                }),
            ],
            plans: [0; proto::ctl::PLAN_FIELDS],
            walk: 64,
        });
        let small_r = result_json(&small_cpuid, &classified(&small_cpuid));
        assert_eq!(
            small_r["instrumentation"]["host_dependence"]["cpuid_unpatched"],
            2
        );
        assert_eq!(
            small_r["instrumentation"]["host_dependence"]["suggested_vary"],
            json!(["cpu"])
        );
        let small_hd = host_dependence_line(&small_r).unwrap();
        assert!(
            small_hd.contains("1 unpatched cpuid candidate"),
            "{small_hd}"
        );
        assert!(
            small_hd.contains("patina verify --vary cpu -- <program>"),
            "{small_hd}"
        );

        // Stripped binary (#29 acceptance case): high dark %, 3 unpatched cpuid candidates,
        // plus an unscanned RWX/JIT mapping event -> surfaced in JSON and CLI with targeted checks.
        let mut gap_end = stub_run_end(ok, SdkReport::default());
        gap_end.insn.unscanned_exec_mappings = 1;
        gap_end.insn.rwx_exec_mappings = 1;
        gap_end.refused = vec!["io_uring_setup".into()];
        gap_end.rewrite = Some(RewriteReport {
            images: vec![json!({
                "path": "/guest/stripped",
                "status": "planned",
                "text_bytes": 100_000,
                "dark_bytes": 52_000,
                "tainted_bytes": 100,
                "dark_pct": 52.1,
                "cpuid_patched": 0,
                "cpuid_unpatched": 3,
            })],
            plans: [0; proto::ctl::PLAN_FIELDS],
            walk: 64,
        });
        let gap_r = result_json(&gap_end, &classified(&gap_end));
        assert_eq!(gap_r["instrumentation"]["scheduling"]["dark_bytes"], 52_100);
        assert_eq!(gap_r["instrumentation"]["scheduling"]["tainted_bytes"], 100);
        assert_eq!(
            gap_r["instrumentation"]["host_dependence"]["cpuid_unpatched"],
            3
        );
        assert_eq!(
            gap_r["instrumentation"]["host_dependence"]["refused_count"],
            1
        );
        assert_eq!(
            gap_r["instrumentation"]["host_dependence"]["suggested_vary"],
            json!(["cpu", "cpu,aslr"])
        );
        assert!(rewrite_notable(&gap_r["rewrite"]));
        let rw_line = rewrite_line(&gap_r["rewrite"], &gap_r["compute"]).unwrap();
        assert!(
            rw_line.contains("stripped (52.1%, 52,100 B dark)"),
            "{rw_line}"
        );
        let hd_line = host_dependence_line(&gap_r).unwrap();
        assert!(
            hd_line.contains("3 unpatched cpuid candidates"),
            "{hd_line}"
        );
        assert!(
            hd_line.contains("1 unscanned executable mapping event"),
            "{hd_line}"
        );
        assert!(
            hd_line.contains("1 RWX executable mapping event"),
            "{hd_line}"
        );
        assert!(
            hd_line.contains("patina verify --vary cpu -- <program>"),
            "{hd_line}"
        );
        assert!(
            hd_line.contains("patina verify --vary cpu,aslr -- <program>"),
            "{hd_line}"
        );
    }
}
