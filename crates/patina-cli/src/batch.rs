//! `patina batch`: a persistent multi-core worker pool that amortizes CLI startup, preflight,
//! program hashing, and rewrite plan warming across many deterministic runs driven over NDJSON
//! or compact binary IPC (`--ipc stdio|unix:<path>`, `--ipc-format ndjson|bin`, `--binary`).
//!
//! Protocol (NDJSON default, one JSON object per line):
//! - Request:
//!   `{"id": 1, "seed": 7, "args": ["foo", "bar"], "out": "/optional/keep/dir"}`
//!   (optional per-request `coverage`, `fault_classes`, `faults`, `buggify`, `lean_log`;
//!   or `{"op": "dict"}` to query static auto-dictionary tokens).
//! - Response:
//!   `{"id": 1, "seed": 7, "outcome": "ok", "stop": "exit", "digest": "...", "exit": 0, ...}`
//!   (emitted as each worker completes; callers match by `id`).
//!
//! With `--ipc-format bin` or `--binary`, requests and responses use `patina-batch-proto`
//! length-prefixed binary frames over stdio or `--ipc unix:<path>`.

use crate::cli::Args;
use crate::config::Opts;
use crate::launcher::boots::{CoverageMode, SharedVirginMap, VirginMap, VirginState};
use crate::{error, internal, Fail};
use batch_proto::{
    BatchRequest, BatchResponse, CoveragePayload, DictResponse, FeedbackPayload, FrameTransport,
    RequestEnvelope, ResponseEnvelope, RuleViolationPayload, RulesPayload, SdkPayload,
    SdkSitePayload, StreamTransport, WireFormat,
};
use serde_json::json;
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

struct WorkItem {
    seq: u64,
    req: BatchRequest,
}

struct Queue {
    items: Mutex<(VecDeque<WorkItem>, bool)>,
    cv: Condvar,
}

impl Queue {
    fn new() -> Queue {
        Queue {
            items: Mutex::new((VecDeque::new(), false)),
            cv: Condvar::new(),
        }
    }

    fn push(&self, item: WorkItem) {
        let mut g = self.items.lock().unwrap();
        g.0.push_back(item);
        self.cv.notify_one();
    }

    fn close(&self) {
        let mut g = self.items.lock().unwrap();
        g.1 = true;
        self.cv.notify_all();
    }

    fn pop(&self) -> Option<WorkItem> {
        let mut g = self.items.lock().unwrap();
        loop {
            if let Some(item) = g.0.pop_front() {
                return Some(item);
            }
            if g.1 {
                return None;
            }
            g = self.cv.wait(g).unwrap();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum IpcEndpoint {
    Stdio,
    Unix(PathBuf),
}

struct SocketCleanup(Option<PathBuf>);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum OutMsg {
    Json(serde_json::Value),
    Proto(ResponseEnvelope),
}

struct ResponseSink {
    format: WireFormat,
    transport: StreamTransport<io::Empty, Box<dyn Write + Send>>,
    raw_writer: Option<io::BufWriter<Box<dyn Write + Send>>>,
}

impl ResponseSink {
    fn new(writer: Box<dyn Write + Send>, format: WireFormat) -> Self {
        match format {
            WireFormat::Binary => Self {
                format,
                transport: StreamTransport::new(io::empty(), writer, WireFormat::Binary),
                raw_writer: None,
            },
            WireFormat::Ndjson => Self {
                format,
                transport: StreamTransport::new(
                    io::empty(),
                    Box::new(io::sink()),
                    WireFormat::Ndjson,
                ),
                raw_writer: Some(io::BufWriter::with_capacity(64 << 10, writer)),
            },
        }
    }

    fn send(&mut self, msg: &OutMsg) -> io::Result<()> {
        match (self.format, msg) {
            (WireFormat::Binary, OutMsg::Proto(env)) => self.transport.send_response(env),
            (WireFormat::Ndjson, OutMsg::Json(val)) => {
                let w = self.raw_writer.as_mut().unwrap();
                serde_json::to_writer(&mut *w, val)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                w.write_all(b"\n")?;
                w.flush()
            }
            (WireFormat::Ndjson, OutMsg::Proto(ResponseEnvelope::Dict(d))) => {
                let w = self.raw_writer.as_mut().unwrap();
                let val = json!({
                    "op": "dict",
                    "tokens": d.tokens,
                });
                serde_json::to_writer(&mut *w, &val)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                w.write_all(b"\n")?;
                w.flush()
            }
            (WireFormat::Ndjson, OutMsg::Proto(ResponseEnvelope::Run(r))) => {
                let w = self.raw_writer.as_mut().unwrap();
                serde_json::to_writer(&mut *w, r)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                w.write_all(b"\n")?;
                w.flush()
            }
            (WireFormat::Binary, OutMsg::Json(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "internal error: JSON message on binary transport",
            )),
        }
    }
}

pub fn main(a: &Args) -> Result<ExitCode, Fail> {
    let prof = crate::profile::enabled();
    let mut bp = prof.then(|| crate::profile::BatchProfile::new(crate::profile::stamp()));

    let t0 = crate::profile::stamp();
    let cfg = crate::config::resolve(a).map_err(error)?;
    let default_cov_mode = resolve_coverage_mode(a).map_err(error)?;
    let ipc_endpoint = resolve_ipc_endpoint(a).map_err(error)?;
    let wire_format = resolve_wire_format(a).map_err(error)?;
    let base_opts = Arc::new(cfg.opts().map_err(error)?);
    if let Some(p) = bp.as_mut() {
        p.push_startup("cli_config_resolve", "cli", t0);
    }

    let t0 = crate::profile::stamp();
    crate::launch::preflight(&base_opts).map_err(error)?;
    if let Some(p) = bp.as_mut() {
        p.push_startup("preflight", "launcher", t0);
    }

    // Raise soft RLIMIT_NOFILE up to min(rlim_max, 65536) before spawning worker threads.
    crate::sys::raise_nofile_soft_limit(crate::sys::WORKER_NOFILE_TARGET);

    // Warm runtime file, sandbox static caches, and rewrite planner ONCE.
    let t0 = crate::profile::stamp();
    let _ = crate::launch::rt_file().map_err(internal)?;
    if let Some(p) = bp.as_mut() {
        p.push_startup("rt_warm", "launcher", t0);
    }
    let t0 = crate::profile::stamp();
    let _ = crate::launch::layout(&base_opts, base_opts.cfg.disk.as_deref()).map_err(internal)?;
    if let Some(p) = bp.as_mut() {
        p.push_startup("layout_warm", "launcher", t0);
    }
    let t0 = crate::profile::stamp();
    let planner = Arc::new(crate::launcher::boots::warm_planner(&base_opts).map_err(internal)?);
    if let Some(p) = bp.as_mut() {
        p.push_startup("planner_warm", "launcher", t0);
    }
    let compiled_rules =
        Arc::new(crate::rules::compile(base_opts.cfg.rules.as_deref()).map_err(error)?);

    let cpus = crate::launch::allowed_cpus();
    let default_jobs = cpus.len().clamp(1, 8);
    let jobs = match a.num::<usize>("--jobs").map_err(error)? {
        Some(0) => return Err(error("--jobs must be at least 1".into())),
        Some(j) => j.min(cpus.len().max(1)),
        None => default_jobs,
    };
    if let Some(p) = bp.as_mut() {
        p.jobs_configured = jobs;
    }
    let bp = bp.map(Arc::new);

    let (reader, writer, _sock_guard): (Box<dyn Read>, Box<dyn Write + Send>, SocketCleanup) =
        match ipc_endpoint {
            IpcEndpoint::Stdio => (
                Box::new(io::stdin()),
                Box::new(io::stdout()),
                SocketCleanup(None),
            ),
            IpcEndpoint::Unix(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            internal(format!("create socket dir {}: {e}", parent.display()))
                        })?;
                    }
                }
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
                let listener = UnixListener::bind(&path)
                    .map_err(|e| internal(format!("bind unix socket {}: {e}", path.display())))?;
                let guard = SocketCleanup(Some(path.clone()));
                let (stream, _) = listener
                    .accept()
                    .map_err(|e| internal(format!("accept unix socket {}: {e}", path.display())))?;
                let writer_stream = stream
                    .try_clone()
                    .map_err(|e| internal(format!("clone unix socket: {e}")))?;
                (Box::new(stream), Box::new(writer_stream), guard)
            }
        };

    let tmp_root =
        Arc::new(std::env::temp_dir().join(format!("patina-batch-{}", std::process::id())));

    let queue = Arc::new(Queue::new());
    let sink = Arc::new(Mutex::new(ResponseSink::new(writer, wire_format)));
    let seq_counter = Arc::new(AtomicU64::new(0));
    let use_shared_virgin =
        resolve_shared_virgin(a, jobs, base_opts.cfg.coverage, default_cov_mode).map_err(error)?;
    let shared_virgin = if use_shared_virgin {
        Some(Arc::new(SharedVirginMap::new().map_err(internal)?))
    } else {
        None
    };

    let mut handles = Vec::with_capacity(jobs);
    for worker_idx in 0..jobs {
        let cpu = cpus[worker_idx % cpus.len()];
        let q = Arc::clone(&queue);
        let base = Arc::clone(&base_opts);
        let planner = Arc::clone(&planner);
        let rules = Arc::clone(&compiled_rules);
        let out_lock = Arc::clone(&sink);
        let tmp_root = Arc::clone(&tmp_root);
        let bp = bp.clone();
        let shared_virgin = shared_virgin.clone();
        let worker_tmp = tmp_root.join(format!("w-{worker_idx}"));
        let h = std::thread::Builder::new()
            .name(format!("patina-batch-{worker_idx}"))
            .spawn(move || {
                let mut bw = crate::launch::BatchWorker::new();
                let mut local_virgin =
                    (base.cfg.coverage && shared_virgin.is_none()).then(VirginMap::new);
                let mut shared_scratch: Vec<u8> = Vec::new();
                while let Some(item) = q.pop() {
                    let id = item.req.id.unwrap_or(item.seq);
                    let seed = item.req.seed.unwrap_or(base.cfg.seed);
                    let virgin_state = if let Some(sv) = shared_virgin.as_deref() {
                        Some(VirginState::Shared {
                            map: sv,
                            scratch: &mut shared_scratch,
                        })
                    } else {
                        local_virgin.as_mut().map(VirginState::Local)
                    };
                    let msg = run_item(
                        id,
                        seed,
                        &item.req,
                        item.seq,
                        worker_idx,
                        cpu,
                        &base,
                        planner.as_ref().as_ref(),
                        &rules,
                        &worker_tmp,
                        bp.as_deref(),
                        &mut bw,
                        default_cov_mode,
                        virgin_state,
                        wire_format,
                    );
                    let mut w = out_lock.lock().unwrap();
                    let _ = w.send(&msg);
                }
            })
            .map_err(|e| internal(format!("spawn batch worker: {e}")))?;
        handles.push(h);
    }

    let mut rx = StreamTransport::new(reader, io::sink(), wire_format);
    let mut read_err: Option<String> = None;
    loop {
        match rx.recv_request() {
            Ok(Some(RequestEnvelope::Run(req))) => {
                let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
                queue.push(WorkItem { seq, req });
            }
            Ok(Some(RequestEnvelope::Dict)) => {
                let tokens = planner_dict_tokens(planner.as_ref().as_ref());
                let msg = OutMsg::Proto(ResponseEnvelope::Dict(DictResponse { tokens }));
                let mut w = sink.lock().unwrap();
                if let Err(e) = w.send(&msg) {
                    read_err = Some(format!("batch dict response: {e}"));
                    break;
                }
            }
            Ok(None) => break,
            Err(e)
                if wire_format == WireFormat::Ndjson && e.kind() == io::ErrorKind::InvalidData =>
            {
                let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
                let msg = OutMsg::Json(json!({
                    "id": seq,
                    "outcome": "error",
                    "error": format!("invalid JSON request: {e}"),
                }));
                let mut w = sink.lock().unwrap();
                let _ = w.send(&msg);
            }
            Err(e) => {
                read_err = Some(format!("batch input: {e}"));
                break;
            }
        }
    }

    queue.close();
    for h in handles {
        let _ = h.join();
    }
    if tmp_root.exists() {
        let _ = fs::remove_dir_all(&*tmp_root);
    }
    if let Some(err) = read_err {
        return Err(internal(err));
    }
    if let Some(bp) = bp {
        bp.emit(crate::profile::stamp());
    }
    Ok(ExitCode::SUCCESS)
}

fn planner_dict_tokens(planner: Option<&crate::launcher::plans::Planner>) -> Vec<Vec<u8>> {
    planner.map(|p| p.dict_tokens()).unwrap_or_default()
}

fn resolve_coverage_mode(a: &Args) -> Result<CoverageMode, String> {
    let raw = match a.last("--coverage") {
        Some("off") => return Ok(CoverageMode::New),
        Some("") | None => std::env::var("PATINA_BATCH_COVERAGE").unwrap_or_default(),
        Some(v) => v.to_string(),
    };
    let s = raw.trim();
    if s.is_empty() {
        return Ok(CoverageMode::New);
    }
    CoverageMode::parse(s)
}

fn resolve_shared_virgin(
    a: &Args,
    jobs: usize,
    coverage_enabled: bool,
    default_cov_mode: CoverageMode,
) -> Result<bool, String> {
    let explicit_on = a.has("--shared-virgin");
    let explicit_off = a.has("--no-shared-virgin");
    if explicit_on && explicit_off {
        return Err("--shared-virgin and --no-shared-virgin cannot be combined".into());
    }
    if !coverage_enabled {
        return Ok(false);
    }
    if explicit_on {
        Ok(true)
    } else if explicit_off {
        Ok(false)
    } else {
        Ok(jobs > 1 && default_cov_mode == CoverageMode::New)
    }
}

fn resolve_ipc_endpoint(a: &Args) -> Result<IpcEndpoint, String> {
    match a.last("--ipc") {
        None | Some("") | Some("stdio") => Ok(IpcEndpoint::Stdio),
        Some(s) => {
            if let Some(path) = s.strip_prefix("unix:") {
                if path.is_empty() {
                    return Err("--ipc: unix:<path> requires a non-empty socket path".into());
                }
                Ok(IpcEndpoint::Unix(PathBuf::from(path)))
            } else {
                Err(format!("--ipc: expected stdio or unix:<path>, not {s}"))
            }
        }
    }
}

fn resolve_wire_format(a: &Args) -> Result<WireFormat, String> {
    let explicit_fmt = a
        .last("--ipc-format")
        .map(WireFormat::parse)
        .transpose()
        .map_err(|e| format!("--ipc-format: {e}"))?;
    if a.has("--binary") {
        if explicit_fmt == Some(WireFormat::Ndjson) {
            return Err("--binary conflicts with --ipc-format ndjson".into());
        }
        return Ok(WireFormat::Binary);
    }
    Ok(explicit_fmt.unwrap_or(WireFormat::Ndjson))
}

fn error_out(format: WireFormat, id: u64, seed: u64, outcome: &str, err: String) -> OutMsg {
    match format {
        WireFormat::Ndjson => OutMsg::Json(json!({
            "id": id,
            "seed": seed,
            "outcome": outcome,
            "error": err,
        })),
        WireFormat::Binary => OutMsg::Proto(ResponseEnvelope::Run(BatchResponse {
            id,
            seed,
            outcome: outcome.to_string(),
            error: Some(err),
            ..Default::default()
        })),
    }
}

fn build_proto_response(
    id: u64,
    seed: u64,
    end: crate::result::RunEnd,
    c: &crate::outcome::Classified,
    dir: Option<String>,
    feedback: FeedbackPayload,
    cmplog_tokens: Vec<Vec<u8>>,
) -> BatchResponse {
    let exit_u8 = if matches!(end.self_check, Some(Err(_))) {
        c.outcome.exit().max(2)
    } else {
        c.outcome.exit()
    };
    let coverage = end.coverage.map(|cov| CoveragePayload {
        edges_hit: cov.edges_hit,
        total_hits: cov.total_hits,
        edge_hashes: cov.edge_hashes,
        instrumented_sites: cov.instrumented_sites,
        sites_hit: cov.sites_hit,
        images: cov
            .images
            .into_iter()
            .map(|img| batch_proto::ImageCoveragePayload {
                path: img.path,
                sha256: img.sha256,
                instrumented_sites: img.instrumented_sites,
                sites_hit: img.sites_hit,
                instrumented_edges: img.instrumented_edges,
                edges_hit: img.edges_hit,
            })
            .collect(),
    });
    let rules = end.rules.map(|rep| RulesPayload {
        events_observed: rep.events_observed,
        end_ns: rep.end_ns,
        violated: rep
            .violated
            .into_iter()
            .map(|v| RuleViolationPayload {
                id: v.id,
                origin: v.origin,
                at_ns: v.at_ns,
                detail: v.detail,
            })
            .collect(),
        unreached: rep.unreached,
        novelty_transitions: rep.novelty_transitions as u64,
        novelty_hashes: rep.novelty_hashes,
        distances: rep.distances,
    });
    let sdk = if !end.sdk.sites.is_empty()
        || end.sdk.dropped > 0
        || end.sdk.violations > 0
        || end.sdk.violation.is_some()
    {
        Some(SdkPayload {
            sites: end
                .sdk
                .sites
                .into_iter()
                .map(|s| {
                    let fails = s.failed.max(match s.kind {
                        proto::sdk::KIND_ALWAYS => s.evaluated.saturating_sub(s.held),
                        proto::sdk::KIND_UNREACHABLE => s.evaluated,
                        _ => 0,
                    });
                    SdkSitePayload {
                        kind: proto::sdk::kind_name(s.kind).to_string(),
                        label: s.label,
                        hits: s.evaluated,
                        fails,
                        held: None,
                    }
                })
                .collect(),
            dropped: end.sdk.dropped,
        })
    } else {
        None
    };
    BatchResponse {
        id,
        seed,
        outcome: c.outcome.name().to_string(),
        stop: c.stop.clone(),
        digest: end.digest,
        exit: Some(exit_u8 as i32),
        wall_ms: end.wall_ms,
        error: None,
        dir,
        coverage,
        rules,
        sdk,
        feedback: (!feedback.is_empty()).then_some(feedback),
        cmplog_tokens,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_item(
    id: u64,
    seed: u64,
    req: &BatchRequest,
    seq: u64,
    worker_idx: usize,
    cpu: usize,
    base: &Opts,
    planner: Option<&crate::launcher::plans::Planner>,
    rules: &crate::rules::CompiledRules,
    tmp_root: &std::path::Path,
    bp: Option<&crate::profile::BatchProfile>,
    bw: &mut crate::launch::BatchWorker,
    default_cov_mode: CoverageMode,
    virgin: Option<VirginState<'_>>,
    format: WireFormat,
) -> OutMsg {
    let t_job_start = crate::profile::stamp();
    let cov_mode = match req.coverage.as_deref() {
        Some(s) => match CoverageMode::parse(s) {
            Ok(m) => m,
            Err(e) => return error_out(format, id, seed, "error", e),
        },
        None => default_cov_mode,
    };
    let opts = match base.for_batch_with_overrides(
        seed,
        &req.args,
        &req.fault_classes,
        &req.faults,
        &req.buggify,
        req.lean_log,
    ) {
        Ok(o) => o,
        Err(e) => return error_out(format, id, seed, "error", e),
    };

    let ephemeral = req.out.is_none() && crate::launch::ephemeral_eligible(&opts);
    let (run_dir, keep) = match &req.out {
        Some(p) => {
            let dir = crate::config::logical(p);
            if let Err(e) = crate::replay::clear_out(&dir) {
                return error_out(format, id, seed, "error", e);
            }
            (Some(dir), true)
        }
        None if ephemeral => (None, false),
        None => {
            if let Err(e) = fs::create_dir_all(tmp_root) {
                return error_out(
                    format,
                    id,
                    seed,
                    "internal",
                    format!("create {}: {e}", tmp_root.display()),
                );
            }
            (Some(tmp_root.join(format!("r-{seq}"))), false)
        }
    };

    if keep {
        let dir = run_dir.as_deref().unwrap();
        if let Err(e) = fs::create_dir_all(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))
            .and_then(|_| {
                crate::result::write_json(&dir.join("run.json"), &crate::result::run_json(&opts)?)
            })
        {
            return error_out(format, id, seed, "error", e);
        }
    }

    let run_out = match crate::launcher::boots::run_chain_with_batch_worker_feedback(
        &opts,
        run_dir.as_deref(),
        cpu,
        false,
        planner,
        bw,
        cov_mode,
        virgin,
        req.no_mark_virgin,
    ) {
        Ok(out) => out,
        Err(e) => {
            if !keep {
                if let Some(dir) = &run_dir {
                    let _ = fs::remove_dir_all(dir);
                }
            }
            return error_out(format, id, seed, "internal", e);
        }
    };
    let mut end = run_out.end;
    let cmplog_tokens = run_out.cmplog_tokens;

    if crate::rules::should_evaluate(rules, &end.sdk) || end.passive_sdk_dropped > 0 {
        let eval_res = if ephemeral {
            crate::rules::evaluate_compiled_mem(
                rules,
                &[bw.boundary_log()],
                end.passive_sdk_dropped,
            )
        } else {
            crate::rules::evaluate_compiled(
                rules,
                run_dir.as_deref().unwrap(),
                end.passive_sdk_dropped,
            )
        };
        match eval_res {
            Ok(rep) => end.rules = rep,
            Err(e) => {
                if !keep {
                    if let Some(dir) = &run_dir {
                        let _ = fs::remove_dir_all(dir);
                    }
                }
                return error_out(format, id, seed, "error", e);
            }
        }
    }

    let (rule_distance_hashes, rule_distance_values) = end
        .rules
        .as_ref()
        .map(crate::rules::RulesReport::distance_feedback)
        .unwrap_or_default();
    let feedback = FeedbackPayload {
        rule_distance_hashes,
        rule_distance_values,
        fault_keys: run_out.fault_keys,
        interleaving_keys: run_out.interleaving_keys,
    };

    let c = crate::result::classified(&end);
    let job_timing = bp.map(|_| {
        let t_job_end = crate::profile::stamp();
        crate::profile::BatchJobTiming {
            id,
            seed,
            worker_idx,
            cpu,
            outcome: c.outcome.name().to_string(),
            traps: end.traps,
            switches: end.switches,
            t_start_ns: t_job_start,
            t_end_ns: t_job_end,
            boots: std::mem::take(&mut end.profile_boots),
        }
    });

    // Fast path for binary IPC when not persisting `result.json`: zero `serde_json::Value` work.
    if format == WireFormat::Binary && !keep {
        if let Some(dir) = &run_dir {
            let _ = fs::remove_dir_all(dir);
        }
        if let (Some(bp), Some(jt)) = (bp, job_timing) {
            bp.record_job(jt);
        }
        return OutMsg::Proto(ResponseEnvelope::Run(build_proto_response(
            id,
            seed,
            end,
            &c,
            None,
            feedback,
            cmplog_tokens,
        )));
    }

    let mut r = crate::result::result_json(&end, &c);
    let timing_val = job_timing.as_ref().map(|jt| jt.to_timing_json());
    if let Some(dir) = &run_dir {
        if keep {
            r["signature"] = crate::signature::of(&r, dir);
            if let Some(t) = &timing_val {
                r["timing"] = t.clone();
            }
            let _ = crate::result::write_json(&dir.join("result.json"), &r);
        } else {
            let _ = fs::remove_dir_all(dir);
        }
    }
    if let (Some(bp), Some(jt)) = (bp, job_timing) {
        bp.record_job(jt);
    }

    if format == WireFormat::Binary {
        let dir_str = keep
            .then(|| run_dir.as_ref().map(|d| d.display().to_string()))
            .flatten();
        return OutMsg::Proto(ResponseEnvelope::Run(build_proto_response(
            id,
            seed,
            end,
            &c,
            dir_str,
            feedback,
            cmplog_tokens,
        )));
    }

    // NDJSON response: preserve full backward compatibility while surfacing structured `feedback`.
    let (sdk_val, cov_val, rules_val) = if keep {
        (
            r.get("sdk").cloned(),
            r.get("coverage").cloned(),
            r.get("rules").cloned(),
        )
    } else {
        let obj = r.as_object_mut();
        match obj {
            Some(m) => (m.remove("sdk"), m.remove("coverage"), m.remove("rules")),
            None => (None, None, None),
        }
    };

    let mut resp = json!({
        "id": id,
        "seed": seed,
        "outcome": r["outcome"],
        "stop": r["stop"],
        "digest": r["digest"],
        "exit": r["exit"],
        "wall_ms": r["wall_ms"],
    });
    if let Some(sdk_json) = sdk_val {
        resp["sdk"] = sdk_json;
    }
    if let Some(cov_json) = cov_val {
        resp["coverage"] = cov_json;
    }
    if let Some(rules_json) = rules_val {
        resp["rules"] = rules_json;
    }
    if !feedback.is_empty() {
        resp["feedback"] = serde_json::to_value(&feedback).unwrap();
    }
    if !cmplog_tokens.is_empty() {
        resp["cmplog_tokens"] = json!(cmplog_tokens);
    }
    if keep {
        if let Some(dir) = &run_dir {
            resp["dir"] = json!(dir);
        }
    }
    if let Some(t) = timing_val {
        resp["timing"] = t;
    }
    OutMsg::Json(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{parse, Cmd};

    #[test]
    fn batch_coverage_flag_modes() {
        let def = parse(Cmd::Batch, &[]).unwrap();
        assert_eq!(resolve_coverage_mode(&def).unwrap(), CoverageMode::New);

        let bare = parse(Cmd::Batch, &["--coverage".into()]).unwrap();
        assert_eq!(bare.last("--coverage"), Some(""));
        assert_eq!(resolve_coverage_mode(&bare).unwrap(), CoverageMode::New);

        let full = parse(Cmd::Batch, &["--coverage=full".into()]).unwrap();
        assert_eq!(resolve_coverage_mode(&full).unwrap(), CoverageMode::Full);

        let new = parse(Cmd::Batch, &["--coverage=new".into()]).unwrap();
        assert_eq!(resolve_coverage_mode(&new).unwrap(), CoverageMode::New);

        let off = parse(
            Cmd::Batch,
            &["--coverage=off".into(), "--".into(), "/bin/true".into()],
        )
        .unwrap();
        assert_eq!(resolve_coverage_mode(&off).unwrap(), CoverageMode::New);
        assert!(!crate::config::resolve(&off).unwrap().coverage);

        let nocov = parse(
            Cmd::Batch,
            &["--no-coverage".into(), "--".into(), "/bin/true".into()],
        )
        .unwrap();
        assert!(!crate::config::resolve(&nocov).unwrap().coverage);

        let bad = parse(Cmd::Batch, &["--coverage=weird".into()]).unwrap();
        assert!(resolve_coverage_mode(&bad).is_err());

        // Non-batch commands keep `--coverage` as a valueless switch.
        assert!(parse(Cmd::Run, &["--coverage=new".into()]).is_err());
        assert!(parse(Cmd::Run, &["--coverage".into()]).is_ok());
        assert!(parse(Cmd::Run, &["--no-coverage".into()]).is_ok());
    }

    #[test]
    fn batch_ipc_and_format_flags() {
        let def = parse(Cmd::Batch, &[]).unwrap();
        assert_eq!(resolve_ipc_endpoint(&def).unwrap(), IpcEndpoint::Stdio);
        assert_eq!(resolve_wire_format(&def).unwrap(), WireFormat::Ndjson);

        let unix = parse(
            Cmd::Batch,
            &[
                "--ipc".into(),
                "unix:/tmp/patina.sock".into(),
                "--ipc-format".into(),
                "bin".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            resolve_ipc_endpoint(&unix).unwrap(),
            IpcEndpoint::Unix(PathBuf::from("/tmp/patina.sock"))
        );
        assert_eq!(resolve_wire_format(&unix).unwrap(), WireFormat::Binary);

        let bin_short = parse(Cmd::Batch, &["--binary".into()]).unwrap();
        assert_eq!(resolve_wire_format(&bin_short).unwrap(), WireFormat::Binary);

        let conflict = parse(
            Cmd::Batch,
            &["--binary".into(), "--ipc-format=ndjson".into()],
        )
        .unwrap();
        assert!(resolve_wire_format(&conflict).is_err());

        let bad_ipc = parse(Cmd::Batch, &["--ipc=tcp:127.0.0.1:9999".into()]).unwrap();
        assert!(resolve_ipc_endpoint(&bad_ipc).is_err());

        let empty_unix = parse(Cmd::Batch, &["--ipc=unix:".into()]).unwrap();
        assert!(resolve_ipc_endpoint(&empty_unix).is_err());

        let sv = parse(Cmd::Batch, &["--shared-virgin".into(), "--cmplog".into()]).unwrap();
        assert!(sv.has("--shared-virgin"));
        assert!(sv.has("--cmplog"));
        assert!(parse(Cmd::Run, &["--shared-virgin".into()]).is_err());
        assert!(parse(Cmd::Run, &["--no-shared-virgin".into()]).is_err());
        assert!(parse(Cmd::Run, &["--cmplog".into()]).is_ok());
    }

    #[test]
    fn batch_shared_virgin_defaults_on_for_parallel_new_coverage() {
        let def = parse(Cmd::Batch, &[]).unwrap();
        assert!(!resolve_shared_virgin(&def, 1, true, CoverageMode::New).unwrap());
        assert!(resolve_shared_virgin(&def, 2, true, CoverageMode::New).unwrap());
        assert!(resolve_shared_virgin(&def, 4, true, CoverageMode::New).unwrap());
        assert!(!resolve_shared_virgin(&def, 4, true, CoverageMode::Full).unwrap());
        assert!(!resolve_shared_virgin(&def, 4, false, CoverageMode::New).unwrap());

        let opt_out = parse(Cmd::Batch, &["--no-shared-virgin".into()]).unwrap();
        assert!(!resolve_shared_virgin(&opt_out, 4, true, CoverageMode::New).unwrap());

        let opt_in = parse(Cmd::Batch, &["--shared-virgin".into()]).unwrap();
        assert!(resolve_shared_virgin(&opt_in, 1, true, CoverageMode::New).unwrap());
        assert!(resolve_shared_virgin(&opt_in, 4, true, CoverageMode::Full).unwrap());
        assert!(!resolve_shared_virgin(&opt_in, 4, false, CoverageMode::New).unwrap());

        let conflict = parse(
            Cmd::Batch,
            &["--shared-virgin".into(), "--no-shared-virgin".into()],
        )
        .unwrap();
        assert!(resolve_shared_virgin(&conflict, 4, true, CoverageMode::New).is_err());
    }
}
