//! Patina batch driver wrapping [`patina_batch_proto::BatchPool`] with key domain separation,
//! weighted multi-lane feedback routing (`Lane::Code` vs `Lane::Frontier`), static
//! auto-dictionary wiring, and live runtime CmpLog ingestion.

use std::cell::RefCell;
use std::fmt::Debug;
use std::io;
use std::time::{Duration, Instant};

use ephyra::{Config, Gen, Lane, Report, Run, Status, observe_key_in_lane, target_key};
use patina_batch_proto::{
    BatchPool, BatchPoolConfig, BatchRequest, BatchResponse, fnv1a_bytes, mix64,
    rule_distance_bucket_hash, rule_distance_site_hash,
};

use crate::env::{JointGen, PatinaEnv};

/// Domain tag for raw ELF edge-coverage hashes (`Lane::Code`).
pub const DOMAIN_CODE: u64 = 0x434f_4445_0000_0001;
/// Domain tag for temporal/safety rule transition novelty hashes (`Lane::Frontier`).
pub const DOMAIN_RULE_NOVELTY: u64 = 0x5255_4c45_0000_0002;
/// Domain tag for log2-bucketed rule distance novelty hashes (`Lane::Frontier`).
pub const DOMAIN_RULE_DISTANCE_BUCKET: u64 = 0x5255_4c45_0000_0003;
/// Domain tag for continuous rule-distance optimization targets (`ephyra::target_key`).
pub const DOMAIN_RULE_TARGET: u64 = 0x5255_4c45_0000_0004;
/// Domain tag for hit Patina SDK sites (`Lane::Frontier`).
pub const DOMAIN_SDK_SITE: u64 = 0x5344_4b53_0000_0005;
/// Domain tag for failed Patina SDK assertions (`Lane::Frontier`).
pub const DOMAIN_SDK_FAIL: u64 = 0x5344_4b46_0000_0006;
/// Domain tag for injected-fault novelty keys (`Lane::Frontier`).
pub const DOMAIN_FAULT_KEY: u64 = 0x4641_554c_0000_0007;
/// Domain tag for preemption interleaving novelty keys (`Lane::Frontier`).
pub const DOMAIN_INTERLEAVING_KEY: u64 = 0x494e_544c_0000_0008;

/// Mix a raw feedback key with a channel domain tag so keys from different channels never collide.
#[inline]
pub fn domain_key(domain: u64, raw: u64) -> u64 {
    mix64(domain ^ raw.rotate_left(13))
}

/// Priority weights assigned to each Patina feedback channel when recording into Ephyra.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FeedbackWeights {
    /// Weight per code-coverage edge hash in [`Lane::Code`].
    pub code_edge: f64,
    /// Weight per rule monitor transition novelty hash in [`Lane::Frontier`].
    pub rule_novelty: f64,
    /// Weight per log2-bucketed rule distance hash in [`Lane::Frontier`].
    pub rule_distance_bucket: f64,
    /// Weight per hit SDK site (`reachable`/`sometimes`/`buggify`/`always`) in [`Lane::Frontier`].
    pub sdk_site: f64,
    /// Weight per failed SDK assertion (`always`/`unreachable`) in [`Lane::Frontier`].
    pub sdk_fail: f64,
    /// Weight per injected-fault key `(kind, class, site)` in [`Lane::Frontier`].
    pub fault_key: f64,
    /// Weight per preemption interleaving key `(rip_out, rip_in)` in [`Lane::Frontier`].
    pub interleaving_key: f64,
}

impl Default for FeedbackWeights {
    fn default() -> Self {
        Self {
            code_edge: 1.0,
            rule_novelty: 10.0,
            rule_distance_bucket: 12.0,
            sdk_site: 5.0,
            sdk_fail: 15.0,
            fault_key: 4.0,
            interleaving_key: 4.0,
        }
    }
}

/// Counts of feedback signals forwarded from one [`BatchResponse`] into Ephyra.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedbackStats {
    pub code_keys: usize,
    pub frontier_keys: usize,
    pub rule_targets: usize,
}

/// Forward every feedback channel in `resp` into Ephyra's active property context with strict
/// domain separation:
/// - ELF coverage edges -> [`Lane::Code`]
/// - Rule transitions, rule distance buckets, SDK sites/fails, injected-fault keys, and
///   preemption interleaving keys -> [`Lane::Frontier`]
/// - Continuous rule distances -> [`ephyra::target_key`] (minimizing distance via `-dist`)
pub fn record_response_feedback(resp: &BatchResponse, weights: &FeedbackWeights) -> FeedbackStats {
    let mut stats = FeedbackStats::default();

    if let Some(cov) = &resp.coverage {
        for &h in &cov.edge_hashes {
            observe_key_in_lane(Lane::Code, domain_key(DOMAIN_CODE, h), weights.code_edge);
            stats.code_keys += 1;
        }
    }

    if let Some(rules) = &resp.rules {
        for &h in &rules.novelty_hashes {
            observe_key_in_lane(
                Lane::Frontier,
                domain_key(DOMAIN_RULE_NOVELTY, h),
                weights.rule_novelty,
            );
            stats.frontier_keys += 1;
        }
    }

    if let Some(sdk) = &resp.sdk {
        for site in &sdk.sites {
            let site_hash = fnv1a_bytes(
                fnv1a_bytes(0xcbf2_9ce4_8422_2325, site.kind.as_bytes()),
                site.label.as_bytes(),
            );
            if site.hits > 0 {
                observe_key_in_lane(
                    Lane::Frontier,
                    domain_key(DOMAIN_SDK_SITE, site_hash),
                    weights.sdk_site,
                );
                stats.frontier_keys += 1;
            }
            if site.fail_count() > 0 {
                observe_key_in_lane(
                    Lane::Frontier,
                    domain_key(DOMAIN_SDK_FAIL, site_hash),
                    weights.sdk_fail,
                );
                stats.frontier_keys += 1;
            }
        }
    }

    let mut had_feedback_rule_distances = false;
    if let Some(fb) = &resp.feedback {
        for &h in &fb.rule_distance_hashes {
            observe_key_in_lane(
                Lane::Frontier,
                domain_key(DOMAIN_RULE_DISTANCE_BUCKET, h),
                weights.rule_distance_bucket,
            );
            stats.frontier_keys += 1;
        }
        for &(site_hash, dist) in &fb.rule_distance_values {
            had_feedback_rule_distances = true;
            target_key(domain_key(DOMAIN_RULE_TARGET, site_hash), -(dist as f64));
            stats.rule_targets += 1;
        }
        for &k in &fb.fault_keys {
            observe_key_in_lane(
                Lane::Frontier,
                domain_key(DOMAIN_FAULT_KEY, k),
                weights.fault_key,
            );
            stats.frontier_keys += 1;
        }
        for &k in &fb.interleaving_keys {
            observe_key_in_lane(
                Lane::Frontier,
                domain_key(DOMAIN_INTERLEAVING_KEY, k),
                weights.interleaving_key,
            );
            stats.frontier_keys += 1;
        }
    }

    if !had_feedback_rule_distances && let Some(rules) = &resp.rules {
        for (site, &dist) in &rules.distances {
            let bucket_h = rule_distance_bucket_hash(site, dist);
            observe_key_in_lane(
                Lane::Frontier,
                domain_key(DOMAIN_RULE_DISTANCE_BUCKET, bucket_h),
                weights.rule_distance_bucket,
            );
            stats.frontier_keys += 1;

            let site_h = rule_distance_site_hash(site);
            target_key(domain_key(DOMAIN_RULE_TARGET, site_h), -(dist as f64));
            stats.rule_targets += 1;
        }
    }

    stats
}

/// Persistent driver connecting an Ephyra search loop to a `patina batch` worker pool.
pub struct PatinaDriver {
    pool: BatchPool,
    weights: FeedbackWeights,
    dictionary: Vec<Vec<u8>>,
}

/// Descriptive alias for [`PatinaDriver`].
pub type EphyraPatinaDriver = PatinaDriver;

impl PatinaDriver {
    /// Spawn a `patina batch` worker pool (defaulting to binary IPC in `BatchPoolConfig`) and
    /// fetch static auto-dictionary tokens.
    pub fn spawn(cfg: BatchPoolConfig) -> io::Result<Self> {
        let mut pool = BatchPool::spawn(&cfg)?;
        let dictionary = pool.fetch_dict().unwrap_or_default();
        Ok(Self {
            pool,
            weights: FeedbackWeights::default(),
            dictionary,
        })
    }

    /// Wrap an already-connected [`BatchPool`] and fetch its static auto-dictionary tokens.
    pub fn from_pool(mut pool: BatchPool) -> Self {
        let dictionary = pool.fetch_dict().unwrap_or_default();
        Self {
            pool,
            weights: FeedbackWeights::default(),
            dictionary,
        }
    }

    /// Override the feedback channel priority weights.
    pub fn with_weights(mut self, weights: FeedbackWeights) -> Self {
        self.weights = weights;
        self
    }

    /// Static dictionary tokens fetched from Patina's rewriter.
    pub fn dictionary(&self) -> &[Vec<u8>] {
        &self.dictionary
    }

    /// Return a copy of `config` with this driver's auto-dictionary tokens attached (merged with
    /// any tokens already present in `config.target.dictionary`).
    pub fn apply_dictionary(&self, mut config: Config) -> Config {
        if !self.dictionary.is_empty() {
            for tok in &self.dictionary {
                if !config.target.dictionary.contains(tok) {
                    config.target.dictionary.push(tok.clone());
                }
            }
        }
        config
    }

    /// Execute a single [`BatchRequest`] synchronously on the underlying `BatchPool`.
    pub fn run_one(&mut self, req: BatchRequest) -> io::Result<BatchResponse> {
        self.pool.run(req)
    }

    /// Execute a batch of [`BatchRequest`]s in parallel across all `patina batch` workers.
    pub fn run_batch(&mut self, reqs: Vec<BatchRequest>) -> io::Result<Vec<BatchResponse>> {
        self.pool.run_batch(reqs)
    }

    /// Run an Ephyra guided joint search over `(W, PatinaEnv)` against this `patina batch` pool.
    ///
    /// - Automatically attaches static auto-dictionary tokens to `config`.
    /// - Translates each `(W, PatinaEnv)` via `to_request`, runs it on `patina batch`, feeds all
    ///   returned feedback channels into Ephyra (`Lane::Code` and `Lane::Frontier`), ingests any
    ///   runtime CmpLog tokens (`resp.cmplog_tokens`) live via [`Run::add_dictionary_tokens`],
    ///   and evaluates `judge(&response)` as the property verdict (`bool`, `Result`, `TestResult`).
    pub fn check_joint<WG, ToReq, Judge, R>(
        &mut self,
        config: &Config,
        generator: JointGen<WG>,
        mut to_request: ToReq,
        mut judge: Judge,
    ) -> Report
    where
        WG: Gen,
        WG::Value: Clone + Debug,
        ToReq: FnMut(&WG::Value, &PatinaEnv) -> BatchRequest,
        Judge: FnMut(&BatchResponse) -> R,
        R: ephyra::Testable,
    {
        let cfg = self.apply_dictionary(config.clone());
        let weights = self.weights;
        let pending_cmplog: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
        let pool = &mut self.pool;
        let started = Instant::now();

        let mut run = Run::new(&cfg, generator, |(workload, env)| {
            let req = to_request(&workload, &env);
            let resp = pool.run(req).expect("patina batch IPC execution failed");
            record_response_feedback(&resp, &weights);
            if !resp.cmplog_tokens.is_empty() {
                pending_cmplog
                    .borrow_mut()
                    .extend(resp.cmplog_tokens.iter().cloned());
            }
            judge(&resp)
        });

        let mut kept_any = false;
        // Warmup exploration over fresh draws.
        while run.wants_more() {
            let Some(input) = run.draw() else {
                continue;
            };
            let tested = run.test(&input);
            {
                let mut toks = pending_cmplog.borrow_mut();
                if !toks.is_empty() {
                    run.add_dictionary_tokens(toks.drain(..));
                }
            }
            if tested.passed() && run.keep(input.value, &tested) {
                kept_any = true;
            }
        }

        // Guided search over kept seeds (`cfg.target.tests`).
        let target_tests = cfg.target.tests;
        if kept_any
            && target_tests > 0
            && !run.report().stopped_by_budget
            && run.report().status == Status::Passed
            && run.failure().is_none()
        {
            let timeout_limit = cfg.timeout_ms.map(Duration::from_millis);
            let budget_limit = cfg.budget_ms.map(Duration::from_millis);
            for _ in 0..target_tests {
                let elapsed = started.elapsed();
                if timeout_limit.is_some_and(|lim| elapsed >= lim)
                    || budget_limit.is_some_and(|lim| elapsed >= lim)
                {
                    break;
                }
                if run.report().status != Status::Passed || run.failure().is_some() {
                    break;
                }
                let Some((action, input)) = run.draw_guided() else {
                    if run.report().status != Status::Passed {
                        break;
                    }
                    continue;
                };
                let tested = run.test(&input);
                {
                    let mut toks = pending_cmplog.borrow_mut();
                    if !toks.is_empty() {
                        run.add_dictionary_tokens(toks.drain(..));
                    }
                }
                run.record_action_yield(action, &tested);
                if tested.failed() {
                    if cfg.failures <= 1 {
                        break;
                    }
                    run.shrink();
                    if run.report().failures.len() >= cfg.failures {
                        break;
                    }
                    continue;
                }
                if tested.passed() {
                    run.keep(input.value, &tested);
                }
            }
        }

        run.finish()
    }

    /// Gracefully shut down the underlying `patina batch` pool.
    pub fn shutdown(self) -> io::Result<()> {
        self.pool.shutdown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::{MutationMix, PatinaEnvSpec};
    use ephyra::{Config, Source, check, gens};
    use patina_batch_proto::{CoveragePayload, FeedbackPayload, SdkPayload, SdkSitePayload};

    #[test]
    fn domain_keys_separate_identical_raw_hashes_across_channels() {
        let raw = 0xdead_beef_cafe_babe;
        let domains = [
            DOMAIN_CODE,
            DOMAIN_RULE_NOVELTY,
            DOMAIN_RULE_DISTANCE_BUCKET,
            DOMAIN_RULE_TARGET,
            DOMAIN_SDK_SITE,
            DOMAIN_SDK_FAIL,
            DOMAIN_FAULT_KEY,
            DOMAIN_INTERLEAVING_KEY,
        ];
        let mut keys: Vec<u64> = domains.iter().map(|&d| domain_key(d, raw)).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), domains.len());
    }

    #[test]
    fn joint_gen_supports_workload_only_env_only_and_joint_mutations_plus_splice_and_shrink() {
        let spec = PatinaEnvSpec::default()
            .with_fault_class("disk")
            .with_fault_class("buggify")
            .with_fault_rate("fs-error-permille", 10, 100)
            .with_buggify_label("wal_drop")
            .with_max_buggify_permille(400);

        let w_gen = gens::vec(gens::int(0u8..=20));
        let base_w = vec![1u8, 2, 3, 4];
        let base_env = PatinaEnv {
            env_seed: 42,
            fault_classes: vec!["disk".into()],
            fault_rates: [("fs-error-permille".into(), 50)].into_iter().collect(),
            buggify: [("wal_drop".into(), 200)].into_iter().collect(),
            lean_log: Some(true),
        };
        let base = (base_w.clone(), base_env.clone());

        // Workload-only mix preserves PatinaEnv identically.
        let w_only =
            JointGen::new(w_gen.clone(), spec.clone().into_gen()).with_mutation_mix(MutationMix {
                workload_only: 1,
                env_only: 0,
                joint: 0,
            });
        let mut src = Source::new(7, 16);
        let m_w = w_only.mutate(&base, &mut src);
        assert_eq!(m_w.1, base_env);

        // Env-only mix preserves workload identically.
        let e_only =
            JointGen::new(w_gen.clone(), spec.clone().into_gen()).with_mutation_mix(MutationMix {
                workload_only: 0,
                env_only: 1,
                joint: 0,
            });
        let m_e = e_only.mutate(&base, &mut src);
        assert_eq!(m_e.0, base_w);

        // Joint mix + splice + shrink all produce valid values.
        let joint = JointGen::new(w_gen, spec.into_gen());
        let b = joint.generate(&mut src);
        assert!(joint.splice(&base, &b, &mut src).is_some());
        let shrunk = joint.shrink_candidates(&base);
        assert!(!shrunk.is_empty());
        // First shrink candidate clears faults while keeping workload intact.
        assert_eq!(shrunk[0].0, base_w);
        assert!(shrunk[0].1.fault_classes.is_empty());
        assert!(shrunk[0].1.buggify.is_empty());

        // Request conversion wires per-request overrides cleanly.
        let req = base_env.to_batch_request(vec!["run".into()]);
        assert_eq!(req.seed, Some(42));
        assert_eq!(req.fault_classes, vec!["disk"]);
        assert_eq!(req.faults, vec!["fs-error-permille=50"]);
        assert_eq!(req.buggify.get("wal_drop"), Some(&200));
        assert_eq!(req.lean_log, Some(true));
    }

    #[test]
    fn response_feedback_guides_ephyra_lanes() {
        use patina_batch_proto::RulesPayload;
        let weights = FeedbackWeights::default();
        let cfg = Config::default().seed(1).tests(8).no_regressions();
        let report = check(&cfg, gens::int(0u64..=100), |x| {
            let resp = BatchResponse {
                id: x,
                seed: x,
                outcome: "ok".into(),
                coverage: Some(CoveragePayload {
                    edges_hit: 2,
                    total_hits: 4,
                    edge_hashes: vec![100 + x, 200],
                }),
                rules: Some(RulesPayload {
                    events_observed: 3,
                    end_ns: 10_000,
                    novelty_transitions: 2,
                    novelty_hashes: vec![300 + x, 301],
                    ..Default::default()
                }),
                sdk: Some(SdkPayload {
                    sites: vec![SdkSitePayload {
                        kind: "reachable".into(),
                        label: "checkpoint".into(),
                        hits: 1,
                        fails: 0,
                        held: None,
                    }],
                    dropped: 0,
                }),
                feedback: Some(FeedbackPayload {
                    rule_distance_hashes: vec![400],
                    rule_distance_values: vec![(401, 100 - x)],
                    fault_keys: vec![500],
                    interleaving_keys: vec![600 + (x % 2)],
                }),
                ..Default::default()
            };
            let stats = record_response_feedback(&resp, &weights);
            assert_eq!(stats.code_keys, 2);
            assert_eq!(stats.frontier_keys, 6);
            assert_eq!(stats.rule_targets, 1);
            true
        });
        assert!(report.passed());
    }

    #[cfg(unix)]
    #[test]
    fn driver_fetches_auto_dict_and_runs_joint_search_over_binary_unix_ipc() {
        use patina_batch_proto::{
            DictResponse, FrameTransport, RequestEnvelope, ResponseEnvelope, StreamTransport,
            WireFormat,
        };
        use std::os::unix::net::UnixListener;

        let sock = std::env::temp_dir().join(format!(
            "ephyra-patina-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let srv_handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let writer = stream.try_clone().unwrap();
            let mut srv = StreamTransport::new(stream, writer, WireFormat::Binary);
            while let Some(env) = srv.recv_request().unwrap() {
                match env {
                    RequestEnvelope::Dict => {
                        srv.send_response(&ResponseEnvelope::Dict(DictResponse {
                            tokens: vec![b"MAGIC".to_vec(), b"TOKEN".to_vec()],
                        }))
                        .unwrap();
                    }
                    RequestEnvelope::Run(req) => {
                        let id = req.id.unwrap_or(0);
                        let seed = req.seed.unwrap_or(0);
                        let has_tok = req.args.iter().any(|a| a == "MAGIC");
                        let resp = BatchResponse {
                            id,
                            seed,
                            outcome: "ok".into(),
                            stop: "exit".into(),
                            exit: Some(0),
                            coverage: Some(CoveragePayload {
                                edges_hit: if has_tok { 2 } else { 1 },
                                total_hits: 2,
                                edge_hashes: if has_tok { vec![1, 2] } else { vec![1] },
                            }),
                            feedback: Some(FeedbackPayload {
                                fault_keys: if req.fault_classes.is_empty() {
                                    vec![]
                                } else {
                                    vec![99]
                                },
                                interleaving_keys: vec![],
                                ..Default::default()
                            }),
                            ..Default::default()
                        };
                        srv.send_response(&ResponseEnvelope::Run(resp)).unwrap();
                    }
                }
            }
        });

        let pool = BatchPool::connect_unix(&sock, WireFormat::Binary).unwrap();
        let mut driver = PatinaDriver::from_pool(pool);
        assert_eq!(driver.dictionary(), &[b"MAGIC".to_vec(), b"TOKEN".to_vec()]);

        // Generator that pulls a token from the attached auto-dictionary via Source::token().
        let w_gen = |g: &mut Source| -> String {
            if let Some(tok) = g.token() {
                String::from_utf8_lossy(tok).into_owned()
            } else {
                "fallback".to_string()
            }
        };
        let env_gen = PatinaEnvSpec::default().with_fault_class("disk").into_gen();
        let joint = JointGen::new(w_gen, env_gen);

        let saw_dict_token = std::cell::Cell::new(false);
        let cfg = Config::default().seed(3).tests(12).no_regressions();
        let report = driver.check_joint(
            &cfg,
            joint,
            |w, env| {
                if w == "MAGIC" || w == "TOKEN" {
                    saw_dict_token.set(true);
                }
                env.to_batch_request(vec![w.clone()])
            },
            |resp| resp.outcome == "ok",
        );
        assert!(report.passed());
        assert!(
            saw_dict_token.get(),
            "auto-dictionary fetched via BatchPool must reach Source::token()"
        );

        // Pipelined run_batch preserves request ordering.
        let batch_resps = driver
            .run_batch(vec![
                BatchRequest {
                    id: Some(100),
                    seed: Some(1),
                    args: vec!["MAGIC".into()],
                    ..Default::default()
                },
                BatchRequest {
                    id: Some(200),
                    seed: Some(2),
                    args: vec!["OTHER".into()],
                    ..Default::default()
                },
            ])
            .unwrap();
        assert_eq!(batch_resps.len(), 2);
        assert_eq!(batch_resps[0].id, 100);
        assert_eq!(batch_resps[1].id, 200);

        driver.shutdown().unwrap();
        srv_handle.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[test]
    fn driver_ingests_runtime_cmplog_tokens_into_dynamic_dictionary() {
        use patina_batch_proto::{
            DictResponse, FrameTransport, RequestEnvelope, ResponseEnvelope, StreamTransport,
            WireFormat,
        };
        use std::os::unix::net::UnixListener;

        let sock = std::env::temp_dir().join(format!(
            "ephyra-patina-cmplog-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let srv_handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let writer = stream.try_clone().unwrap();
            let mut srv = StreamTransport::new(stream, writer, WireFormat::Binary);
            while let Some(env) = srv.recv_request().unwrap() {
                match env {
                    RequestEnvelope::Dict => {
                        // Empty static dictionary: only runtime CmpLog can supply tokens.
                        srv.send_response(&ResponseEnvelope::Dict(DictResponse { tokens: vec![] }))
                            .unwrap();
                    }
                    RequestEnvelope::Run(req) => {
                        let id = req.id.unwrap_or(0);
                        let seed = req.seed.unwrap_or(0);
                        let resp = BatchResponse {
                            id,
                            seed,
                            outcome: "ok".into(),
                            stop: "exit".into(),
                            exit: Some(0),
                            coverage: Some(CoveragePayload {
                                edges_hit: 1,
                                total_hits: 1,
                                edge_hashes: vec![1],
                            }),
                            cmplog_tokens: vec![b"RUNTIME_MAGIC_77".to_vec()],
                            ..Default::default()
                        };
                        srv.send_response(&ResponseEnvelope::Run(resp)).unwrap();
                    }
                }
            }
        });

        let pool = BatchPool::connect_unix(&sock, WireFormat::Binary).unwrap();
        let mut driver = PatinaDriver::from_pool(pool);
        assert!(driver.dictionary().is_empty());

        let w_gen = |g: &mut Source| -> String {
            if let Some(tok) = g.token() {
                String::from_utf8_lossy(tok).into_owned()
            } else {
                "empty".to_string()
            }
        };
        let joint = JointGen::new(w_gen, PatinaEnvSpec::default().into_gen());
        let saw_runtime_tok = std::cell::Cell::new(false);
        let mut cfg = Config::default().seed(11).tests(8).no_regressions();
        cfg.target.tests = 8;
        let report = driver.check_joint(
            &cfg,
            joint,
            |w, env| {
                if w == "RUNTIME_MAGIC_77" {
                    saw_runtime_tok.set(true);
                }
                env.to_batch_request(vec![w.clone()])
            },
            |resp| resp.outcome == "ok",
        );
        assert!(report.passed());
        assert!(
            saw_runtime_tok.get(),
            "runtime cmplog_tokens must be ingested via Run::add_dictionary_tokens and reach Source::token()"
        );

        driver.shutdown().unwrap();
        srv_handle.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[test]
    fn live_patina_batch_binary_stdio_and_unix_when_patina_bin_set() {
        let Ok(bin) = std::env::var("PATINA_BIN") else {
            return;
        };
        use patina_batch_proto::WireFormat;
        use std::path::PathBuf;

        // 1. Binary stdio with --coverage=new, --lean-log, --sdk-always=record + fetch_dict + per-request overrides.
        let cfg_stdio = BatchPoolConfig {
            patina_bin: PathBuf::from(&bin),
            jobs: 2,
            format: WireFormat::Binary,
            unix_socket: None,
            shared_virgin: false,
            batch_args: vec![
                "--coverage=new".into(),
                "--lean-log".into(),
                "--sdk-always=record".into(),
            ],
            cmd: vec!["/bin/true".into()],
            env: vec![],
        };
        let mut drv = PatinaDriver::spawn(cfg_stdio).expect("spawn patina batch binary stdio");
        let _dict_len = drv.dictionary().len();
        let resps = drv
            .run_batch(vec![
                BatchRequest {
                    id: Some(1),
                    seed: Some(11),
                    ..Default::default()
                },
                BatchRequest {
                    id: Some(2),
                    seed: Some(12),
                    fault_classes: vec!["disk".into()],
                    faults: vec!["fs-error-permille=10".into()],
                    ..Default::default()
                },
            ])
            .expect("binary stdio run_batch");
        assert_eq!(resps.len(), 2);
        assert_eq!(resps[0].id, 1);
        assert_eq!(resps[0].outcome, "ok");
        assert!(resps[0].coverage.as_ref().is_some_and(|c| c.edges_hit > 0));
        assert_eq!(resps[1].id, 2);
        assert_eq!(resps[1].outcome, "ok");
        drv.shutdown().expect("shutdown stdio pool");

        // 2. Binary Unix domain socket (`--ipc unix:<sock>`) + PatinaDriver::check_joint.
        let sock = std::env::temp_dir().join(format!(
            "patina-live-unix-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg_unix = BatchPoolConfig {
            patina_bin: PathBuf::from(&bin),
            jobs: 1,
            format: WireFormat::Binary,
            unix_socket: Some(sock.clone()),
            shared_virgin: false,
            batch_args: vec!["--coverage=new".into(), "--lean-log".into()],
            cmd: vec!["/bin/true".into()],
            env: vec![],
        };
        let mut drv_unix = PatinaDriver::spawn(cfg_unix).expect("spawn patina batch binary unix");
        let joint = JointGen::new(
            gens::int(0u8..=3),
            PatinaEnvSpec::default()
                .with_lean_log(Some(true))
                .into_gen(),
        );
        let mut joint_cfg = Config::default().seed(5).tests(4).no_regressions();
        joint_cfg.target.tests = 4;
        let report = drv_unix.check_joint(
            &joint_cfg,
            joint,
            |_w, env| env.to_batch_request(vec![]),
            |resp| resp.outcome == "ok",
        );
        assert!(report.passed());
        drv_unix.shutdown().expect("shutdown unix pool");
        assert!(
            !sock.exists(),
            "unix socket should be cleaned up on shutdown"
        );

        // 3. `-j 4 --shared-virgin` (shared virgin map): cross-worker dedup + `no_mark_virgin: true`.
        let cfg_sv = BatchPoolConfig {
            patina_bin: PathBuf::from(&bin),
            jobs: 4,
            format: WireFormat::Binary,
            unix_socket: None,
            shared_virgin: true,
            batch_args: vec!["--coverage=new".into(), "--lean-log".into()],
            cmd: vec!["/bin/true".into()],
            env: vec![],
        };
        let mut drv_sv = PatinaDriver::spawn(cfg_sv).expect("spawn patina batch --shared-virgin");
        let ro1 = drv_sv
            .run_one(BatchRequest {
                id: Some(1),
                seed: Some(1),
                no_mark_virgin: true,
                ..Default::default()
            })
            .expect("no_mark_virgin probe 1");
        let ro1_hashes = ro1.coverage.as_ref().map_or(0, |c| c.edge_hashes.len());
        assert!(
            ro1_hashes > 0,
            "first no_mark_virgin run must see novel edges"
        );
        let ro2 = drv_sv
            .run_one(BatchRequest {
                id: Some(2),
                seed: Some(1),
                no_mark_virgin: true,
                ..Default::default()
            })
            .expect("no_mark_virgin probe 2");
        assert_eq!(
            ro2.coverage.as_ref().map_or(0, |c| c.edge_hashes.len()),
            ro1_hashes,
            "second no_mark_virgin run must still see identical novel edges"
        );
        let batch_reqs: Vec<BatchRequest> = (10..18)
            .map(|id| BatchRequest {
                id: Some(id),
                seed: Some(1),
                ..Default::default()
            })
            .collect();
        let sv_resps = drv_sv
            .run_batch(batch_reqs)
            .expect("shared-virgin -j 4 batch");
        let mut seen_hashes = std::collections::HashSet::new();
        let mut total_emitted = 0usize;
        for r in &sv_resps {
            assert_eq!(r.outcome, "ok");
            if let Some(cov) = &r.coverage {
                for &h in &cov.edge_hashes {
                    total_emitted += 1;
                    assert!(
                        seen_hashes.insert(h),
                        "duplicate edge hash {h:#x} across -j 4 --shared-virgin workers"
                    );
                }
            }
        }
        assert_eq!(
            total_emitted, ro1_hashes,
            "shared virgin map must emit each unique edge exactly once across -j 4 workers"
        );
        drv_sv.shutdown().expect("shutdown shared-virgin pool");
    }
}
