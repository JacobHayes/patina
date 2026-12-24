//! Clean-room temporal and safety rule engine for Patina deterministic simulation traces.
//!
//! `patina-rules` loads YAML (`rules.yaml`) or JSON (`rules.json`) rule manifests,
//! validates queries against optional event schemas, admits inline rules registered by guest SDKs
//! (`always`, `sometimes`, `unreachable`, `deadline`), evaluates deterministic timestamped event
//! traces, and emits novelty hashes + continuous distance feedback for guided search.

pub mod error;
pub mod manifest;
pub mod monitor;
pub mod query;
pub mod value;

pub use error::Error;
pub use manifest::{AttrType, CompiledRuleSet, EventSchema};
pub use monitor::{Bindings, Monitor, MonitorReport, RuleOutcome, RuleViolation, Verdict};
pub use query::{
    AttrPred, CmpOp, CompiledFormula, CompiledRule, EventPattern, InlineKind, Operand, PastFormula,
    RuleMode, TimeBound, compile_inline_rule, parse_and_compile_query,
};
pub use value::{Event, Value, format_duration_ns, parse_duration_ns};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_durations() {
        assert_eq!(parse_duration_ns("0ns").unwrap(), 0);
        assert_eq!(parse_duration_ns("500ns").unwrap(), 500);
        assert_eq!(parse_duration_ns("10us").unwrap(), 10_000);
        assert_eq!(parse_duration_ns("250ms").unwrap(), 250_000_000);
        assert_eq!(parse_duration_ns("2s").unwrap(), 2_000_000_000);
        assert_eq!(parse_duration_ns("1m30s").unwrap(), 90_000_000_000);
        assert_eq!(parse_duration_ns("1h").unwrap(), 3_600_000_000_000);
        assert!(parse_duration_ns("").is_err());
        assert!(parse_duration_ns("42").is_err());
        assert!(parse_duration_ns("10days").is_err());
    }

    #[test]
    fn schema_validation_accepts_valid_and_rejects_mismatches() {
        let yaml = r#"
events:
  wal.write:
    attrs:
      tx: int
      page: int
  wal.fsync:
    tx: int
  wal.commit:
    tx: int
rules:
  - id: commit-requires-fsync
    always: "wal.commit{@tx:$t} -> once(wal.fsync{@tx:$t})"
  - id: commit-reached
    eventually: "wal.commit{@tx:$t}"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();
        assert_eq!(compiled.len(), 2);

        // Undeclared event fails schema validation.
        let bad_event = r#"
events:
  wal.commit: { tx: int }
rules:
  - id: bad
    never: "wal.unknown{@tx:1}"
"#;
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(bad_event),
            Err(Error::Schema { .. })
        ));

        // Wrong attribute type fails schema validation.
        let bad_type = r#"
events:
  wal.commit: { tx: int }
rules:
  - id: bad
    never: 'wal.commit{@tx:"oops"}'
"#;
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(bad_type),
            Err(Error::Schema { .. })
        ));

        // Conflicting variable type across atoms fails schema validation.
        let bad_var = r#"
events:
  a: { x: int }
  b: { y: string }
rules:
  - id: bad
    never: "a{@x:$v} and once(b{@y:$v})"
"#;
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(bad_var),
            Err(Error::Schema { .. })
        ));

        // Duplicate rule ID rejected.
        let dup = r#"
rules:
  - id: dup
    never: "a{}"
  - id: dup
    never: "b{}"
"#;
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(dup),
            Err(Error::DuplicateRule(_))
        ));
    }

    #[test]
    fn safety_commit_requires_fsync_pass_and_fail() {
        let yaml = r#"
events:
  wal.write:  { tx: int }
  wal.fsync:  { tx: int }
  wal.commit: { tx: int }
rules:
  - id: commit-requires-fsync
    query: "never wal.commit{@tx:$t} and not once(wal.fsync{@tx:$t})"
  - id: saw-commit
    eventually: "wal.commit{}"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();

        // Clean trace: write -> fsync -> commit for tx 1 and tx 2.
        let mut m = Monitor::new(&compiled);
        m.observe(&Event::new(1_000_000, "wal.write").with_attr("tx", 1i64));
        m.observe(&Event::new(2_000_000, "wal.fsync").with_attr("tx", 1i64));
        m.observe(&Event::new(3_000_000, "wal.commit").with_attr("tx", 1i64));
        m.observe(&Event::new(4_000_000, "wal.fsync").with_attr("tx", 2i64));
        m.observe(&Event::new(5_000_000, "wal.commit").with_attr("tx", 2i64));
        let rep = m.finish(6_000_000);
        assert!(rep.violated.is_empty());
        assert!(rep.unreached.is_empty());
        assert_eq!(rep.outcomes[0].verdict, Verdict::Passed);
        assert_eq!(rep.outcomes[1].verdict, Verdict::Reached);
        assert!(rep.novelty_transitions > 0);
        assert!(!rep.novelty_hashes.is_empty());

        // Buggy trace: tx 1 synced, tx 2 committed WITHOUT fsync!
        let mut m2 = Monitor::new(&compiled);
        m2.observe(&Event::new(1_000_000, "wal.fsync").with_attr("tx", 1i64));
        m2.observe(&Event::new(2_000_000, "wal.commit").with_attr("tx", 1i64));
        m2.observe(&Event::new(3_000_000, "wal.write").with_attr("tx", 2i64));
        m2.observe(&Event::new(4_000_000, "wal.commit").with_attr("tx", 2i64));
        let rep2 = m2.finish(5_000_000);
        assert_eq!(rep2.violated.len(), 1);
        assert_eq!(rep2.violated[0].id, "commit-requires-fsync");
        assert_eq!(rep2.violated[0].at_ns, 4_000_000);
        assert!(rep2.violated[0].detail.contains("t=2"));
    }

    #[test]
    fn after_before_and_implies_sugar() {
        let yaml = r#"
rules:
  - id: commit-after-fsync
    always: "wal.commit{@tx:$t} after wal.fsync{@tx:$t}"
  - id: no-commit-before-write
    never: "wal.commit{@tx:$t} before wal.write{@tx:$t}"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();

        let mut ok = Monitor::new(&compiled);
        ok.observe(&Event::new(10, "wal.write").with_attr("tx", 7i64));
        ok.observe(&Event::new(20, "wal.fsync").with_attr("tx", 7i64));
        ok.observe(&Event::new(30, "wal.commit").with_attr("tx", 7i64));
        assert!(ok.finish(40).violated.is_empty());

        let mut bad = Monitor::new(&compiled);
        bad.observe(&Event::new(10, "wal.write").with_attr("tx", 7i64));
        bad.observe(&Event::new(20, "wal.commit").with_attr("tx", 7i64));
        let rep = bad.finish(30);
        assert_eq!(rep.violated.len(), 1);
        assert_eq!(rep.violated[0].id, "commit-after-fsync");
    }

    #[test]
    fn within_temporal_deadline_and_continuous_distance() {
        let yaml = r#"
rules:
  - id: tx-completes-quickly
    always: "wal.begin{@tx:$t} -> within 100ms wal.commit{@tx:$t}"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();

        // Completes in 75ms -> passes, with continuous distance slack == 25ms!
        let mut ok = Monitor::new(&compiled);
        ok.observe(&Event::new(10_000_000, "wal.begin").with_attr("tx", 1i64));
        ok.observe(&Event::new(85_000_000, "wal.commit").with_attr("tx", 1i64));
        let rep_ok = ok.finish(90_000_000);
        assert!(rep_ok.violated.is_empty());
        assert_eq!(
            rep_ok.distances.get("tx-completes-quickly:within"),
            Some(&25_000_000)
        );

        // Completes late at 140ms (elapsed 130ms > 100ms) -> violates at t = 110ms, distance == 0!
        let mut late = Monitor::new(&compiled);
        late.observe(&Event::new(10_000_000, "wal.begin").with_attr("tx", 2i64));
        late.observe(&Event::new(140_000_000, "wal.commit").with_attr("tx", 2i64));
        let rep_late = late.finish(150_000_000);
        assert_eq!(rep_late.violated.len(), 1);
        assert_eq!(rep_late.violated[0].at_ns, 110_000_000);
        assert_eq!(
            rep_late.distances.get("tx-completes-quickly:within"),
            Some(&0)
        );

        // Never completes before trace ends -> violates at trace end!
        let mut stuck = Monitor::new(&compiled);
        stuck.observe(&Event::new(10_000_000, "wal.begin").with_attr("tx", 3i64));
        let rep_stuck = stuck.finish(50_000_000);
        assert_eq!(rep_stuck.violated.len(), 1);
        assert_eq!(rep_stuck.violated[0].at_ns, 50_000_000);
        assert_eq!(
            rep_stuck.distances.get("tx-completes-quickly:within"),
            Some(&0)
        );
    }

    #[test]
    fn inline_rules_always_sometimes_unreachable_deadline() {
        let mut m = Monitor::empty();
        m.register_inline("inv.positive", InlineKind::Always, 0);
        m.register_inline("hit.retry", InlineKind::Sometimes, 0);
        m.register_inline("dead.branch", InlineKind::Unreachable, 0);
        m.register_inline("op.finish", InlineKind::Deadline, 50_000_000);

        m.observe(&Event::new(1_000_000, "inv.positive").with_attr("patina.cond", true));
        m.observe(&Event::new(2_000_000, "op.finish.start").with_attr("key", "req-1"));
        m.observe(&Event::new(42_000_000, "op.finish.done").with_attr("key", "req-1"));
        let rep = m.finish(45_000_000);
        assert!(rep.violated.is_empty());
        assert_eq!(rep.unreached, vec!["hit.retry"]);
        assert_eq!(rep.distances.get("op.finish:since#0"), Some(&10_000_000));

        // Now test deadline violation when `done` never arrives and trace runs past 50ms.
        let mut m2 = Monitor::empty();
        m2.register_inline("op.finish", InlineKind::Deadline, 50_000_000);
        m2.observe(&Event::new(10_000_000, "op.finish.start").with_attr("key", "req-2"));
        let rep2 = m2.finish(80_000_000);
        assert_eq!(rep2.violated.len(), 1);
        assert_eq!(rep2.violated[0].id, "op.finish");
        assert_eq!(rep2.violated[0].at_ns, 60_000_000);
        assert_eq!(rep2.distances.get("op.finish:since#0"), Some(&0));

        // Zero deadline is rejected cleanly.
        assert!(compile_inline_rule("bad", InlineKind::Deadline, 0).is_err());
        assert!(compile_inline_rule("bad", InlineKind::Deadline, u64::MAX).is_err());
    }

    #[test]
    fn numeric_predicate_distance_and_json_manifest() {
        let json = r#"{
            "events": {
                "bank.state": { "balance": "int" }
            },
            "rules": {
                "no-overdraft": "never bank.state{@balance < 0}"
            }
        }"#;
        let compiled = CompiledRuleSet::from_json_str(json).unwrap();
        let mut m = Monitor::new(&compiled);
        m.observe(&Event::new(1_000, "bank.state").with_attr("balance", 10i64));
        m.observe(&Event::new(2_000, "bank.state").with_attr("balance", 3i64));
        let rep = m.finish(3_000);
        assert!(rep.violated.is_empty());
        // Closest value to `< 0` was `3`, distance = `3 - 0 + 1 = 4`.
        assert_eq!(
            rep.distances.get("no-overdraft:bank.state.balance"),
            Some(&4)
        );
    }

    #[test]
    fn bounded_once_and_unless_within() {
        let yaml = r#"
rules:
  - id: recent-heartbeat
    always: "req.serve{@node:$n} -> once(node.heartbeat{@node:$n}, <= 50ms)"
  - id: lock-released
    never: "lock.acquire{@id:$id} unless within 20ms lock.release{@id:$id}"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();

        // Pass: heartbeat 30ms before serve, lock released 10ms after acquire.
        let mut ok = Monitor::new(&compiled);
        ok.observe(&Event::new(10_000_000, "node.heartbeat").with_attr("node", "n1"));
        ok.observe(&Event::new(40_000_000, "req.serve").with_attr("node", "n1"));
        ok.observe(&Event::new(45_000_000, "lock.acquire").with_attr("id", "L1"));
        ok.observe(&Event::new(55_000_000, "lock.release").with_attr("id", "L1"));
        let rep = ok.finish(60_000_000);
        assert!(rep.violated.is_empty());
        assert_eq!(rep.distances.get("lock-released:within"), Some(&10_000_000));

        // Fail: heartbeat is 60ms stale (> 50ms) when req.serve arrives.
        let mut stale = Monitor::new(&compiled);
        stale.observe(&Event::new(10_000_000, "node.heartbeat").with_attr("node", "n1"));
        stale.observe(&Event::new(70_000_000, "req.serve").with_attr("node", "n1"));
        let rep_stale = stale.finish(80_000_000);
        assert_eq!(rep_stale.violated.len(), 1);
        assert_eq!(rep_stale.violated[0].id, "recent-heartbeat");
    }

    #[test]
    fn conflicting_inline_registration_records_error() {
        let mut m = Monitor::empty();
        m.register_inline("inv.x", InlineKind::Always, 0);
        // Identical re-registration is idempotent.
        m.register_inline("inv.x", InlineKind::Always, 0);
        assert!(m.finish(10).errors.is_empty());

        let mut m2 = Monitor::empty();
        m2.register_inline("inv.x", InlineKind::Always, 0);
        m2.register_inline("inv.x", InlineKind::Sometimes, 0);
        let rep = m2.finish(10);
        assert_eq!(rep.errors.len(), 1);
        assert!(rep.errors[0].contains("conflicting inline registration"));
    }

    #[test]
    fn reverse_and_binding_order_and_builtin_events() {
        let yaml = r#"
events:
  wal.fsync: { tx: int }
  wal.commit: { tx: int }
rules:
  - id: reversed-and
    never: "not once(wal.fsync{@tx:$t}) and wal.commit{@tx:$t}"
  - id: saw-ioerr
    eventually: "patina.disk.ioerr{}"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();
        let mut m = Monitor::new(&compiled);
        m.observe(&Event::new(100, "patina.disk.ioerr").with_attr("errno", 5i64));
        m.observe(&Event::new(200, "wal.commit").with_attr("tx", 99i64));
        let rep = m.finish(300);
        assert_eq!(rep.violated.len(), 1);
        assert_eq!(rep.violated[0].id, "reversed-and");
        assert!(rep.unreached.is_empty());
    }

    #[test]
    fn macros_active_historically_wildcards_and_bundle_json() {
        const SECOND: u64 = 1_000_000_000;
        let bundle = r#"{
            "events": {
                "intake.accepted": { "id": "string" },
                "log.supplied": { "file": "string", "id": "string" }
            },
            "rules": [
                {
                    "id": "logs.eventually_accepted",
                    "description": "Every supplied line is accepted.",
                    "source": "eventually intake.accepted{}"
                },
                {
                    "id": "logs.delivered_when_network_quiet",
                    "description": "Delivered when the network is quiet.",
                    "source": "faulted := active(patina.net.*{@src:agent @dst:intake})\nquiet := historically(not faulted, 30s)\nlate($x) := since(not intake.accepted{@id:$x}, log.supplied{@id:$x}, >=30s)\nnever late($x) and quiet\n"
                }
            ]
        }"#;
        let compiled = CompiledRuleSet::from_json_str(bundle).unwrap();
        assert_eq!(compiled.len(), 2);

        // Violation at 36s: log.supplied at 0s, net.partition active [5s, 6s), quiet after 36s.
        let mut m = Monitor::new(&compiled);
        m.observe(
            &Event::new(0, "log.supplied")
                .with_attr("file", "app.log")
                .with_attr("id", "a"),
        );
        m.observe(
            &Event::new(5 * SECOND, "patina.net.partition")
                .with_duration_ns(SECOND)
                .with_attr("src", "agent")
                .with_attr("dst", "intake"),
        );
        let rep = m.finish(40 * SECOND);
        assert_eq!(rep.violated.len(), 1);
        assert_eq!(rep.violated[0].id, "logs.delivered_when_network_quiet");
        assert_eq!(rep.violated[0].at_ns, 36 * SECOND);
        assert_eq!(rep.unreached, vec!["logs.eventually_accepted"]);

        // Schema counts track referenced schemas including wildcards and zero-hit schemas.
        assert_eq!(rep.schema_counts.get("log.supplied"), Some(&1));
        assert_eq!(rep.schema_counts.get("patina.net.*"), Some(&1));
        assert_eq!(rep.schema_counts.get("intake.accepted"), Some(&0));

        // Finishing at 20s before 36s: not violated, continuous distance = 16s.
        let mut m2 = Monitor::new(&compiled);
        m2.observe(
            &Event::new(0, "log.supplied")
                .with_attr("file", "app.log")
                .with_attr("id", "a"),
        );
        m2.observe(
            &Event::new(5 * SECOND, "patina.net.partition")
                .with_duration_ns(SECOND)
                .with_attr("src", "agent")
                .with_attr("dst", "intake"),
        );
        let rep2 = m2.finish(20 * SECOND);
        assert!(rep2.violated.is_empty());
        assert_eq!(
            rep2.distances
                .get("logs.delivered_when_network_quiet:historically#0"),
            Some(&(16 * SECOND))
        );
    }

    #[test]
    fn bounded_once_and_since_dense_time_expiry() {
        const SECOND: u64 = 1_000_000_000;
        let yaml = r#"
rules:
  - id: hb-liveness
    always: "once(hb{}, <= 1s)"
  - id: since-window
    always: "since(not reset{}, start{}, <= 2s)"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();

        // Violation between events: hb at 0s and 10s must fail at 1s + 1ns;
        // bounded since(<= 2s) started at 0s must fail at 2s + 1ns.
        let mut m = Monitor::new(&compiled);
        m.observe(&Event::new(0, "hb"));
        m.observe(&Event::new(10 * SECOND, "hb"));
        let rep = m.finish(10 * SECOND);
        let hb_v = rep.violated.iter().find(|v| v.id == "hb-liveness").unwrap();
        assert_eq!(hb_v.at_ns, SECOND + 1);

        let since_only = CompiledRuleSet::from_yaml_str(
            "rules:\n  - id: since-window\n    always: \"since(not reset{}, start{}, <= 2s)\"\n",
        )
        .unwrap();
        let mut ms = Monitor::new(&since_only);
        ms.observe(&Event::new(0, "start"));
        ms.observe(&Event::new(10 * SECOND, "hb"));
        let reps = ms.finish(10 * SECOND);
        assert_eq!(reps.violated.len(), 1);
        assert_eq!(reps.violated[0].at_ns, 2 * SECOND + 1);

        // Passing case: hb every 500ms and trace ends at 1.5s.
        let hb_only = CompiledRuleSet::from_yaml_str(
            "rules:\n  - id: hb-liveness\n    always: \"once(hb{}, <= 1s)\"\n",
        )
        .unwrap();
        let mut m2 = Monitor::new(&hb_only);
        m2.observe(&Event::new(0, "hb"));
        m2.observe(&Event::new(SECOND / 2, "hb"));
        m2.observe(&Event::new(SECOND, "hb"));
        let rep2 = m2.finish(SECOND + SECOND / 2);
        assert!(rep2.violated.is_empty(), "{:?}", rep2.violated);
    }

    #[test]
    fn manifest_rejects_unknown_fields() {
        let typo_top = "rulez:\n  - id: a\n    never: \"x{}\"\n";
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(typo_top),
            Err(Error::Manifest(_))
        ));

        let overlays_top = "overlays: []\nrules: []\n";
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(overlays_top),
            Err(Error::Manifest(_))
        ));

        let typo_rule = "rules:\n  - id: a\n    nevver: \"x{}\"\n";
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(typo_rule),
            Err(Error::Manifest(_))
        ));
    }

    #[test]
    fn historically_rejects_unsupported_bound_operator_and_tracks_bindings() {
        const SECOND: u64 = 1_000_000_000;
        // Unsupported operator `<=` rejected.
        let bad_op = "rules:\n  - id: bad\n    always: \"historically(not err{}, <= 30s)\"\n";
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(bad_op),
            Err(Error::Parse { .. })
        ));
        // Positive variable inside `historically(...)` rejected.
        let bad_pos_var =
            "rules:\n  - id: bad\n    always: \"a{n:$n} -> historically(ok{n:$n})\"\n";
        assert!(matches!(
            CompiledRuleSet::from_yaml_str(bad_pos_var),
            Err(Error::Parse { .. })
        ));

        // Per-binding `historically(not ...)`: err{n:1} must NOT violate a{n:2}, MUST violate a{n:1}.
        let yaml = r#"
rules:
  - id: no-prior-err
    always: "a{n:$n} -> historically(not err{n:$n})"
  - id: quiet-30s
    always: "b{n:$n} -> historically(not err{n:$n}, >= 30s)"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();
        let mut m = Monitor::new(&compiled);
        m.observe(&Event::new(SECOND, "err").with_attr("n", 1i64));
        m.observe(&Event::new(2 * SECOND, "a").with_attr("n", 2i64));
        m.observe(&Event::new(32 * SECOND, "b").with_attr("n", 1i64));
        let rep = m.finish(35 * SECOND);
        assert!(rep.violated.is_empty(), "{:?}", rep.violated);

        // Now trigger both violations for n=1.
        let mut m2 = Monitor::new(&compiled);
        m2.observe(&Event::new(SECOND, "err").with_attr("n", 1i64));
        m2.observe(&Event::new(20 * SECOND, "b").with_attr("n", 1i64));
        m2.observe(&Event::new(25 * SECOND, "a").with_attr("n", 1i64));
        let rep2 = m2.finish(30 * SECOND);
        assert_eq!(rep2.violated.len(), 2);
    }

    #[test]
    fn once_lookup_scales_to_16k_transactions() {
        let yaml = r#"
rules:
  - id: commit-requires-fsync
    always: "wal.commit{tx:$t} -> once(wal.fsync{tx:$t})"
"#;
        let compiled = CompiledRuleSet::from_yaml_str(yaml).unwrap();
        for n in [2_000i64, 4_000, 8_000, 16_000] {
            let start = std::time::Instant::now();
            let mut m = Monitor::new(&compiled);
            for tx in 0..n {
                let ts = (tx as u64) * 2;
                m.observe(&Event::new(ts, "wal.fsync").with_attr("tx", tx));
                m.observe(&Event::new(ts + 1, "wal.commit").with_attr("tx", tx));
            }
            let rep = m.finish((n as u64) * 2 + 1);
            assert!(rep.violated.is_empty());
            eprintln!("once_scaling n={n}: {:?}", start.elapsed());
        }
    }
}
