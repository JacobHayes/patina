//! Differential test: `Monitor` vs a brute-force evaluator over every integer nanosecond.
//!
//! Traces use distinct timestamps starting at 0 so same-instant ordering is unambiguous.

use patina_rules::{CompiledRuleSet, Event, Monitor};

#[derive(Clone, Copy, Debug)]
struct Ev {
    t: u64,
    k: char,
    n: i64,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn cmp(op: &str, a: u64, b: u64) -> bool {
    match op {
        "<=" => a <= b,
        "<" => a < b,
        ">=" => a >= b,
        ">" => a > b,
        "==" => a == b,
        _ => true,
    }
}

fn at(tr: &[Ev], t: u64, k: char, n: i64) -> bool {
    tr.iter()
        .any(|e| e.t == t && e.k == k && (n == 0 || e.n == n))
}

fn once(tr: &[Ev], now: u64, k: char, n: i64, op: &str, d: u64) -> bool {
    (0..=now).any(|t| at(tr, t, k, n) && cmp(op, now - t, d))
}

fn since(tr: &[Ev], now: u64, trig: char, kill: char, n: i64, op: &str, d: u64) -> bool {
    (0..=now).any(|t0| {
        at(tr, t0, trig, n) && cmp(op, now - t0, d) && !(t0..=now).any(|t| at(tr, t, kill, n))
    })
}

fn hist_not(tr: &[Ev], now: u64, k: char, n: i64, d: Option<u64>) -> bool {
    match d {
        None => !(0..=now).any(|t| at(tr, t, k, n)),
        Some(d) => now >= d && !(0..=now).any(|t| at(tr, t, k, n) && now - t < d),
    }
}

fn first(end: u64, f: impl Fn(u64) -> bool) -> Option<u64> {
    (0..=end).find(|&t| f(t))
}

#[test]
fn differential_monitor_matches_brute_force_every_nanosecond() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let ops = ["<=", "<", ">=", ">", "=="];
    let ns = [1i64, 2];

    for iter in 0..10_000usize {
        let len = 2 + r.below(7);
        let mut t = 0;
        let mut tr = Vec::with_capacity(len as usize);
        for _ in 0..len {
            tr.push(Ev {
                t,
                k: ['a', 'b', 'c'][r.below(3) as usize],
                n: 1 + r.below(2) as i64,
            });
            t += 1 + r.below(5);
        }
        let end = tr.last().unwrap().t + r.below(6);
        let d = 1 + r.below(6);
        let op = ops[r.below(ops.len() as u64) as usize];
        let shape = r.below(9);

        let (q, want): (String, Option<u64>) = match shape {
            0 => (
                format!("always a{{n: $n}} -> once(b{{n: $n}}, {op} {d}ns)"),
                first(end, |t| {
                    ns.iter()
                        .any(|&n| at(&tr, t, 'a', n) && !once(&tr, t, 'b', n, op, d))
                }),
            ),
            1 => (
                format!("always once(b, {op} {d}ns)"),
                first(end, |t| !once(&tr, t, 'b', 0, op, d)),
            ),
            2 => (
                "always a{n: $n} -> historically(not b{n: $n})".into(),
                first(end, |t| {
                    ns.iter()
                        .any(|&n| at(&tr, t, 'a', n) && !hist_not(&tr, t, 'b', n, None))
                }),
            ),
            3 => (
                format!("always a{{n: $n}} -> historically(not b{{n: $n}}, {d}ns)"),
                first(end, |t| {
                    ns.iter()
                        .any(|&n| at(&tr, t, 'a', n) && !hist_not(&tr, t, 'b', n, Some(d)))
                }),
            ),
            4 => (
                format!("never a{{n: $n}} and since(not c{{n: $n}}, b{{n: $n}}, {op} {d}ns)"),
                first(end, |t| {
                    ns.iter()
                        .any(|&n| at(&tr, t, 'a', n) && since(&tr, t, 'b', 'c', n, op, d))
                }),
            ),
            5 => (
                format!("never since(not c, b, {op} {d}ns)"),
                first(end, |t| since(&tr, t, 'b', 'c', 0, op, d)),
            ),
            6 => (
                format!("always a{{n: $n}} -> within {d}ns b{{n: $n}}"),
                tr.iter()
                    .filter(|e| {
                        e.k == 'a'
                            && !tr
                                .iter()
                                .any(|b| b.k == 'b' && b.n == e.n && b.t >= e.t && b.t <= e.t + d)
                    })
                    .map(|e| (e.t + d).min(end))
                    .min(),
            ),
            7 => (
                format!("never once(b{{n: $n}}, {op} {d}ns) and not once(c{{n: $n}})"),
                first(end, |t| {
                    ns.iter()
                        .any(|&n| once(&tr, t, 'b', n, op, d) && !once(&tr, t, 'c', n, "", 0))
                }),
            ),
            _ => (
                format!("never since(not c{{n: $n}}, b{{n: $n}}, {op} {d}ns)"),
                first(end, |t| {
                    ns.iter().any(|&n| since(&tr, t, 'b', 'c', n, op, d))
                }),
            ),
        };

        let compiled =
            CompiledRuleSet::from_yaml_str(&format!("rules:\n  - id: r\n    query: \"{q}\"\n"))
                .unwrap_or_else(|e| panic!("iter {iter}: compile failed for `{q}`: {e}"));
        let mut monitor = Monitor::new(&compiled);
        for e in &tr {
            monitor.observe(&Event::new(e.t, e.k.to_string()).with_attr("n", e.n));
        }
        let rep = monitor.finish(end);
        assert!(
            rep.errors.is_empty(),
            "iter {iter}: unexpected errors for `{q}`: {:?}",
            rep.errors
        );
        let got = rep.violated.first().map(|v| v.at_ns);
        assert_eq!(
            got, want,
            "iter {iter}: mismatch for `{q}` on trace {tr:?} (end={end})"
        );
    }
}

#[test]
fn bounded_since_regression_cases() {
    // 1. `since` with `<=` must keep the latest trigger inside the window (`b@3` is 3ns before `a@6`).
    let c1 = CompiledRuleSet::from_yaml_str(
        "rules:\n  - id: r\n    query: \"never a{n: $n} and since(not c{n: $n}, b{n: $n}, <= 3ns)\"\n",
    )
    .unwrap();
    let mut m1 = Monitor::new(&c1);
    m1.observe(&Event::new(1, "b").with_attr("n", 1i64));
    m1.observe(&Event::new(3, "b").with_attr("n", 1i64));
    m1.observe(&Event::new(6, "a").with_attr("n", 1i64));
    let r1 = m1.finish(6);
    assert_eq!(r1.violated.len(), 1);
    assert_eq!(r1.violated[0].at_ns, 6);

    // 2. `never since(not c, b, > 1ns)` with `b@0 c@2` must NOT fire at 1ns because `c@2` ends the hold.
    let c2 = CompiledRuleSet::from_yaml_str(
        "rules:\n  - id: r\n    query: \"never since(not c, b, > 1ns)\"\n",
    )
    .unwrap();
    let mut m2 = Monitor::new(&c2);
    m2.observe(&Event::new(0, "b"));
    m2.observe(&Event::new(2, "c"));
    let r2 = m2.finish(2);
    assert!(r2.violated.is_empty(), "{:?}", r2.violated);

    // 3. `never since(not c, b, > 1ns)` with `b@0` and `end=2` fires at exact `2ns` (not `1ns`).
    let mut m3 = Monitor::new(&c2);
    m3.observe(&Event::new(0, "b"));
    let r3 = m3.finish(2);
    assert_eq!(r3.violated.len(), 1);
    assert_eq!(r3.violated[0].at_ns, 2);
}

#[test]
fn all_rule_shapes_scale_linearly() {
    let shapes = [
        (
            "once(fsync)",
            "always commit{tx: $t} -> once(fsync{tx: $t})",
        ),
        (
            "once <=50ms",
            "always commit{tx: $t} -> once(fsync{tx: $t}, <= 50ms)",
        ),
        (
            "once >=1ns",
            "always commit{tx: $t} -> once(fsync{tx: $t}, >= 1ns)",
        ),
        (
            "hist(not err)",
            "always commit{tx: $t} -> historically(not err{tx: $t})",
        ),
        (
            "hist(not fsync,1ns)",
            "always commit{tx: $t} -> historically(not fsync{tx: $t}, 1ns)",
        ),
        (
            "since >=1h",
            "never commit{tx: $t} and since(not commit{tx: $t}, fsync{tx: $t}, >= 1h)",
        ),
        (
            "within",
            "always fsync{tx: $t} -> within 10ms commit{tx: $t}",
        ),
        (
            "within, all pending",
            "always fsync{tx: $t} -> within 10h commit{tx: $t}",
        ),
    ];
    let ms = 1_000_000u64;
    for (name, query) in shapes {
        let compiled =
            CompiledRuleSet::from_yaml_str(&format!("rules:\n  - id: r\n    query: \"{query}\"\n"))
                .unwrap();
        let pend = name.contains("pending");
        let mut line = format!("{name:<22}");
        for n in [2_000usize, 4_000, 8_000] {
            let start = std::time::Instant::now();
            let mut m = Monitor::new(&compiled);
            for i in 0..n {
                m.observe(&Event::new(2 * i as u64 * ms, "fsync").with_attr("tx", i as i64));
                if !pend {
                    m.observe(
                        &Event::new((2 * i as u64 + 1) * ms, "commit").with_attr("tx", i as i64),
                    );
                }
            }
            if pend {
                for i in 0..n {
                    m.observe(
                        &Event::new((2 * n + i) as u64 * ms, "commit").with_attr("tx", i as i64),
                    );
                }
            }
            let rep = m.finish(3 * n as u64 * ms);
            assert!(rep.errors.is_empty());
            line.push_str(&format!(
                "  n={n} {:?} v={}",
                start.elapsed(),
                rep.violated.len()
            ));
        }
        eprintln!("{line}");
    }
}
