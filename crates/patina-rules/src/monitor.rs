//! Deterministic online trace monitor with novelty hashing and continuous distance feedback.

use crate::manifest::CompiledRuleSet;
use crate::query::{
    AttrPred, CmpOp, CompiledFormula, CompiledRule, EventPattern, InlineKind, Operand, PastFormula,
    RuleMode, TimeBound, compile_inline_rule,
};
use crate::value::{Event, Value, format_duration_ns};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Variable assignment map (`$var -> Value`). Deterministic `BTreeMap` ordering.
pub type Bindings = BTreeMap<String, Value>;

/// Final per-rule verdict after evaluating a trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Passed,
    Reached,
    Violated,
    Unreached,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Passed => "passed",
            Verdict::Reached => "reached",
            Verdict::Violated => "violated",
            Verdict::Unreached => "unreached",
        }
    }
}

/// Summary of one rule's evaluation over a trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOutcome {
    pub id: String,
    pub origin: String,
    pub mode: String,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Summary of one violated rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleViolation {
    pub id: String,
    pub origin: String,
    pub at_ns: u64,
    pub detail: String,
}

/// Complete report returned by [`Monitor::finish`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorReport {
    pub events_observed: u64,
    pub end_ns: u64,
    pub outcomes: Vec<RuleOutcome>,
    pub violated: Vec<RuleViolation>,
    pub unreached: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    pub novelty_transitions: usize,
    pub novelty_hashes: Vec<u64>,
    pub distances: BTreeMap<String, u64>,
}

/// Deterministic FNV-1a 64-bit hash helper for novelty keys.
#[inline]
fn fnv1a_bytes(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[inline]
fn novelty_hash(rule_id: &str, tag: &str, slot: usize) -> u64 {
    let mut h = fnv1a_bytes(0xcbf2_9ce4_8422_2325, rule_id.as_bytes());
    h = fnv1a_bytes(h ^ 0x9e37_79b9_7f4a_7c15, tag.as_bytes());
    fnv1a_bytes(h, &(slot as u64).to_le_bytes())
}

#[derive(Clone, Debug)]
struct OnceState {
    /// For each binding that satisfied `inner`, the timestamps at which it matched (sorted).
    seen: BTreeMap<Bindings, Vec<u64>>,
}

impl OnceState {
    fn new() -> Self {
        Self {
            seen: BTreeMap::new(),
        }
    }

    fn record(&mut self, b: Bindings, ts: u64, keep_all: bool) -> bool {
        let entry = self.seen.entry(b).or_default();
        let is_first = entry.is_empty();
        if keep_all {
            if entry.last().copied() != Some(ts) {
                entry.push(ts);
            }
        } else if entry.is_empty() {
            entry.push(ts);
        } else {
            entry[0] = ts;
        }
        is_first
    }
}

#[derive(Clone, Debug)]
struct SinceState {
    /// Active obligations: binding -> earliest `t_start` since which `hold` has stayed true.
    active: BTreeMap<Bindings, u64>,
}

impl SinceState {
    fn new() -> Self {
        Self {
            active: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct RuleState {
    rule: CompiledRule,
    once: Vec<OnceState>,
    since: Vec<SinceState>,
    within_pending: BTreeMap<Bindings, u64>,
    reached: bool,
    violated: Option<(u64, String)>,
}

impl RuleState {
    fn new(rule: CompiledRule) -> Self {
        let once = (0..rule.once_slots).map(|_| OnceState::new()).collect();
        let since = (0..rule.since_slots).map(|_| SinceState::new()).collect();
        Self {
            rule,
            once,
            since,
            within_pending: BTreeMap::new(),
            reached: false,
            violated: None,
        }
    }
}

/// Stateful online trace monitor.
#[derive(Clone, Debug)]
pub struct Monitor {
    rules: Vec<RuleState>,
    rule_index: BTreeMap<String, usize>,
    events_observed: u64,
    last_ns: u64,
    errors: Vec<String>,
    novelty_set: BTreeSet<u64>,
    novelty_transitions: usize,
    distances: BTreeMap<String, u64>,
}

impl Monitor {
    /// Instantiate a fresh monitor from a compiled manifest rule set.
    pub fn new(compiled: &CompiledRuleSet) -> Self {
        let mut rules = Vec::with_capacity(compiled.rules.len());
        let mut rule_index = BTreeMap::new();
        for r in &compiled.rules {
            let idx = rules.len();
            rule_index.insert(r.id.clone(), idx);
            rules.push(RuleState::new(r.clone()));
        }
        Self {
            rules,
            rule_index,
            events_observed: 0,
            last_ns: 0,
            errors: Vec::new(),
            novelty_set: BTreeSet::new(),
            novelty_transitions: 0,
            distances: BTreeMap::new(),
        }
    }

    /// Create an empty monitor (for traces that only register inline rules).
    pub fn empty() -> Self {
        Self::new(&CompiledRuleSet::default())
    }

    /// Number of currently registered rules (manifest + inline).
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Dynamically admit an inline rule discovered in the trace (`OP_REGISTER`).
    pub fn register_inline(&mut self, id: &str, kind: InlineKind, deadline_ns: u64) {
        let compiled = match compile_inline_rule(id, kind, deadline_ns) {
            Ok(r) => r,
            Err(e) => {
                self.errors.push(e.to_string());
                return;
            }
        };
        if let Some(&idx) = self.rule_index.get(id) {
            let existing = &self.rules[idx].rule;
            if existing.origin == "inline"
                && existing.mode == compiled.mode
                && existing.body == compiled.body
            {
                return;
            }
            self.errors.push(format!(
                "conflicting inline registration for rule `{id}` (existing origin `{}`)",
                existing.origin
            ));
            return;
        }
        let idx = self.rules.len();
        self.rule_index.insert(id.to_string(), idx);
        self.rules.push(RuleState::new(compiled));
    }

    fn note_novelty(&mut self, rule_id: &str, tag: &str, slot: usize) {
        self.novelty_transitions += 1;
        self.novelty_set.insert(novelty_hash(rule_id, tag, slot));
    }

    fn record_distance(&mut self, key: String, dist: u64) {
        self.distances
            .entry(key)
            .and_modify(|cur| {
                if dist < *cur {
                    *cur = dist;
                }
            })
            .or_insert(dist);
    }

    /// Observe one timestamped trace event.
    pub fn observe(&mut self, event: &Event) {
        self.events_observed += 1;
        let now = event.time_ns.max(self.last_ns);
        self.last_ns = now;

        for idx in 0..self.rules.len() {
            if self.rules[idx].violated.is_some() {
                continue;
            }
            self.step_rule(idx, event, now);
        }
    }

    fn step_rule(&mut self, idx: usize, event: &Event, now: u64) {
        let rule_id = self.rules[idx].rule.id.clone();
        let eval_mode = self.rules[idx].rule.eval_mode;
        let body = self.rules[idx].rule.body.clone();

        match body {
            CompiledFormula::WithinResponse {
                trigger,
                target,
                deadline_ns,
            } => {
                // 1. Check dense-time expiration of any pending obligation strictly before `now`.
                let mut expired: Option<(Bindings, u64)> = None;
                for (b, &t_start) in &self.rules[idx].within_pending {
                    let deadline_at = t_start.saturating_add(deadline_ns);
                    if now > deadline_at {
                        expired = Some((b.clone(), deadline_at));
                        break;
                    }
                }
                if let Some((b, at_ns)) = expired {
                    self.record_distance(format!("{rule_id}:within"), 0);
                    self.note_novelty(&rule_id, "violated", 0);
                    self.rules[idx].violated = Some((
                        at_ns,
                        format!(
                            "deadline {} exceeded ({})",
                            format_duration_ns(deadline_ns),
                            format_bindings(&b)
                        ),
                    ));
                    return;
                }

                // 2. Update any nested temporal operators inside trigger/target.
                let mut novelties = Vec::new();
                let mut dists = Vec::new();
                update_past_states(
                    &trigger,
                    &mut self.rules[idx],
                    event,
                    now,
                    &rule_id,
                    &mut novelties,
                    &mut dists,
                );
                update_past_states(
                    &target,
                    &mut self.rules[idx],
                    event,
                    now,
                    &rule_id,
                    &mut novelties,
                    &mut dists,
                );

                // 3. Evaluate trigger -> open new pending obligations.
                let empty = Bindings::new();
                let triggers = eval_past(
                    &trigger,
                    &self.rules[idx],
                    event,
                    now,
                    &empty,
                    &rule_id,
                    &mut dists,
                );
                for b in triggers {
                    if let std::collections::btree_map::Entry::Vacant(e) =
                        self.rules[idx].within_pending.entry(b)
                    {
                        e.insert(now);
                        novelties.push(("within_open", 0usize));
                        dists.push((format!("{rule_id}:within"), deadline_ns));
                    }
                }

                // 4. Evaluate target against all active pending obligations -> discharge matches.
                let pending_keys: Vec<(Bindings, u64)> = self.rules[idx]
                    .within_pending
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                for (b, t_start) in pending_keys {
                    let elapsed = now.saturating_sub(t_start);
                    let slack = deadline_ns.saturating_sub(elapsed);
                    dists.push((format!("{rule_id}:within"), slack));

                    let matched = eval_past(
                        &target,
                        &self.rules[idx],
                        event,
                        now,
                        &b,
                        &rule_id,
                        &mut dists,
                    );
                    if !matched.is_empty() {
                        self.rules[idx].within_pending.remove(&b);
                        novelties.push(("within_discharge", 0usize));
                    }
                }

                for (tag, slot) in novelties {
                    self.note_novelty(&rule_id, tag, slot);
                }
                for (k, d) in dists {
                    self.record_distance(k, d);
                }
            }
            CompiledFormula::Formula(formula) => {
                // 1. Check dense-time expiration on any top-level / positive `Since` with lower bound.
                if eval_mode == RuleMode::Never
                    && let Some((at_ns, slot, detail)) =
                        check_since_pre_expiry(&formula, &self.rules[idx], now)
                {
                    self.record_distance(format!("{rule_id}:since#{slot}"), 0);
                    self.note_novelty(&rule_id, "violated", slot);
                    self.rules[idx].violated = Some((at_ns, detail));
                    return;
                }

                // 2. Update Once/Since states for the current event.
                let mut novelties = Vec::new();
                let mut dists = Vec::new();
                update_past_states(
                    &formula,
                    &mut self.rules[idx],
                    event,
                    now,
                    &rule_id,
                    &mut novelties,
                    &mut dists,
                );

                // 3. Evaluate formula at `now`.
                let empty = Bindings::new();
                let matches = eval_past(
                    &formula,
                    &self.rules[idx],
                    event,
                    now,
                    &empty,
                    &rule_id,
                    &mut dists,
                );

                for (tag, slot) in novelties {
                    self.note_novelty(&rule_id, tag, slot);
                }
                for (k, d) in dists {
                    self.record_distance(k, d);
                }

                if !matches.is_empty() {
                    match eval_mode {
                        RuleMode::Never => {
                            let detail = format_violation_detail(event, &matches[0]);
                            // Zero out any tracked since distances on violation.
                            for slot in 0..self.rules[idx].since.len() {
                                self.record_distance(format!("{rule_id}:since#{slot}"), 0);
                            }
                            self.note_novelty(&rule_id, "violated", 0);
                            self.rules[idx].violated = Some((now, detail));
                        }
                        RuleMode::Eventually => {
                            if !self.rules[idx].reached {
                                self.rules[idx].reached = true;
                                self.note_novelty(&rule_id, "reached", 0);
                            }
                        }
                        RuleMode::Always => unreachable!("Always lowers to Never"),
                    }
                }
            }
        }
    }

    /// Finalize monitoring at trace end (`end_ns`), checking open obligations and reachability.
    pub fn finish(&mut self, end_ns: u64) -> MonitorReport {
        let final_ns = end_ns.max(self.last_ns);
        self.last_ns = final_ns;

        for idx in 0..self.rules.len() {
            if self.rules[idx].violated.is_some() {
                continue;
            }
            let rule_id = self.rules[idx].rule.id.clone();
            let eval_mode = self.rules[idx].rule.eval_mode;
            let body = self.rules[idx].rule.body.clone();

            match body {
                CompiledFormula::WithinResponse { deadline_ns, .. } => {
                    if let Some((b, &t_start)) = self.rules[idx].within_pending.iter().next() {
                        let b = b.clone();
                        let at_ns = final_ns.min(t_start.saturating_add(deadline_ns));
                        self.record_distance(format!("{rule_id}:within"), 0);
                        self.note_novelty(&rule_id, "violated", 0);
                        self.rules[idx].violated = Some((
                            at_ns,
                            format!(
                                "unfulfilled within {} at trace end ({})",
                                format_duration_ns(deadline_ns),
                                format_bindings(&b)
                            ),
                        ));
                    }
                }
                CompiledFormula::Formula(formula) if eval_mode == RuleMode::Never => {
                    let mut dists = Vec::new();
                    if let Some((at_ns, slot, detail)) = check_since_end_expiry(
                        &formula,
                        &self.rules[idx],
                        final_ns,
                        &rule_id,
                        &mut dists,
                    ) {
                        for (k, d) in dists {
                            self.record_distance(k, d);
                        }
                        self.record_distance(format!("{rule_id}:since#{slot}"), 0);
                        self.note_novelty(&rule_id, "violated", slot);
                        self.rules[idx].violated = Some((at_ns, detail));
                    } else {
                        for (k, d) in dists {
                            self.record_distance(k, d);
                        }
                    }
                }
                _ => {}
            }
        }

        let mut outcomes = Vec::with_capacity(self.rules.len());
        let mut violated = Vec::new();
        let mut unreached = Vec::new();

        for rs in &self.rules {
            let mode_str = rs.rule.mode.as_str().to_string();
            if let Some((at_ns, detail)) = &rs.violated {
                outcomes.push(RuleOutcome {
                    id: rs.rule.id.clone(),
                    origin: rs.rule.origin.clone(),
                    mode: mode_str,
                    verdict: Verdict::Violated,
                    at_ns: Some(*at_ns),
                    detail: detail.clone(),
                });
                violated.push(RuleViolation {
                    id: rs.rule.id.clone(),
                    origin: rs.rule.origin.clone(),
                    at_ns: *at_ns,
                    detail: detail.clone(),
                });
            } else if rs.rule.eval_mode == RuleMode::Eventually {
                if rs.reached {
                    outcomes.push(RuleOutcome {
                        id: rs.rule.id.clone(),
                        origin: rs.rule.origin.clone(),
                        mode: mode_str,
                        verdict: Verdict::Reached,
                        at_ns: None,
                        detail: String::new(),
                    });
                } else {
                    unreached.push(rs.rule.id.clone());
                    outcomes.push(RuleOutcome {
                        id: rs.rule.id.clone(),
                        origin: rs.rule.origin.clone(),
                        mode: mode_str,
                        verdict: Verdict::Unreached,
                        at_ns: None,
                        detail: String::new(),
                    });
                }
            } else {
                outcomes.push(RuleOutcome {
                    id: rs.rule.id.clone(),
                    origin: rs.rule.origin.clone(),
                    mode: mode_str,
                    verdict: Verdict::Passed,
                    at_ns: None,
                    detail: String::new(),
                });
            }
        }

        MonitorReport {
            events_observed: self.events_observed,
            end_ns: final_ns,
            outcomes,
            violated,
            unreached,
            errors: self.errors.clone(),
            novelty_transitions: self.novelty_transitions,
            novelty_hashes: self.novelty_set.iter().copied().collect(),
            distances: self.distances.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Past-time formula state update & evaluation
// ---------------------------------------------------------------------------

fn check_since_pre_expiry(
    formula: &PastFormula,
    state: &RuleState,
    now: u64,
) -> Option<(u64, usize, String)> {
    match formula {
        PastFormula::Since {
            node_id,
            bound:
                Some(TimeBound {
                    op: CmpOp::Ge | CmpOp::Gt,
                    ns,
                }),
            ..
        } => {
            for (b, &t_start) in &state.since[*node_id].active {
                let deadline_at = t_start.saturating_add(*ns);
                if now > deadline_at {
                    return Some((
                        deadline_at,
                        *node_id,
                        format!(
                            "elapsed >= {} ({})",
                            format_duration_ns(*ns),
                            format_bindings(b)
                        ),
                    ));
                }
            }
            None
        }
        PastFormula::Or(a, b) => {
            check_since_pre_expiry(a, state, now).or_else(|| check_since_pre_expiry(b, state, now))
        }
        _ => None,
    }
}

fn check_since_end_expiry(
    formula: &PastFormula,
    state: &RuleState,
    final_ns: u64,
    rule_id: &str,
    dists: &mut Vec<(String, u64)>,
) -> Option<(u64, usize, String)> {
    match formula {
        PastFormula::Since {
            node_id,
            bound:
                Some(TimeBound {
                    op: op @ (CmpOp::Ge | CmpOp::Gt),
                    ns,
                }),
            ..
        } => {
            for (b, &t_start) in &state.since[*node_id].active {
                let elapsed = final_ns.saturating_sub(t_start);
                let slack = ns.saturating_sub(elapsed);
                dists.push((format!("{rule_id}:since#{node_id}"), slack));
                if op.matches_u64(elapsed, *ns) {
                    let at_ns = t_start.saturating_add(*ns).min(final_ns);
                    return Some((
                        at_ns,
                        *node_id,
                        format!(
                            "elapsed {} >= {} at trace end ({})",
                            format_duration_ns(elapsed),
                            format_duration_ns(*ns),
                            format_bindings(b)
                        ),
                    ));
                }
            }
            None
        }
        PastFormula::Or(a, b) => check_since_end_expiry(a, state, final_ns, rule_id, dists)
            .or_else(|| check_since_end_expiry(b, state, final_ns, rule_id, dists)),
        _ => None,
    }
}

fn update_past_states(
    formula: &PastFormula,
    state: &mut RuleState,
    event: &Event,
    now: u64,
    rule_id: &str,
    novelties: &mut Vec<(&'static str, usize)>,
    dists: &mut Vec<(String, u64)>,
) {
    match formula {
        PastFormula::Atom(_) => {}
        PastFormula::Not(inner) => {
            update_past_states(inner, state, event, now, rule_id, novelties, dists);
        }
        PastFormula::And(a, b) | PastFormula::Or(a, b) => {
            update_past_states(a, state, event, now, rule_id, novelties, dists);
            update_past_states(b, state, event, now, rule_id, novelties, dists);
        }
        PastFormula::Once {
            node_id,
            inner,
            bound,
        } => {
            update_past_states(inner, state, event, now, rule_id, novelties, dists);
            let empty = Bindings::new();
            let matched = eval_past(inner, state, event, now, &empty, rule_id, dists);
            let keep_all = bound.is_some();
            for b in matched {
                if state.once[*node_id].record(b, now, keep_all) {
                    novelties.push(("once_match", *node_id));
                }
            }
        }
        PastFormula::Since {
            node_id,
            hold,
            trigger,
            bound,
        } => {
            update_past_states(hold, state, event, now, rule_id, novelties, dists);
            update_past_states(trigger, state, event, now, rule_id, novelties, dists);

            // 1. Check hold for all currently active obligations.
            let active_list: Vec<(Bindings, u64)> = state.since[*node_id]
                .active
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            for (b, t_start) in active_list {
                if let Some(TimeBound {
                    op: CmpOp::Ge | CmpOp::Gt,
                    ns,
                }) = bound
                {
                    let slack = ns.saturating_sub(now.saturating_sub(t_start));
                    dists.push((format!("{rule_id}:since#{node_id}"), slack));
                }
                let held = eval_past(hold, state, event, now, &b, rule_id, dists);
                if held.is_empty() {
                    state.since[*node_id].active.remove(&b);
                    novelties.push(("since_discharge", *node_id));
                }
            }

            // 2. Evaluate trigger -> open new obligations.
            let empty = Bindings::new();
            let triggered = eval_past(trigger, state, event, now, &empty, rule_id, dists);
            for b in triggered {
                if let std::collections::btree_map::Entry::Vacant(e) =
                    state.since[*node_id].active.entry(b)
                {
                    e.insert(now);
                    novelties.push(("since_open", *node_id));
                    if let Some(TimeBound {
                        op: CmpOp::Ge | CmpOp::Gt,
                        ns,
                    }) = bound
                    {
                        dists.push((format!("{rule_id}:since#{node_id}"), *ns));
                    }
                }
            }
        }
    }
}

fn eval_past(
    formula: &PastFormula,
    state: &RuleState,
    event: &Event,
    now: u64,
    ctx: &Bindings,
    rule_id: &str,
    dists: &mut Vec<(String, u64)>,
) -> Vec<Bindings> {
    match formula {
        PastFormula::Atom(pat) => eval_atom(pat, event, ctx, rule_id, dists),
        PastFormula::Not(inner) => {
            if eval_past(inner, state, event, now, ctx, rule_id, dists).is_empty() {
                vec![ctx.clone()]
            } else {
                Vec::new()
            }
        }
        PastFormula::And(a, b) => {
            // Evaluate binding-producing (positive) branch before `Not(...)` so `$var` is bound first.
            let (first, second) = if matches!(a.as_ref(), PastFormula::Not(_))
                && !matches!(b.as_ref(), PastFormula::Not(_))
            {
                (b.as_ref(), a.as_ref())
            } else {
                (a.as_ref(), b.as_ref())
            };
            let left = eval_past(first, state, event, now, ctx, rule_id, dists);
            let mut out = Vec::new();
            for b1 in left {
                for b2 in eval_past(second, state, event, now, &b1, rule_id, dists) {
                    if !out.contains(&b2) {
                        out.push(b2);
                    }
                }
            }
            out
        }
        PastFormula::Or(a, b) => {
            let mut out = eval_past(a, state, event, now, ctx, rule_id, dists);
            for b2 in eval_past(b, state, event, now, ctx, rule_id, dists) {
                if !out.contains(&b2) {
                    out.push(b2);
                }
            }
            out
        }
        PastFormula::Once { node_id, bound, .. } => {
            let mut out = Vec::new();
            for (rec_b, timestamps) in &state.once[*node_id].seen {
                let Some(merged) = merge_compatible(ctx, rec_b) else {
                    continue;
                };
                let time_ok = match bound {
                    None => !timestamps.is_empty(),
                    Some(TimeBound { op, ns }) => timestamps
                        .iter()
                        .any(|&ts| op.matches_u64(now.saturating_sub(ts), *ns)),
                };
                if time_ok && !out.contains(&merged) {
                    out.push(merged);
                }
            }
            out
        }
        PastFormula::Since { node_id, bound, .. } => {
            let mut out = Vec::new();
            for (active_b, &t_start) in &state.since[*node_id].active {
                let Some(merged) = merge_compatible(ctx, active_b) else {
                    continue;
                };
                let elapsed = now.saturating_sub(t_start);
                let time_ok = match bound {
                    None => true,
                    Some(TimeBound { op, ns }) => op.matches_u64(elapsed, *ns),
                };
                if time_ok && !out.contains(&merged) {
                    out.push(merged);
                }
            }
            out
        }
    }
}

fn eval_atom(
    pat: &EventPattern,
    event: &Event,
    ctx: &Bindings,
    rule_id: &str,
    dists: &mut Vec<(String, u64)>,
) -> Vec<Bindings> {
    if event.kind != pat.kind {
        return Vec::new();
    }
    let mut next = ctx.clone();
    for AttrPred { attr, op, rhs } in &pat.preds {
        let Some(lhs) = event.attrs.get(attr) else {
            return Vec::new();
        };
        match rhs {
            Operand::Literal(lit) => {
                if let (Value::Int(a), Value::Int(b)) = (lhs, lit) {
                    let d = numeric_distance(*op, *a, *b);
                    dists.push((format!("{rule_id}:{}.{attr}", pat.kind), d));
                }
                if !op.matches_value(lhs, lit) {
                    return Vec::new();
                }
            }
            Operand::Var(var) => {
                if let Some(bound_val) = next.get(var) {
                    if let (Value::Int(a), Value::Int(b)) = (lhs, bound_val) {
                        let d = numeric_distance(*op, *a, *b);
                        dists.push((format!("{rule_id}:{}.{attr}", pat.kind), d));
                    }
                    if !op.matches_value(lhs, bound_val) {
                        return Vec::new();
                    }
                } else if *op == CmpOp::Eq {
                    next.insert(var.clone(), lhs.clone());
                } else {
                    // Non-equality comparison against an unbound variable cannot match.
                    return Vec::new();
                }
            }
        }
    }
    vec![next]
}

/// Non-negative integer distance until `a <op> b` becomes true (`0` when already true).
fn numeric_distance(op: CmpOp, a: i64, b: i64) -> u64 {
    let a128 = i128::from(a);
    let b128 = i128::from(b);
    let d: i128 = match op {
        CmpOp::Eq => (a128 - b128).abs(),
        CmpOp::Ne => i128::from(a == b),
        CmpOp::Lt => {
            if a128 < b128 {
                0
            } else {
                a128 - b128 + 1
            }
        }
        CmpOp::Le => (a128 - b128).max(0),
        CmpOp::Gt => {
            if a128 > b128 {
                0
            } else {
                b128 - a128 + 1
            }
        }
        CmpOp::Ge => (b128 - a128).max(0),
    };
    u64::try_from(d).unwrap_or(u64::MAX)
}

fn merge_compatible(a: &Bindings, b: &Bindings) -> Option<Bindings> {
    let mut out = a.clone();
    for (k, v) in b {
        if let Some(existing) = out.get(k) {
            if existing != v {
                return None;
            }
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Some(out)
}

fn format_bindings(b: &Bindings) -> String {
    if b.is_empty() {
        return String::new();
    }
    b.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_violation_detail(event: &Event, b: &Bindings) -> String {
    let bs = format_bindings(b);
    if !bs.is_empty() {
        format!("{} ({bs})", event.kind)
    } else if !event.attrs.is_empty() {
        let attrs = event
            .attrs
            .iter()
            .filter(|(k, _)| k.as_str() != "hyp.cond")
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        if attrs.is_empty() {
            event.kind.clone()
        } else {
            format!("{} ({attrs})", event.kind)
        }
    } else {
        event.kind.clone()
    }
}
