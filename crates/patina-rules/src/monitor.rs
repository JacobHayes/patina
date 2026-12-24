//! Deterministic online trace monitor with novelty hashing and continuous distance feedback.

use crate::manifest::{CompiledRuleSet, EventSchema};
use crate::query::{
    AttrPred, CmpOp, CompiledFormula, CompiledRule, EventPattern, InlineKind, Operand, PastFormula,
    RuleMode, TimeBound, compile_inline_rule,
};
use crate::value::{Event, Value, format_duration_ns};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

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
    /// Per-schema emission counts for every event schema referenced by manifest rules
    /// (initialized to 0 so unemitted/stale schemas are visible across runs and sweeps).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schema_counts: BTreeMap<String, u64>,
    /// Per-event-kind emission counts for all observed events in this trace.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub event_counts: BTreeMap<String, u64>,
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
enum BoundTimestamps {
    /// Single timestamp (`None` / `Ge` / `Gt` -> earliest; `Le` / `Lt` -> latest).
    Single(u64),
    /// Multiple timestamps (only needed for `Eq`).
    Many(Vec<u64>),
}

impl BoundTimestamps {
    fn is_empty(&self) -> bool {
        match self {
            BoundTimestamps::Single(_) => false,
            BoundTimestamps::Many(v) => v.is_empty(),
        }
    }

    fn earliest(&self) -> Option<u64> {
        match self {
            BoundTimestamps::Single(ts) => Some(*ts),
            BoundTimestamps::Many(v) => v.first().copied(),
        }
    }

    fn matches(&self, now: u64, bound: Option<TimeBound>) -> bool {
        match bound {
            None => !self.is_empty(),
            Some(TimeBound { op, ns }) => match self {
                BoundTimestamps::Single(ts) => op.matches_u64(now.saturating_sub(*ts), ns),
                BoundTimestamps::Many(v) => v
                    .iter()
                    .any(|&ts| op.matches_u64(now.saturating_sub(ts), ns)),
            },
        }
    }
}

#[derive(Clone, Debug)]
struct OnceState {
    /// For each binding that satisfied `inner`, its recorded timestamp(s).
    seen: BTreeMap<Bindings, BoundTimestamps>,
    /// Secondary inverted index for multi-variable or heterogeneous bindings when `ctx` binds a subset.
    by_var: BTreeMap<String, BTreeMap<Value, BTreeSet<Bindings>>>,
    /// Shared variable set when every recorded binding has the exact same keys.
    uniform_vars: Option<Vec<String>>,
    heterogeneous: bool,
    /// For `Le` / `Lt` bounds: `(expire_at_ns, bindings)` ordered by earliest expiration.
    expiries: BTreeSet<(u64, Bindings)>,
    /// Future dense-time transition timestamps for `Ge` / `Gt` / `Eq` bounds.
    transitions: BTreeSet<u64>,
}

impl OnceState {
    fn new() -> Self {
        Self {
            seen: BTreeMap::new(),
            by_var: BTreeMap::new(),
            uniform_vars: None,
            heterogeneous: false,
            expiries: BTreeSet::new(),
            transitions: BTreeSet::new(),
        }
    }

    fn index_binding(&mut self, b: &Bindings) {
        for (k, v) in b {
            self.by_var
                .entry(k.clone())
                .or_default()
                .entry(v.clone())
                .or_default()
                .insert(b.clone());
        }
    }

    fn unindex_binding(&mut self, b: &Bindings) {
        for (k, v) in b {
            if let Some(by_val) = self.by_var.get_mut(k) {
                if let Some(set) = by_val.get_mut(v) {
                    set.remove(b);
                    if set.is_empty() {
                        by_val.remove(v);
                    }
                }
                if by_val.is_empty() {
                    self.by_var.remove(k);
                }
            }
        }
    }

    fn rebuild_secondary_index(&mut self) {
        self.by_var.clear();
        let keys: Vec<Bindings> = self.seen.keys().cloned().collect();
        for b in &keys {
            self.index_binding(b);
        }
    }

    fn needs_secondary_index(&self) -> bool {
        self.heterogeneous || self.uniform_vars.as_ref().is_some_and(|v| v.len() > 1)
    }

    fn record(&mut self, b: Bindings, ts: u64, bound: Option<TimeBound>) -> bool {
        let mut switched_to_indexed = false;
        if !self.heterogeneous {
            match &self.uniform_vars {
                None => {
                    let vars: Vec<String> = b.keys().cloned().collect();
                    let need = vars.len() > 1;
                    self.uniform_vars = Some(vars);
                    if need {
                        switched_to_indexed = true;
                    }
                }
                Some(uvars) => {
                    if b.len() != uvars.len() || !b.keys().eq(uvars.iter()) {
                        self.heterogeneous = true;
                        self.uniform_vars = None;
                        switched_to_indexed = true;
                    }
                }
            }
        }
        if switched_to_indexed && self.by_var.is_empty() && !self.seen.is_empty() {
            self.rebuild_secondary_index();
        }

        let is_first = !self.seen.contains_key(&b);
        match bound {
            None => {
                // Only earliest timestamp matters (timestamps are monotonically non-decreasing).
                if is_first {
                    if self.needs_secondary_index() {
                        self.index_binding(&b);
                    }
                    self.seen.insert(b, BoundTimestamps::Single(ts));
                }
            }
            Some(TimeBound {
                op: op @ (CmpOp::Ge | CmpOp::Gt),
                ns,
            }) => {
                if is_first {
                    if self.needs_secondary_index() {
                        self.index_binding(&b);
                    }
                    self.seen.insert(b, BoundTimestamps::Single(ts));
                    let tr = ts
                        .saturating_add(ns)
                        .saturating_add(u64::from(op == CmpOp::Gt));
                    self.transitions.insert(tr);
                }
            }
            Some(TimeBound {
                op: op @ (CmpOp::Le | CmpOp::Lt),
                ns,
            }) => {
                // Only latest timestamp matters; track exact expiration for O(1) dense transitions + pruning.
                let new_exp = ts
                    .saturating_add(ns)
                    .saturating_add(u64::from(op == CmpOp::Le));
                if let Some(BoundTimestamps::Single(old_ts)) = self.seen.get_mut(&b) {
                    if *old_ts != ts {
                        let old_exp = old_ts
                            .saturating_add(ns)
                            .saturating_add(u64::from(op == CmpOp::Le));
                        self.expiries.remove(&(old_exp, b.clone()));
                        *old_ts = ts;
                        self.expiries.insert((new_exp, b));
                    }
                } else {
                    if self.needs_secondary_index() {
                        self.index_binding(&b);
                    }
                    self.seen.insert(b.clone(), BoundTimestamps::Single(ts));
                    self.expiries.insert((new_exp, b));
                }
            }
            Some(TimeBound { op: CmpOp::Eq, ns }) => {
                if is_first && self.needs_secondary_index() {
                    self.index_binding(&b);
                }
                match self.seen.entry(b) {
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(BoundTimestamps::Many(vec![ts]));
                    }
                    std::collections::btree_map::Entry::Occupied(mut e) => {
                        if let BoundTimestamps::Many(v) = e.get_mut()
                            && v.last().copied() != Some(ts)
                        {
                            v.push(ts);
                        }
                    }
                }
                self.transitions.insert(ts.saturating_add(ns));
                self.transitions
                    .insert(ts.saturating_add(ns).saturating_add(1));
            }
            Some(TimeBound { op: CmpOp::Ne, .. }) => {
                // Parser rejects `!=` as a duration bound.
            }
        }
        is_first
    }

    fn prune_expired(&mut self, now: u64, bound: Option<TimeBound>) {
        while self.transitions.first().is_some_and(|&t| t <= now) {
            self.transitions.pop_first();
        }
        match bound {
            Some(TimeBound {
                op: CmpOp::Le | CmpOp::Lt,
                ..
            }) => {
                while let Some(&(exp, _)) = self.expiries.first() {
                    if exp <= now {
                        let (_, b) = self.expiries.pop_first().unwrap();
                        self.seen.remove(&b);
                        if !self.by_var.is_empty() {
                            self.unindex_binding(&b);
                        }
                    } else {
                        break;
                    }
                }
            }
            Some(TimeBound { op: CmpOp::Eq, ns }) => {
                let mut empty_keys = Vec::new();
                for (b, tss) in &mut self.seen {
                    if let BoundTimestamps::Many(v) = tss {
                        v.retain(|&ts| ts.saturating_add(ns) >= now);
                        if v.is_empty() {
                            empty_keys.push(b.clone());
                        }
                    }
                }
                for b in empty_keys {
                    self.seen.remove(&b);
                    if !self.by_var.is_empty() {
                        self.unindex_binding(&b);
                    }
                }
            }
            _ => {}
        }
    }

    fn eval(&self, ctx: &Bindings, now: u64, bound: Option<TimeBound>) -> Vec<Bindings> {
        // Fast path 1: uniform schema and `ctx` binds every variable -> single O(log N) lookup.
        if !self.heterogeneous
            && let Some(uvars) = &self.uniform_vars
            && uvars.iter().all(|v| ctx.contains_key(v))
        {
            let mut proj = Bindings::new();
            for v in uvars {
                proj.insert(v.clone(), ctx[v].clone());
            }
            if let Some(tss) = self.seen.get(&proj)
                && tss.matches(now, bound)
            {
                return vec![ctx.clone()];
            }
            return Vec::new();
        }

        // Fast path 2: secondary index available and `ctx` binds at least one indexed variable.
        if !self.by_var.is_empty() {
            let mut smallest: Option<&BTreeSet<Bindings>> = None;
            for (k, v) in ctx {
                if let Some(by_val) = self.by_var.get(k) {
                    let Some(set) = by_val.get(v) else {
                        // This variable is indexed and has no binding with value `v`.
                        if !self.heterogeneous {
                            return Vec::new();
                        }
                        continue;
                    };
                    if smallest.is_none_or(|cur| set.len() < cur.len()) {
                        smallest = Some(set);
                    }
                }
            }
            if let Some(candidates) = smallest {
                let mut out = Vec::new();
                for rec_b in candidates {
                    if let Some(tss) = self.seen.get(rec_b)
                        && tss.matches(now, bound)
                        && let Some(merged) = merge_compatible(ctx, rec_b)
                        && !out.contains(&merged)
                    {
                        out.push(merged);
                    }
                }
                return out;
            }
        }

        // Fallback: `ctx` shares no variables with `seen`.
        let mut out = Vec::new();
        for (rec_b, tss) in &self.seen {
            if !tss.matches(now, bound) {
                continue;
            }
            if let Some(merged) = merge_compatible(ctx, rec_b)
                && !out.contains(&merged)
            {
                out.push(merged);
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
struct SinceState {
    /// Active obligations: binding -> trigger timestamp(s) since which `hold` has stayed true.
    active: BTreeMap<Bindings, BoundTimestamps>,
    /// For `Le` / `Lt` bounds: `(expire_at_ns, bindings)` ordered by earliest expiration.
    expiries: BTreeSet<(u64, Bindings)>,
    /// Future dense-time transition timestamps for `Ge` / `Gt` / `Eq` bounds.
    transitions: BTreeSet<u64>,
}

impl SinceState {
    fn new() -> Self {
        Self {
            active: BTreeMap::new(),
            expiries: BTreeSet::new(),
            transitions: BTreeSet::new(),
        }
    }

    fn record_trigger(&mut self, b: Bindings, ts: u64, bound: Option<TimeBound>) -> bool {
        let is_first = !self.active.contains_key(&b);
        match bound {
            None => {
                if is_first {
                    self.active.insert(b, BoundTimestamps::Single(ts));
                }
            }
            Some(TimeBound {
                op: op @ (CmpOp::Ge | CmpOp::Gt),
                ns,
            }) => {
                if is_first {
                    self.active.insert(b, BoundTimestamps::Single(ts));
                    let tr = ts
                        .saturating_add(ns)
                        .saturating_add(u64::from(op == CmpOp::Gt));
                    self.transitions.insert(tr);
                }
            }
            Some(TimeBound {
                op: op @ (CmpOp::Le | CmpOp::Lt),
                ns,
            }) => {
                let new_exp = ts
                    .saturating_add(ns)
                    .saturating_add(u64::from(op == CmpOp::Le));
                if let Some(BoundTimestamps::Single(old_ts)) = self.active.get_mut(&b) {
                    if *old_ts != ts {
                        let old_exp = old_ts
                            .saturating_add(ns)
                            .saturating_add(u64::from(op == CmpOp::Le));
                        self.expiries.remove(&(old_exp, b.clone()));
                        *old_ts = ts;
                        self.expiries.insert((new_exp, b));
                    }
                } else {
                    self.active.insert(b.clone(), BoundTimestamps::Single(ts));
                    self.expiries.insert((new_exp, b));
                }
            }
            Some(TimeBound { op: CmpOp::Eq, ns }) => {
                match self.active.entry(b) {
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(BoundTimestamps::Many(vec![ts]));
                    }
                    std::collections::btree_map::Entry::Occupied(mut e) => {
                        if let BoundTimestamps::Many(v) = e.get_mut()
                            && v.last().copied() != Some(ts)
                        {
                            v.push(ts);
                        }
                    }
                }
                self.transitions.insert(ts.saturating_add(ns));
                self.transitions
                    .insert(ts.saturating_add(ns).saturating_add(1));
            }
            Some(TimeBound { op: CmpOp::Ne, .. }) => {
                // Parser rejects `!=` as a duration bound.
            }
        }
        is_first
    }

    fn remove(&mut self, b: &Bindings, bound: Option<TimeBound>) {
        if let Some(removed) = self.active.remove(b)
            && let Some(TimeBound {
                op: op @ (CmpOp::Le | CmpOp::Lt),
                ns,
            }) = bound
            && let BoundTimestamps::Single(old_ts) = removed
        {
            let old_exp = old_ts
                .saturating_add(ns)
                .saturating_add(u64::from(op == CmpOp::Le));
            self.expiries.remove(&(old_exp, b.clone()));
        }
    }

    fn prune_expired(&mut self, now: u64, bound: Option<TimeBound>) {
        while self.transitions.first().is_some_and(|&t| t <= now) {
            self.transitions.pop_first();
        }
        match bound {
            Some(TimeBound {
                op: CmpOp::Le | CmpOp::Lt,
                ..
            }) => {
                while let Some(&(exp, _)) = self.expiries.first() {
                    if exp <= now {
                        let (_, b) = self.expiries.pop_first().unwrap();
                        self.active.remove(&b);
                    } else {
                        break;
                    }
                }
            }
            Some(TimeBound { op: CmpOp::Eq, ns }) => {
                let mut empty_keys = Vec::new();
                for (b, tss) in &mut self.active {
                    if let BoundTimestamps::Many(v) = tss {
                        v.retain(|&ts| ts.saturating_add(ns) >= now);
                        if v.is_empty() {
                            empty_keys.push(b.clone());
                        }
                    }
                }
                for b in empty_keys {
                    self.active.remove(&b);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug)]
struct ActiveState {
    /// Active duration-bearing intervals: `(bindings, start_ns, end_ns)`.
    intervals: Vec<(Bindings, u64, u64)>,
}

impl ActiveState {
    fn new() -> Self {
        Self {
            intervals: Vec::new(),
        }
    }

    fn record(&mut self, b: Bindings, start_ns: u64, end_ns: u64) {
        if end_ns > start_ns {
            self.intervals.push((b, start_ns, end_ns));
        }
    }

    fn prune_ended_before(&mut self, now: u64) {
        self.intervals.retain(|(_, _, end)| *end > now);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct FalseSpan {
    /// Latest timestamp at which the inner formula was known to be false (or stopped being false).
    last_false_until_ns: Option<u64>,
    /// Whether the inner formula is currently false at `last_ns`.
    currently_false: bool,
}

impl FalseSpan {
    fn update(&mut self, inner_holds: bool, now: u64, continuous: bool) {
        if inner_holds {
            if self.currently_false {
                self.currently_false = false;
                if continuous {
                    self.last_false_until_ns =
                        Some(self.last_false_until_ns.map_or(now, |prev| prev.max(now)));
                }
            }
        } else {
            self.currently_false = true;
            self.last_false_until_ns =
                Some(self.last_false_until_ns.map_or(now, |prev| prev.max(now)));
        }
    }

    fn eval_holds(
        &self,
        now: u64,
        duration_ns: Option<u64>,
        rule_id: &str,
        node_id: usize,
        dists: &mut Vec<(String, u64)>,
    ) -> bool {
        if self.currently_false {
            if let Some(d) = duration_ns {
                dists.push((format!("{rule_id}:historically#{node_id}"), d));
            }
            return false;
        }
        match duration_ns {
            None => self.last_false_until_ns.is_none(),
            Some(d) => {
                let base = self.last_false_until_ns.unwrap_or(0);
                let elapsed = now.saturating_sub(base);
                let slack = d.saturating_sub(elapsed);
                dists.push((format!("{rule_id}:historically#{node_id}"), slack));
                elapsed >= d
            }
        }
    }
}

#[derive(Clone, Debug)]
struct HistoricallyState {
    /// Scalar state when `inner` has no variables.
    ground: FalseSpan,
    /// Per-binding state when `inner` is `Not(sub)` with variables.
    /// Absent bindings have never been false.
    per_binding: BTreeMap<Bindings, FalseSpan>,
    /// Bindings whose `FalseSpan.currently_false` is true.
    currently_false_keys: BTreeSet<Bindings>,
    /// Future dense-time transition timestamps for per-binding duration bounds.
    transitions: BTreeSet<u64>,
}

impl HistoricallyState {
    fn new() -> Self {
        Self {
            ground: FalseSpan::default(),
            per_binding: BTreeMap::new(),
            currently_false_keys: BTreeSet::new(),
            transitions: BTreeSet::new(),
        }
    }

    fn update_ground(&mut self, inner_holds: bool, now: u64, continuous: bool) -> bool {
        let was_false = self.ground.currently_false;
        self.ground.update(inner_holds, now, continuous);
        was_false != self.ground.currently_false
    }

    fn update_negated_bindings(
        &mut self,
        violating: &[Bindings],
        now: u64,
        continuous: bool,
        duration_ns: Option<u64>,
    ) -> bool {
        let mut flipped = false;
        let active_now: BTreeSet<Bindings> = violating.iter().cloned().collect();
        // Flip bindings that are no longer violating back to true.
        let prev_false: Vec<Bindings> = self.currently_false_keys.iter().cloned().collect();
        for b in prev_false {
            if !active_now.contains(&b) {
                if let Some(span) = self.per_binding.get_mut(&b) {
                    span.update(true, now, continuous);
                    if let (Some(d), Some(base)) = (duration_ns, span.last_false_until_ns) {
                        self.transitions.insert(base.saturating_add(d));
                    }
                }
                self.currently_false_keys.remove(&b);
                flipped = true;
            }
        }
        // Mark newly/still violating bindings as false.
        for b in active_now {
            let span = self.per_binding.entry(b.clone()).or_default();
            let was_false = span.currently_false;
            span.update(false, now, continuous);
            if !continuous && let Some(d) = duration_ns {
                self.transitions.insert(now.saturating_add(d));
            }
            if !was_false {
                self.currently_false_keys.insert(b);
                flipped = true;
            }
        }
        flipped
    }

    fn prune_transitions(&mut self, now: u64) {
        while self.transitions.first().is_some_and(|&t| t <= now) {
            self.transitions.pop_first();
        }
    }
}

#[derive(Clone, Debug)]
struct RuleState {
    rule: CompiledRule,
    once: Vec<OnceState>,
    since: Vec<SinceState>,
    active: Vec<ActiveState>,
    historically: Vec<HistoricallyState>,
    within_pending: BTreeMap<Bindings, u64>,
    within_expiries: BTreeSet<(u64, Bindings)>,
    reached: bool,
    violated: Option<(u64, String)>,
}

impl RuleState {
    fn new(rule: CompiledRule) -> Self {
        let once = (0..rule.once_slots).map(|_| OnceState::new()).collect();
        let since = (0..rule.since_slots).map(|_| SinceState::new()).collect();
        let active = (0..rule.active_slots).map(|_| ActiveState::new()).collect();
        let historically = (0..rule.historically_slots)
            .map(|_| HistoricallyState::new())
            .collect();
        Self {
            rule,
            once,
            since,
            active,
            historically,
            within_pending: BTreeMap::new(),
            within_expiries: BTreeSet::new(),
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
    schemas: BTreeMap<String, EventSchema>,
    referenced_schemas: Vec<EventPattern>,
    schema_counts: BTreeMap<String, u64>,
    event_counts: BTreeMap<String, u64>,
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
        let mut referenced_schemas = Vec::new();
        let mut schema_counts = BTreeMap::new();
        for schema in compiled.referenced_schemas() {
            schema_counts.insert(schema.clone(), 0);
            referenced_schemas.push(EventPattern {
                kind: schema,
                preds: Vec::new(),
            });
        }
        Self {
            rules,
            rule_index,
            schemas: compiled.events.clone(),
            referenced_schemas,
            schema_counts,
            event_counts: BTreeMap::new(),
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

    /// Record a rule-evaluation error (malformed payload, dropped events, unknown registration kind).
    pub fn record_error(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }

    /// Number of recorded rule-evaluation errors.
    pub fn error_count(&self) -> usize {
        self.errors.len()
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
        *self.event_counts.entry(event.kind.clone()).or_insert(0) += 1;
        if let Some(schema) = self.schemas.get(&event.kind) {
            for (attr, val) in &event.attrs {
                if let Some(&expected) = schema.attrs.get(attr)
                    && !expected.matches(val)
                {
                    self.errors.push(format!(
                        "event `{}` at {}ns attribute `{attr}` has type `{}` (schema declares `{}`)",
                        event.kind,
                        event.time_ns,
                        val.type_name(),
                        expected.as_str()
                    ));
                }
            }
        }
        for pat in &self.referenced_schemas {
            if pat.matches_kind(&event.kind) {
                *self.schema_counts.entry(pat.kind.clone()).or_insert(0) += 1;
            }
        }
        let prev = self.last_ns;
        let now = event.time_ns.max(prev);
        self.last_ns = now;

        for idx in 0..self.rules.len() {
            if self.rules[idx].violated.is_some() {
                continue;
            }
            self.step_rule(idx, event, prev, now);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn advance_dense_time(
        &mut self,
        idx: usize,
        formula: &PastFormula,
        eval_mode: RuleMode,
        rule_id: &str,
        from_ns: u64,
        limit_ns: u64,
        inclusive: bool,
    ) -> bool {
        let mut cur = from_ns;
        while let Some(next_t) =
            next_dense_transition(formula, &self.rules[idx], cur, limit_ns, inclusive)
        {
            cur = next_t;
            let mut novelties = Vec::new();
            let mut dists = Vec::new();
            update_past_states(
                formula,
                &mut self.rules[idx],
                None,
                cur,
                rule_id,
                &mut novelties,
                &mut dists,
            );
            let empty = Bindings::new();
            let matches = eval_past(
                formula,
                &self.rules[idx],
                None,
                cur,
                &empty,
                rule_id,
                &mut dists,
            );
            for (tag, slot) in novelties {
                self.note_novelty(rule_id, tag, slot);
            }
            for (k, d) in dists {
                self.record_distance(k, d);
            }
            if !matches.is_empty() {
                match eval_mode {
                    RuleMode::Never => {
                        let bs = format_bindings(&matches[0]);
                        let detail = if bs.is_empty() {
                            format!("temporal bound reached at {}", format_duration_ns(cur))
                        } else {
                            format!("temporal bound reached ({bs})")
                        };
                        for slot in 0..self.rules[idx].since.len() {
                            self.record_distance(format!("{rule_id}:since#{slot}"), 0);
                        }
                        for slot in 0..self.rules[idx].historically.len() {
                            self.record_distance(format!("{rule_id}:historically#{slot}"), 0);
                        }
                        self.note_novelty(rule_id, "violated", 0);
                        self.rules[idx].violated = Some((cur, detail));
                        return true;
                    }
                    RuleMode::Eventually => {
                        if !self.rules[idx].reached {
                            self.rules[idx].reached = true;
                            self.note_novelty(rule_id, "reached", 0);
                        }
                    }
                    RuleMode::Always => unreachable!("Always lowers to Never"),
                }
            }
            for act in &mut self.rules[idx].active {
                act.prune_ended_before(cur);
            }
            prune_past_states(formula, &mut self.rules[idx], cur);
        }
        false
    }

    fn step_rule(&mut self, idx: usize, event: &Event, prev_ns: u64, now: u64) {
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
                let expired = self.rules[idx]
                    .within_expiries
                    .first()
                    .and_then(|(t_start, b)| {
                        let deadline_at = t_start.saturating_add(deadline_ns);
                        if now > deadline_at {
                            Some((b.clone(), deadline_at))
                        } else {
                            None
                        }
                    });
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
                    Some(event),
                    now,
                    &rule_id,
                    &mut novelties,
                    &mut dists,
                );
                update_past_states(
                    &target,
                    &mut self.rules[idx],
                    Some(event),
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
                    Some(event),
                    now,
                    &empty,
                    &rule_id,
                    &mut dists,
                );
                for b in triggers {
                    if let std::collections::btree_map::Entry::Vacant(e) =
                        self.rules[idx].within_pending.entry(b.clone())
                    {
                        e.insert(now);
                        self.rules[idx].within_expiries.insert((now, b));
                        novelties.push(("within_open", 0usize));
                        dists.push((format!("{rule_id}:within"), deadline_ns));
                    }
                }

                // 4. Evaluate target against active pending obligations -> discharge matches.
                if !self.rules[idx].within_pending.is_empty() {
                    if let PastFormula::Atom(pat) = &target {
                        // Fast path: evaluate `target` atom once; skip scanning pending map if event doesn't match.
                        let target_matches = eval_atom(pat, event, &empty, &rule_id, &mut dists);
                        for tb in target_matches {
                            if let Some(t_start) = self.rules[idx].within_pending.remove(&tb) {
                                self.rules[idx].within_expiries.remove(&(t_start, tb));
                                let elapsed = now.saturating_sub(t_start);
                                dists.push((
                                    format!("{rule_id}:within"),
                                    deadline_ns.saturating_sub(elapsed),
                                ));
                                novelties.push(("within_discharge", 0usize));
                            } else {
                                // `tb` may bind a subset/superset of pending keys; check compatible keys.
                                let compat: Vec<(Bindings, u64)> = self.rules[idx]
                                    .within_pending
                                    .iter()
                                    .filter(|(b, _)| merge_compatible(b, &tb).is_some())
                                    .map(|(k, &v)| (k.clone(), v))
                                    .collect();
                                for (b, t_start) in compat {
                                    self.rules[idx].within_pending.remove(&b);
                                    self.rules[idx].within_expiries.remove(&(t_start, b));
                                    let elapsed = now.saturating_sub(t_start);
                                    dists.push((
                                        format!("{rule_id}:within"),
                                        deadline_ns.saturating_sub(elapsed),
                                    ));
                                    novelties.push(("within_discharge", 0usize));
                                }
                            }
                        }
                    } else {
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
                                Some(event),
                                now,
                                &b,
                                &rule_id,
                                &mut dists,
                            );
                            if !matched.is_empty() {
                                self.rules[idx].within_pending.remove(&b);
                                self.rules[idx].within_expiries.remove(&(t_start, b));
                                novelties.push(("within_discharge", 0usize));
                            }
                        }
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
                // 1. Advance dense-time transitions strictly before `now` (active ends, since/historically bounds).
                if now > prev_ns
                    && self
                        .advance_dense_time(idx, &formula, eval_mode, &rule_id, prev_ns, now, false)
                {
                    return;
                }
                if eval_mode == RuleMode::Never
                    && let Some((at_ns, slot, detail)) =
                        check_since_pre_expiry(&formula, &self.rules[idx], now)
                {
                    self.record_distance(format!("{rule_id}:since#{slot}"), 0);
                    self.note_novelty(&rule_id, "violated", slot);
                    self.rules[idx].violated = Some((at_ns, detail));
                    return;
                }

                // 2. Update stateful past operators for the current event.
                let mut novelties = Vec::new();
                let mut dists = Vec::new();
                update_past_states(
                    &formula,
                    &mut self.rules[idx],
                    Some(event),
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
                    Some(event),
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
        let prev_ns = self.last_ns;
        let final_ns = end_ns.max(prev_ns);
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
                    if let Some((t_start, b)) = self.rules[idx].within_expiries.first().cloned() {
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
                CompiledFormula::Formula(formula) => {
                    if self.advance_dense_time(
                        idx, &formula, eval_mode, &rule_id, prev_ns, final_ns, true,
                    ) {
                        continue;
                    }
                    if eval_mode == RuleMode::Never {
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
                            // Record end-of-trace distances for all `since` / `historically` slots.
                            collect_end_distances(
                                &formula,
                                &self.rules[idx],
                                final_ns,
                                &rule_id,
                                &mut dists,
                            );
                            for (k, d) in dists {
                                self.record_distance(k, d);
                            }
                        }
                    }
                }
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
            schema_counts: self.schema_counts.clone(),
            event_counts: self.event_counts.clone(),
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
                    op: op @ (CmpOp::Ge | CmpOp::Gt),
                    ns,
                }),
            ..
        } => {
            let mut best: Option<(u64, usize, String)> = None;
            for (b, tss) in &state.since[*node_id].active {
                let Some(t_start) = tss.earliest() else {
                    continue;
                };
                let deadline_at = t_start
                    .saturating_add(*ns)
                    .saturating_add(u64::from(*op == CmpOp::Gt));
                if now > deadline_at && best.as_ref().is_none_or(|(prev, _, _)| deadline_at < *prev)
                {
                    best = Some((
                        deadline_at,
                        *node_id,
                        format!(
                            "elapsed {} {} ({})",
                            op.as_str(),
                            format_duration_ns(*ns),
                            format_bindings(b)
                        ),
                    ));
                }
            }
            best
        }
        PastFormula::Or(a, b) => {
            match (
                check_since_pre_expiry(a, state, now),
                check_since_pre_expiry(b, state, now),
            ) {
                (Some(x), Some(y)) => Some(if x.0 <= y.0 { x } else { y }),
                (x, y) => x.or(y),
            }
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
            let mut best: Option<(u64, usize, String)> = None;
            for (b, tss) in &state.since[*node_id].active {
                let Some(t_start) = tss.earliest() else {
                    continue;
                };
                let elapsed = final_ns.saturating_sub(t_start);
                let slack = ns.saturating_sub(elapsed);
                dists.push((format!("{rule_id}:since#{node_id}"), slack));
                if op.matches_u64(elapsed, *ns) {
                    let at_ns = t_start
                        .saturating_add(*ns)
                        .saturating_add(u64::from(*op == CmpOp::Gt))
                        .min(final_ns);
                    if best.as_ref().is_none_or(|(prev, _, _)| at_ns < *prev) {
                        best = Some((
                            at_ns,
                            *node_id,
                            format!(
                                "elapsed {} {} {} at trace end ({})",
                                format_duration_ns(elapsed),
                                op.as_str(),
                                format_duration_ns(*ns),
                                format_bindings(b)
                            ),
                        ));
                    }
                }
            }
            best
        }
        PastFormula::Or(a, b) => {
            match (
                check_since_end_expiry(a, state, final_ns, rule_id, dists),
                check_since_end_expiry(b, state, final_ns, rule_id, dists),
            ) {
                (Some(x), Some(y)) => Some(if x.0 <= y.0 { x } else { y }),
                (x, y) => x.or(y),
            }
        }
        _ => None,
    }
}

fn collect_end_distances(
    formula: &PastFormula,
    state: &RuleState,
    final_ns: u64,
    rule_id: &str,
    dists: &mut Vec<(String, u64)>,
) {
    match formula {
        PastFormula::Atom(_) | PastFormula::Active { .. } => {}
        PastFormula::Not(inner) | PastFormula::Once { inner, .. } => {
            collect_end_distances(inner, state, final_ns, rule_id, dists);
        }
        PastFormula::And(a, b) | PastFormula::Or(a, b) => {
            collect_end_distances(a, state, final_ns, rule_id, dists);
            collect_end_distances(b, state, final_ns, rule_id, dists);
        }
        PastFormula::Since {
            node_id,
            hold,
            trigger,
            bound,
        } => {
            collect_end_distances(hold, state, final_ns, rule_id, dists);
            collect_end_distances(trigger, state, final_ns, rule_id, dists);
            if let Some(TimeBound {
                op: CmpOp::Ge | CmpOp::Gt,
                ns,
            }) = bound
            {
                for tss in state.since[*node_id].active.values() {
                    if let Some(t_start) = tss.earliest() {
                        let elapsed = final_ns.saturating_sub(t_start);
                        dists.push((
                            format!("{rule_id}:since#{node_id}"),
                            ns.saturating_sub(elapsed),
                        ));
                    }
                }
            }
        }
        PastFormula::Historically {
            node_id,
            inner,
            duration_ns,
        } => {
            collect_end_distances(inner, state, final_ns, rule_id, dists);
            if let Some(d) = duration_ns {
                let h = &state.historically[*node_id];
                if inner.has_vars() {
                    for span in h.per_binding.values() {
                        let slack = if span.currently_false {
                            *d
                        } else {
                            let elapsed =
                                final_ns.saturating_sub(span.last_false_until_ns.unwrap_or(0));
                            d.saturating_sub(elapsed)
                        };
                        dists.push((format!("{rule_id}:historically#{node_id}"), slack));
                    }
                } else {
                    let slack = if h.ground.currently_false {
                        *d
                    } else {
                        let elapsed =
                            final_ns.saturating_sub(h.ground.last_false_until_ns.unwrap_or(0));
                        d.saturating_sub(elapsed)
                    };
                    dists.push((format!("{rule_id}:historically#{node_id}"), slack));
                }
            }
        }
    }
}

fn next_dense_transition(
    formula: &PastFormula,
    state: &RuleState,
    after_ns: u64,
    limit_ns: u64,
    inclusive: bool,
) -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut consider = |cand: u64| {
        let in_window = cand > after_ns
            && if inclusive {
                cand <= limit_ns
            } else {
                cand < limit_ns
            };
        if in_window {
            best = Some(best.map_or(cand, |b| b.min(cand)));
        }
    };
    collect_dense_transitions(formula, state, after_ns, &mut consider);
    best
}

fn collect_dense_transitions(
    formula: &PastFormula,
    state: &RuleState,
    after_ns: u64,
    consider: &mut impl FnMut(u64),
) {
    match formula {
        PastFormula::Atom(_) => {}
        PastFormula::Active { node_id, .. } => {
            for (_, _, end_ns) in &state.active[*node_id].intervals {
                consider(*end_ns);
            }
        }
        PastFormula::Not(inner) => collect_dense_transitions(inner, state, after_ns, consider),
        PastFormula::And(a, b) | PastFormula::Or(a, b) => {
            collect_dense_transitions(a, state, after_ns, consider);
            collect_dense_transitions(b, state, after_ns, consider);
        }
        PastFormula::Once {
            node_id,
            inner,
            bound,
        } => {
            collect_dense_transitions(inner, state, after_ns, consider);
            if let Some(TimeBound { op, .. }) = bound {
                let os = &state.once[*node_id];
                match op {
                    CmpOp::Le | CmpOp::Lt => {
                        if let Some(&(exp, _)) = os.expiries.first() {
                            consider(exp);
                        }
                    }
                    CmpOp::Ge | CmpOp::Gt | CmpOp::Eq => {
                        if let Some(&tr) = os
                            .transitions
                            .range((Bound::Excluded(after_ns), Bound::Unbounded))
                            .next()
                        {
                            consider(tr);
                        }
                    }
                    CmpOp::Ne => {}
                }
            }
        }
        PastFormula::Since {
            node_id,
            hold,
            trigger,
            bound,
        } => {
            collect_dense_transitions(hold, state, after_ns, consider);
            collect_dense_transitions(trigger, state, after_ns, consider);
            if let Some(TimeBound { op, .. }) = bound {
                let ss = &state.since[*node_id];
                match op {
                    CmpOp::Le | CmpOp::Lt => {
                        if let Some(&(exp, _)) = ss.expiries.first() {
                            consider(exp);
                        }
                    }
                    CmpOp::Ge | CmpOp::Gt | CmpOp::Eq => {
                        if let Some(&tr) = ss
                            .transitions
                            .range((Bound::Excluded(after_ns), Bound::Unbounded))
                            .next()
                        {
                            consider(tr);
                        }
                    }
                    CmpOp::Ne => {}
                }
            }
        }
        PastFormula::Historically {
            node_id,
            inner,
            duration_ns,
        } => {
            collect_dense_transitions(inner, state, after_ns, consider);
            if let Some(d) = duration_ns {
                let h = &state.historically[*node_id];
                if inner.has_vars() {
                    consider(*d);
                    if let Some(&tr) = h
                        .transitions
                        .range((Bound::Excluded(after_ns), Bound::Unbounded))
                        .next()
                    {
                        consider(tr);
                    }
                } else if !h.ground.currently_false {
                    let base = h.ground.last_false_until_ns.unwrap_or(0);
                    consider(base.saturating_add(*d));
                }
            }
        }
    }
}

fn prune_past_states(formula: &PastFormula, state: &mut RuleState, now: u64) {
    match formula {
        PastFormula::Atom(_) | PastFormula::Active { .. } => {}
        PastFormula::Not(a) => prune_past_states(a, state, now),
        PastFormula::Historically { node_id, inner, .. } => {
            prune_past_states(inner, state, now);
            state.historically[*node_id].prune_transitions(now);
        }
        PastFormula::And(a, b) | PastFormula::Or(a, b) => {
            prune_past_states(a, state, now);
            prune_past_states(b, state, now);
        }
        PastFormula::Once {
            node_id,
            inner,
            bound,
        } => {
            prune_past_states(inner, state, now);
            state.once[*node_id].prune_expired(now, *bound);
        }
        PastFormula::Since {
            node_id,
            hold,
            trigger,
            bound,
        } => {
            prune_past_states(hold, state, now);
            prune_past_states(trigger, state, now);
            state.since[*node_id].prune_expired(now, *bound);
        }
    }
}

fn update_past_states(
    formula: &PastFormula,
    state: &mut RuleState,
    event: Option<&Event>,
    now: u64,
    rule_id: &str,
    novelties: &mut Vec<(&'static str, usize)>,
    dists: &mut Vec<(String, u64)>,
) {
    match formula {
        PastFormula::Atom(_) => {}
        PastFormula::Active { node_id, pattern } => {
            if let Some(ev) = event
                && ev.duration_ns > 0
            {
                let empty = Bindings::new();
                let matched = eval_atom(pattern, ev, &empty, rule_id, dists);
                let end_ns = now.saturating_add(ev.duration_ns);
                for b in matched {
                    state.active[*node_id].record(b, now, end_ns);
                    novelties.push(("active_start", *node_id));
                }
            }
        }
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
            state.once[*node_id].prune_expired(now, *bound);
            let empty = Bindings::new();
            let matched = eval_past(inner, state, event, now, &empty, rule_id, dists);
            for b in matched {
                if state.once[*node_id].record(b, now, *bound) {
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
            state.since[*node_id].prune_expired(now, *bound);

            // 1. Check hold for all currently active obligations.
            let skip_hold_scan = match hold.as_ref() {
                PastFormula::Not(sub) => match sub.as_ref() {
                    PastFormula::Atom(pat) => event.is_none_or(|ev| !pat.matches_kind(&ev.kind)),
                    _ => false,
                },
                _ => false,
            };
            if !skip_hold_scan && !state.since[*node_id].active.is_empty() {
                let active_list: Vec<(Bindings, Option<u64>)> = state.since[*node_id]
                    .active
                    .iter()
                    .map(|(k, v)| (k.clone(), v.earliest()))
                    .collect();
                for (b, earliest) in active_list {
                    if let (
                        Some(t_start),
                        Some(TimeBound {
                            op: CmpOp::Ge | CmpOp::Gt,
                            ns,
                        }),
                    ) = (earliest, bound)
                    {
                        let slack = ns.saturating_sub(now.saturating_sub(t_start));
                        dists.push((format!("{rule_id}:since#{node_id}"), slack));
                    }
                    let held = eval_past(hold, state, event, now, &b, rule_id, dists);
                    if held.is_empty() {
                        state.since[*node_id].remove(&b, *bound);
                        novelties.push(("since_discharge", *node_id));
                    }
                }
            }

            // 2. Evaluate trigger -> open or refresh obligations.
            let empty = Bindings::new();
            let triggered = eval_past(trigger, state, event, now, &empty, rule_id, dists);
            for b in triggered {
                if state.since[*node_id].record_trigger(b, now, *bound) {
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
        PastFormula::Historically {
            node_id,
            inner,
            duration_ns,
        } => {
            update_past_states(inner, state, event, now, rule_id, novelties, dists);
            state.historically[*node_id].prune_transitions(now);
            let continuous = inner.has_continuous_state();
            let empty = Bindings::new();
            let flipped = if inner.has_vars() {
                // Compile-time check guarantees `inner` is `Not(sub)` when it has variables.
                let PastFormula::Not(sub) = inner.as_ref() else {
                    unreachable!("historically with variables requires inner `not ...`");
                };
                let violating = eval_past(sub, state, event, now, &empty, rule_id, dists);
                state.historically[*node_id].update_negated_bindings(
                    &violating,
                    now,
                    continuous,
                    *duration_ns,
                )
            } else {
                let inner_holds =
                    !eval_past(inner, state, event, now, &empty, rule_id, dists).is_empty();
                state.historically[*node_id].update_ground(inner_holds, now, continuous)
            };
            if flipped {
                novelties.push(("historically_flip", *node_id));
            }
        }
    }
}

fn eval_past(
    formula: &PastFormula,
    state: &RuleState,
    event: Option<&Event>,
    now: u64,
    ctx: &Bindings,
    rule_id: &str,
    dists: &mut Vec<(String, u64)>,
) -> Vec<Bindings> {
    match formula {
        PastFormula::Atom(pat) => match event {
            Some(ev) => eval_atom(pat, ev, ctx, rule_id, dists),
            None => Vec::new(),
        },
        PastFormula::Active { node_id, .. } => {
            let mut out = Vec::new();
            for (b, start_ns, end_ns) in &state.active[*node_id].intervals {
                if *start_ns <= now
                    && now < *end_ns
                    && let Some(merged) = merge_compatible(ctx, b)
                    && !out.contains(&merged)
                {
                    out.push(merged);
                }
            }
            out
        }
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
        PastFormula::Once { node_id, bound, .. } => state.once[*node_id].eval(ctx, now, *bound),
        PastFormula::Since { node_id, bound, .. } => {
            let active = &state.since[*node_id].active;
            if let Some(tss) = active.get(ctx) {
                if let (
                    Some(t_start),
                    Some(TimeBound {
                        op: CmpOp::Ge | CmpOp::Gt,
                        ns,
                    }),
                ) = (tss.earliest(), bound)
                {
                    let elapsed = now.saturating_sub(t_start);
                    let slack = ns.saturating_sub(elapsed);
                    dists.push((format!("{rule_id}:since#{node_id}"), slack));
                }
                return if tss.matches(now, *bound) {
                    vec![ctx.clone()]
                } else {
                    Vec::new()
                };
            }
            let mut out = Vec::new();
            for (active_b, tss) in active {
                let Some(merged) = merge_compatible(ctx, active_b) else {
                    continue;
                };
                if let (
                    Some(t_start),
                    Some(TimeBound {
                        op: CmpOp::Ge | CmpOp::Gt,
                        ns,
                    }),
                ) = (tss.earliest(), bound)
                {
                    let elapsed = now.saturating_sub(t_start);
                    let slack = ns.saturating_sub(elapsed);
                    dists.push((format!("{rule_id}:since#{node_id}"), slack));
                }
                if tss.matches(now, *bound) && !out.contains(&merged) {
                    out.push(merged);
                }
            }
            out
        }
        PastFormula::Historically {
            node_id,
            inner,
            duration_ns,
        } => {
            let h = &state.historically[*node_id];
            if inner.has_vars() {
                // Check if any recorded false span is compatible with `ctx`.
                if let Some(span) = h.per_binding.get(ctx) {
                    return if span.eval_holds(now, *duration_ns, rule_id, *node_id, dists) {
                        vec![ctx.clone()]
                    } else {
                        Vec::new()
                    };
                }
                // Check subset/superset compatible bindings in `per_binding`.
                let mut worst: Option<FalseSpan> = None;
                for (rec_b, span) in &h.per_binding {
                    if merge_compatible(ctx, rec_b).is_some() {
                        worst = Some(match worst {
                            None => *span,
                            Some(prev) => FalseSpan {
                                currently_false: prev.currently_false || span.currently_false,
                                last_false_until_ns: match (
                                    prev.last_false_until_ns,
                                    span.last_false_until_ns,
                                ) {
                                    (Some(a), Some(b)) => Some(a.max(b)),
                                    (a, b) => a.or(b),
                                },
                            },
                        });
                    }
                }
                let span = worst.unwrap_or_default();
                if span.eval_holds(now, *duration_ns, rule_id, *node_id, dists) {
                    vec![ctx.clone()]
                } else {
                    Vec::new()
                }
            } else if h
                .ground
                .eval_holds(now, *duration_ns, rule_id, *node_id, dists)
            {
                vec![ctx.clone()]
            } else {
                Vec::new()
            }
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
    if !pat.matches_kind(&event.kind) {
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
            .filter(|(k, _)| k.as_str() != "patina.cond")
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
