//! Composable Patina environment generator and `Gen<(W, PatinaEnv)>` joint search
//! combinator supporting workload-only, environment-only, and joint mutations.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use ephyra::{Gen, Source};
use patina_batch_proto::BatchRequest;

/// Deterministic Patina execution environment searched jointly alongside a workload `W`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatinaEnv {
    /// Patina deterministic execution seed (`--seed` / `BatchRequest::seed`).
    pub env_seed: u64,
    /// Enabled fault classes (`--faults`, e.g. `["disk", "net", "buggify"]`).
    pub fault_classes: Vec<String>,
    /// Per-request numeric fault rate overrides (`KEY=VAL`, e.g. `"fs-error-permille" => 50`).
    pub fault_rates: BTreeMap<String, u32>,
    /// Per-request named `buggify:LABEL=PERMILLE` overrides (`0..=1000`).
    pub buggify: BTreeMap<String, u32>,
    /// Optional per-request lean-log override.
    pub lean_log: Option<bool>,
}

impl PatinaEnv {
    /// Convert this environment + workload CLI `args` into a `BatchRequest`.
    pub fn to_batch_request(&self, args: Vec<String>) -> BatchRequest {
        let faults = self
            .fault_rates
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        BatchRequest {
            id: None,
            seed: Some(self.env_seed),
            args,
            out: None,
            coverage: None,
            fault_classes: self.fault_classes.clone(),
            faults,
            buggify: self.buggify.clone(),
            lean_log: self.lean_log,
            no_mark_virgin: false,
        }
    }

    /// Convert this environment + workload CLI `args` into a `BatchRequest` with an explicit `id`.
    pub fn to_batch_request_with_id(&self, id: u64, args: Vec<String>) -> BatchRequest {
        let mut req = self.to_batch_request(args);
        req.id = Some(id);
        req
    }
}

/// Configuration describing the space of valid [`PatinaEnv`] values to search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatinaEnvSpec {
    /// Candidate fault classes that may be toggled on/off per execution.
    pub fault_classes: Vec<String>,
    /// Candidate fault rate keys and their inclusive `[min, max]` ranges.
    pub fault_rate_bounds: BTreeMap<String, (u32, u32)>,
    /// Candidate named `buggify` labels that may be activated with permille probabilities.
    pub buggify_labels: Vec<String>,
    /// Maximum permille probability drawn for any `buggify` label (clamped to `1000`).
    pub max_buggify_permille: u32,
    /// Optional fixed `lean_log` override attached to generated environments.
    pub lean_log: Option<bool>,
}

impl Default for PatinaEnvSpec {
    fn default() -> Self {
        Self {
            fault_classes: Vec::new(),
            fault_rate_bounds: BTreeMap::new(),
            buggify_labels: Vec::new(),
            max_buggify_permille: 500,
            lean_log: None,
        }
    }
}

impl PatinaEnvSpec {
    /// Allow toggling `class` (e.g. `"disk"`, `"net"`, `"buggify"`).
    pub fn with_fault_class(mut self, class: impl Into<String>) -> Self {
        let c = class.into();
        if !self.fault_classes.contains(&c) {
            self.fault_classes.push(c);
        }
        self
    }

    /// Allow varying fault rate `key` across `min..=max` (e.g. `"fs-error-permille"`, `0`, `100`).
    pub fn with_fault_rate(mut self, key: impl Into<String>, min: u32, max: u32) -> Self {
        self.fault_rate_bounds
            .insert(key.into(), (min, max.max(min)));
        self
    }

    /// Allow toggling/varying a named `buggify` label (`buggify:LABEL=P`).
    pub fn with_buggify_label(mut self, label: impl Into<String>) -> Self {
        let l = label.into();
        if !self.buggify_labels.contains(&l) {
            self.buggify_labels.push(l);
        }
        self
    }

    /// Set the upper permille bound for generated `buggify` probabilities.
    pub fn with_max_buggify_permille(mut self, max_permille: u32) -> Self {
        self.max_buggify_permille = max_permille.min(1000);
        self
    }

    /// Set the `lean_log` override applied to generated environments.
    pub fn with_lean_log(mut self, lean_log: Option<bool>) -> Self {
        self.lean_log = lean_log;
        self
    }

    /// Build a [`PatinaEnvGen`] from this specification.
    pub fn into_gen(self) -> PatinaEnvGen {
        PatinaEnvGen::new(self)
    }
}

/// Ephyra [`Gen`] for [`PatinaEnv`] with localized mutation, structural splicing, and shrinking.
#[derive(Clone, Debug)]
pub struct PatinaEnvGen {
    spec: PatinaEnvSpec,
}

impl PatinaEnvGen {
    /// Create a generator for the environment space described by `spec`.
    pub fn new(spec: PatinaEnvSpec) -> Self {
        Self { spec }
    }

    /// Access the underlying specification.
    pub fn spec(&self) -> &PatinaEnvSpec {
        &self.spec
    }

    fn draw_seed(g: &mut Source) -> u64 {
        // Favor small readable seeds half the time, full 64-bit seeds the rest.
        if g.bool_with(0.5) {
            g.int(1u64..=10_000)
        } else {
            g.int(1u64..=u64::MAX)
        }
    }

    fn draw_buggify_rate(&self, g: &mut Source) -> u32 {
        let hi = self.spec.max_buggify_permille.min(1000);
        if hi == 0 {
            return 0;
        }
        g.int(1u32..=hi)
    }
}

impl Gen for PatinaEnvGen {
    type Value = PatinaEnv;

    fn generate(&self, g: &mut Source) -> PatinaEnv {
        let env_seed = Self::draw_seed(g);
        let mut fault_classes = Vec::new();
        for c in &self.spec.fault_classes {
            if g.bool_with(0.4) {
                fault_classes.push(c.clone());
            }
        }
        let mut fault_rates = BTreeMap::new();
        for (k, &(lo, hi)) in &self.spec.fault_rate_bounds {
            if g.bool_with(0.5) {
                let v = if lo == hi { lo } else { g.int(lo..=hi) };
                fault_rates.insert(k.clone(), v);
            }
        }
        let mut buggify = BTreeMap::new();
        for label in &self.spec.buggify_labels {
            if g.bool_with(0.4) {
                buggify.insert(label.clone(), self.draw_buggify_rate(g));
            }
        }
        PatinaEnv {
            env_seed,
            fault_classes,
            fault_rates,
            buggify,
            lean_log: self.spec.lean_log,
        }
    }

    fn mutate(&self, value: &PatinaEnv, g: &mut Source) -> PatinaEnv {
        let mut out = value.clone();
        // Build list of applicable mutation arms so we only touch configured knobs.
        let mut arms = vec![0u8]; // 0 = perturb env_seed
        if !self.spec.fault_classes.is_empty() {
            arms.push(1);
        }
        if !self.spec.fault_rate_bounds.is_empty() {
            arms.push(2);
        }
        if !self.spec.buggify_labels.is_empty() {
            arms.push(3);
        }
        let choice = arms[g.index(arms.len())];
        match choice {
            0 => {
                // Local seed step or fresh seed draw.
                if g.bool_with(0.5) {
                    let delta = g.int(1u64..=16);
                    out.env_seed = out.env_seed.wrapping_add(delta).max(1);
                } else {
                    out.env_seed = Self::draw_seed(g);
                }
            }
            1 => {
                let idx = g.index(self.spec.fault_classes.len());
                let cls = &self.spec.fault_classes[idx];
                if let Some(pos) = out.fault_classes.iter().position(|x| x == cls) {
                    out.fault_classes.remove(pos);
                } else {
                    out.fault_classes.push(cls.clone());
                }
            }
            2 => {
                let idx = g.index(self.spec.fault_rate_bounds.len());
                let (k, &(lo, hi)) = self.spec.fault_rate_bounds.iter().nth(idx).unwrap();
                if out.fault_rates.contains_key(k) && g.bool_with(0.3) {
                    out.fault_rates.remove(k);
                } else {
                    let v = if lo == hi {
                        lo
                    } else if let Some(&cur) = out.fault_rates.get(k) {
                        let span = ((hi - lo) / 4).max(1);
                        let low = cur.saturating_sub(span).max(lo);
                        let high = cur.saturating_add(span).min(hi);
                        g.int(low..=high)
                    } else {
                        g.int(lo..=hi)
                    };
                    out.fault_rates.insert(k.clone(), v);
                }
            }
            3 => {
                let idx = g.index(self.spec.buggify_labels.len());
                let label = &self.spec.buggify_labels[idx];
                if out.buggify.contains_key(label) && g.bool_with(0.35) {
                    out.buggify.remove(label);
                } else {
                    out.buggify.insert(label.clone(), self.draw_buggify_rate(g));
                }
            }
            _ => unreachable!(),
        }
        out
    }

    fn splice(&self, a: &PatinaEnv, b: &PatinaEnv, g: &mut Source) -> Option<PatinaEnv> {
        let env_seed = if g.bool_with(0.5) {
            a.env_seed
        } else {
            b.env_seed
        };
        let mut fault_classes = Vec::new();
        for c in &self.spec.fault_classes {
            let in_a = a.fault_classes.contains(c);
            let in_b = b.fault_classes.contains(c);
            let take = match (in_a, in_b) {
                (true, true) => true,
                (false, false) => false,
                _ => g.bool_with(0.5),
            };
            if take {
                fault_classes.push(c.clone());
            }
        }
        let mut fault_rates = BTreeMap::new();
        for k in self.spec.fault_rate_bounds.keys() {
            let pick = if g.bool_with(0.5) {
                a.fault_rates.get(k)
            } else {
                b.fault_rates.get(k)
            };
            if let Some(&v) = pick {
                fault_rates.insert(k.clone(), v);
            }
        }
        let mut buggify = BTreeMap::new();
        for label in &self.spec.buggify_labels {
            let pick = if g.bool_with(0.5) {
                a.buggify.get(label)
            } else {
                b.buggify.get(label)
            };
            if let Some(&v) = pick {
                buggify.insert(label.clone(), v);
            }
        }
        Some(PatinaEnv {
            env_seed,
            fault_classes,
            fault_rates,
            buggify,
            lean_log: self.spec.lean_log,
        })
    }

    fn shrink(
        &self,
        value: &PatinaEnv,
        visitor: &mut dyn FnMut(PatinaEnv) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        // 1. Try dropping all faults first (clean environment).
        if !value.fault_classes.is_empty()
            || !value.fault_rates.is_empty()
            || !value.buggify.is_empty()
        {
            visitor(PatinaEnv {
                env_seed: value.env_seed,
                fault_classes: Vec::new(),
                fault_rates: BTreeMap::new(),
                buggify: BTreeMap::new(),
                lean_log: value.lean_log,
            })?;
        }
        // 2. Drop one fault class at a time.
        for i in 0..value.fault_classes.len() {
            let mut next = value.clone();
            next.fault_classes.remove(i);
            visitor(next)?;
        }
        // 3. Drop or halve individual fault rates.
        for (k, &v) in &value.fault_rates {
            let mut dropped = value.clone();
            dropped.fault_rates.remove(k);
            visitor(dropped)?;
            let lo = self.spec.fault_rate_bounds.get(k).map_or(0, |b| b.0);
            if v > lo {
                let mut halved = value.clone();
                halved.fault_rates.insert(k.clone(), lo + (v - lo) / 2);
                visitor(halved)?;
            }
        }
        // 4. Drop individual buggify overrides.
        for k in value.buggify.keys() {
            let mut dropped = value.clone();
            dropped.buggify.remove(k);
            visitor(dropped)?;
        }
        // 5. Shrink seed toward 1.
        if value.env_seed > 1 {
            let mut s1 = value.clone();
            s1.env_seed = 1;
            visitor(s1)?;
            if value.env_seed > 2 {
                let mut half = value.clone();
                half.env_seed = (value.env_seed / 2).max(1);
                visitor(half)?;
            }
        }
        ControlFlow::Continue(())
    }
}

/// Relative weights for workload-only, environment-only, and joint mutations in [`JointGen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MutationMix {
    /// Weight for mutating only the workload `W` (preserving `PatinaEnv`).
    pub workload_only: u32,
    /// Weight for mutating only `PatinaEnv` (preserving workload `W`).
    pub env_only: u32,
    /// Weight for mutating both `W` and `PatinaEnv` together.
    pub joint: u32,
}

impl Default for MutationMix {
    fn default() -> Self {
        Self {
            workload_only: 45,
            env_only: 35,
            joint: 20,
        }
    }
}

/// Composable joint generator `Gen<(W, PatinaEnv)>`.
///
/// Supports explicit workload-only, environment-only, and joint mutations, 2-parent structural
/// splicing (including cross-pairing `(w_a, env_b)`), and environment-first shrinking.
#[derive(Clone, Debug)]
pub struct JointGen<WG> {
    workload: WG,
    env: PatinaEnvGen,
    mix: MutationMix,
}

impl<WG> JointGen<WG> {
    /// Compose a workload generator `workload` with a [`PatinaEnvGen`].
    pub fn new(workload: WG, env: PatinaEnvGen) -> Self {
        Self {
            workload,
            env,
            mix: MutationMix::default(),
        }
    }

    /// Override the relative probabilities of workload-only, env-only, and joint mutations.
    pub fn with_mutation_mix(mut self, mix: MutationMix) -> Self {
        self.mix = mix;
        self
    }

    /// Access the inner workload generator.
    pub fn workload(&self) -> &WG {
        &self.workload
    }

    /// Access the inner environment generator.
    pub fn env(&self) -> &PatinaEnvGen {
        &self.env
    }
}

impl<WG> Gen for JointGen<WG>
where
    WG: Gen,
    WG::Value: Clone,
{
    type Value = (WG::Value, PatinaEnv);

    fn generate(&self, g: &mut Source) -> Self::Value {
        let w = self.workload.generate(g);
        let env = self.env.generate(g);
        (w, env)
    }

    fn mutate(&self, value: &Self::Value, g: &mut Source) -> Self::Value {
        let (w, env) = value;
        let total = self
            .mix
            .workload_only
            .saturating_add(self.mix.env_only)
            .saturating_add(self.mix.joint);
        if total == 0 {
            return (self.workload.mutate(w, g), self.env.mutate(env, g));
        }
        let roll = g.int(0u32..=(total - 1));
        if roll < self.mix.workload_only {
            (self.workload.mutate(w, g), env.clone())
        } else if roll < self.mix.workload_only + self.mix.env_only {
            (w.clone(), self.env.mutate(env, g))
        } else {
            (self.workload.mutate(w, g), self.env.mutate(env, g))
        }
    }

    fn splice(&self, a: &Self::Value, b: &Self::Value, g: &mut Source) -> Option<Self::Value> {
        let mode = g.int(0u8..=3);
        match mode {
            // Cross-pair workload A with environment B.
            0 => Some((a.0.clone(), b.1.clone())),
            // Cross-pair workload B with environment A.
            1 => Some((b.0.clone(), a.1.clone())),
            // Splice workloads, inherit/splice environment.
            2 => {
                let w = self
                    .workload
                    .splice(&a.0, &b.0, g)
                    .unwrap_or_else(|| a.0.clone());
                let env = self
                    .env
                    .splice(&a.1, &b.1, g)
                    .unwrap_or_else(|| b.1.clone());
                Some((w, env))
            }
            // Keep one workload, splice environments.
            _ => {
                let w = if g.bool_with(0.5) {
                    a.0.clone()
                } else {
                    b.0.clone()
                };
                let env = self
                    .env
                    .splice(&a.1, &b.1, g)
                    .unwrap_or_else(|| a.1.clone());
                Some((w, env))
            }
        }
    }

    fn shrink(
        &self,
        value: &Self::Value,
        visitor: &mut dyn FnMut(Self::Value) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        let (w, env) = value;
        // Shrink environment first so unnecessary faults disappear before shrinking workload.
        self.env
            .shrink(env, &mut |smaller_env| visitor((w.clone(), smaller_env)))?;
        self.workload
            .shrink(w, &mut |smaller_w| visitor((smaller_w, env.clone())))
    }
}
