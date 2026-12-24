//! Patina's SDK for Rust: state invariants, mark rare paths, and expose fault points to a
//! [Patina] run.
//!
//! Every call goes through one reserved system call that the Patina runtime answers. Outside
//! Patina the kernel answers `ENOSYS`; the first call learns that, and from then on every macro
//! is a load and a branch. There are no dependencies and no build flags, and on any target but
//! Linux x86_64 and aarch64 the crate compiles to the inert path, so code ships it
//! unconditionally. It works in `no_std`. The feature `compute` (off by default) adds the
//! hooks of compute points: see the module `compute`. The feature `enforce` (off by default)
//! panics outside Patina when [`always!`], [`AlwaysFamily::check`], [`unreachable!`], or
//! [`violation`] fails, while still recording violations into Patina's ledger under simulation.
//!
//! ```
//! fn commit(ledger: &mut Vec<u64>, entry: u64) {
//!     // A rare path, taken on seed-chosen evaluations under `patina run --faults buggify`.
//!     if patina_dst::buggify!("batch-commit") && !ledger.is_empty() {
//!         ledger.insert(ledger.len() - 1, entry);
//!     } else {
//!         ledger.push(entry);
//!     }
//!     patina_dst::always!(ledger.is_sorted(), "ledger-sorted", "after {entry}");
//!     patina_dst::sometimes!(ledger.len() > 4, "ledger-grew");
//! }
//! let mut l = vec![];
//! for e in 0..8 {
//!     commit(&mut l, e);
//! }
//! assert!(!patina_dst::is_simulated());
//! ```
//!
//! - [`always!`]: an invariant. Under Patina a failure ends the run with outcome `violation`
//!   and the message `label: detail`; the detail is formatted only on failure.
//!   [`unreachable!`] marks a point that must not be reached: reaching it is a violation,
//!   and a sweep does not list it as unmet when no run reaches it. [`violation`] is a failed
//!   `always` with a label computed at run time.
//! - [`sometimes!`], [`reachable!`]: coverage oracles, reported per run and folded by a sweep.
//! - [`buggify!`]: a fault point. False unless the run has
//!   `--faults buggify`; then a point is active in a quarter of runs and an active point fires on a
//!   quarter of its evaluations, decided from the seed and the label alone. `--fault
//!   buggify:LABEL=PERMILLE` forces one point's rate (`0`: off).
//! - [`knob!`]: a seed-chosen integer in a range; [`delay!`]: maybe sleep a seeded virtual
//!   time.
//! - [`mark`] names a point in the run's log; [`control`] makes a control call (`settle` ends
//!   the faults and waits for the machines to recover); [`is_simulated`].
//!
//! # Labels and sites
//!
//! A macro's label is a compile-time `&str` (a literal, a `const`, `concat!`). Each expansion
//! is a site: it keeps one static byte, so a passing assertion traps only the first time it is
//! evaluated (a `sometimes!` also the first time it holds), and it places a record in the ELF
//! section `patina_sites`, which the runtime reads before the program starts, so a site that
//! is never reached is still reported. Sites with one label and kind are one row of the run's
//! table, however many expansions share it. A check that runs for many dynamic instances keeps
//! one label and puts the instance in the detail ([`always_family!`]).
//!
//! [Patina]: https://github.com/JacobHayes/patina
#![no_std]

#[doc(hidden)]
pub mod __rt {
    pub use crate::sys::*;
}
mod sys;

#[cfg(feature = "compute")]
pub mod compute;

pub use sys::{InlineKind, RegisterError, Value, is_simulated, mark, quiet_begin, quiet_end};

#[cfg(feature = "std")]
pub use sys::{Observer, with_observer};

/// Run `f` inside a Patina quiet region so observation-only work (e.g. formatting or invariant
/// inspection) never perturbs the deterministic compute-point schedule. Outside Patina this simply
/// calls `f()`.
pub fn quiet<R>(f: impl FnOnce() -> R) -> R {
    sys::quiet_begin();
    struct End;
    impl Drop for End {
        fn drop(&mut self) {
            sys::quiet_end();
        }
    }
    let _end = End;
    f()
}

/// Emit a typed observation event (`event_type`, `attrs`) to the active simulation/test runtime
/// (in-process [`Observer`] or Patina `OP_EVENT`).
///
/// Outside simulation and without an in-process observer, this is a single atomic load no-op.
pub fn emit(event_type: &str, attrs: &[(&str, Value<'_>)]) {
    sys::emit_event(sys::KIND_EVENT, true, event_type, None, attrs);
}

/// Inline `always` rule: registers `never <id>{@patina.cond:false}` and emits `<id>` with
/// `@patina.cond = cond`. Under Patina, a `false` condition also records an SDK violation.
pub fn always(id: &str, cond: bool) {
    always_with(id, cond, &[]);
}

/// Inline `always` rule with structured event attributes.
pub fn always_with(id: &str, cond: bool, attrs: &[(&str, Value<'_>)]) {
    let _ = sys::register_inline(id, InlineKind::Always, 0);
    sys::emit_event(
        sys::KIND_ALWAYS,
        cond,
        id,
        Some(("patina.cond", Value::Bool(cond))),
        attrs,
    );
}

/// Inline `sometimes` rule: registers `eventually <id>{@patina.cond:true}` and emits `<id>` with
/// `@patina.cond = cond`.
pub fn sometimes(id: &str, cond: bool) {
    sometimes_with(id, cond, &[]);
}

/// Inline `sometimes` rule with structured event attributes.
pub fn sometimes_with(id: &str, cond: bool, attrs: &[(&str, Value<'_>)]) {
    let _ = sys::register_inline(id, InlineKind::Sometimes, 0);
    sys::emit_event(
        sys::KIND_SOMETIMES,
        cond,
        id,
        Some(("patina.cond", Value::Bool(cond))),
        attrs,
    );
}

/// Inline `reachable` check (lowers to `sometimes(id, true)`).
pub fn reachable(id: &str) {
    sometimes(id, true);
}

/// Inline `unreachable` rule: registers `never <id>{}` and emits `<id>`.
pub fn unreachable(id: &str) {
    unreachable_with(id, &[]);
}

/// Inline `unreachable` rule with structured event attributes.
pub fn unreachable_with(id: &str, attrs: &[(&str, Value<'_>)]) {
    let _ = sys::register_inline(id, InlineKind::Unreachable, 0);
    sys::emit_event(sys::KIND_UNREACHABLE, false, id, None, attrs);
}

/// Inline `Deadline` rule: every `<id>.start{@key:$k}` must be followed by `<id>.done{@key:$k}`
/// within `bound` nanoseconds (`0 < bound_ns <= i64::MAX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    id: &'static str,
    bound_ns: u64,
}

impl Deadline {
    /// Construct a `Deadline`, returning `None` if `bound` is zero or exceeds `i64::MAX` ns.
    pub const fn try_new(id: &'static str, bound: core::time::Duration) -> Option<Self> {
        let ns = bound.as_nanos();
        if ns == 0 || ns > i64::MAX as u128 {
            None
        } else {
            Some(Self {
                id,
                bound_ns: ns as u64,
            })
        }
    }

    /// Construct a `Deadline`, panicking if `bound` is zero or exceeds `i64::MAX` ns.
    pub const fn new(id: &'static str, bound: core::time::Duration) -> Self {
        match Self::try_new(id, bound) {
            Some(d) => d,
            None => panic!("patina::Deadline duration must be in 1ns..=i64::MAX ns"),
        }
    }

    /// The validated deadline bound in nanoseconds.
    pub const fn bound_ns(&self) -> u64 {
        self.bound_ns
    }

    /// Start tracking an instance identified by `key`.
    pub fn start<'a>(&self, key: &'a str) -> DeadlineHandle<'a> {
        let _ = sys::register_inline(self.id, InlineKind::Deadline, self.bound_ns);
        let mut buf = [0u8; 255];
        let start_ty = join_suffix(self.id, ".start", &mut buf);
        sys::emit_event(
            sys::KIND_DEADLINE,
            true,
            start_ty,
            Some(("key", Value::Str(key))),
            &[],
        );
        DeadlineHandle { id: self.id, key }
    }
}

/// Active instance of a [`Deadline`]; call [`DeadlineHandle::done`] when complete.
pub struct DeadlineHandle<'a> {
    id: &'static str,
    key: &'a str,
}

impl DeadlineHandle<'_> {
    pub fn done(self) {
        let mut buf = [0u8; 255];
        let done_ty = join_suffix(self.id, ".done", &mut buf);
        sys::emit_event(
            sys::KIND_DEADLINE,
            true,
            done_ty,
            Some(("key", Value::Str(self.key))),
            &[],
        );
    }
}

fn join_suffix<'a>(prefix: &'a str, suffix: &str, buf: &'a mut [u8; 255]) -> &'a str {
    let p = prefix.as_bytes();
    let s = suffix.as_bytes();
    let plen = p.len().min(buf.len().saturating_sub(s.len()));
    buf[..plen].copy_from_slice(&p[..plen]);
    buf[plen..plen + s.len()].copy_from_slice(s);
    core::str::from_utf8(&buf[..plen + s.len()]).unwrap_or(prefix)
}

/// A control call in a run with several machines, e.g. `control("partition a b")`: `Err` holds
/// the errno Patina answered (`EPERM` outside main, `ENOENT` for an unknown machine,
/// `EINVAL` for other words, `EALREADY` or `EAGAIN` for a machine in the wrong state), or `ENOSYS`
/// outside Patina.
/// The words are those of `patina ctl` (`sdk/c/patina.h` in the Patina repository).
/// `control("settle")` ends the seed's faults and returns once every machine is ready again;
/// a signal that interrupts its wait is handled and the wait goes on.
pub fn control(words: &str) -> Result<(), i32> {
    sys::control(words)
}

/// Report a failed invariant under a label computed at run time. The label is not declared
/// ahead, so prefer [`always!`] with a literal label. With feature `enforce`, panics outside
/// Patina.
#[track_caller]
pub fn violation(label: &str, detail: &str) {
    sys::violation(label, detail);
}

#[doc(hidden)]
#[macro_export]
macro_rules! __site {
    ($kind:expr, $label:expr) => {
        const __PATINA_LABEL: &str = $label;
        const __PATINA_LOC: &str = ::core::concat!(::core::file!(), ":", ::core::line!());
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        const _: () = {
            #[used]
            #[unsafe(link_section = "patina_sites")]
            static __PATINA_REC: $crate::__rt::Rec<
                { __PATINA_LABEL.len() },
                { $crate::__rt::loc_len(__PATINA_LOC) },
            > = $crate::__rt::Rec::new($kind, __PATINA_LABEL, __PATINA_LOC);
        };
    };
}

/// Assert an invariant: `always!(cond, "label")` or `always!(cond, "label", "fmt", args..)`.
/// Under Patina a false `cond` ends the run as `violation` with `label: detail`. With feature
/// `enforce`, a false `cond` outside Patina panics with `patina invariant violated: label` (or
/// `label: detail`).
///
/// ```
/// let balance = 10;
/// patina_dst::always!(balance >= 0, "balance-non-negative", "balance {balance}");
/// ```
#[macro_export]
macro_rules! always {
    ($cond:expr, $label:expr $(,)?) => {
        $crate::always!($cond, $label, "")
    };
    ($cond:expr, $label:expr, $($detail:tt)+) => {{
        $crate::__site!($crate::__rt::KIND_ALWAYS, $label);
        static __PATINA_SITE: $crate::__rt::Site = $crate::__rt::Site::new();
        __PATINA_SITE.always($cond, __PATINA_LABEL, |w| {
            let _ = ::core::fmt::Write::write_fmt(w, ::core::format_args!($($detail)+));
        })
    }};
}

/// This point must not be reached: reaching it ends the run as `violation` with
/// `label: detail`, as a failed [`always!`] does. Unlike an `always` that no run evaluates, an
/// `unreachable` that no run reaches is not reported as unmet. With feature `enforce`, reaching
/// it outside Patina panics with `patina invariant violated: label` (or `label: detail`).
///
/// ```
/// fn parse(b: u8) -> u8 {
///     match b {
///         0..=127 => b,
///         _ => {
///             patina_dst::unreachable!("high-byte", "byte {b}");
///             0
///         }
///     }
/// }
/// assert_eq!(parse(5), 5);
/// ```
#[macro_export]
macro_rules! unreachable {
    ($label:expr $(,)?) => {
        $crate::unreachable!($label, "")
    };
    ($label:expr, $($detail:tt)+) => {{
        $crate::__site!($crate::__rt::KIND_UNREACHABLE, $label);
        static __PATINA_SITE: $crate::__rt::Site = $crate::__rt::Site::new();
        __PATINA_SITE.unreachable(__PATINA_LABEL, |w| {
            let _ = ::core::fmt::Write::write_fmt(w, ::core::format_args!($($detail)+));
        })
    }};
}

/// Coverage: `cond` should hold on some runs.
///
/// ```
/// let hit = [7].contains(&7);
/// patina_dst::sometimes!(hit, "cache-hit");
/// ```
#[macro_export]
macro_rules! sometimes {
    ($cond:expr, $label:expr $(,)?) => {{
        $crate::__site!($crate::__rt::KIND_SOMETIMES, $label);
        static __PATINA_SITE: $crate::__rt::Site = $crate::__rt::Site::new();
        __PATINA_SITE.sometimes($cond, __PATINA_LABEL)
    }};
}

/// Coverage: this point should be reached on some runs.
///
/// ```
/// patina_dst::reachable!("recovery-ran");
/// ```
#[macro_export]
macro_rules! reachable {
    ($label:expr $(,)?) => {{
        $crate::__site!($crate::__rt::KIND_REACHABLE, $label);
        static __PATINA_SITE: $crate::__rt::Site = $crate::__rt::Site::new();
        __PATINA_SITE.reachable(__PATINA_LABEL)
    }};
}

/// A fault point: true on seed-chosen evaluations of a run with `--faults buggify`, else false. It
/// takes a path the real system can take there (a short write, an error, an early flush).
///
/// ```
/// let n = if patina_dst::buggify!("short-write") { 1 } else { 3 };
/// assert_eq!(n, 3);
/// ```
#[macro_export]
macro_rules! buggify {
    ($label:expr $(,)?) => {{
        $crate::__site!($crate::__rt::KIND_BUGGIFY, $label);
        static __PATINA_SITE: $crate::__rt::Site = $crate::__rt::Site::new();
        __PATINA_SITE.point(false, __PATINA_LABEL, -1)
    }};
}

/// A tunable: `default` outside Patina or without the `buggify` class; with it, an active point's value
/// is a seed-chosen `i64` in `[lo, hi]`, fixed for the run.
///
/// ```
/// let batch = patina_dst::knob!("batch-size", 64, 1, 1024);
/// assert_eq!(batch, 64);
/// ```
#[macro_export]
macro_rules! knob {
    ($label:expr, $default:expr, $lo:expr, $hi:expr $(,)?) => {{
        $crate::__site!($crate::__rt::KIND_KNOB, $label);
        $crate::__rt::knob(__PATINA_LABEL, $default, $lo, $hi)
    }};
}

/// Maybe sleep a seeded virtual time (never a real one): between 1 ms and 5 s, or up to `max`
/// (a `Duration`). Returns whether it slept.
///
/// ```
/// assert!(!patina_dst::delay!("pre-heartbeat-stall"));
/// ```
#[macro_export]
macro_rules! delay {
    ($label:expr $(,)?) => {
        $crate::delay!(@ $label, 0)
    };
    ($label:expr, $max:expr $(,)?) => {
        $crate::delay!(@ $label, $crate::__rt::nanos($max))
    };
    (@ $label:expr, $ns:expr) => {{
        $crate::__site!($crate::__rt::KIND_DELAY, $label);
        static __PATINA_SITE: $crate::__rt::Site = $crate::__rt::Site::new();
        __PATINA_SITE.point(true, __PATINA_LABEL, $ns)
    }};
}

/// A declared `always!` site that many callers share; see [`always_family!`].
pub struct AlwaysFamily {
    label: &'static str,
    site: sys::Site,
}

/// A declared `sometimes!` site that many callers share; see [`sometimes_family!`].
pub struct SometimesFamily {
    label: &'static str,
    site: sys::Site,
}

/// A declared `reachable!` site that many callers share; see [`reachable_family!`].
pub struct ReachableFamily {
    label: &'static str,
    site: sys::Site,
}

impl AlwaysFamily {
    #[doc(hidden)]
    pub const fn new(label: &'static str) -> Self {
        Self {
            label,
            site: sys::Site::new(),
        }
    }
    /// Assert `cond` for one instance; `detail` names it and is formatted only on failure. With
    /// feature `enforce`, a false `cond` outside Patina panics.
    #[track_caller]
    pub fn check(&self, cond: bool, detail: impl core::fmt::Display) {
        self.site.always(cond, self.label, |w| {
            let _ = core::fmt::Write::write_fmt(w, format_args!("{detail}"));
        });
    }
}

impl SometimesFamily {
    #[doc(hidden)]
    pub const fn new(label: &'static str) -> Self {
        Self {
            label,
            site: sys::Site::new(),
        }
    }
    pub fn check(&self, cond: bool) {
        self.site.sometimes(cond, self.label);
    }
}

impl ReachableFamily {
    #[doc(hidden)]
    pub const fn new(label: &'static str) -> Self {
        Self {
            label,
            site: sys::Site::new(),
        }
    }
    pub fn hit(&self) {
        self.site.reachable(self.label);
    }
}

macro_rules! family_macros {
    ($d:tt; $($name:ident, $ty:ident, $kind:ident;)*) => {$(
        #[doc = concat!("Declare a [`", stringify!($ty), "`]: one literal-label site for any number of callers.")]
        ///
        /// ```
        /// patina_dst::always_family!(SHARD_BALANCED, "shard-balanced");
        /// SHARD_BALANCED.check(10 >= 0, format_args!("shard={}", 3));
        /// ```
        #[macro_export]
        macro_rules! $name {
            ($d vis:vis $d id:ident, $d label:expr $d(,)?) => {
                $d vis static $d id: $d crate::$ty = {
                    $d crate::__site!($d crate::__rt::$kind, $d label);
                    $d crate::$ty::new(__PATINA_LABEL)
                };
            };
        }
    )*};
}

family_macros! { $;
    always_family, AlwaysFamily, KIND_ALWAYS;
    sometimes_family, SometimesFamily, KIND_SOMETIMES;
    reachable_family, ReachableFamily, KIND_REACHABLE;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_region_is_inert_outside_patina() {
        quiet_begin();
        quiet_end();
        assert_eq!(quiet(|| 42), 42);
        assert!(!is_simulated());
    }

    #[cfg(not(feature = "enforce"))]
    #[test]
    fn invariants_are_inert_outside_patina_by_default() {
        always_family!(FAMILY_INERT, "family-inert");
        always!(false, "always-inert", "detail {}", 1);
        FAMILY_INERT.check(false, "instance 1");
        unreachable!("unreachable-inert", "detail");
        violation("violation-inert", "detail");
    }

    #[cfg(feature = "enforce")]
    #[test]
    fn enforce_allows_passing_invariants_and_non_invariants() {
        always_family!(FAMILY_OK, "family-ok");
        for i in 0..4 {
            always!(i < 4, "always-ok", "i={i}");
            FAMILY_OK.check(i < 4, i);
        }
        sometimes!(false, "sometimes-ok");
        reachable!("reachable-ok");
        assert!(!buggify!("buggify-ok"));
        assert_eq!(knob!("knob-ok", 7, 1, 10), 7);
        assert!(!delay!("delay-ok"));
    }

    #[cfg(feature = "enforce")]
    #[test]
    #[should_panic(expected = "patina invariant violated: balance-non-negative: balance -1")]
    fn enforce_always_panics_with_detail() {
        let balance = -1;
        always!(balance >= 0, "balance-non-negative", "balance {balance}");
    }

    #[cfg(feature = "enforce")]
    #[test]
    #[should_panic(expected = "patina invariant violated: no-detail")]
    fn enforce_always_panics_without_detail() {
        always!(false, "no-detail");
    }

    #[cfg(feature = "enforce")]
    #[test]
    #[should_panic(expected = "patina invariant violated: pass-then-fail: step 1")]
    fn enforce_always_panics_after_prior_pass() {
        fn check(ok: bool, step: u32) {
            always!(ok, "pass-then-fail", "step {step}");
        }
        check(true, 0);
        check(false, 1);
    }

    #[cfg(feature = "enforce")]
    #[test]
    #[should_panic(expected = "patina invariant violated: family-fail: shard=3")]
    fn enforce_always_family_panics() {
        always_family!(FAMILY_FAIL, "family-fail");
        FAMILY_FAIL.check(true, "shard=0");
        FAMILY_FAIL.check(false, "shard=3");
    }

    #[cfg(feature = "enforce")]
    #[test]
    #[should_panic(expected = "patina invariant violated: never-here: byte 200")]
    fn enforce_unreachable_panics() {
        let b = 200u8;
        unreachable!("never-here", "byte {b}");
    }

    #[cfg(feature = "enforce")]
    #[test]
    #[should_panic(expected = "patina invariant violated: dyn-label: bad state")]
    fn enforce_violation_panics() {
        violation("dyn-label", "bad state");
    }
}
