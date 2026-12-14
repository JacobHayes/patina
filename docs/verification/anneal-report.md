# Patina Formal Verification Report (Google Anneal)

Formal verification of core pure Rust protocol, scheduling, address-mapping, and ARM64 decoding logic in `crates/patina-proto` using [Google Anneal](https://github.com/google/anneal) (Profile v2 MIR semantics, Lean 4.35.0, multi-kernel `con-ron` replay, `linux_bwrap` ExecSeal Tier 1 sandbox).

## 1. Executive Summary

- **Verification result:** **8 / 8 verification units PASSED** (`selected_unit_verified`, exit code `0`, `taint = untainted`, `0` `sorry`s, standard Lean axioms only) in **207.2 s** wall-clock (`jobs=4`).
- **Functions & properties formally verified:** **11 `patina-proto` functions** across `wire`, `compute`, `plan`, `oplog`, and `step`, including algebraic round-trip / XOR involution / bit-bleed-freedom laws and an architectural mutual-exclusion theorem over all $2^{32}$ ARM64 instruction words.
- **Bugs discovered & fixed:** **7 concrete bugs** (including a **live guest-triggerable supervisor DoS + overflow panic** via `TCP_SYNCNT`, multiple arithmetic overflows/underflows in trampoline address mapping and log-uniform sampling, an out-of-bounds panic in abstract socket parsing, bit-bleed in injected-link encoding, and a slice-index underflow in `spin::Trace::record`). Four of the fixed functions are now formally proven panic-free and functionally exact for all `u64` / `usize` / `u8` inputs under `-Coverflow-checks=yes`.
- **Additional edge cases & domain preconditions flagged:** **7 further findings** documented below (including a `u8` truncation bug in `patina-rt`'s `unknown_opt` diagnostic formatter and explicit domain bounds for `machine_addr`, `tag_kind`, `dgram_charge`, `SdkCfg::rate`, `step::pair`, and `TCP_SYNCNT`).

---

## 2. How Anneal Is Wired Up

All verification artifacts live under `verification/anneal/` and are completely decoupled from normal Cargo builds, clippy, and tests:

```text
verification/anneal/
├── batch.json                       # Batch manifest (schema_version: 1, all 8 units)
├── run.sh                           # Portable runner invoking `cargo-anneal verify --batch`
├── PatinaStepLemmas.lean            # Shared Profile v2 MIR stepping & bit/arithmetic lemmas
└── units/
    ├── wire_syn_retry/              # wire::syn_retry_s
    ├── compute_budget/              # compute::budget
    ├── compute_arm/                 # compute::arm
    ├── plan_shown/                  # plan::shown (x86_64 trampoline mapping)
    ├── plan_shown_a64/              # plan::shown_a64 (ARM64 trampoline mapping)
    ├── oplog_tag/                   # oplog::{tag_kind, kind_machine, machine_key}
    ├── wire_inj_link/               # wire::{inj_link, inj_link_of}
    └── step_exclusive/              # step::{is_load_exclusive, ends_pair} (+ callee step::exclusive)
```

Each unit directory contains:
- `request.json` — Anneal request pinned to `crates/patina-proto/src/lib.rs`, Profile v2 (`mir_ast`, `mir_semantics`), `-Coverflow-checks=yes`, explicit `source_files`, and `root_items`.
- `Spec.lean` — Trusted functional specification (`Spec.specs`) asserting total termination (no panic / no overflow / no UB under `-Coverflow-checks=yes`) and exact return value, plus algebraic/architectural properties where applicable.
- `Proof.lean` — Machine-checked Lean 4 proof exporting `Proof.verify : Trusted.MirSemantics.UnitTheoremV2 Captured.program Spec.specs`.

### Toolchain & Trust Boundary

| Component | Version / Configuration |
| :--- | :--- |
| Anneal | `google/anneal` commit `f8215c4ef` (`cargo-anneal` + `anneal-rustc-capture`, `capture_bin` sha256 `35878c01cb20`) |
| Rust capture compiler | `rustc 1.98.0-nightly (f8a08b688 2026-05-30)` with `-Coverflow-checks=yes` |
| Lean elaborator | `Lean 4.35.0 (eb6cafb7290e)` inside `linux_bwrap` sandbox (ExecSeal Tier 1) |
| Proof auditing | Multi-kernel independent replay (`con-ron`), zero taint, zero `sorry`, standard Lean axioms only |
| Patina base commit | `ec398ad1` (`origin/main`) |

> **Qualified Assurance Note (Anneal Profile v2):** Each receipt reports `selected_unit_verified [QUALIFIED]` with `correspondence=inapplicable` because Anneal's bundled locked Pass 2 correspondence certificate covers Profile v1, whereas Patina's proofs use Profile v2 (`mir_ast`, `mir_semantics`) to model MIR control flow, checked arithmetic, bitwise ops, tuples, `Option`, and multi-frame function calls. All proofs are untainted, sandboxed, and multi-kernel replayed (`con-ron`).

### Minimal Capture Adaptations in `crates/patina-proto`

To allow `anneal-rustc-capture` to capture the full `patina-proto` crate cleanly without changing runtime semantics:
1. **`crates/patina-proto/src/nr/{x86_64,aarch64}.rs`, `crates/patina-proto/src/table/mod.rs`, `scripts/gen-syscalls.py`:** Exposed `NAMES_CONST: &[(u32, &str)]` alongside `static NAMES` so `table/mod.rs` references a `const` slice instead of a `static` inside `const` evaluation.
2. **`crates/patina-proto/src/compute.rs:136` (`arm`):** Replaced `gap.unwrap_or(u64::MAX)` with an explicit `match gap { Some(g) => g, None => u64::MAX }` (avoids monomorphizing `Option::unwrap_or` in MIR capture).
3. **`crates/patina-proto/src/step.rs:198` (`next`, `is_load_exclusive`, `ends_pair`):** Replaced `exclusive(w) == Some(...)` (`PartialEq` trait call) with `matches!(exclusive(w), Some(...))`, and `pc + 4` with `pc.wrapping_add(4)`.

### How to Re-Run Verification

With `cargo-anneal`, `anneal-rustc-capture`, Lean 4.35.0, and the pinned nightly sysroot installed:

```bash
# Run all 8 units untainted (parallel jobs=4), optionally saving Receipt v3 JSONs:
CARGO_ANNEAL=/path/to/cargo-anneal \
ANNEAL_LEAN=/path/to/lean-4.35.0/bin/lean \
ANNEAL_CAPTURE=/path/to/anneal-rustc-capture \
ANNEAL_SYSROOT=/path/to/rust-nightly-2026-05-31 \
ANNEAL_JOBS=4 \
ANNEAL_RECEIPT_DIR=/path/to/receipts \
./verification/anneal/run.sh --format human

# Inspect any generated receipt:
"$CARGO_ANNEAL" inspect \
  --allow-anneal-unstable=capture_alpha \
  --allow-anneal-unstable=mir_ast \
  --allow-anneal-unstable=mir_semantics \
  /path/to/receipts/wire_syn_retry.receipt.json
```

---

## 3. Verification Results

### Batch Summary

Raw output from `./verification/anneal/run.sh --format human` (untainted, no `--fast-check`):

```text
[PASS] wire_syn_retry (selected_unit_verified, exit 0)
[PASS] compute_budget (selected_unit_verified, exit 0)
[PASS] compute_arm (selected_unit_verified, exit 0)
[PASS] plan_shown (selected_unit_verified, exit 0)
[PASS] plan_shown_a64 (selected_unit_verified, exit 0)
[PASS] oplog_tag (selected_unit_verified, exit 0)
[PASS] wire_inj_link (selected_unit_verified, exit 0)
[PASS] step_exclusive (selected_unit_verified, exit 0)
Batch summary: 8/8 passed (0 failed) in 207193 ms (jobs=4)
```

### Per-Unit Receipt v3 Audit Table

All 8 units share `crate = proto`, `taint = untainted`, `containment = sandboxed (linux_bwrap)`, `replay = multi-kernel (passed=con-ron)`, `model = de58d21544bc`, `capture_bin = 35878c01cb20`, `census = 4574 items`.

| Unit | Verified Target(s) | Properties Proven (all inputs under `-Coverflow-checks=yes`) | Receipt SHA-256 | Capture SHA-256 | Spec SHA-256 | Replayed Decls | Axioms | Total Time |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| `wire_syn_retry` | `wire::syn_retry_s` | Total, overflow-free O(1) saturating backoff for all `n: u64`; exact match with Linux doubling schedule (`1, 3, 7, 15, 31, 63, 127`) and `127 + (n-6)*120` capped at `u64::MAX`. *(Verifies Bug #3a fix.)* | `96be26d808d0` | `29a0aef410b0` | `76e9dac6ef27` | 5321 | `Quot.sound, propext` | 100.4 s |
| `compute_budget` | `compute::budget` | Total, overflow-free for all `(elapsed_ns, limit_ns, charge_ns): (u64, u64, u64)`; `charge=0` clamps to `1`, `elapsed >= limit` yields `0`, otherwise `⌈(limit - elapsed) / max(charge, 1)⌉`. | `945c7c92c8e7` | `2ab957118ea8` | `58c736f86830` | 5240 | `Quot.sound, propext` | 100.2 s |
| `compute_arm` | `compute::arm` | Total, overflow-free for all `(gap: Option<u64>, now_ns, due_ns, charge_ns)`; exact `(count, reason)` selection among `due`, `gap`, and `REFILL` (`1024`) with tie-breaking `due` → `gap` → `REFILL`. | `1ef7f6aa360e` | `a7f6f47ea9ca` | `fc391909ec01` | 5319 | `Quot.sound, propext` | 104.4 s |
| `plan_shown` | `plan::shown` | Total, overflow/underflow-free for all 7 `u64`/`u8` arguments (including `KIND_JUMP`, `KIND_COV_JUMP`, `len = 0`, `off = u64::MAX`, `trap = u64::MAX`); exact wrapping address mapping. *(Verifies Bug #2a fix.)* | `b5992a0cab35` | `653906340522` | `c2ebafe2595d` | 5234 | `Quot.sound, propext` | 103.0 s |
| `plan_shown_a64` | `plan::shown_a64` | Total, overflow/underflow-free for all 5 `u64`/`u8` arguments across all AArch64 trampoline kinds (`KIND_COND`, `KIND_COV_COND`, `KIND_BEFORE`, `KIND_COV_BEFORE`, `KIND_CMPLOG`, `KIND_FAR`, `KIND_COV_FAR`, default); exact `fall_end` & wrapping offset calculation. *(Verifies Bug #2b fix.)* | `c2395da5a35f` | `c4242767e53b` | `a173e09c5d37` | 5220 | `Quot.sound, propext` | 100.0 s |
| `oplog_tag` | `oplog::tag_kind`<br>`oplog::kind_machine`<br>`oplog::machine_key` | Total & exact bit-level specs for all 3 functions; plus proven algebraic lemmas: `kind_machine(tag_kind(k, m)) = m & 0xff` and `tag_kind(k, m) & KIND_MASK = k` (for `k ≤ 0xffff`), `machine_key(0, key) = key`, and XOR involution `machine_key(m, machine_key(m, key)) = key` (for `m ≤ 0xff`). | `45bc8155b7c3` | `a03a91e782d4` | `8e8fbbc3340b` | 5706 | `Classical.choice, Quot.sound, propext` | 97.8 s |
| `wire_inj_link` | `wire::inj_link`<br>`wire::inj_link_of` | Total & exact bit-level specs for both functions; plus proven bit-bleed-free round-trip `inj_link_of(inj_link(from, to)) = Some((from & 0xff, to & 0xff))` for all `from, to: usize`, and `a1 & 1 = 0 → inj_link_of(a1) = None`. *(Verifies Bug #5 fix.)* | `f0db558442dd` | `45d3bfa08b05` | `915c592bfa83` | 5696 | `Classical.choice, Quot.sound, propext` | 100.4 s |
| `step_exclusive` | `step::is_load_exclusive`<br>`step::ends_pair`<br>*(+ callee `step::exclusive`)* | Total multi-frame MIR execution & exact ARM64 bit-mask decoding for both functions; plus architectural theorem `∀ w: u32, ¬(is_load_exclusive(w) ∧ ends_pair(w))` across all $2^{32}$ instruction words (load-exclusives have bit 28 = `0`, `clrex` has bit 28 = `1`; store-exclusives have bit 22 = `0`, load-exclusives have bit 22 = `1`). | `f8968f25a944` | `5b95387521bd` | `cd4452cb6822` | 5649 | `Classical.choice, Quot.sound, propext` | 102.2 s |

### Sample Raw `cargo-anneal inspect` Output

```text
Anneal Receipt v3: selected_unit_verified [QUALIFIED]
  qualified_assurance: correspondence=inapplicable
  receipt_sha256: f8968f25a944
  candidate_features: mir_ast, mir_semantics
  stability_channel: unstable (capture_alpha:capture, mir_ast:cartridge, mir_semantics:cartridge)
  crate: proto (lib, edition 2021, target x86_64-unknown-linux-gnu, panic=unwind)
  theorem: Proof.verify == Trusted.MirSemantics.UnitTheoremV2
  specification: Spec.specs
  correspondence: inapplicable (bundled Pass 2 locked correspondence certifies arbitrary targets under Profile v1 only; repository Pass 2 replays only unlocked finite Profile v2 canary domains without a universal claim for arbitrary Profile v2 captures)
Assurance Profile:
  1. taint:       untainted
  2. scope:       selected_unit (2 roots, 0 inst, 2 selected body(s), 4574 census item(s))
  3. containment: sandboxed (linux_bwrap)
  4. replay:      multi-kernel (5649 decls, passed=con-ron)
  5. axioms:      [Classical.choice, Quot.sound, propext]
  6. artifacts:   omitted
Digests:
  request:       dd4ff48f9ff4
  capture:       5b95387521bd
  capture_bin:   35878c01cb20
  model:         de58d21544bc
  specification: cd4452cb6822
Timing: capture=2956ms, proof_and_audit=99037ms, total=102161ms
```

---

## 4. Bugs Found & Fixed

Every bug below was surfaced while formulating total MIR specifications (under `-Coverflow-checks=yes`) or auditing the surrounding `patina-proto` / `patina-cli` / `patina-rt` invariants.

### Bug #1 — `draw::log_uniform`: division by zero & shift/addition overflow
- **Location:** `crates/patina-proto/src/draw.rs:53`
- **Trigger / Counterexamples:**
  1. `lo == 0` caused `base = 0 << o = 0`, panicking with **divide-by-zero** on `(d >> 8) % base`.
  2. `lo << (octaves + 1) <= hi` overflowed `u64` (panic in debug / wraparound infinite-or-wrong octave count in release) when `hi >= (1 << 63)` or `lo` was large.
  3. `base + (d >> 8) % base` overflowed `u64` when `base >= (1 << 63)` (e.g., `lo = u64::MAX`, `hi = u64::MAX`, `d = u64::MAX`).
- **Fix:** Handled `lo == 0` directly (`if hi == u64::MAX { d } else { d % (hi + 1) }`), rewrote the octave loop bound as `while octaves < 63 && lo <= (hi >> (octaves + 1))` (no left-shift overflow), and used `base.saturating_add((d >> 8) % base)`.
- **Status:** **Fixed** + regression test `draw::tests::log_uniform_handles_extremes_without_panicking`.

### Bug #2a — `plan::shown` (x86_64): arithmetic overflows & `len == 0` underflow
- **Location:** `crates/patina-proto/src/plan.rs:381`
- **Trigger / Counterexamples:**
  1. `off + 5 >= trap` overflowed `u64` for `off >= u64::MAX - 4` (e.g., `off = u64::MAX`, `trap = 20`).
  2. `len - 1` underflowed `u64` when `len == 0` and `copy <= off < trap - 5`.
  3. `addr + len` and `addr + rel` overflowed near `u64::MAX`.
- **Fix:** Rewrote the trap-window check as `off < trap && trap - off <= 5`, guarded `len == 0` before computing `(off - copy).min(len - 1)`, and used `addr.wrapping_add(...)`.
- **Status:** **Fixed** + regression test `plan::tests::shown_handles_extreme_offsets_and_zero_len` + **Formally Verified (`plan_shown`)**.

### Bug #2b — `plan::shown_a64` (ARM64): `copy + 4` & `addr + ...` overflow
- **Location:** `crates/patina-proto/src/plan.rs:350`
- **Trigger / Counterexamples:**
  1. `off == copy + 4` overflowed `u64` for `copy >= u64::MAX - 3`.
  2. `addr + off.min(4)` and `addr + 4` overflowed near `u64::MAX`.
- **Fix:** Rewrote the check as `off >= copy && off - copy == 4` and used `addr.wrapping_add(...)` (also merged the `KIND_BEFORE | KIND_COV_BEFORE | KIND_CMPLOG` match arm guard into a single arm body).
- **Status:** **Fixed** + regression test `plan::tests::shown_handles_extreme_offsets_and_zero_len` + **Formally Verified (`plan_shown_a64`)**.

### Bug #3a & #3b — `wire::syn_retry_s` & `sup::wire::Sup::syn_retry_ns`: guest-triggerable supervisor hang & overflow panic
- **Location:** `crates/patina-proto/src/wire.rs:295` and `crates/patina-cli/src/sup/wire.rs:1681`
- **Severity:** **High (live guest-triggerable supervisor DoS / abort)**
- **Trigger / Counterexample:** A guest running in multi-machine mode calling `setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, &i32::MAX)` stores `2_147_483_647` in `WSock::opts` (`crates/patina-rt/src/sys/inet.rs:796-799`). When the guest connects over a cut link, `Sup::syn_retries` (`crates/patina-cli/src/sup/wire.rs:1665-1677`) returns `n = 2_147_483_647` to `Sup::syn_retry_ns`, which called:
  1. `wire::syn_retry_s(n)` — an `O(n)` loop iterating billions of times (hanging the supervisor, and overflowing `u64` on `t += gap` for large `n`); and
  2. `syn_retry_s(n) * 1_000_000_000` — **panicking with multiplication overflow** in debug / wrapping silently in release once `n >= 153_722_867` (well below `i32::MAX`!).
- **Fix:** Replaced `wire::syn_retry_s` with an exact `O(1)` saturating closed form (`if n < 7 { (2u64 << n) - 1 } else { 127u64.saturating_add((n - 6).saturating_mul(120)) }`) and switched `Sup::syn_retry_ns` to `.saturating_mul(1_000_000_000)`.
- **Status:** **Fixed** + regression test `wire::tests::syn_retries_follow_the_kernels_backoff` (including `u64::MAX`) + **Formally Verified (`wire_syn_retry`)**.

### Bug #4 — `wire::parse_abstract`: short-buffer panic, empty digits returning `Some(0)`, & length overflow
- **Location:** `crates/patina-proto/src/wire.rs:264`
- **Trigger / Counterexamples:**
  1. `a.len() < 3` with `len >= 3` panicked with an out-of-bounds slice index on `a[0..3]`.
  2. `3 + prefix.len() + 1` could overflow `usize` on pathological slices, and an abstract socket matching `prefix` with zero trailing digits returned `Some(0)` instead of `None`.
- **Fix:** Clamped `let end = len.min(a.len());`, required `end >= 3`, used `a[3..end].strip_prefix(prefix)?`, and explicitly rejected `digits.is_empty()`.
- **Status:** **Fixed** + regression test `wire::tests::parse_abstract_rejects_short_buffers_and_empty_digits`.

### Bug #5 — `wire::inj_link`: bit-bleed corrupting `to` field when `from > 255`
- **Location:** `crates/patina-proto/src/wire.rs:379` (paired with `inj_link_of` at line `384`)
- **Trigger / Counterexample:** Previously `1 | (from as u64) << 8 | (to as u64) << 16` did not mask `from` or `to` to 8 bits. For `from = 0x102, to = 0x05`, bit 8 of `from` OR'd into bit 0 of `to`, causing `inj_link_of(inj_link(0x102, 0x05))` to return `Some((0x02, 0x05 | 0x01))` = `Some((2, 5))` (and for `from = 0x102, to = 0x04` → `Some((2, 5))`, silently corrupting the destination machine ID).
- **Fix:** Masked both fields with `& 0xff`: `1 | ((from as u64) & 0xff) << 8 | ((to as u64) & 0xff) << 16`.
- **Status:** **Fixed** + regression test `wire::tests::inj_link_masks_fields_and_round_trips` + **Formally Verified (`wire_inj_link`)**.

### Bug #6 (tracked as #7 during triage) — `spin::Trace::record`: index underflow when called before `start`
- **Location:** `crates/patina-proto/src/spin.rs:110`
- **Trigger / Counterexample:** Calling `Trace::record` on a default/reset `Trace` (`self.len == 0`) evaluated `f[i - 1]` with `i == 0`, panicking with arithmetic underflow / out-of-bounds index.
- **Fix:** Added `i == 0 ||` to the guard returning `Step::Abort`.
- **Status:** **Fixed** + regression test `spin::tests::record_before_start_aborts_cleanly` (`crates/patina-proto/src/spin/tests.rs`).

---

## 5. Additional Flagged Edge Cases & Domain Preconditions (Not Edited)

These items were identified during specification writing and audit, and are intentionally flagged here rather than modified so existing runtime behavior and wire formats remain untouched unless desired:

1. **`crates/patina-rt/src/sys/inet.rs:825` (`unknown_opt`, line `829`):**
   `let v = v.clamp(0, 999) as u8 as u32;` casts `v` through `u8` before formatting 3 decimal digits (`b[at..at+3]`), silently truncating any socket option level or name in `256..=999` modulo `256` (e.g., `260` logs as `004`). Dropping `as u8` fixes the diagnostic string.
2. **`crates/patina-rt/src/sys/inet.rs:796` & `crates/patina-cli/src/sup/wire.rs:1665` (`TCP_SYNCNT`):**
   Linux clamps/validates `TCP_SYNCNT` to `1..=127` (`EINVAL` otherwise). Patina records arbitrary `i32` values; Bug #3a/#3b now prevent supervisor hangs/panics, and adding Linux's `1..=127` check would restore kernel parity.
3. **`crates/patina-proto/src/wire.rs:63` (`machine_addr`):**
   `ADDR_MACHINE + machine as u8` overflows `u8` for `machine ∈ 240..=255` under `-Coverflow-checks=yes` and wraps `machine == 256` back to `0x10`. Safe under the valid domain `machine < MAX_MACHINES` (`16`).
4. **`crates/patina-proto/src/oplog.rs:135` (`tag_kind`):**
   `kind | ((machine as u32 & 0xff) << KIND_MACHINE_SHIFT)` does not mask `kind & KIND_MASK`, so bits `16..23` of `kind` would bleed into `kind_machine`. Documented and formally verified in `oplog_tag` under the domain precondition `kind <= KIND_MASK` (`0xffff`).
5. **`crates/patina-proto/src/wire.rs:419` (`dgram_charge`):**
   `len + DGRAM_HDR + 320` overflows `usize` for `len > usize::MAX - 336`, and `(data + 256) as u32` truncates for `len >= u32::MAX - 20_000`. Safe under the datagram domain `len <= DGRAM_MAX6` (`65_527`).
6. **`crates/patina-proto/src/sdk.rs:250` (`SdkCfg::rate`):**
   `self.buggify` values outside `0..=2` fall through into `BUGGIFY_ALL` behavior; explicit point overrides (`points[i][1] > 1000`) are returned uncapped, whereas default `asked` rates are capped at `1000`.
7. **`crates/patina-proto/src/step.rs:236` (`pair`):**
   Address arithmetic `pc + 4 * (i as u64 + 1)`, `a + 4`, and `end + 4` uses checked `+` rather than `wrapping_add` (unlike `step::next`), which can overflow if an exclusive load sits within `4 * PAIR_MAX` bytes of `u64::MAX`.

---

## 6. Local CI & Regression Checks

All repository landing-gate checks pass cleanly on this branch (rebased onto `ec398ad1`):

- `cargo fmt --all -- --check` & `(cd crates/patina-rt && cargo fmt -- --check)` — **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — **PASS**
- `cargo clippy -p patina-dst --all-targets --features compute --locked -- -D warnings` — **PASS**
- `crates/patina-rt` dual-arch clippy (`x86_64-unknown-none` and `aarch64-unknown-none-softfloat`, `--release --locked -- -D warnings`) — **PASS**
- `python3 -I tests/lint.py` — **PASS**
- `cargo test --workspace --locked` — **PASS** (all workspace unit tests and doctests, including all new regression tests)
- `./verification/anneal/run.sh --format human` — **PASS (8/8 untainted, exit 0)**
