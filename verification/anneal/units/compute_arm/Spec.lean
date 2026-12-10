prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def armIdentity : String := "rust-path-v1::compute::arm"

def REFILL : Nat := 4194304
def REASON_SWITCH : Nat := 1
def REASON_DEADLINE : Nat := 2
def REASON_REFILL : Nat := 3

def divCeil (a b : Nat) : Nat :=
  if 0 < a % b then a / b + 1 else a / b

/-- Pure specification of `proto::compute::arm(gap, now_ns, due_ns, charge_ns)`:
    returns `(armed, reason)` where:
    - `charge = max(charge_ns, 1)` (zero `charge_ns` is safely clamped to 1, never dividing by zero)
    - `due = max(divCeil(due_ns - now_ns, charge), 1)`
    - `gapVal = gap.unwrap_or(u64::MAX)`
    - deadline wins ties, then switch gap, then `REFILL` (`4194304`). -/
def armSpec (gap : Option Nat) (nowNs dueNs chargeNs : Nat) : Nat × Nat :=
  let charge := max chargeNs 1
  let diff := dueNs - nowNs
  let due := max (if charge = 1 then diff else divCeil diff charge) 1
  let g := match gap with
    | none => 2 ^ 64 - 1
    | some v => v
  if due ≤ min g REFILL then
    (due, REASON_DEADLINE)
  else if g ≤ REFILL then
    (g, REASON_SWITCH)
  else
    (REFILL, REASON_REFILL)

def optNatOfVal : Val → Option (Option Nat)
  | .optionVal none => some none
  | .optionVal (some (.scalar sv)) => some (some sv.bits.toNat)
  | _ => none

/-- `compute::arm` terminates without panicking or dividing by zero for ALL
    `(gap, now_ns, due_ns, charge_ns)`, matches `armSpec` exactly, and satisfies:
    1. `armed ≤ REFILL` always;
    2. `reason ∈ {REASON_SWITCH, REASON_DEADLINE, REASON_REFILL}`;
    3. `gap = None → reason ≠ REASON_SWITCH ∧ 1 ≤ armed`;
    4. `gap = Some g ∧ 1 ≤ g → 1 ≤ armed`. -/
def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    body.identity = armIdentity ∧
    ∀ q : Query,
      ValidEntryArgsV2 body q →
      ¬ DivergesV2 (entryProgForBody p 0) q ∧
      match q.args with
      | [gapV, .scalar nowNs, .scalar dueNs, .scalar chargeNs] =>
        match optNatOfVal gapV with
        | none => False
        | some gap =>
          let (armed, reason) := armSpec gap nowNs.bits.toNat dueNs.bits.toNat chargeNs.bits.toNat
          ∃ out : Out,
            BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
            out.ret = .tuple
              [.scalar ⟨.i64, false, BitVec.ofNat 128 armed⟩,
               .scalar ⟨.i64, false, BitVec.ofNat 128 reason⟩] ∧
            armed ≤ REFILL ∧
            (reason = REASON_SWITCH ∨ reason = REASON_DEADLINE ∨ reason = REASON_REFILL) ∧
            (gap = none → reason ≠ REASON_SWITCH ∧ 1 ≤ armed) ∧
            (∀ g, gap = some g → 1 ≤ g → 1 ≤ armed)
      | _ => False

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
