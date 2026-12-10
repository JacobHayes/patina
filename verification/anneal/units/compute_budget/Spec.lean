prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def budgetIdentity : String := "rust-path-v1::compute::budget"

/-- Specification of `compute::budget(mean, switches, events)`:
returns `mean` if `mean == 0` or `switches < 2048 + events / 8192`,
otherwise `max(mean, 8192)`. -/
def budgetSpec (mean switches events : Nat) : Nat :=
  if mean = 0 ∨ switches < min (2 ^ 64 - 1) (2048 + events / 8192) then
    mean
  else
    max mean 8192

/-- `compute::budget` terminates without panicking or overflowing for every
`(mean, switches, events) : u64^3`, returns at least `mean`, returns `0`
whenever `mean = 0`, and matches `budgetSpec` exactly. -/
def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    body.identity = budgetIdentity ∧
    ∀ q : Query,
      ValidEntryArgsV2 body q →
      ¬ DivergesV2 (entryProgForBody p 0) q ∧
      match q.args with
      | [.scalar mean, .scalar switches, .scalar events] =>
        let r := budgetSpec mean.bits.toNat switches.bits.toNat events.bits.toNat
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
          mean.bits.toNat ≤ r ∧
          (mean.bits.toNat = 0 → r = 0) ∧
          out.ret = .scalar ⟨.i64, false, BitVec.ofNat 128 r⟩
      | _ => False

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
