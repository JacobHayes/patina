prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def shownA64Identity : String := "rust-path-v1::plan::shown_a64"

/-- Specification of arm64 trampoline PC mapping `plan::shown_a64(addr, kind, copy, target, off)`:
- `KIND_COND` (`5`) or `KIND_COV_COND` (`8`): `fall_end = 72` if `kind = 8` or `copy > 36`,
  else `8`; if `off < fall_end` then `(addr + min(off, 4)) mod 2^64` else `target`.
- `KIND_BEFORE` (`2`), `KIND_COV_BEFORE` (`10`), or `KIND_CMPLOG` (`11`):
  if `off ≥ copy` and `off - copy = 4` then `(addr + 4) mod 2^64` else `addr`.
- `KIND_FAR` (`6`) or `KIND_COV_FAR` (`9`): `addr`.
- all other kinds (including `KIND_JUMP`, `KIND_COV_JUMP`): `target`. -/
def shownA64Spec (addr kind copy target off : Nat) : Nat :=
  if kind = 5 ∨ kind = 8 then
    let fallEnd := if kind = 8 ∨ 36 < copy then 72 else 8
    if off < fallEnd then (addr + min off 4) % 2 ^ 64 else target
  else if kind = 2 ∨ kind = 10 ∨ kind = 11 then
    if copy ≤ off ∧ off - copy = 4 then (addr + 4) % 2 ^ 64 else addr
  else if kind = 6 ∨ kind = 9 then
    addr
  else
    target

/-- `plan::shown_a64` terminates without panicking or overflowing for ALL
`(addr, kind, copy, target, off) : u64 × u8 × u64 × u64 × u64` (including
`copy = u64::MAX`, `addr = u64::MAX`, `off = u64::MAX`) and matches
`shownA64Spec` exactly. -/
def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    body.identity = shownA64Identity ∧
    ∀ q : Query,
      ValidEntryArgsV2 body q →
      ¬ DivergesV2 (entryProgForBody p 0) q ∧
      match q.args with
      | [.scalar addr, .scalar kind, .scalar copy, .scalar target, .scalar off] =>
        let r := shownA64Spec addr.bits.toNat kind.bits.toNat copy.bits.toNat
          target.bits.toNat off.bits.toNat
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
          out.ret = .scalar ⟨.i64, false, BitVec.ofNat 128 r⟩
      | _ => False

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
