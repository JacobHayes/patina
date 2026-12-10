prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def injLinkIdentity : String := "rust-path-v1::wire::inj_link"
def injLinkOfIdentity : String := "rust-path-v1::wire::inj_link_of"

/-- Packed `wire::inj_link(from, to)` bit layout:
bit 0 = 1 (`INJ_LINK`), bits 8..15 = `from % 256`, bits 16..23 = `to % 256`. -/
def injLinkSpec (from_ to_ : Nat) : Nat :=
  1 + (from_ % 256) * 256 + (to_ % 256) * 65536

/-- Decoded `wire::inj_link_of(mask)`: `none` when bit 0 is clear, else
`some ((mask / 256) % 256, (mask / 65536) % 256)`. -/
def injLinkOfSpec (mask : Nat) : Option (Nat × Nat) :=
  if mask % 2 = 0 then
    none
  else
    some ((mask / 256) % 256, (mask / 65536) % 256)

def injLinkOfVal (mask : Nat) : Val :=
  match injLinkOfSpec mask with
  | none => .adtVal 0 (.tuple [])
  | some (f, t) =>
    .adtVal 1 (.tuple [.tuple [
      .scalar ⟨.isize, false, BitVec.ofNat 128 f⟩,
      .scalar ⟨.isize, false, BitVec.ofNat 128 t⟩
    ]])

/-- Full specification for `wire::{inj_link, inj_link_of}`:
1. Both functions are captured with `-Coverflow-checks=yes`, terminate without
   panicking or overflowing for all inputs, and match `injLinkSpec`/`injLinkOfVal`.
2. Exact bit-bleed-free round-trip: for ALL `from_, to_ : usize`,
   `inj_link_of(inj_link(from_, to_)) = Some((from_ % 256, to_ % 256))`. -/
def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  (∀ from_ to_, injLinkOfSpec (injLinkSpec from_ to_) = some (from_ % 256, to_ % 256)) ∧
  injLinkOfSpec 0 = none ∧
  match Trusted.MirSemantics.getElem? p.bodies 0,
        Trusted.MirSemantics.getElem? p.bodies 1 with
  | some b0, some b1 =>
    b0.identity = injLinkIdentity ∧
    b1.identity = injLinkOfIdentity ∧
    (∀ q : Query, ValidEntryArgsV2 b0 q →
      ¬ DivergesV2 (entryProgForBody p 0) q ∧
      match q.args with
      | [.scalar from_, .scalar to_] =>
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
          out.ret = .scalar ⟨.i64, false,
            BitVec.ofNat 128 (injLinkSpec from_.bits.toNat to_.bits.toNat)⟩
      | _ => False) ∧
    (∀ q : Query, ValidEntryArgsV2 b1 q →
      ¬ DivergesV2 (entryProgForBody p 1) q ∧
      match q.args with
      | [.scalar mask] =>
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 1) q (.returned out) ∧
          out.ret = injLinkOfVal mask.bits.toNat
      | _ => False)
  | _, _ => False

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
