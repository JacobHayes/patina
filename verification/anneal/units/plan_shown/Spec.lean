prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def JUMP : Nat := 1
def COV_JUMP : Nat := 7
def MOD64 : Nat := 2 ^ 64
def shownIdentity : String := "rust-path-v1::plan::shown"

/-- Pure mathematical specification of `proto::plan::shown`:
    maps an x86-64 trampoline offset to the guest PC reported to the guest,
    free of arithmetic overflow/underflow for all inputs (including `len = 0`
    and `off = u64::MAX`). -/
def shownSpec (addr len kind copy done target off : Nat) : Nat :=
  if kind = JUMP ∨ kind = COV_JUMP then
    target
  else if off < done ∧ done - off ≤ 5 then
    (addr + len) % MOD64
  else if copy ≤ off ∧ off < done then
    let delta := if len = 0 then 0 else min (off - copy) (len - 1)
    (addr + delta) % MOD64
  else
    addr

def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    body.identity = shownIdentity ∧
    ∀ q : Query,
      ValidEntryArgsV2 body q →
      ¬ DivergesV2 (entryProgForBody p 0) q ∧
      match q.args with
      | [.scalar addr, .scalar len, .scalar kind, .scalar copy, .scalar done,
         .scalar target, .scalar off] =>
        let r := shownSpec addr.bits.toNat len.bits.toNat kind.bits.toNat
          copy.bits.toNat done.bits.toNat target.bits.toNat off.bits.toNat
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
          out.ret = .scalar ⟨.i64, false, BitVec.ofNat 128 r⟩
      | _ => False

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
