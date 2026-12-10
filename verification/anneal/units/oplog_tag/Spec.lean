prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def tagKindIdentity : String := "rust-path-v1::oplog::tag_kind"
def kindMachineIdentity : String := "rust-path-v1::oplog::kind_machine"
def machineKeyIdentity : String := "rust-path-v1::oplog::machine_key"

/-- `oplog::tag_kind(kind, machine)`: packs low 8 bits of `machine` into bits 16..23
of `kind`. -/
def tagKindSpec (kind machine : Nat) : Nat :=
  kind ||| ((machine % 256) * 65536)

/-- `oplog::kind_machine(kind)`: extracts bits 16..23 of `kind`. -/
def kindMachineSpec (kind : Nat) : Nat :=
  (kind / 65536) % 256

/-- `oplog::machine_key(ino, machine)`: XORs the low byte of `machine` into the
top byte (bits 56..63) of `ino`. -/
def machineKeySpec (ino machine : Nat) : Nat :=
  ino ^^^ ((machine * 2 ^ 56) % 2 ^ 64)

/-- Full multi-root specification for `oplog::{tag_kind, kind_machine, machine_key}`:
1. All three functions are captured with `-Coverflow-checks=yes`, terminate cleanly
   without overflow/panic for all inputs, and match their exact bit-level specs.
2. Round-trip invariant: for any `kind ≤ 0xffff` (i.e. `kind ≤ KIND_MASK`) and any
   `machine : usize`, `kind_machine(tag_kind(kind, machine)) = machine % 256` and
   the low 16 bits `tag_kind(kind, machine) % 65536 = kind` are preserved.
3. Involution & identity invariant: `machine_key(machine_key(ino, m), m) = ino` and
   `machine_key(ino, 0) = ino` for all `ino < 2^64`. -/
def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  (∀ kind machine, kind < 65536 →
    kindMachineSpec (tagKindSpec kind machine) = machine % 256 ∧
    tagKindSpec kind machine % 65536 = kind) ∧
  (∀ ino machine, ino < 2 ^ 64 →
    machineKeySpec (machineKeySpec ino machine) machine = ino ∧
    machineKeySpec ino 0 = ino) ∧
  match Trusted.MirSemantics.getElem? p.bodies 0,
        Trusted.MirSemantics.getElem? p.bodies 1,
        Trusted.MirSemantics.getElem? p.bodies 2 with
  | some b0, some b1, some b2 =>
    b0.identity = tagKindIdentity ∧
    b1.identity = kindMachineIdentity ∧
    b2.identity = machineKeyIdentity ∧
    (∀ q : Query, ValidEntryArgsV2 b0 q →
      ¬ DivergesV2 (entryProgForBody p 0) q ∧
      match q.args with
      | [.scalar kind, .scalar machine] =>
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
          out.ret = .scalar ⟨.i32, false,
            BitVec.ofNat 128 (tagKindSpec kind.bits.toNat machine.bits.toNat)⟩
      | _ => False) ∧
    (∀ q : Query, ValidEntryArgsV2 b1 q →
      ¬ DivergesV2 (entryProgForBody p 1) q ∧
      match q.args with
      | [.scalar kind] =>
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 1) q (.returned out) ∧
          out.ret = .scalar ⟨.isize, false,
            BitVec.ofNat 128 (kindMachineSpec kind.bits.toNat)⟩
      | _ => False) ∧
    (∀ q : Query, ValidEntryArgsV2 b2 q →
      ¬ DivergesV2 (entryProgForBody p 2) q ∧
      match q.args with
      | [.scalar ino, .scalar machine] =>
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 2) q (.returned out) ∧
          out.ret = .scalar ⟨.i64, false,
            BitVec.ofNat 128 (machineKeySpec ino.bits.toNat machine.bits.toNat)⟩
      | _ => False)
  | _, _, _ => False

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
