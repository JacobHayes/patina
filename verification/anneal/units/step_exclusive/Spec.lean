prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def isLoadExclusiveIdentity : String := "rust-path-v1::step::is_load_exclusive"
def endsPairIdentity : String := "rust-path-v1::step::ends_pair"

/-- Pure specification of `proto::step::exclusive` on an ARM64 32-bit
instruction word `w`: returns `some true` for load-exclusive (`LDXR`/`LDAXR`/
`LDXP`/`LDAXP`), `some false` for store-exclusive (`STXR`/`STLXR`/`STXP`/
`STLXP`), and `none` for all other encodings (including 32-bit `pair` encodings
whose top bit 31 is 0). -/
def exclusiveSpec (w : Nat) : Option Bool :=
  let pair := (w / 2 ^ 21) % 2 == 1
  if Nat.land w 0x3f800000 != 0x08000000 || (pair && w / 2 ^ 31 == 0) then
    none
  else
    some ((w / 2 ^ 22) % 2 == 1)

/-- Pure specification of `proto::step::is_load_exclusive`. -/
def isLoadExclusiveSpec (w : Nat) : Bool :=
  exclusiveSpec w == some true

/-- Pure specification of `proto::step::ends_pair`: true for store-exclusive
instructions and `CLREX` (`(w & 0xffff_f0ff) == 0xd503_305f`). -/
def endsPairSpec (w : Nat) : Bool :=
  (exclusiveSpec w == some false) || (Nat.land w 0xfffff0ff == 0xd503305f)

/-- Full functional correctness + mutual exclusion for `step::is_load_exclusive`
(`body_0`) and `step::ends_pair` (`body_1`) calling `step::exclusive` (`body_2`):
1. Every reachable body is well-formed (no UB, no panic, no overflow) for all
   32-bit instruction words `w : u32`.
2. Both entry functions terminate and return the exact boolean specified by
   `isLoadExclusiveSpec` / `endsPairSpec`.
3. Architectural mutual exclusion: no ARM64 instruction word can both open an
   LL/SC pair (`is_load_exclusive`) and close it (`ends_pair`). -/
def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  (match Trusted.MirSemantics.getElem? p.bodies 0 with
   | none => False
   | some b0 =>
     b0.identity = isLoadExclusiveIdentity ∧
     ∀ q : Query, ValidEntryArgsV2 b0 q →
       ¬ DivergesV2 (entryProgForBody p 0) q ∧
       match q.args with
       | [.scalar w] =>
         ∃ out : Out,
           BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
           out.ret = .bool (isLoadExclusiveSpec w.bits.toNat)
       | _ => False) ∧
  (match Trusted.MirSemantics.getElem? p.bodies 1 with
   | none => False
   | some b1 =>
     b1.identity = endsPairIdentity ∧
     ∀ q : Query, ValidEntryArgsV2 b1 q →
       ¬ DivergesV2 (entryProgForBody p 1) q ∧
       match q.args with
       | [.scalar w] =>
         ∃ out : Out,
           BehaviorV2 (entryProgForBody p 1) q (.returned out) ∧
           out.ret = .bool (endsPairSpec w.bits.toNat)
       | _ => False) ∧
  (∀ w : Nat, w < 2 ^ 32 → ¬ (isLoadExclusiveSpec w = true ∧ endsPairSpec w = true))

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
