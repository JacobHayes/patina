prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P : Program := entryProgForBody Captured.program 0

private theorem bb23_run (cm : CallerMemory) (mem : MemoryState)
    (retB addrB lenB kindB copyB doneB tgtB offB : BitVec 128)
    (s13 : LocalSlot)
    (hFree13 : deallocateLocal mem s13 = .ok mem)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 retB, extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 26 0
      [im (u64 retB), im (u64 addrB), im (u64 lenB), im (u8 kindB),
       im (u64 copyB), im (u64 doneB), im (u64 tgtB), im (u64 offB),
       N, N, D, D, s13, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
  let a := im (u64 addrB)
  let ln := im (u64 lenB)
  let k := im (u8 kindB)
  let cp := im (u64 copyB)
  let dn := im (u64 doneB)
  let tg := im (u64 tgtB)
  let o := im (u64 offB)
  have hDead13 : evalStepV2 P (st 26 0
      [im (u64 retB), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
      .step (st 26 1
        [im (u64 retB), a, ln, k, cp, dn, tg, o,
         N, N, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) :=
    evalStepV2_storageDead rfl rfl rfl rfl rfl rfl hFree13
  refine runsV2_step hDead13 <|
    runsV2_step (s' := st 26 2
      [im (u64 retB), a, ln, k, cp, dn, tg, o,
       N, D, D, D, D, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 27 0
      [im (u64 retB), a, ln, k, cp, dn, tg, o,
       N, D, D, D, D, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 27 1
      [im (u64 retB), a, ln, k, cp, dn, tg, o,
       D, D, D, D, D, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_done rfl hRet

/-! Helper: `bb21 -> bb22 -> bb23 -> bb24 -> return_` returning `addr`. -/
private theorem bb21_run (cm : CallerMemory) (mem : MemoryState)
    (addrB lenB kindB copyB doneB tgtB offB : BitVec 128)
    (hAddrT : truncateBits .i64 addrB = addrB)
    (s13 s23 : LocalSlot)
    (hFree13 : deallocateLocal mem s13 = .ok mem)
    (hFree23 : deallocateLocal mem s23 = .ok mem)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 addrB, extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 24 0
      [N, im (u64 addrB), im (u64 lenB), im (u8 kindB),
       im (u64 copyB), im (u64 doneB), im (u64 tgtB), im (u64 offB),
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, s23, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
  have hAddrC := checkVal_u64 hAddrT
  let a := im (u64 addrB)
  let ln := im (u64 lenB)
  let k := im (u8 kindB)
  let cp := im (u64 copyB)
  let dn := im (u64 doneB)
  let tg := im (u64 tgtB)
  let o := im (u64 offB)
  have hDead23 : evalStepV2 P (st 25 0
      [a, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, s23, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
      .step (st 25 1
        [a, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, N, D, D,
         N, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) :=
    evalStepV2_storageDead rfl rfl rfl rfl rfl rfl hFree23
  refine runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
    runsV2_step (s' := st 25 0
      [a, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, s23, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step hDead23 <|
    runsV2_step (s' := st 25 2
      [a, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 26 0
      [a, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    bb23_run cm mem addrB addrB lenB kindB copyB doneB tgtB offB s13 hFree13 post hRet

/-! Helper: `bb17 -> bb18 -> bb22 -> bb23 -> bb24 -> return_` computing `addr.wrapping_add(delta)`. -/
private theorem bb17_run (cm : CallerMemory) (mem : MemoryState)
    (addrB deltaB lenB kindB copyB doneB tgtB offB : BitVec 128)
    (hAddrT : truncateBits .i64 addrB = addrB)
    (hDeltaT : truncateBits .i64 deltaB = deltaB)
    (s13 : LocalSlot)
    (hFree13 : deallocateLocal mem s13 = .ok mem)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128 ((addrB.toNat + deltaB.toNat) % 2 ^ 64)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 20 0
      [N, im (u64 addrB), im (u64 lenB), im (u8 kindB),
       im (u64 copyB), im (u64 doneB), im (u64 tgtB), im (u64 offB),
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, im (u64 deltaB), N, D, D, D, D, N, D, D, N, D, D] cm mem) := by
  have hAddrC := checkVal_u64 hAddrT
  have hDeltaC := checkVal_u64 hDeltaT
  let a := im (u64 addrB)
  let ln := im (u64 lenB)
  let k := im (u8 kindB)
  let cp := im (u64 copyB)
  let dn := im (u64 doneB)
  let tg := im (u64 tgtB)
  let o := im (u64 offB)
  let dl := im (u64 deltaB)
  let sumBv := BitVec.ofNat 128 ((addrB.toNat + deltaB.toNat) % 2 ^ 64)
  have hSumC := checkVal_u64_ofNat (Nat.mod_lt (addrB.toNat + deltaB.toNat) (by decide))
  have hWrap : evalStepV2 P (st 20 5
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, dl, D, D, D, D, D, N, D, D, N, a, dl] cm mem) =
      .step (st 21 0
        [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, N, D, D,
         N, D, D, N, D, D, dl, D, D, D, D, D, N, D, D, N, N, N] cm mem) :=
    evalStepV2_sysrootNum_ok rfl rfl rfl rfl rfl rfl
      (add_u64 hAddrT hDeltaT)
      (writePlaceV2_immediate_ok hSumC rfl rfl)
  refine runsV2_step (s' := st 20 1
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, dl, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 20 2
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, dl, D, D, D, D, D, N, D, D, N, N, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
    runsV2_step (s' := st 20 4
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, dl, D, D, D, D, D, N, D, D, N, a, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hDeltaC rfl rfl)) <|
    runsV2_step hWrap <|
    runsV2_step (s' := st 21 1
      [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, dl, D, D, D, D, D, N, D, D, N, N, D] cm mem) rfl <|
    runsV2_step (s' := st 21 2
      [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, dl, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 21 3
      [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 25 0
      [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, N, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 25 1
      [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       N, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 25 2
      [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 26 0
      [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    bb23_run cm mem sumBv addrB lenB kindB copyB doneB tgtB offB s13 hFree13 post hRet

/-! Helper: `bb9 .. return_` when `kind ≠ 1` and `¬ (off < done ∧ done - off ≤ 5)`. -/
private theorem bb9_run (cm : CallerMemory) (mem : MemoryState)
    (addrB lenB kindB copyB doneB tgtB offB : BitVec 128)
    (hAddrT : truncateBits .i64 addrB = addrB)
    (hLenT : truncateBits .i64 lenB = lenB)
    (hCopyT : truncateBits .i64 copyB = copyB)
    (hDoneT : truncateBits .i64 doneB = doneB)
    (hOffT : truncateBits .i64 offB = offB)
    (hNotJump : ¬ (kindB.toNat = Spec.JUMP ∨ kindB.toNat = Spec.COV_JUMP))
    (hNotTail : ¬ (offB.toNat < doneB.toNat ∧ doneB.toNat - offB.toNat ≤ 5))
    (s13 : LocalSlot)
    (hFree13 : deallocateLocal mem s13 = .ok mem)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128
      (Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
        copyB.toNat doneB.toNat tgtB.toNat offB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 12 0
      [N, im (u64 addrB), im (u64 lenB), im (u8 kindB),
       im (u64 copyB), im (u64 doneB), im (u64 tgtB), im (u64 offB),
       N, N, D, D, s13, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
  let s17 := N
  have hLenC := checkVal_u64 hLenT
  have hCopyC := checkVal_u64 hCopyT
  have hDoneC := checkVal_u64 hDoneT
  have hOffC := checkVal_u64 hOffT
  have hAddrBv : BitVec.ofNat 128 addrB.toNat = addrB := by
    apply bitVec_eq_of_toNat_eq
    change addrB.toNat % 2 ^ 128 = addrB.toNat
    exact Nat.mod_eq_of_lt addrB.isLt
  let a := im (u64 addrB)
  let ln := im (u64 lenB)
  let k := im (u8 kindB)
  let cp := im (u64 copyB)
  let dn := im (u64 doneB)
  let tg := im (u64 tgtB)
  let o := im (u64 offB)
  have hGeStep : evalStepV2 P (st 12 5
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, s17, D, D,
       N, o, cp, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
      .step (st 12 6
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         im (.bool (decide (Int.ofNat offB.toNat ≥ Int.ofNat copyB.toNat))),
         N, N, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
    rw [← decode_uint hOffT, ← decode_uint hCopyT]
    exact evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  refine runsV2_step (s' := st 12 1
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, s17, D, D,
       N, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 12 2
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, s17, D, D,
       N, N, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
    runsV2_step (s' := st 12 4
      [N, a, ln, k, cp, dn, tg, o,
       N, N, D, D, s13, D, D, D, s17, D, D,
       N, o, N, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hCopyC rfl rfl)) <|
    runsV2_step hGeStep ?_
  cases hGe : decide (Int.ofNat offB.toNat ≥ Int.ofNat copyB.toNat) with
  | false =>
    have hLtCopy : ¬ (copyB.toNat ≤ offB.toNat) :=
      fun h => absurd (Int.ofNat_le.mpr h) (of_decide_eq_false hGe)
    have hSpec : Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
        copyB.toNat doneB.toNat tgtB.toNat offB.toNat = addrB.toNat := by
      unfold Spec.shownSpec
      rw [ite_prop_false hNotJump, ite_prop_false hNotTail,
        ite_prop_false (fun h => hLtCopy h.1)]
    refine runsV2_step (s' := st 23 0
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, N, N, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 23 1
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, N, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 23 2
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 24 0
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      bb21_run cm mem addrB lenB kindB copyB doneB tgtB offB hAddrT s13 D hFree13 rfl post
        (by rw [hSpec, hAddrBv] at hRet; exact hRet)
  | true =>
    have hCopyLe : copyB.toNat ≤ offB.toNat := Int.ofNat_le.mp (of_decide_eq_true hGe)
    have hLtStep : evalStepV2 P (st 13 7
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, D, D, N, o, dn, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
        .step (st 13 8
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, im (.bool (decide (Int.ofNat offB.toNat < Int.ofNat doneB.toNat))),
           N, N, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
      rw [← decode_uint hOffT, ← decode_uint hDoneT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    refine runsV2_step (s' := st 13 0
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, N, N, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 13 1
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, N, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 13 2
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 13 3
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, D, D, N, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 13 4
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, D, D, N, N, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
      runsV2_step (s' := st 13 6
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, s13, D, D, D, s17, D, D,
         N, D, D, N, o, N, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hDoneC rfl rfl)) <|
      runsV2_step hLtStep ?_
    cases hLt : decide (Int.ofNat offB.toNat < Int.ofNat doneB.toNat) with
    | false =>
      have hGeDone : ¬ (offB.toNat < doneB.toNat) :=
        fun h => absurd (Int.ofNat_lt.mpr h) (of_decide_eq_false hLt)
      have hSpec : Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
          copyB.toNat doneB.toNat tgtB.toNat offB.toNat = addrB.toNat := by
        unfold Spec.shownSpec
        rw [ite_prop_false hNotJump, ite_prop_false hNotTail,
          ite_prop_false (fun h => hGeDone h.2)]
      refine runsV2_step (s' := st 22 0
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, N, N, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 22 1
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, N, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 22 2
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 24 0
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        bb21_run cm mem addrB lenB kindB copyB doneB tgtB offB hAddrT s13 N hFree13 rfl post
          (by rw [hSpec, hAddrBv] at hRet; exact hRet)
    | true =>
      have hOffLtDone : offB.toNat < doneB.toNat := Int.ofNat_lt.mp (of_decide_eq_true hLt)
      have h0 : decodeScalar ⟨.i64, false, 0#128⟩ = Int.ofNat 0 := rfl
      have hEq0Step : evalStepV2 P (st 14 6
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, D, D, N, N, ln, D, D, D, N, D, D, N, D, D] cm mem) =
          .step (st 14 7
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, im (.bool (Int.ofNat lenB.toNat == Int.ofNat 0)),
             N, D, D, D, N, D, D, N, D, D] cm mem) := by
        rw [← h0, ← decode_uint hLenT]
        exact evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok rfl rfl rfl)
      refine runsV2_step (s' := st 14 0
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, N, N, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 14 1
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, N, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 14 2
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 14 3
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, D, D, N, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 14 4
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, D, D, N, N, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 14 5
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, s13, D, D, D, s17, D, D,
           N, D, D, N, D, D, N, N, N, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hLenC rfl rfl)) <|
        runsV2_step hEq0Step ?_
      cases hEq0 : (Int.ofNat lenB.toNat == Int.ofNat 0) with
      | true =>
        have hLen0 : lenB.toNat = 0 := Int.ofNat.inj (beq_iff_eq.mp hEq0)
        have hSpec : Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
            copyB.toNat doneB.toNat tgtB.toNat offB.toNat =
            (addrB.toNat + (0#128 : BitVec 128).toNat) % 2 ^ 64 := by
          unfold Spec.shownSpec Spec.MOD64
          rw [ite_prop_false hNotJump, ite_prop_false hNotTail,
            ite_prop_true ⟨hCopyLe, hOffLtDone⟩, ite_prop_true hLen0]
          rfl
        refine runsV2_step (s' := st 15 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, N, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 15 1
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 15 2
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, im (u64 0#128), N, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 20 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, im (u64 0#128), N, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          bb17_run cm mem addrB 0#128 lenB kindB copyB doneB tgtB offB hAddrT rfl s13 hFree13 post
            (by rw [hSpec] at hRet; exact hRet)
      | false =>
        have hLenNe0 : lenB.toNat ≠ 0 := by
          intro h; rw [h] at hEq0; cases hEq0
        have hLenGe1 : 1 ≤ lenB.toNat := by omega
        let diffVal := offB.toNat - copyB.toNat
        let diffBv := BitVec.ofNat 128 diffVal
        have hDiffLt : diffVal < 2 ^ 64 :=
          Nat.lt_of_le_of_lt (Nat.sub_le _ _) (toNat_lt_of_truncateBits hOffT)
        have hDiffT : truncateBits .i64 diffBv = diffBv := truncateBits_ofNat_of_lt .i64 hDiffLt
        have hDiffC := checkVal_u64 hDiffT
        have hDiffToNat : diffBv.toNat = diffVal := toNat_ofNat_of_lt64 hDiffLt
        have hDiffPairC : checkValV2 (.tuple [u64 diffBv, .bool false])
            (.tuple [.int .i64 false, .bool]) = true := by
          change (checkValV2 (u64 diffBv) (.int .i64 false) && true) = true
          rw [hDiffC]; rfl
        have hSub1 : evalStepV2 P (st 16 6
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, N, o, cp, N, D, D, N, D, D] cm mem) =
            .step (st 16 7
              [N, a, ln, k, cp, dn, tg, o,
               N, N, D, D, s13, D, D, D, s17, D, D,
               N, D, D, N, D, D, N, N, D, N, o, cp,
               im (.tuple [u64 diffBv, .bool false]), D, D, N, D, D] cm mem) := by
          refine evalStepV2_assign_local rfl rfl rfl rfl ?_
            (writePlaceDestV2_immediate_ok
              (locals := [N, a, ln, k, cp, dn, tg, o,
                N, N, D, D, s13, D, D, D, s17, D, D,
                N, D, D, N, D, D, N, N, D, N, o, cp, N, D, D, N, D, D])
              hDiffPairC rfl rfl)
          change (match evalBinOp .subWithOverflow (u64 offB) (u64 copyB) with
            | .error e => Except.error e
            | .ok v => Except.ok (v, _, mem)) = _
          rw [subWithOverflow_u64 hOffT hCopyT hCopyLe]
        let lm1Val := lenB.toNat - 1
        let lm1Bv := BitVec.ofNat 128 lm1Val
        have hLm1Lt : lm1Val < 2 ^ 64 :=
          Nat.lt_of_le_of_lt (Nat.sub_le _ _) (toNat_lt_of_truncateBits hLenT)
        have hLm1T : truncateBits .i64 lm1Bv = lm1Bv := truncateBits_ofNat_of_lt .i64 hLm1Lt
        have hLm1C := checkVal_u64 hLm1T
        have hLm1ToNat : lm1Bv.toNat = lm1Val := toNat_ofNat_of_lt64 hLm1Lt
        have hLm1PairC : checkValV2 (.tuple [u64 lm1Bv, .bool false])
            (.tuple [.int .i64 false, .bool]) = true := by
          change (checkValV2 (u64 lm1Bv) (.int .i64 false) && true) = true
          rw [hLm1C]; rfl
        have h1T : truncateBits .i64 1#128 = 1#128 := rfl
        have hSub2 : evalStepV2 P (st 17 6
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
             N, N, ln, N, D, D] cm mem) =
            .step (st 17 7
              [N, a, ln, k, cp, dn, tg, o,
               N, N, D, D, s13, D, D, D, s17, D, D,
               N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
               N, N, ln,
               im (.tuple [u64 lm1Bv, .bool false]), D, D] cm mem) := by
          refine evalStepV2_assign_local rfl rfl rfl rfl ?_
            (writePlaceDestV2_immediate_ok
              (locals := [N, a, ln, k, cp, dn, tg, o,
                N, N, D, D, s13, D, D, D, s17, D, D,
                N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
                N, N, ln, N, D, D])
              hLm1PairC rfl rfl)
          change (match evalBinOp .subWithOverflow (u64 lenB) (u64 1#128) with
            | .error e => Except.error e
            | .ok v => Except.ok (v, _, mem)) = _
          rw [subWithOverflow_u64 hLenT h1T hLenGe1]; rfl
        let deltaVal := min diffVal lm1Val
        let deltaBv := BitVec.ofNat 128 deltaVal
        have hDeltaLt : deltaVal < 2 ^ 64 := by dsimp only [deltaVal]; omega
        have hDeltaT : truncateBits .i64 deltaBv = deltaBv :=
          truncateBits_ofNat_of_lt .i64 hDeltaLt
        have hDeltaC := checkVal_u64 hDeltaT
        have hDeltaToNat : deltaBv.toNat = deltaVal := toNat_ofNat_of_lt64 hDeltaLt
        have hMinVal : (if diffBv.toNat ≤ lm1Bv.toNat then diffBv else lm1Bv) = deltaBv := by
          rw [hDiffToNat, hLm1ToNat]
          if h : diffVal ≤ lm1Val then
            rw [ite_prop_true h]
            have hM : min diffVal lm1Val = diffVal := by omega
            dsimp only [deltaBv, deltaVal]; rw [hM]
          else
            rw [ite_prop_false h]
            have hM : min diffVal lm1Val = lm1Val := by omega
            dsimp only [deltaBv, deltaVal]; rw [hM]
        have hMinStep : evalStepV2 P (st 18 2
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
             N, im (u64 lm1Bv), D,
             N, D, D] cm mem) =
            .step (st 19 0
              [N, a, ln, k, cp, dn, tg, o,
               N, N, D, D, s13, D, D, D, s17, D, D,
               N, D, D, N, D, D, im (u64 deltaBv), N, D, N, D, D,
               N, N, D,
               N, D, D] cm mem) := by
          refine evalStepV2_coreCall_contract_ok (callers := [])
            rfl rfl rfl rfl rfl rfl rfl rfl ?_
            (writePlaceV2_immediate_ok hDeltaC rfl rfl)
          rw [coreCall_cmpMin_u64 mem hDiffT hLm1T, hMinVal]
        have hSpec : Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
            copyB.toNat doneB.toNat tgtB.toNat offB.toNat =
            (addrB.toNat + deltaBv.toNat) % 2 ^ 64 := by
          unfold Spec.shownSpec Spec.MOD64
          rw [ite_prop_false hNotJump, ite_prop_false hNotTail,
            ite_prop_true ⟨hCopyLe, hOffLtDone⟩, ite_prop_false hLenNe0, hDeltaToNat]
        refine runsV2_step (s' := st 16 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, N, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 16 1
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 16 2
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, N, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 16 3
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, N, N, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
          runsV2_step (s' := st 16 5
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, N, o, N, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hCopyC rfl rfl)) <|
          runsV2_step hSub1 <|
          runsV2_step (s' := st 17 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, N, o, cp,
             .partialTuple [some (u64 diffBv), none], D, D, N, D, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hDiffC rfl rfl)) <|
          runsV2_step (s' := st 17 2
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), o, D,
             N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 17 3
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
             N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 17 4
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
             N, N, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 17 5
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
             N, N, N, N, D, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hLenC rfl rfl)) <|
          runsV2_step hSub2 <|
          runsV2_step (s' := st 18 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
             N, N, ln,
             .partialTuple [some (u64 lm1Bv), none], D, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hLm1C rfl rfl)) <|
          runsV2_step (s' := st 18 2
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, N, N, D, im (u64 diffBv), D, D,
             N, im (u64 lm1Bv), D,
             N, D, D] cm mem) rfl <|
          runsV2_step hMinStep <|
          runsV2_step (s' := st 19 1
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, im (u64 deltaBv), N, D, N, D, D,
             N, D, D,
             N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 19 2
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, im (u64 deltaBv), N, D, D, D, D,
             N, D, D,
             N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 20 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, s13, D, D, D, s17, D, D,
             N, D, D, N, D, D, im (u64 deltaBv), N, D, D, D, D,
             N, D, D,
             N, D, D] cm mem) rfl <|
          bb17_run cm mem addrB deltaBv lenB kindB copyB doneB tgtB offB hAddrT hDeltaT s13 hFree13 post
            (by rw [hSpec] at hRet; exact hRet)

private theorem bv_toNat_eq_iff {a b : BitVec 128} :
    (a == b) = true ↔ a.toNat = b.toNat := by
  constructor
  · intro h; exact congrArg BitVec.toNat (beq_iff_eq.mp h)
  · intro h; exact beq_iff_eq.mpr (bitVec_eq_of_toNat_eq h)

private theorem bv_beq_false_of_toNat_ne {a b : BitVec 128} (h : a.toNat ≠ b.toNat) :
    (a == b) = false := by
  cases hEq : (a == b) with
  | false => rfl
  | true => exact False.elim (h (bv_toNat_eq_iff.mp hEq))

theorem shown_run (cm : CallerMemory) (mem : MemoryState)
    (addrB lenB kindB copyB doneB tgtB offB : BitVec 128)
    (hAddrT : truncateBits .i64 addrB = addrB)
    (hLenT : truncateBits .i64 lenB = lenB)
    (hKindT : truncateBits .i8 kindB = kindB)
    (hCopyT : truncateBits .i64 copyB = copyB)
    (hDoneT : truncateBits .i64 doneB = doneB)
    (hTgtT : truncateBits .i64 tgtB = tgtB)
    (hOffT : truncateBits .i64 offB = offB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128
      (Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
        copyB.toNat doneB.toNat tgtB.toNat offB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 0 0
      [N, im (u64 addrB), im (u64 lenB), im (u8 kindB),
       im (u64 copyB), im (u64 doneB), im (u64 tgtB), im (u64 offB),
       D, D, D, D, D, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
  have hAddrC := checkVal_u64 hAddrT
  have hLenC := checkVal_u64 hLenT
  have hDoneC := checkVal_u64 hDoneT
  have hTgtC := checkVal_u64 hTgtT
  have hOffC := checkVal_u64 hOffT
  have hTgtBv : BitVec.ofNat 128 tgtB.toNat = tgtB := by
    apply bitVec_eq_of_toNat_eq
    change tgtB.toNat % 2 ^ 128 = tgtB.toNat
    exact Nat.mod_eq_of_lt tgtB.isLt
  let a := im (u64 addrB)
  let ln := im (u64 lenB)
  let k := im (u8 kindB)
  let cp := im (u64 copyB)
  let dn := im (u64 doneB)
  let tg := im (u64 tgtB)
  let o := im (u64 offB)
  refine runsV2_step (s' := st 0 1
      [N, a, ln, k, cp, dn, tg, o,
       N, D, D, D, D, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
    runsV2_step (s' := st 0 2
      [N, a, ln, k, cp, dn, tg, o,
       N, D, D, D, D, D, D, D, N, D, D,
       D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl ?_
  if hJump : kindB.toNat = Spec.JUMP ∨ kindB.toNat = Spec.COV_JUMP then
    have hSw : evalStepV2 P (st 0 2
        [N, a, ln, k, cp, dn, tg, o,
         N, D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
        .step (st 2 0
          [N, a, ln, k, cp, dn, tg, o,
           N, D, D, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
      cases hJump with
      | inl h1 =>
        have hK : kindB = 1#128 := bitVec_eq_of_toNat_eq h1
        dsimp only [k]; rw [hK]; rfl
      | inr h7 =>
        have hK : kindB = 7#128 := bitVec_eq_of_toNat_eq h7
        dsimp only [k]; rw [hK]; rfl
    have hSpec : Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
        copyB.toNat doneB.toNat tgtB.toNat offB.toNat = tgtB.toNat := by
      unfold Spec.shownSpec; rw [ite_prop_true hJump]
    refine runsV2_step hSw <|
      runsV2_step (s' := st 2 1
        [N, a, ln, k, cp, dn, tg, o,
         im (.bool true), D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 3 0
        [N, a, ln, k, cp, dn, tg, o,
         im (.bool true), D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 4 0
        [N, a, ln, k, cp, dn, tg, o,
         N, D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hTgtC rfl rfl)) <|
      runsV2_step (s' := st 27 0
        [tg, a, ln, k, cp, dn, tg, o,
         N, D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 27 1
        [tg, a, ln, k, cp, dn, tg, o,
         D, D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec, hTgtBv] at hRet; exact hRet)
  else
    have hNotJump : ¬ (kindB.toNat = Spec.JUMP ∨ kindB.toNat = Spec.COV_JUMP) := hJump
    have hNe1 : (kindB == 1#128) = false := bv_beq_false_of_toNat_ne (fun h => hNotJump (Or.inl h))
    have hNe7 : (kindB == 7#128) = false := bv_beq_false_of_toNat_ne (fun h => hNotJump (Or.inr h))
    have hSw : evalStepV2 P (st 0 2
        [N, a, ln, k, cp, dn, tg, o,
         N, D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
        .step (st 1 0
          [N, a, ln, k, cp, dn, tg, o,
           N, D, D, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
      refine evalStepV2_switchInt_scalar rfl rfl rfl rfl rfl rfl ?_
      change evalSwitchBranches .i8 kindB 1 [(1#128, 2), (7#128, 2)] = .ok 1
      rw [evalSwitchBranches_cons_ne hKindT rfl hNe1,
        evalSwitchBranches_cons_ne hKindT rfl hNe7]
      rfl
    have hLtStep : evalStepV2 P (st 5 5
        [N, a, ln, k, cp, dn, tg, o,
         N, N, o, dn, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
        .step (st 5 6
          [N, a, ln, k, cp, dn, tg, o,
           N, im (.bool (decide (Int.ofNat offB.toNat < Int.ofNat doneB.toNat))),
           N, N, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
      rw [← decode_uint hOffT, ← decode_uint hDoneT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    refine runsV2_step hSw <|
      runsV2_step (s' := st 1 1
        [N, a, ln, k, cp, dn, tg, o,
         im (.bool false), D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 3 0
        [N, a, ln, k, cp, dn, tg, o,
         im (.bool false), D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 5 0
        [N, a, ln, k, cp, dn, tg, o,
         N, D, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 5 1
        [N, a, ln, k, cp, dn, tg, o,
         N, N, D, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 5 2
        [N, a, ln, k, cp, dn, tg, o,
         N, N, N, D, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
      runsV2_step (s' := st 5 4
        [N, a, ln, k, cp, dn, tg, o,
         N, N, o, N, D, D, D, D, N, D, D,
         D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hDoneC rfl rfl)) <|
      runsV2_step hLtStep ?_
    cases hLt : decide (Int.ofNat offB.toNat < Int.ofNat doneB.toNat) with
    | false =>
      have hNotTail : ¬ (offB.toNat < doneB.toNat ∧ doneB.toNat - offB.toNat ≤ 5) :=
        fun h => absurd (Int.ofNat_lt.mpr h.1) (of_decide_eq_false hLt)
      refine runsV2_step (s' := st 11 0
          [N, a, ln, k, cp, dn, tg, o,
           N, N, N, N, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 11 1
          [N, a, ln, k, cp, dn, tg, o,
           N, N, N, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 11 2
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 12 0
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        bb9_run cm mem addrB lenB kindB copyB doneB tgtB offB
          hAddrT hLenT hCopyT hDoneT hOffT hNotJump hNotTail D rfl post hRet
    | true =>
      have hOffLtDone : offB.toNat < doneB.toNat := Int.ofNat_lt.mp (of_decide_eq_true hLt)
      have hOffLeDone : offB.toNat ≤ doneB.toNat := by omega
      let remVal := doneB.toNat - offB.toNat
      let remBv := BitVec.ofNat 128 remVal
      have hRemLt : remVal < 2 ^ 64 :=
        Nat.lt_of_le_of_lt (Nat.sub_le _ _) (toNat_lt_of_truncateBits hDoneT)
      have hRemT : truncateBits .i64 remBv = remBv := truncateBits_ofNat_of_lt .i64 hRemLt
      have hRemC := checkVal_u64 hRemT
      have hRemToNat : remBv.toNat = remVal := toNat_ofNat_of_lt64 hRemLt
      have hRemPairC : checkValV2 (.tuple [u64 remBv, .bool false])
          (.tuple [.int .i64 false, .bool]) = true := by
        change (checkValV2 (u64 remBv) (.int .i64 false) && true) = true
        rw [hRemC]; rfl
      have hSubRem : evalStepV2 P (st 6 8
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, N, dn, o, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
          .step (st 6 9
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, N, dn, o,
             im (.tuple [u64 remBv, .bool false]), D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
        refine evalStepV2_assign_local rfl rfl rfl rfl ?_
          (writePlaceDestV2_immediate_ok
            (locals := [N, a, ln, k, cp, dn, tg, o,
              N, N, D, D, N, N, dn, o, N, D, D,
              D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D])
            hRemPairC rfl rfl)
        change (match evalBinOp .subWithOverflow (u64 doneB) (u64 offB) with
          | .error e => Except.error e
          | .ok v => Except.ok (v, _, mem)) = _
        rw [subWithOverflow_u64 hDoneT hOffT hOffLeDone]
      have h5 : decodeScalar ⟨.i64, false, 5#128⟩ = Int.ofNat 5 := rfl
      have hLe5Step : evalStepV2 P (st 7 3
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, im (u64 remBv), D, D,
           N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
          .step (st 7 4
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D,
             im (.bool (decide (Int.ofNat remVal ≤ Int.ofNat 5))),
             N, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) := by
        rw [← h5, ← hRemToNat, ← decode_uint hRemT]
        exact evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok rfl rfl rfl)
      refine runsV2_step (s' := st 6 0
          [N, a, ln, k, cp, dn, tg, o,
           N, N, N, N, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 6 1
          [N, a, ln, k, cp, dn, tg, o,
           N, N, N, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 6 2
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 6 3
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 6 4
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, N, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 6 5
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, N, N, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hDoneC rfl rfl)) <|
        runsV2_step (s' := st 6 7
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, N, dn, N, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
        runsV2_step hSubRem <|
        runsV2_step (s' := st 7 0
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, N, dn, o,
           .partialTuple [some (u64 remBv), none], D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hRemC rfl rfl)) <|
        runsV2_step (s' := st 7 2
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, im (u64 remBv), dn, D,
           N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 7 3
          [N, a, ln, k, cp, dn, tg, o,
           N, N, D, D, N, im (u64 remBv), D, D,
           N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
        runsV2_step hLe5Step ?_
      cases hLe5 : decide (Int.ofNat remVal ≤ Int.ofNat 5) with
      | true =>
        have hRemLe5 : doneB.toNat - offB.toNat ≤ 5 := Int.ofNat_le.mp (of_decide_eq_true hLe5)
        let sumBv := BitVec.ofNat 128 ((addrB.toNat + lenB.toNat) % 2 ^ 64)
        have hSumC := checkVal_u64_ofNat (Nat.mod_lt (addrB.toNat + lenB.toNat) (by decide))
        have hWrap : evalStepV2 P (st 8 5
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, a, ln,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) =
            .step (st 9 0
              [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
               N, N, D, D, N, D, D, D, N, N, N,
               D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) :=
          evalStepV2_sysrootNum_ok rfl rfl rfl rfl rfl rfl
            (add_u64 hAddrT hLenT)
            (writePlaceV2_immediate_ok hSumC rfl rfl)
        have hSpec : Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
            copyB.toNat doneB.toNat tgtB.toNat offB.toNat =
            (addrB.toNat + lenB.toNat) % 2 ^ 64 := by
          unfold Spec.shownSpec Spec.MOD64
          rw [ite_prop_false hNotJump, ite_prop_true ⟨hOffLtDone, hRemLe5⟩]
        refine runsV2_step (s' := st 8 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, N, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 8 1
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 8 2
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, N, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
          runsV2_step (s' := st 8 4
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, a, N,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hLenC rfl rfl)) <|
          runsV2_step hWrap <|
          runsV2_step (s' := st 9 1
            [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, N, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 9 2
            [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 26 0
            [im (u64 sumBv), a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          bb23_run cm mem sumBv addrB lenB kindB copyB doneB tgtB offB N rfl post
            (by rw [hSpec] at hRet; exact hRet)
      | false =>
        have hNotTail : ¬ (offB.toNat < doneB.toNat ∧ doneB.toNat - offB.toNat ≤ 5) :=
          fun h => absurd (Int.ofNat_le.mpr h.2) (of_decide_eq_false hLe5)
        refine runsV2_step (s' := st 10 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, N, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 10 1
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          runsV2_step (s' := st 12 0
            [N, a, ln, k, cp, dn, tg, o,
             N, N, D, D, N, D, D, D, N, D, D,
             D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D] cm mem) rfl <|
          bb9_run cm mem addrB lenB kindB copyB doneB tgtB offB
            hAddrT hLenT hCopyT hDoneT hOffT hNotJump hNotTail N rfl post hRet

theorem shown_correct (q : Query)
    (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P q ∧ ¬ DivergesV2 P q ∧
    match q.args with
    | [.scalar addr, .scalar len, .scalar kind, .scalar copy, .scalar done,
       .scalar target, .scalar off] =>
      let r := Spec.shownSpec addr.bits.toNat len.bits.toNat kind.bits.toNat
        copy.bits.toNat done.bits.toNat target.bits.toNat off.bits.toNat
      ∃ out : Out, BehaviorV2 P q (.returned out) ∧
        out.ret = u64 (BitVec.ofNat 128 r)
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  let ⟨v2, vs2, hEq2, hv2, hvs2⟩ := checkArgsMatchV2_cons_split hvs1
  let ⟨v3, vs3, hEq3, hv3, hvs3⟩ := checkArgsMatchV2_cons_split hvs2
  let ⟨v4, vs4, hEq4, hv4, hvs4⟩ := checkArgsMatchV2_cons_split hvs3
  let ⟨v5, vs5, hEq5, hv5, hvs5⟩ := checkArgsMatchV2_cons_split hvs4
  let ⟨v6, vs6, hEq6, hv6, hvs6⟩ := checkArgsMatchV2_cons_split hvs5
  let ⟨v7, vs7, hEq7, hv7, hvs7⟩ := checkArgsMatchV2_cons_split hvs6
  have hNil := checkArgsMatchV2_nil_inv hvs7
  let ⟨addrB, hAddrV, hAddrT⟩ := checkVal_scalar_uint_inv hv1
  let ⟨lenB, hLenV, hLenT⟩ := checkVal_scalar_uint_inv hv2
  let ⟨kindB, hKindV, hKindT⟩ := checkVal_scalar_uint_inv hv3
  let ⟨copyB, hCopyV, hCopyT⟩ := checkVal_scalar_uint_inv hv4
  let ⟨doneB, hDoneV, hDoneT⟩ := checkVal_scalar_uint_inv hv5
  let ⟨tgtB, hTgtV, hTgtT⟩ := checkVal_scalar_uint_inv hv6
  let ⟨offB, hOffV, hOffT⟩ := checkVal_scalar_uint_inv hv7
  have hArgs : q.args = [u64 addrB, u64 lenB, u8 kindB, u64 copyB, u64 doneB, u64 tgtB, u64 offB] := by
    rw [hEq1, hEq2, hEq3, hEq4, hEq5, hEq6, hEq7, hNil,
      hAddrV, hLenV, hKindV, hCopyV, hDoneV, hTgtV, hOffV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let out : Out := ⟨u64 (BitVec.ofNat 128
      (Spec.shownSpec addrB.toNat lenB.toNat kindB.toNat
        copyB.toNat doneB.toNat tgtB.toNat offB.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P ⟨[u64 addrB, u64 lenB, u8 kindB, u64 copyB, u64 doneB, u64 tgtB, u64 offB], cm⟩ =
        .ok (st 0 0
          [N, im (u64 addrB), im (u64 lenB), im (u8 kindB),
           im (u64 copyB), im (u64 doneB), im (u64 tgtB), im (u64 offB),
           D, D, D, D, D, D, D, D, N, D, D,
           D, D, D, D, D, D, D, D, D, D, D, D, N, D, D, N, D, D]
          cm (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := shown_run cm _ addrB lenB kindB copyB doneB tgtB offB
      hAddrT hLenT hKindT hCopyT hDoneT hTgtT hOffT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (shown_correct q hValid).1⟩
    | succ _ => cases hFound
  · exact ⟨rfl, rfl, fun q hValid => (shown_correct q hValid).2⟩

end Proof
