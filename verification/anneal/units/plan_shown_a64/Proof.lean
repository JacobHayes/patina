prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P : Program := entryProgForBody Captured.program 0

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

/-- Helper for `bb 11 -> (bb 12..14 | bb 15) -> bb 16 -> bb 25 (return_)`
for `KIND_COND` / `KIND_COV_COND` once `fall_end` (`local 6`) is computed. -/
private theorem bb11_run (cm : CallerMemory) (mem : MemoryState)
    (addrB kindB copyB tgtB offB fallB : BitVec 128)
    (hAddrT : truncateBits .i64 addrB = addrB)
    (hTgtT : truncateBits .i64 tgtB = tgtB)
    (hOffT : truncateBits .i64 offB = offB)
    (hFallT : truncateBits .i64 fallB = fallB)
    (s9 : LocalSlot)
    (hFree9 : deallocateLocal mem s9 = .ok mem)
    (hCond : kindB.toNat = 5 ∨ kindB.toNat = 8)
    (hFallEq : fallB.toNat = if kindB.toNat = 8 ∨ 36 < copyB.toNat then 72 else 8)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128
      (Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 11 0
      [N, im (u64 addrB), im (u8 kindB), im (u64 copyB), im (u64 tgtB), im (u64 offB),
       im (u64 fallB), N, D, s9, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D]
      cm mem) := by
  have hAddrC := checkVal_u64 hAddrT
  have hTgtC := checkVal_u64 hTgtT
  have hOffC := checkVal_u64 hOffT
  have hFallC := checkVal_u64 hFallT
  have hTgtBv : BitVec.ofNat 128 tgtB.toNat = tgtB := by
    apply bitVec_eq_of_toNat_eq
    change tgtB.toNat % 2 ^ 128 = tgtB.toNat
    exact Nat.mod_eq_of_lt tgtB.isLt
  let a := im (u64 addrB)
  let k := im (u8 kindB)
  let c := im (u64 copyB)
  let t := im (u64 tgtB)
  let o := im (u64 offB)
  let fl := im (u64 fallB)
  have hDead9 : evalStepV2 P (st 11 0
      [N, a, k, c, t, o, fl, N, D, s9, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
      .step (st 11 1
        [N, a, k, c, t, o, fl, N, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) :=
    evalStepV2_storageDead rfl rfl rfl rfl rfl rfl hFree9
  have hLtStep : evalStepV2 P (st 11 7
      [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, o, fl, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
      .step (st 11 8
        [N, a, k, c, t, o, fl, D, D, D, D, D, N,
         im (.bool (decide (Int.ofNat offB.toNat < Int.ofNat fallB.toNat))),
         N, N, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) := by
    rw [← decode_uint hOffT, ← decode_uint hFallT]
    exact evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  refine runsV2_step hDead9 <|
    runsV2_step (s' := st 11 2
      [N, a, k, c, t, o, fl, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
    runsV2_step (s' := st 11 3
      [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
    runsV2_step (s' := st 11 4
      [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, N, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
    runsV2_step (s' := st 11 6
      [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, o, N, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hFallC rfl rfl)) <|
    runsV2_step hLtStep ?_
  cases hLt : decide (Int.ofNat offB.toNat < Int.ofNat fallB.toNat) with
  | true =>
    have hOffLt : offB.toNat < (if kindB.toNat = 8 ∨ 36 < copyB.toNat then 72 else 8) := by
      rw [← hFallEq]; exact Int.ofNat_lt.mp (of_decide_eq_true hLt)
    let minBv := if offB.toNat ≤ (4#128 : BitVec 128).toNat then offB else 4#128
    have h4T : truncateBits .i64 4#128 = 4#128 := rfl
    have hMinT : truncateBits .i64 minBv = minBv := by
      dsimp only [minBv]; split
      · exact hOffT
      · exact h4T
    have hMinC : checkValV2 (u64 minBv) (.int .i64 false) = true := checkVal_u64 hMinT
    have hMinToNat : minBv.toNat = min offB.toNat 4 := by
      dsimp only [minBv]
      if h : offB.toNat ≤ (4#128 : BitVec 128).toNat then
        rw [ite_prop_true h]; change offB.toNat = min offB.toNat 4
        have : offB.toNat ≤ 4 := h; omega
      else
        rw [ite_prop_false h]; change 4 = min offB.toNat 4
        have : ¬ (offB.toNat ≤ 4) := h; omega
    have hMinStep : evalStepV2 P (st 12 7
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, a, N, o, D, D, D, D, D, D, D, N, D] cm mem) =
        .step (st 13 0
          [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, a, im (u64 minBv), N, D, D, D, D, D, D, D, N, D] cm mem) := by
      refine evalStepV2_coreCall_contract_ok (callers := [])
        rfl rfl rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hMinC rfl rfl)
      exact coreCall_cmpMin_u64 mem hOffT h4T
    let sumBv := BitVec.ofNat 128 ((addrB.toNat + min offB.toNat 4) % 2 ^ 64)
    have hSumC : checkValV2 (u64 sumBv) (.int .i64 false) = true :=
      checkVal_u64_ofNat (Nat.mod_lt _ (by decide))
    have hWrapStep : evalStepV2 P (st 13 1
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, a, im (u64 minBv), D, D, D, D, D, D, D, D, N, D] cm mem) =
        .step (st 14 0
          [im (u64 sumBv), a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, N, N, D, D, D, D, D, D, D, D, N, D] cm mem) := by
      refine evalStepV2_sysrootNum_ok rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hSumC rfl rfl)
      change evalBinOp .add (u64 addrB) (u64 minBv) = .ok (u64 sumBv)
      rw [add_u64 hAddrT hMinT, hMinToNat]
    have hSpec : Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat =
        (addrB.toNat + min offB.toNat 4) % 2 ^ 64 := by
      unfold Spec.shownA64Spec
      rw [ite_prop_true hCond]; dsimp only
      rw [ite_prop_true hOffLt]
    refine runsV2_step (s' := st 12 0
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, N, N, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 12 1
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, N, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 12 2
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 12 3
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, N, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
      runsV2_step (s' := st 12 5
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, a, N, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 12 6
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, a, N, N, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
      runsV2_step hMinStep <|
      runsV2_step (s' := st 13 1
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, a, im (u64 minBv), D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step hWrapStep <|
      runsV2_step (s' := st 14 1
        [im (u64 sumBv), a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, N, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 14 2
        [im (u64 sumBv), a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 16 0
        [im (u64 sumBv), a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 16 1
        [im (u64 sumBv), a, k, c, t, o, fl, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 16 2
        [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 25 0
        [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec] at hRet; exact hRet)
  | false =>
    have hOffGe : ¬ (offB.toNat < (if kindB.toNat = 8 ∨ 36 < copyB.toNat then 72 else 8)) := by
      rw [← hFallEq]
      exact fun h => absurd (Int.ofNat_lt.mpr h) (of_decide_eq_false hLt)
    have hSpec : Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat =
        tgtB.toNat := by
      unfold Spec.shownA64Spec
      rw [ite_prop_true hCond]; dsimp only
      rw [ite_prop_false hOffGe]
    refine runsV2_step (s' := st 15 0
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, N, N, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 15 1
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, N, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 15 2
        [N, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hTgtC rfl rfl)) <|
      runsV2_step (s' := st 16 0
        [t, a, k, c, t, o, fl, D, D, D, D, D, N, N, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 16 1
        [t, a, k, c, t, o, fl, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 16 2
        [t, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 25 0
        [t, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec, hTgtBv] at hRet; exact hRet)

theorem shown_a64_run (cm : CallerMemory) (mem : MemoryState)
    (addrB kindB copyB tgtB offB : BitVec 128)
    (hAddrT : truncateBits .i64 addrB = addrB)
    (hKindT : truncateBits .i8 kindB = kindB)
    (hCopyT : truncateBits .i64 copyB = copyB)
    (hTgtT : truncateBits .i64 tgtB = tgtB)
    (hOffT : truncateBits .i64 offB = offB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128
      (Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 0 0
      [N, im (u64 addrB), im (u8 kindB), im (u64 copyB), im (u64 tgtB), im (u64 offB),
       D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D]
      cm mem) := by
  have hAddrC := checkVal_u64 hAddrT
  have hKindC := checkVal_u8 hKindT
  have hCopyC := checkVal_u64 hCopyT
  have hTgtC := checkVal_u64 hTgtT
  have hOffC := checkVal_u64 hOffT
  have hAddrBv : BitVec.ofNat 128 addrB.toNat = addrB := by
    apply bitVec_eq_of_toNat_eq
    change addrB.toNat % 2 ^ 128 = addrB.toNat
    exact Nat.mod_eq_of_lt addrB.isLt
  have hTgtBv : BitVec.ofNat 128 tgtB.toNat = tgtB := by
    apply bitVec_eq_of_toNat_eq
    change tgtB.toNat % 2 ^ 128 = tgtB.toNat
    exact Nat.mod_eq_of_lt tgtB.isLt
  let a := im (u64 addrB)
  let k := im (u8 kindB)
  let c := im (u64 copyB)
  let t := im (u64 tgtB)
  let o := im (u64 offB)
  -- Step past bb0 stmt 0 (nop)
  refine runsV2_step (s' := st 0 1
    [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl ?_
  if hCond : kindB.toNat = 5 ∨ kindB.toNat = 8 then
    have hSw : evalStepV2 P (st 0 1
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
        .step (st 4 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) := by
      cases hCond with
      | inl h5 => have hK : kindB = 5#128 := bitVec_eq_of_toNat_eq h5; dsimp only [k]; rw [hK]; rfl
      | inr h8 => have hK : kindB = 8#128 := bitVec_eq_of_toNat_eq h8; dsimp only [k]; rw [hK]; rfl
    have h8u8 : decodeScalar ⟨.i8, false, 8#128⟩ = Int.ofNat 8 := rfl
    have hEq8Step : evalStepV2 P (st 4 4
        [N, a, k, c, t, o, N, N, k, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
        .step (st 4 5
          [N, a, k, c, t, o, N, im (.bool (Int.ofNat kindB.toNat == Int.ofNat 8)),
           N, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) := by
      rw [← h8u8, ← decode_uint hKindT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    refine runsV2_step hSw <|
      runsV2_step (s' := st 4 1
        [N, a, k, c, t, o, N, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 4 2
        [N, a, k, c, t, o, N, N, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 4 3
        [N, a, k, c, t, o, N, N, N, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hKindC rfl rfl)) <|
      runsV2_step hEq8Step ?_
    cases hEq8 : (Int.ofNat kindB.toNat == Int.ofNat 8) with
    | true =>
      have hK8 : kindB.toNat = 8 := Int.ofNat.inj (beq_iff_eq.mp hEq8)
      have hFallEq : (72#128 : BitVec 128).toNat = if kindB.toNat = 8 ∨ 36 < copyB.toNat then 72 else 8 := by
        rw [ite_prop_true (Or.inl hK8)]; rfl
      refine runsV2_step (s' := st 5 0
          [N, a, k, c, t, o, N, N, N, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 5 1
          [N, a, k, c, t, o, N, N, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 9 0
          [N, a, k, c, t, o, N, N, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 9 1
          [N, a, k, c, t, o, im (u64 72#128), N, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 11 0
          [N, a, k, c, t, o, im (u64 72#128), N, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        bb11_run cm mem addrB kindB copyB tgtB offB 72#128 hAddrT hTgtT hOffT rfl D rfl hCond hFallEq post hRet
    | false =>
      have hKNe8 : kindB.toNat ≠ 8 := by intro h; rw [h] at hEq8; cases hEq8
      have h36 : decodeScalar ⟨.i64, false, 36#128⟩ = Int.ofNat 36 := rfl
      have hGtStep : evalStepV2 P (st 7 1
          [N, a, k, c, t, o, N, N, D, N, c, im (u64 36#128), N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
          .step (st 7 2
            [N, a, k, c, t, o, N, N, D,
             im (.bool (decide (Int.ofNat copyB.toNat > Int.ofNat 36))),
             N, N, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) := by
        rw [← h36, ← decode_uint hCopyT]
        exact evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok rfl rfl rfl)
      refine runsV2_step (s' := st 6 0
          [N, a, k, c, t, o, N, N, N, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 6 1
          [N, a, k, c, t, o, N, N, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 6 2
          [N, a, k, c, t, o, N, N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 6 3
          [N, a, k, c, t, o, N, N, D, N, N, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hCopyC rfl rfl)) <|
        runsV2_step (s' := st 6 5
          [N, a, k, c, t, o, N, N, D, N, c, N, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 6 6
          [N, a, k, c, t, o, N, N, D, N, c, N, im (.tuple [u64 36#128, .bool false]),
           D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 7 0
          [N, a, k, c, t, o, N, N, D, N, c, N, .partialTuple [some (u64 36#128), none],
           D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 7 1
          [N, a, k, c, t, o, N, N, D, N, c, im (u64 36#128), N,
           D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step hGtStep ?_
      cases hGt : decide (Int.ofNat copyB.toNat > Int.ofNat 36) with
      | true =>
        have hGt36 : 36 < copyB.toNat := Int.ofNat_lt.mp (of_decide_eq_true hGt)
        have hFallEq : (72#128 : BitVec 128).toNat = if kindB.toNat = 8 ∨ 36 < copyB.toNat then 72 else 8 := by
          rw [ite_prop_true (Or.inr hGt36)]; rfl
        refine runsV2_step (s' := st 8 0
            [N, a, k, c, t, o, N, N, D, N, N, N, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 8 1
            [N, a, k, c, t, o, N, N, D, N, N, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 8 2
            [N, a, k, c, t, o, N, N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 9 0
            [N, a, k, c, t, o, N, N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 9 1
            [N, a, k, c, t, o, im (u64 72#128), N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 11 0
            [N, a, k, c, t, o, im (u64 72#128), N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          bb11_run cm mem addrB kindB copyB tgtB offB 72#128 hAddrT hTgtT hOffT rfl N rfl hCond hFallEq post hRet
      | false =>
        have hLe36 : ¬ (36 < copyB.toNat) := fun h => absurd (Int.ofNat_lt.mpr h) (of_decide_eq_false hGt)
        have hFallEq : (8#128 : BitVec 128).toNat = if kindB.toNat = 8 ∨ 36 < copyB.toNat then 72 else 8 := by
          rw [ite_prop_false (fun h => h.elim hKNe8 hLe36)]; rfl
        refine runsV2_step (s' := st 10 0
            [N, a, k, c, t, o, N, N, D, N, N, N, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 10 1
            [N, a, k, c, t, o, N, N, D, N, N, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 10 2
            [N, a, k, c, t, o, N, N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 10 3
            [N, a, k, c, t, o, im (u64 8#128), N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 11 0
            [N, a, k, c, t, o, im (u64 8#128), N, D, N, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          bb11_run cm mem addrB kindB copyB tgtB offB 8#128 hAddrT hTgtT hOffT rfl N rfl hCond hFallEq post hRet
  else if hBef : kindB.toNat = 2 ∨ kindB.toNat = 10 ∨ kindB.toNat = 11 then
    have hSw : evalStepV2 P (st 0 1
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
        .step (st 3 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) := by
      rcases hBef with h2 | h10 | h11
      · have hK : kindB = 2#128 := bitVec_eq_of_toNat_eq h2; dsimp only [k]; rw [hK]; rfl
      · have hK : kindB = 10#128 := bitVec_eq_of_toNat_eq h10; dsimp only [k]; rw [hK]; rfl
      · have hK : kindB = 11#128 := bitVec_eq_of_toNat_eq h11; dsimp only [k]; rw [hK]; rfl
    have hGeStep : evalStepV2 P (st 3 5
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, o, c, D, D, D, D, N, D] cm mem) =
        .step (st 3 6
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D,
           im (.bool (decide (Int.ofNat offB.toNat ≥ Int.ofNat copyB.toNat))),
           N, N, D, D, D, D, N, D] cm mem) := by
      rw [← decode_uint hOffT, ← decode_uint hCopyT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    refine runsV2_step hSw <|
      runsV2_step (s' := st 3 1
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 3 2
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, N, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
      runsV2_step (s' := st 3 4
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, o, N, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hCopyC rfl rfl)) <|
      runsV2_step hGeStep ?_
    cases hGe : decide (Int.ofNat offB.toNat ≥ Int.ofNat copyB.toNat) with
    | true =>
      have hCopyLe : copyB.toNat ≤ offB.toNat := Int.ofNat_le.mp (of_decide_eq_true hGe)
      let diffBv := BitVec.ofNat 128 (offB.toNat - copyB.toNat)
      have hDiffLt : offB.toNat - copyB.toNat < 2 ^ 64 :=
        Nat.lt_of_le_of_lt (Nat.sub_le _ _) (toNat_lt_of_truncateBits hOffT)
      have hDiffT : truncateBits .i64 diffBv = diffBv := truncateBits_ofNat_of_lt .i64 hDiffLt
      have hDiffC : checkValV2 (u64 diffBv) (.int .i64 false) = true := checkVal_u64 hDiffT
      have hDiffToNat : diffBv.toNat = offB.toNat - copyB.toNat := toNat_ofNat_of_lt64 hDiffLt
      have hTupC : checkValV2 (.tuple [u64 diffBv, .bool false])
          (.tuple [.int .i64 false, .bool]) = true := by
        change (checkValV2 (u64 diffBv) (.int .i64 false) && (true && true)) = true
        rw [hDiffC]; rfl
      have hSubStep : evalStepV2 P (st 17 8
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, o, c, N, D] cm mem) =
          .step (st 17 9
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, o, c,
             im (.tuple [u64 diffBv, .bool false]), D] cm mem) := by
        refine evalStepV2_assign_local rfl rfl rfl rfl ?_
          (writePlaceDestV2_immediate_ok
            (locals := [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, o, c, N, D])
            hTupC rfl rfl)
        change (match evalBinOp .subWithOverflow (u64 offB) (u64 copyB) with
          | .error e => Except.error e
          | .ok res => Except.ok (res, _, mem)) = _
        rw [subWithOverflow_u64 hOffT hCopyT hCopyLe]
      have h4 : decodeScalar ⟨.i64, false, 4#128⟩ = Int.ofNat 4 := rfl
      have hEq4Step : evalStepV2 P (st 18 3
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, im (u64 diffBv), D, D, N, D] cm mem) =
          .step (st 18 4
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D,
             im (.bool (Int.ofNat (offB.toNat - copyB.toNat) == Int.ofNat 4)),
             N, D, D, N, D] cm mem) := by
        rw [← h4, ← hDiffToNat, ← decode_uint hDiffT]
        exact evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok rfl rfl rfl)
      refine runsV2_step (s' := st 17 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, N, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 17 1
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, N, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 17 2
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 17 3
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 17 4
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 17 5
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, N, D, N, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hOffC rfl rfl)) <|
        runsV2_step (s' := st 17 7
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, o, N, N, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hCopyC rfl rfl)) <|
        runsV2_step hSubStep <|
        runsV2_step (s' := st 18 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, o, c,
           .partialTuple [some (u64 diffBv), none], D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hDiffC rfl rfl)) <|
        runsV2_step (s' := st 18 2
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, im (u64 diffBv), o, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 18 3
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, im (u64 diffBv), D, D, N, D] cm mem) rfl <|
        runsV2_step hEq4Step ?_
      cases hEq4 : (Int.ofNat (offB.toNat - copyB.toNat) == Int.ofNat 4) with
      | true =>
        have hDiff4 : offB.toNat - copyB.toNat = 4 := Int.ofNat.inj (beq_iff_eq.mp hEq4)
        let sumBv := BitVec.ofNat 128 ((addrB.toNat + 4) % 2 ^ 64)
        have hSumC : checkValV2 (u64 sumBv) (.int .i64 false) = true :=
          checkVal_u64_ofNat (Nat.mod_lt _ (by decide))
        have h4T : truncateBits .i64 4#128 = 4#128 := rfl
        have hWrapStep : evalStepV2 P (st 19 3
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, a] cm mem) =
            .step (st 20 0
              [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, N] cm mem) := by
          refine evalStepV2_sysrootNum_ok rfl rfl rfl rfl rfl rfl ?_
            (writePlaceV2_immediate_ok hSumC rfl rfl)
          change evalBinOp .add (u64 addrB) (u64 4#128) = .ok (u64 sumBv)
          rw [add_u64 hAddrT h4T]; rfl
        have hSpec : Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat =
            (addrB.toNat + 4) % 2 ^ 64 := by
          unfold Spec.shownA64Spec
          rw [ite_prop_false hCond, ite_prop_true hBef, ite_prop_true ⟨hCopyLe, hDiff4⟩]
        refine runsV2_step (s' := st 19 0
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 19 1
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 19 2
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, N] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
          runsV2_step hWrapStep <|
          runsV2_step (s' := st 20 1
            [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 24 0
            [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 24 1
            [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 24 2
            [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 25 0
            [im (u64 sumBv), a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_done rfl (by rw [hSpec] at hRet; exact hRet)
      | false =>
        have hDiffNe4 : offB.toNat - copyB.toNat ≠ 4 := by
          intro h; rw [h] at hEq4; cases hEq4
        have hSpec : Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat =
            addrB.toNat := by
          unfold Spec.shownA64Spec
          rw [ite_prop_false hCond, ite_prop_true hBef, ite_prop_false (fun h => hDiffNe4 h.2)]
        refine runsV2_step (s' := st 21 0
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, N, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 21 1
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 23 0
            [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, D] cm mem) rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
          runsV2_step (s' := st 24 0
            [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, N, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 24 1
            [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 24 2
            [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_step (s' := st 25 0
            [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
          runsV2_done rfl (by rw [hSpec, hAddrBv] at hRet; exact hRet)
    | false =>
      have hNotLe : ¬ (copyB.toNat ≤ offB.toNat) :=
        fun h => absurd (Int.ofNat_le.mpr h) (of_decide_eq_false hGe)
      have hSpec : Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat =
          addrB.toNat := by
        unfold Spec.shownA64Spec
        rw [ite_prop_false hCond, ite_prop_true hBef, ite_prop_false (fun h => hNotLe h.1)]
      refine runsV2_step (s' := st 22 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, N, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 22 1
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, N, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 22 2
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 23 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
        runsV2_step (s' := st 24 0
          [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 24 1
          [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 24 2
          [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 25 0
          [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_done rfl (by rw [hSpec, hAddrBv] at hRet; exact hRet)
  else if hFar : kindB.toNat = 6 ∨ kindB.toNat = 9 then
    have hSw : evalStepV2 P (st 0 1
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
        .step (st 2 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) := by
      cases hFar with
      | inl h6 => have hK : kindB = 6#128 := bitVec_eq_of_toNat_eq h6; dsimp only [k]; rw [hK]; rfl
      | inr h9 => have hK : kindB = 9#128 := bitVec_eq_of_toNat_eq h9; dsimp only [k]; rw [hK]; rfl
    have hSpec : Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat =
        addrB.toNat := by
      unfold Spec.shownA64Spec
      rw [ite_prop_false hCond, ite_prop_false hBef, ite_prop_true hFar]
    refine runsV2_step hSw <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hAddrC rfl rfl)) <|
      runsV2_step (s' := st 25 0
        [a, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec, hAddrBv] at hRet; exact hRet)
  else
    have hNe5 : (kindB == 5#128) = false := bv_beq_false_of_toNat_ne (fun h => hCond (Or.inl h))
    have hNe8 : (kindB == 8#128) = false := bv_beq_false_of_toNat_ne (fun h => hCond (Or.inr h))
    have hNe2 : (kindB == 2#128) = false := bv_beq_false_of_toNat_ne (fun h => hBef (Or.inl h))
    have hNe10 : (kindB == 10#128) = false := bv_beq_false_of_toNat_ne (fun h => hBef (Or.inr (Or.inl h)))
    have hNe11 : (kindB == 11#128) = false := bv_beq_false_of_toNat_ne (fun h => hBef (Or.inr (Or.inr h)))
    have hNe6 : (kindB == 6#128) = false := bv_beq_false_of_toNat_ne (fun h => hFar (Or.inl h))
    have hNe9 : (kindB == 9#128) = false := bv_beq_false_of_toNat_ne (fun h => hFar (Or.inr h))
    have hSw : evalStepV2 P (st 0 1
        [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) =
        .step (st 1 0
          [N, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) := by
      refine evalStepV2_switchInt_scalar rfl rfl rfl rfl rfl rfl ?_
      change evalSwitchBranches .i8 kindB 1
        [(5#128, 4), (8#128, 4), (2#128, 3), (10#128, 3), (11#128, 3), (6#128, 2), (9#128, 2)] = .ok 1
      rw [evalSwitchBranches_cons_ne hKindT rfl hNe5,
        evalSwitchBranches_cons_ne hKindT rfl hNe8,
        evalSwitchBranches_cons_ne hKindT rfl hNe2,
        evalSwitchBranches_cons_ne hKindT rfl hNe10,
        evalSwitchBranches_cons_ne hKindT rfl hNe11,
        evalSwitchBranches_cons_ne hKindT rfl hNe6,
        evalSwitchBranches_cons_ne hKindT rfl hNe9]
      rfl
    have hSpec : Spec.shownA64Spec addrB.toNat kindB.toNat copyB.toNat tgtB.toNat offB.toNat =
        tgtB.toNat := by
      unfold Spec.shownA64Spec
      rw [ite_prop_false hCond, ite_prop_false hBef, ite_prop_false hFar]
    refine runsV2_step hSw <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hTgtC rfl rfl)) <|
      runsV2_step (s' := st 25 0
        [t, a, k, c, t, o, D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec, hTgtBv] at hRet; exact hRet)

theorem shown_a64_correct (q : Query)
    (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P q ∧ ¬ DivergesV2 P q ∧
    match q.args with
    | [.scalar addr, .scalar kind, .scalar copy, .scalar target, .scalar off] =>
      let r := Spec.shownA64Spec addr.bits.toNat kind.bits.toNat copy.bits.toNat
        target.bits.toNat off.bits.toNat
      ∃ out : Out, BehaviorV2 P q (.returned out) ∧
        out.ret = u64 (BitVec.ofNat 128 r)
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  let ⟨v2, vs2, hEq2, hv2, hvs2⟩ := checkArgsMatchV2_cons_split hvs1
  let ⟨v3, vs3, hEq3, hv3, hvs3⟩ := checkArgsMatchV2_cons_split hvs2
  let ⟨v4, vs4, hEq4, hv4, hvs4⟩ := checkArgsMatchV2_cons_split hvs3
  let ⟨v5, vs5, hEq5, hv5, hvs5⟩ := checkArgsMatchV2_cons_split hvs4
  have hNil := checkArgsMatchV2_nil_inv hvs5
  let ⟨aB, haV, haT⟩ := checkVal_scalar_uint_inv hv1
  let ⟨kB, hkV, hkT⟩ := checkVal_scalar_uint_inv hv2
  let ⟨cB, hcV, hcT⟩ := checkVal_scalar_uint_inv hv3
  let ⟨tB, htV, htT⟩ := checkVal_scalar_uint_inv hv4
  let ⟨oB, hoV, hoT⟩ := checkVal_scalar_uint_inv hv5
  have hArgs : q.args = [u64 aB, u8 kB, u64 cB, u64 tB, u64 oB] := by
    rw [hEq1, hEq2, hEq3, hEq4, hEq5, hNil, haV, hkV, hcV, htV, hoV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs
    subst hArgs
    let out : Out := ⟨u64 (BitVec.ofNat 128
      (Spec.shownA64Spec aB.toNat kB.toNat cB.toNat tB.toNat oB.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P ⟨[u64 aB, u8 kB, u64 cB, u64 tB, u64 oB], cm⟩ =
        .ok (st 0 0 [N, im (u64 aB), im (u8 kB), im (u64 cB), im (u64 tB), im (u64 oB),
          D, D, D, D, D, D, N, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D] cm
          (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := shown_a64_run cm _ aB kB cB tB oB haT hkT hcT htT hoT
      (fun o => o = .returned out) rfl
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
      exact ⟨hFound, rfl, fun q hValid _ => (shown_a64_correct q hValid).1⟩
    | succ _ => cases hFound
  · exact ⟨rfl, rfl, fun q hValid => (shown_a64_correct q hValid).2⟩

end Proof
