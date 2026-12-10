prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P : Program := entryProgForBody Captured.program 0

private def gapValOf : Option (BitVec 128) → Nat
  | none => 2 ^ 64 - 1
  | some b => b.toNat

private def gapVal : Option (BitVec 128) → Val
  | none => .optionVal none
  | some b => .optionVal (some (u64 b))

private def armChoose (d g : Nat) : Nat × Nat :=
  if d ≤ min g Spec.REFILL then
    (d, Spec.REASON_DEADLINE)
  else if g ≤ Spec.REFILL then
    (g, Spec.REASON_SWITCH)
  else
    (Spec.REFILL, Spec.REASON_REFILL)

/-! Helper: `bb12 .. bb19 -> return_` given `dueBv` (local 10) and `gBv` (local 17). -/
private theorem bb12_run (cm : CallerMemory) (mem : MemoryState)
    (gapOpt : Option (BitVec 128)) (nowB dueNsB chB chMaxB diffB dueB gB : BitVec 128)
    (hDueT : truncateBits .i64 dueB = dueB)
    (hGT : truncateBits .i64 gB = gB)
    (post : TerminalOut → Prop)
    (hRet :
      let res :=
        if dueB.toNat ≤ min gB.toNat Spec.REFILL then
          (dueB.toNat, Spec.REASON_DEADLINE)
        else if gB.toNat ≤ Spec.REFILL then
          (gB.toNat, Spec.REASON_SWITCH)
        else
          (Spec.REFILL, Spec.REASON_REFILL)
      post (.returned ⟨.tuple [u64 (BitVec.ofNat 128 res.1), u64 (BitVec.ofNat 128 res.2)],
        extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 12 0
      [N, im (gapVal gapOpt), im (u64 nowB), im (u64 dueNsB), im (u64 chB),
       im (u64 chMaxB), D, im (u64 diffB), D, D, im (u64 dueB),
       D, D, D, D, D, D, im (u64 gB), N, D,
       D, D, D, D, D, D, D, D] cm mem) := by
  have hDueC := checkVal_u64 hDueT
  have hGC := checkVal_u64 hGT
  have hDueBv : BitVec.ofNat 128 dueB.toNat = dueB := by
    apply bitVec_eq_of_toNat_eq
    change dueB.toNat % 2 ^ 128 = dueB.toNat
    exact Nat.mod_eq_of_lt dueB.isLt
  have hGBv : BitVec.ofNat 128 gB.toNat = gB := by
    apply bitVec_eq_of_toNat_eq
    change gB.toNat % 2 ^ 128 = gB.toNat
    exact Nat.mod_eq_of_lt gB.isLt
  let gp := im (gapVal gapOpt)
  let nw := im (u64 nowB)
  let dn := im (u64 dueNsB)
  let ch := im (u64 chB)
  let cmx := im (u64 chMaxB)
  let df := im (u64 diffB)
  let du := im (u64 dueB)
  let gv := im (u64 gB)
  let minVal := min gB.toNat Spec.REFILL
  let minBv := BitVec.ofNat 128 minVal
  have hMinLt : minVal < 2 ^ 64 := by
    have : minVal ≤ Spec.REFILL := Nat.min_le_right _ _
    exact Nat.lt_of_le_of_lt this (by decide)
  have hMinT : truncateBits .i64 minBv = minBv := truncateBits_ofNat_of_lt .i64 hMinLt
  have hMinC := checkVal_u64 hMinT
  have hMinToNat : minBv.toNat = minVal := toNat_ofNat_of_lt64 hMinLt
  have hRefT : truncateBits .i64 4194304#128 = 4194304#128 := rfl
  have hRefC : checkValV2 (u64 4194304#128) (.int .i64 false) = true := rfl
  have hMinEq : (if gB.toNat ≤ (4194304#128 : BitVec 128).toNat then gB else 4194304#128) = minBv := by
    change (if gB.toNat ≤ Spec.REFILL then gB else 4194304#128) = minBv
    if h : gB.toNat ≤ Spec.REFILL then
      rw [ite_prop_true h]
      have hM : min gB.toNat Spec.REFILL = gB.toNat := by omega
      dsimp only [minBv, minVal]; rw [hM, hGBv]
    else
      rw [ite_prop_false h]
      have hM : min gB.toNat Spec.REFILL = Spec.REFILL := by omega
      dsimp only [minBv, minVal]; rw [hM]; rfl
  have hMinStep : evalStepV2 P (st 12 6
      [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
       N, du, N, gv, D, D, D, D] cm mem) =
      .step (st 13 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, du, im (u64 minBv), N, D, D, D, D] cm mem) := by
    refine evalStepV2_coreCall_contract_ok (callers := [])
      rfl rfl rfl rfl rfl rfl rfl rfl ?_
      (writePlaceV2_immediate_ok hMinC rfl rfl)
    change execCoreCallWithMemOutcome mem (.cmpMin .i64 false)
      [(.int .i64 false, u64 gB), (.int .i64 false, u64 4194304#128)] (.int .i64 false) = _
    rw [coreCall_cmpMin_u64 mem hGT hRefT, hMinEq]
  have hLeStep : evalStepV2 P (st 13 1
      [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
       N, du, im (u64 minBv), D, D, D, D, D] cm mem) =
      .step (st 13 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         im (.bool (decide (Int.ofNat dueB.toNat ≤ Int.ofNat minVal))),
         N, N, D, D, D, D, D] cm mem) := by
    rw [← hMinToNat, ← decode_uint hDueT, ← decode_uint hMinT]
    exact evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  refine runsV2_step (s' := st 12 1
      [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
       N, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 12 2
      [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
       N, N, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hDueC rfl rfl)) <|
    runsV2_step (s' := st 12 4
      [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
       N, du, N, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 12 5
      [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
       N, du, N, N, D, D, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hGC rfl rfl)) <|
    runsV2_step hMinStep <|
    runsV2_step (s' := st 13 1
      [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
       N, du, im (u64 minBv), D, D, D, D, D] cm mem) rfl <|
    runsV2_step hLeStep ?_
  cases hLe : decide (Int.ofNat dueB.toNat ≤ Int.ofNat minVal) with
  | true =>
    have hDueLe : dueB.toNat ≤ min gB.toNat Spec.REFILL := Int.ofNat_le.mp (of_decide_eq_true hLe)
    let retV : Val := .tuple [u64 dueB, u64 2#128]
    have hListC : checkValV2List [u64 dueB, u64 2#128] [.int .i64 false, .int .i64 false] = true := by
      change (checkValV2 (u64 dueB) (.int .i64 false) && true) = true
      rw [hDueC]; rfl
    have hRetC : checkValV2 retV Captured.ty_0 = true := hListC
    have hAgg : evalStepV2 P (st 14 4
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, du, D, D, D] cm mem) =
        .step (st 14 5
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, N, D, D, D] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
            N, D, D, D, N, D, D, D]) hRetC rfl rfl)
      change (if (!true || !checkValV2List [u64 dueB, u64 2#128]
          [.int .i64 false, .int .i64 false]) = true then
        Except.error FaultKind.unsupported
      else Except.ok (retV, _, mem)) = _
      rw [hListC]; rfl
    have hDone : evalStepV2 P (st 19 5
        [im retV, gp, nw, dn, ch, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) =
        .done (.returned ⟨retV, extractReturnMemoryV2 cm mem []⟩) := by
      cases gapOpt <;> rfl
    dsimp only at hRet
    rw [ite_prop_true hDueLe, hDueBv] at hRet
    refine runsV2_step (s' := st 14 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, N, N, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 14 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, N, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 14 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 14 3
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, N, D, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hDueC rfl rfl)) <|
      runsV2_step hAgg <|
      runsV2_step (s' := st 14 6
        [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 19 0
        [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 19 1
        [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 19 2
        [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 19 3
        [im retV, gp, nw, dn, ch, cmx, D, df, D, D, D, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 19 4
        [im retV, gp, nw, dn, ch, cmx, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 19 5
        [im retV, gp, nw, dn, ch, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_done hDone hRet
  | false =>
    have hDueGt : ¬ (dueB.toNat ≤ min gB.toNat Spec.REFILL) :=
      fun h => absurd (Int.ofNat_le.mpr h) (of_decide_eq_false hLe)
    have hRefVal : decodeScalar ⟨.i64, false, 4194304#128⟩ = Int.ofNat Spec.REFILL := rfl
    have hGLeStep : evalStepV2 P (st 15 5
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, D, N, gv, D] cm mem) =
        .step (st 15 6
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, im (.bool (decide (Int.ofNat gB.toNat ≤ Int.ofNat Spec.REFILL))),
           N, D] cm mem) := by
      rw [← hRefVal, ← decode_uint hGT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    refine runsV2_step (s' := st 15 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, N, N, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 15 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, N, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 15 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 15 3
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, D, N, D, D] cm mem) rfl <|
      runsV2_step (s' := st 15 4
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         N, D, D, D, D, N, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hGC rfl rfl)) <|
      runsV2_step hGLeStep ?_
    cases hGLe : decide (Int.ofNat gB.toNat ≤ Int.ofNat Spec.REFILL) with
    | true =>
      have hGLeRef : gB.toNat ≤ Spec.REFILL := Int.ofNat_le.mp (of_decide_eq_true hGLe)
      let retV : Val := .tuple [u64 gB, u64 1#128]
      have hListC : checkValV2List [u64 gB, u64 1#128] [.int .i64 false, .int .i64 false] = true := by
        change (checkValV2 (u64 gB) (.int .i64 false) && true) = true
        rw [hGC]; rfl
      have hRetC : checkValV2 retV Captured.ty_0 = true := hListC
      have hAgg : evalStepV2 P (st 16 3
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, gv] cm mem) =
          .step (st 16 4
            [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
             N, D, D, D, D, N, D, N] cm mem) := by
        refine evalStepV2_assign_local rfl rfl rfl rfl ?_
          (writePlaceDestV2_immediate_ok
            (locals := [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
              N, D, D, D, D, N, D, N]) hRetC rfl rfl)
        change (if (!true || !checkValV2List [u64 gB, u64 1#128]
            [.int .i64 false, .int .i64 false]) = true then
          Except.error FaultKind.unsupported
        else Except.ok (retV, _, mem)) = _
        rw [hListC]; rfl
      have hDone : evalStepV2 P (st 19 5
          [im retV, gp, nw, dn, ch, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) =
          .done (.returned ⟨retV, extractReturnMemoryV2 cm mem []⟩) := by
        cases gapOpt <;> rfl
      dsimp only at hRet
      rw [ite_prop_false hDueGt, ite_prop_true hGLeRef, hGBv] at hRet
      refine runsV2_step (s' := st 16 0
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, N, D] cm mem) rfl <|
        runsV2_step (s' := st 16 1
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 16 2
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, N] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hGC rfl rfl)) <|
        runsV2_step hAgg <|
        runsV2_step (s' := st 16 5
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 18 0
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 18 1
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 0
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 1
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 2
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 3
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 4
          [im retV, gp, nw, dn, ch, cmx, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 5
          [im retV, gp, nw, dn, ch, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_done hDone hRet
    | false =>
      have hGGtRef : ¬ (gB.toNat ≤ Spec.REFILL) :=
        fun h => absurd (Int.ofNat_le.mpr h) (of_decide_eq_false hGLe)
      let retV : Val := .tuple [u64 4194304#128, u64 3#128]
      have hDone : evalStepV2 P (st 19 5
          [im retV, gp, nw, dn, ch, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) =
          .done (.returned ⟨retV, extractReturnMemoryV2 cm mem []⟩) := by
        cases gapOpt <;> rfl
      dsimp only at hRet
      rw [ite_prop_false hDueGt, ite_prop_false hGGtRef] at hRet
      refine runsV2_step (s' := st 17 0
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, N, D] cm mem) rfl <|
        runsV2_step (s' := st 17 1
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 17 2
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 18 0
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, N, D, D] cm mem) rfl <|
        runsV2_step (s' := st 18 1
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 0
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           N, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 1
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 2
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 3
          [im retV, gp, nw, dn, ch, cmx, D, df, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 4
          [im retV, gp, nw, dn, ch, cmx, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_step (s' := st 19 5
          [im retV, gp, nw, dn, ch, D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) rfl <|
        runsV2_done hDone hRet

/-! Helper: `bb8 .. return_` matching `gap : Option<u64>` into local 17. -/
private theorem bb8_run (cm : CallerMemory) (mem : MemoryState)
    (gapOpt : Option (BitVec 128))
    (hGapT : ∀ b, gapOpt = some b → truncateBits .i64 b = b)
    (nowB dueNsB chB chMaxB diffB dueB : BitVec 128)
    (hDueT : truncateBits .i64 dueB = dueB)
    (post : TerminalOut → Prop)
    (hRet :
      let res := armChoose dueB.toNat (gapValOf gapOpt)
      post (.returned ⟨.tuple [u64 (BitVec.ofNat 128 res.1), u64 (BitVec.ofNat 128 res.2)],
        extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 8 0
      [N, im (gapVal gapOpt), im (u64 nowB), im (u64 dueNsB), im (u64 chB),
       im (u64 chMaxB), D, im (u64 diffB), D, D, im (u64 dueB),
       N, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) := by
  let nw := im (u64 nowB)
  let dn := im (u64 dueNsB)
  let ch := im (u64 chB)
  let cmx := im (u64 chMaxB)
  let df := im (u64 diffB)
  let du := im (u64 dueB)
  cases gapOpt with
  | none =>
    let gp := im (.optionVal none)
    have hMaxT : truncateBits .i64 18446744073709551615#128 = 18446744073709551615#128 := rfl
    refine runsV2_step (s' := st 8 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 8 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 8 3
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 8 4
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N,
         im (.scalar ⟨.isize, true, 0#128⟩), D, D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 10 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 10 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D,
         im (u64 18446744073709551615#128), N, D, D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 12 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D,
         im (u64 18446744073709551615#128), N, D, D, D, D, D, D, D, D, D] cm mem) rfl <|
      bb12_run cm mem none nowB dueNsB chB chMaxB diffB dueB 18446744073709551615#128
        hDueT hMaxT post hRet
  | some gB =>
    have hGT : truncateBits .i64 gB = gB := hGapT gB rfl
    have hGC := checkVal_u64 hGT
    have hDisc1C : checkValV2 (.scalar ⟨.isize, true, 1#128⟩) (.int .isize true) = true := by decide
    let gp := im (.optionVal (some (u64 gB)))
    let gv := im (u64 gB)
    have hDiscr1 : evalStepV2 P (st 8 3
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, D,
         D, D, D, D, D, D, D, D] cm mem) =
        .step (st 8 4
          [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N,
           im (.scalar ⟨.isize, true, 1#128⟩), D, D, D, D, D, D, D, D, D] cm mem) :=
      evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hDisc1C rfl rfl)
    refine runsV2_step (s' := st 8 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 8 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 8 3
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step hDiscr1 <|
      runsV2_step (s' := st 11 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 11 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, N, N, N,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hGC rfl rfl)) <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hGC rfl rfl)) <|
      runsV2_step (s' := st 11 4
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 12 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, du, D, D, D, D, D, D, gv, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      bb12_run cm mem (some gB) nowB dueNsB chB chMaxB diffB dueB gB
        hDueT hGT post hRet

theorem arm_run (cm : CallerMemory) (mem : MemoryState)
    (gapOpt : Option (BitVec 128))
    (hGapT : ∀ b, gapOpt = some b → truncateBits .i64 b = b)
    (nowB dueNsB chB : BitVec 128)
    (hNowT : truncateBits .i64 nowB = nowB)
    (hDueNsT : truncateBits .i64 dueNsB = dueNsB)
    (hChT : truncateBits .i64 chB = chB)
    (post : TerminalOut → Prop)
    (hRet :
      let gapNat := gapOpt.map BitVec.toNat
      let res := Spec.armSpec gapNat nowB.toNat dueNsB.toNat chB.toNat
      post (.returned ⟨.tuple [u64 (BitVec.ofNat 128 res.1), u64 (BitVec.ofNat 128 res.2)],
        extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 0 0
      [N, im (gapVal gapOpt), im (u64 nowB), im (u64 dueNsB), im (u64 chB),
       D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) := by
  have hNowC := checkVal_u64 hNowT
  have hDueNsC := checkVal_u64 hDueNsT
  have hChC := checkVal_u64 hChT
  have hChBv : BitVec.ofNat 128 chB.toNat = chB := by
    apply bitVec_eq_of_toNat_eq
    change chB.toNat % 2 ^ 128 = chB.toNat
    exact Nat.mod_eq_of_lt chB.isLt
  let gp := im (gapVal gapOpt)
  let nw := im (u64 nowB)
  let dn := im (u64 dueNsB)
  let ch := im (u64 chB)
  let chMaxVal := max chB.toNat 1
  let chMaxB := BitVec.ofNat 128 chMaxVal
  have hChMaxLt : chMaxVal < 2 ^ 64 := by
    have : chB.toNat < 2 ^ 64 := toNat_lt_of_truncateBits hChT
    dsimp only [chMaxVal]; omega
  have hChMaxT : truncateBits .i64 chMaxB = chMaxB := truncateBits_ofNat_of_lt .i64 hChMaxLt
  have hChMaxC := checkVal_u64 hChMaxT
  have hChMaxToNat : chMaxB.toNat = chMaxVal := toNat_ofNat_of_lt64 hChMaxLt
  have h1T : truncateBits .i64 1#128 = 1#128 := rfl
  have hChMaxEq : (if (1#128 : BitVec 128).toNat < chB.toNat then chB else 1#128) = chMaxB := by
    change (if 1 < chB.toNat then chB else 1#128) = chMaxB
    if h : 1 < chB.toNat then
      rw [ite_prop_true h]
      have hM : max chB.toNat 1 = chB.toNat := by omega
      dsimp only [chMaxB, chMaxVal]; rw [hM, hChBv]
    else
      rw [ite_prop_false h]
      have hM : max chB.toNat 1 = 1 := by omega
      dsimp only [chMaxB, chMaxVal]; rw [hM]
  have hMax1Step : evalStepV2 P (st 0 3
      [N, gp, nw, dn, ch, N, ch, D, D, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) =
      .step (st 1 0
        [N, gp, nw, dn, ch, im (u64 chMaxB), N, D, D, D, D, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) := by
    refine evalStepV2_coreCall_contract_ok (callers := [])
      rfl rfl rfl rfl rfl rfl rfl rfl ?_
      (writePlaceV2_immediate_ok hChMaxC rfl rfl)
    change execCoreCallWithMemOutcome mem (.cmpMax .i64 false)
      [(.int .i64 false, u64 chB), (.int .i64 false, u64 1#128)] (.int .i64 false) = _
    rw [coreCall_cmpMax_u64 mem hChT h1T, hChMaxEq]
  let cmx := im (u64 chMaxB)
  let diffVal := dueNsB.toNat - nowB.toNat
  let diffB := BitVec.ofNat 128 diffVal
  have hDiffLt : diffVal < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.sub_le _ _) (toNat_lt_of_truncateBits hDueNsT)
  have hDiffT : truncateBits .i64 diffB = diffB := truncateBits_ofNat_of_lt .i64 hDiffLt
  have hDiffC := checkVal_u64 hDiffT
  have hDiffToNat : diffB.toNat = diffVal := toNat_ofNat_of_lt64 hDiffLt
  have hSatSubStep : evalStepV2 P (st 1 6
      [N, gp, nw, dn, ch, cmx, D, N, dn, nw, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) =
      .step (st 2 0
        [N, gp, nw, dn, ch, cmx, D, im (u64 diffB), N, N, D, D, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) := by
    refine evalStepV2_coreCall_contract_ok (callers := [])
      rfl rfl rfl rfl rfl rfl rfl rfl ?_
      (writePlaceV2_immediate_ok hDiffC rfl rfl)
    exact coreCall_saturatingSub_u64 mem hDueNsT hNowT
  let df := im (u64 diffB)
  have h1Dec : decodeScalar ⟨.i64, false, 1#128⟩ = Int.ofNat 1 := rfl
  have hEq1Step : evalStepV2 P (st 2 6
      [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, cmx, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) =
      .step (st 2 7
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N,
         im (.bool (Int.ofNat chMaxVal == Int.ofNat 1)), N, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) := by
    rw [← h1Dec, ← hChMaxToNat, ← decode_uint hChMaxT]
    exact evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  refine runsV2_step (s' := st 0 1
      [N, gp, nw, dn, ch, N, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 0 2
      [N, gp, nw, dn, ch, N, N, D, D, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hChC rfl rfl)) <|
    runsV2_step hMax1Step <|
    runsV2_step (s' := st 1 1
      [N, gp, nw, dn, ch, cmx, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 1 2
      [N, gp, nw, dn, ch, cmx, D, N, D, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 1 3
      [N, gp, nw, dn, ch, cmx, D, N, N, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hDueNsC rfl rfl)) <|
    runsV2_step (s' := st 1 5
      [N, gp, nw, dn, ch, cmx, D, N, dn, N, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hNowC rfl rfl)) <|
    runsV2_step hSatSubStep <|
    runsV2_step (s' := st 2 1
      [N, gp, nw, dn, ch, cmx, D, df, N, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 2 2
      [N, gp, nw, dn, ch, cmx, D, df, D, D, D, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 2 3
      [N, gp, nw, dn, ch, cmx, D, df, D, D, N, D, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 2 4
      [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step (s' := st 2 5
      [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, N, D, D, D, D, D, N, D,
       D, D, D, D, D, D, D, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hChMaxC rfl rfl)) <|
    runsV2_step hEq1Step ?_
  cases hEq1 : (Int.ofNat chMaxVal == Int.ofNat 1) with
  | true =>
    have hCh1 : chMaxVal = 1 := Int.ofNat.inj (beq_iff_eq.mp hEq1)
    let dueVal := max diffVal 1
    let dueB := BitVec.ofNat 128 dueVal
    have hDueLt : dueVal < 2 ^ 64 := by dsimp only [dueVal]; omega
    have hDueT : truncateBits .i64 dueB = dueB := truncateBits_ofNat_of_lt .i64 hDueLt
    have hDueC := checkVal_u64 hDueT
    have hDueToNat : dueB.toNat = dueVal := toNat_ofNat_of_lt64 hDueLt
    have hDueEq : (if (1#128 : BitVec 128).toNat < diffB.toNat then diffB else 1#128) = dueB := by
      change (if 1 < diffB.toNat then diffB else 1#128) = dueB
      rw [hDiffToNat]
      if h : 1 < diffVal then
        rw [ite_prop_true h]
        have hM : max diffVal 1 = diffVal := by omega
        dsimp only [dueB, dueVal]; rw [hM]
      else
        rw [ite_prop_false h]
        have hM : max diffVal 1 = 1 := by omega
        dsimp only [dueB, dueVal]; rw [hM]
    have hMaxDue : evalStepV2 P (st 3 3
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, df, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) =
        .step (st 4 0
          [N, gp, nw, dn, ch, cmx, D, df, D, D, im (u64 dueB), N, D, N, D, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) := by
      refine evalStepV2_coreCall_contract_ok (callers := [])
        rfl rfl rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hDueC rfl rfl)
      change execCoreCallWithMemOutcome mem (.cmpMax .i64 false)
        [(.int .i64 false, u64 diffB), (.int .i64 false, u64 1#128)] (.int .i64 false) = _
      rw [coreCall_cmpMax_u64 mem hDiffT h1T, hDueEq]
    have hSpecMatch :
        Spec.armSpec (gapOpt.map BitVec.toNat) nowB.toNat dueNsB.toNat chB.toNat =
        armChoose dueB.toNat (gapValOf gapOpt) := by
      have hD : max (if max chB.toNat 1 = 1 then dueNsB.toNat - nowB.toNat
          else Spec.divCeil (dueNsB.toNat - nowB.toNat) (max chB.toNat 1)) 1 = dueB.toNat := by
        rw [ite_prop_true (show max chB.toNat 1 = 1 from hCh1), hDueToNat]
      change armChoose _ _ = armChoose dueB.toNat (gapValOf gapOpt)
      rw [hD]; cases gapOpt <;> rfl
    dsimp only at hRet
    rw [hSpecMatch] at hRet
    refine runsV2_step (s' := st 3 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, N, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 3 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 3 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, N, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hDiffC rfl rfl)) <|
      runsV2_step hMaxDue <|
      runsV2_step (s' := st 4 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, im (u64 dueB), N, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 8 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, im (u64 dueB), N, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      bb8_run cm mem gapOpt hGapT nowB dueNsB chB chMaxB diffB dueB hDueT post hRet
  | false =>
    have hChNe1 : chMaxVal ≠ 1 := by
      intro h; rw [h] at hEq1; cases hEq1
    have hChPos : 0 < chMaxB.toNat := by rw [hChMaxToNat]; dsimp only [chMaxVal]; omega
    have hChGe2 : 2 ≤ chMaxVal := by dsimp only [chMaxVal] at *; omega
    let dcVal := Spec.divCeil diffVal chMaxVal
    let dcB := BitVec.ofNat 128 dcVal
    have hDcLt : dcVal < 2 ^ 64 := by
      dsimp only [dcVal]
      unfold Spec.divCeil
      if hM : 0 < diffVal % chMaxVal then
        rw [ite_prop_true hM]
        have hDiv : diffVal / chMaxVal ≤ diffVal / 2 := Nat.div_le_div_left hChGe2 (by decide)
        omega
      else
        rw [ite_prop_false hM]
        exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hDiffLt
    have hDcT : truncateBits .i64 dcB = dcB := truncateBits_ofNat_of_lt .i64 hDcLt
    have hDcC := checkVal_u64 hDcT
    have hDcToNat : dcB.toNat = dcVal := toNat_ofNat_of_lt64 hDcLt
    have hDivCeilStep : evalStepV2 P (st 5 6
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, N, df, cmx, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) =
        .step (st 6 0
          [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, im (u64 dcB), N, N, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) := by
      refine evalStepV2_coreCall_contract_ok (callers := [])
        rfl rfl rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hDcC rfl rfl)
      rw [coreCall_divCeil_u64 mem hDiffT hChMaxT hChPos, hDiffToNat, hChMaxToNat]
      rfl
    let dueVal := max dcVal 1
    let dueB := BitVec.ofNat 128 dueVal
    have hDueLt : dueVal < 2 ^ 64 := by dsimp only [dueVal]; omega
    have hDueT : truncateBits .i64 dueB = dueB := truncateBits_ofNat_of_lt .i64 hDueLt
    have hDueC := checkVal_u64 hDueT
    have hDueToNat : dueB.toNat = dueVal := toNat_ofNat_of_lt64 hDueLt
    have hDueEq : (if (1#128 : BitVec 128).toNat < dcB.toNat then dcB else 1#128) = dueB := by
      change (if 1 < dcB.toNat then dcB else 1#128) = dueB
      rw [hDcToNat]
      if h : 1 < dcVal then
        rw [ite_prop_true h]
        have hM : max dcVal 1 = dcVal := by omega
        dsimp only [dueB, dueVal]; rw [hM]
      else
        rw [ite_prop_false h]
        have hM : max dcVal 1 = 1 := by omega
        dsimp only [dueB, dueVal]; rw [hM]
    have hMaxDue : evalStepV2 P (st 6 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, im (u64 dcB), D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) =
        .step (st 7 0
          [N, gp, nw, dn, ch, cmx, D, df, D, D, im (u64 dueB), N, D, D, N, D, D, D, N, D,
           D, D, D, D, D, D, D, D] cm mem) := by
      refine evalStepV2_coreCall_contract_ok (callers := [])
        rfl rfl rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hDueC rfl rfl)
      change execCoreCallWithMemOutcome mem (.cmpMax .i64 false)
        [(.int .i64 false, u64 dcB), (.int .i64 false, u64 1#128)] (.int .i64 false) = _
      rw [coreCall_cmpMax_u64 mem hDcT h1T, hDueEq]
    have hSpecMatch :
        Spec.armSpec (gapOpt.map BitVec.toNat) nowB.toNat dueNsB.toNat chB.toNat =
        armChoose dueB.toNat (gapValOf gapOpt) := by
      have hD : max (if max chB.toNat 1 = 1 then dueNsB.toNat - nowB.toNat
          else Spec.divCeil (dueNsB.toNat - nowB.toNat) (max chB.toNat 1)) 1 = dueB.toNat := by
        rw [ite_prop_false (show max chB.toNat 1 ≠ 1 from hChNe1), hDueToNat]
      change armChoose _ _ = armChoose dueB.toNat (gapValOf gapOpt)
      rw [hD]; cases gapOpt <;> rfl
    dsimp only at hRet
    rw [hSpecMatch] at hRet
    refine runsV2_step (s' := st 5 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, N, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 5 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 5 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, N, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 5 3
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, N, N, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hDiffC rfl rfl)) <|
      runsV2_step (s' := st 5 5
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, N, df, N, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hChMaxC rfl rfl)) <|
      runsV2_step hDivCeilStep <|
      runsV2_step (s' := st 6 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, im (u64 dcB), N, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 6 2
        [N, gp, nw, dn, ch, cmx, D, df, D, D, N, N, D, D, im (u64 dcB), D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step hMaxDue <|
      runsV2_step (s' := st 7 1
        [N, gp, nw, dn, ch, cmx, D, df, D, D, im (u64 dueB), N, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      runsV2_step (s' := st 8 0
        [N, gp, nw, dn, ch, cmx, D, df, D, D, im (u64 dueB), N, D, D, D, D, D, D, N, D,
         D, D, D, D, D, D, D, D] cm mem) rfl <|
      bb8_run cm mem gapOpt hGapT nowB dueNsB chB chMaxB diffB dueB hDueT post hRet

private theorem checkVal_option_u64_inv {v : Val}
    (hv : checkValV2 v (.option (.int .i64 false)) = true) :
    v = .optionVal none ∨ ∃ b, v = .optionVal (some (u64 b)) ∧ truncateBits .i64 b = b := by
  cases v with
  | optionVal o =>
    cases o with
    | none => exact Or.inl rfl
    | some inner =>
      let ⟨b, hEq, hT⟩ := checkVal_scalar_uint_inv hv
      exact Or.inr ⟨b, by rw [hEq], hT⟩
  | boxPtr _ o => cases o <;> cases hv
  | _ => cases hv

private theorem armChoose_invariants (d : Nat) (hd : 1 ≤ d) (gap : Option Nat) :
    let g := match gap with | none => 2 ^ 64 - 1 | some v => v
    let (armed, reason) := armChoose d g
    armed ≤ Spec.REFILL ∧
    (reason = Spec.REASON_SWITCH ∨ reason = Spec.REASON_DEADLINE ∨ reason = Spec.REASON_REFILL) ∧
    (gap = none → reason ≠ Spec.REASON_SWITCH ∧ 1 ≤ armed) ∧
    (∀ gv, gap = some gv → 1 ≤ gv → 1 ≤ armed) := by
  cases gap with
  | none =>
    unfold armChoose Spec.REFILL Spec.REASON_SWITCH Spec.REASON_DEADLINE Spec.REASON_REFILL
    dsimp only
    if h1 : d ≤ min (2 ^ 64 - 1) 4194304 then
      rw [ite_prop_true h1]
      exact ⟨by omega, Or.inr (Or.inl rfl), fun _ => ⟨by omega, by omega⟩, fun _ h => nomatch h⟩
    else
      rw [ite_prop_false h1]
      rw [ite_prop_false (show ¬ (2 ^ 64 - 1 ≤ 4194304) by decide)]
      exact ⟨by omega, Or.inr (Or.inr rfl), fun _ => ⟨by omega, by omega⟩, fun _ h => nomatch h⟩
  | some gv =>
    unfold armChoose Spec.REFILL Spec.REASON_SWITCH Spec.REASON_DEADLINE Spec.REASON_REFILL
    dsimp only
    if h1 : d ≤ min gv 4194304 then
      rw [ite_prop_true h1]
      exact ⟨by omega, Or.inr (Or.inl rfl), (fun h => by cases h), fun _ _ _ => by omega⟩
    else
      rw [ite_prop_false h1]
      if h2 : gv ≤ 4194304 then
        rw [ite_prop_true h2]
        exact ⟨by omega, Or.inl rfl, (fun h => by cases h), fun _ hEq h1g => by cases hEq; omega⟩
      else
        rw [ite_prop_false h2]
        exact ⟨by omega, Or.inr (Or.inr rfl), (fun h => by cases h), fun _ _ _ => by omega⟩

private theorem armSpec_invariants (gap : Option Nat) (nowNs dueNs chargeNs : Nat) :
    let (armed, reason) := Spec.armSpec gap nowNs dueNs chargeNs
    armed ≤ Spec.REFILL ∧
    (reason = Spec.REASON_SWITCH ∨ reason = Spec.REASON_DEADLINE ∨ reason = Spec.REASON_REFILL) ∧
    (gap = none → reason ≠ Spec.REASON_SWITCH ∧ 1 ≤ armed) ∧
    (∀ g, gap = some g → 1 ≤ g → 1 ≤ armed) :=
  armChoose_invariants _ (Nat.le_max_right _ _) gap

theorem arm_correct (q : Query) (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P q ∧ ¬ DivergesV2 P q ∧
    match q.args with
    | [gapV, .scalar nowNs, .scalar dueNs, .scalar chargeNs] =>
      match Spec.optNatOfVal gapV with
      | none => False
      | some gap =>
        let (armed, reason) := Spec.armSpec gap nowNs.bits.toNat dueNs.bits.toNat chargeNs.bits.toNat
        ∃ out : Out,
          BehaviorV2 P q (.returned out) ∧
          out.ret = .tuple
            [u64 (BitVec.ofNat 128 armed), u64 (BitVec.ofNat 128 reason)] ∧
          armed ≤ Spec.REFILL ∧
          (reason = Spec.REASON_SWITCH ∨ reason = Spec.REASON_DEADLINE ∨ reason = Spec.REASON_REFILL) ∧
          (gap = none → reason ≠ Spec.REASON_SWITCH ∧ 1 ≤ armed) ∧
          (∀ g, gap = some g → 1 ≤ g → 1 ≤ armed)
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  let ⟨v2, vs2, hEq2, hv2, hvs2⟩ := checkArgsMatchV2_cons_split hvs1
  let ⟨v3, vs3, hEq3, hv3, hvs3⟩ := checkArgsMatchV2_cons_split hvs2
  let ⟨v4, vs4, hEq4, hv4, hvs4⟩ := checkArgsMatchV2_cons_split hvs3
  have hNil := checkArgsMatchV2_nil_inv hvs4
  let ⟨nowB, hNowV, hNowT⟩ := checkVal_scalar_uint_inv hv2
  let ⟨dueNsB, hDueNsV, hDueNsT⟩ := checkVal_scalar_uint_inv hv3
  let ⟨chB, hChV, hChT⟩ := checkVal_scalar_uint_inv hv4
  cases checkVal_option_u64_inv hv1 with
  | inl hNone =>
    have hArgs : q.args = [.optionVal none, u64 nowB, u64 dueNsB, u64 chB] := by
      rw [hEq1, hEq2, hEq3, hEq4, hNil, hNone, hNowV, hDueNsV, hChV]
    cases q with
    | mk args cm =>
      dsimp only at hArgs; subst hArgs
      let res := Spec.armSpec none nowB.toNat dueNsB.toNat chB.toNat
      let out : Out := ⟨.tuple [u64 (BitVec.ofNat 128 res.1), u64 (BitVec.ofNat 128 res.2)],
        extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
      have hInit : initStateV2 P ⟨[.optionVal none, u64 nowB, u64 dueNsB, u64 chB], cm⟩ =
          .ok (st 0 0
            [N, im (.optionVal none), im (u64 nowB), im (u64 dueNsB), im (u64 chB),
             D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
             D, D, D, D, D, D, D, D] cm (entryMemoryWithCaller cm)) :=
        initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
      have hRuns := arm_run cm _ none (fun _ h => nomatch h) nowB dueNsB chB
        hNowT hDueNsT hChT (fun o => o = .returned out) rfl
      let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
      let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
      let ⟨hLe, hRsn, hNoneInv, hSomeInv⟩ := armSpec_invariants none nowB.toNat dueNsB.toNat chB.toNat
      exact ⟨hWf, hNDiv, out, hBeh, rfl, hLe, hRsn, hNoneInv, hSomeInv⟩
  | inr hSome =>
    let ⟨gB, hSomeEq, hGT⟩ := hSome
    have hArgs : q.args = [.optionVal (some (u64 gB)), u64 nowB, u64 dueNsB, u64 chB] := by
      rw [hEq1, hEq2, hEq3, hEq4, hNil, hSomeEq, hNowV, hDueNsV, hChV]
    cases q with
    | mk args cm =>
      dsimp only at hArgs; subst hArgs
      let res := Spec.armSpec (some gB.toNat) nowB.toNat dueNsB.toNat chB.toNat
      let out : Out := ⟨.tuple [u64 (BitVec.ofNat 128 res.1), u64 (BitVec.ofNat 128 res.2)],
        extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
      have hInit : initStateV2 P ⟨[.optionVal (some (u64 gB)), u64 nowB, u64 dueNsB, u64 chB], cm⟩ =
          .ok (st 0 0
            [N, im (.optionVal (some (u64 gB))), im (u64 nowB), im (u64 dueNsB), im (u64 chB),
             D, D, D, D, D, D, D, D, D, D, D, D, D, N, D,
             D, D, D, D, D, D, D, D] cm (entryMemoryWithCaller cm)) :=
        initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
      have hRuns := arm_run cm _ (some gB) (fun _ h => by cases h; exact hGT) nowB dueNsB chB
        hNowT hDueNsT hChT (fun o => o = .returned out) rfl
      let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
      let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
      let ⟨hLe, hRsn, hNoneInv, hSomeInv⟩ := armSpec_invariants (some gB.toNat) nowB.toNat dueNsB.toNat chB.toNat
      exact ⟨hWf, hNDiv, out, hBeh, rfl, hLe, hRsn, hNoneInv, hSomeInv⟩

theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (arm_correct q hValid).1⟩
    | succ _ => cases hFound
  · exact ⟨rfl, rfl, fun q hValid => (arm_correct q hValid).2⟩

end Proof
