prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P : Program := entryProgForBody Captured.program 0

private theorem budgetSpec_ge_mean (m sw ev : Nat) : m ≤ Spec.budgetSpec m sw ev := by
  unfold Spec.budgetSpec
  split <;> omega

private theorem budgetSpec_zero (sw ev : Nat) : Spec.budgetSpec 0 sw ev = 0 := by
  unfold Spec.budgetSpec
  rw [ite_prop_true (Or.inl rfl)]

theorem budget_run (cm : CallerMemory) (mem : MemoryState)
    (mB swB evB : BitVec 128)
    (hmT : truncateBits .i64 mB = mB)
    (hswT : truncateBits .i64 swB = swB)
    (hevT : truncateBits .i64 evB = evB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128
      (Spec.budgetSpec mB.toNat swB.toNat evB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P post (st 0 0 [N, im (u64 mB), im (u64 swB), im (u64 evB),
      D, D, D, D, D, D, D, N, D] cm mem) := by
  have hmC := checkVal_u64 hmT
  have hswC := checkVal_u64 hswT
  have hevC := checkVal_u64 hevT
  have hmLt : mB.toNat < 2 ^ 64 := toNat_lt_of_truncateBits hmT
  let m := im (u64 mB)
  let sw := im (u64 swB)
  let ev := im (u64 evB)
  have h0 : decodeScalar ⟨.i64, false, 0#128⟩ = Int.ofNat 0 := rfl
  have hEqStep : evalStepV2 P (st 0 3 [N, m, sw, ev, N, m, D, D, D, D, D, N, D] cm mem) =
      .step (st 0 4 [N, m, sw, ev, im (.bool (Int.ofNat mB.toNat == Int.ofNat 0)),
        N, D, D, D, D, D, N, D] cm mem) := by
    rw [← h0, ← decode_uint hmT]
    exact evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  refine runsV2_step (s' := st 0 1 [N, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
    runsV2_step (s' := st 0 2 [N, m, sw, ev, N, N, D, D, D, D, D, N, D] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
    runsV2_step hEqStep ?_
  have hMBv : BitVec.ofNat 128 mB.toNat = mB := by
    apply bitVec_eq_of_toNat_eq
    change mB.toNat % 2 ^ 128 = mB.toNat
    exact Nat.mod_eq_of_lt mB.isLt
  cases hEq0 : (Int.ofNat mB.toNat == Int.ofNat 0) with
  | true =>
    have hm0 : mB.toNat = 0 := Int.ofNat.inj (beq_iff_eq.mp hEq0)
    have hSpec : Spec.budgetSpec mB.toNat swB.toNat evB.toNat = mB.toNat := by
      unfold Spec.budgetSpec
      rw [ite_prop_true (Or.inl hm0)]
    refine runsV2_step (s' := st 1 0 [N, m, sw, ev, N, N, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 1 1 [N, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 6 0 [N, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 6 1 [m, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem)
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
      runsV2_step (s' := st 9 0 [m, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 9 1 [m, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 9 2 [m, m, sw, ev, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec, hMBv] at hRet; exact hRet)
  | false =>
    have hmNe0 : mB.toNat ≠ 0 := by
      intro h
      rw [h] at hEq0
      cases hEq0
    let qVal := evB.toNat / 8192
    let qBv := BitVec.ofNat 128 qVal
    have hqLt : qVal < 2 ^ 64 :=
      Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (toNat_lt_of_truncateBits hevT)
    have hqT : truncateBits .i64 qBv = qBv := truncateBits_ofNat_of_lt .i64 hqLt
    have hqC : checkValV2 (u64 qBv) (.int .i64 false) = true := checkVal_u64 hqT
    have hqToNat : qBv.toNat = qVal := toNat_ofNat_of_lt64 hqLt
    have h8192T : truncateBits .i64 8192#128 = 8192#128 := rfl
    have hDivStep : evalStepV2 P (st 3 0 [N, m, sw, ev, N, D, N, sw, N, N, ev, N, D] cm mem) =
        .step (st 3 1 [N, m, sw, ev, N, D, N, sw, N, im (u64 qBv), N, N, D] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, sw, ev, N, D, N, sw, N, N, N, N, D]) hqC rfl rfl)
      change (match evalBinOp .div (u64 evB) (u64 8192#128) with
        | .error k => Except.error k
        | .ok res => Except.ok (res, [N, m, sw, ev, N, D, N, sw, N, N, N, N, D], mem)) = _
      rw [div_u64 hevT h8192T (by decide)]
      rfl
    let allowVal := min (2 ^ 64 - 1) (2048 + qVal)
    let allowBv := BitVec.ofNat 128 allowVal
    have hAllowLt : allowVal < 2 ^ 64 := by dsimp only [allowVal]; omega
    have hAllowT : truncateBits .i64 allowBv = allowBv := truncateBits_ofNat_of_lt .i64 hAllowLt
    have hAllowC : checkValV2 (u64 allowBv) (.int .i64 false) = true := checkVal_u64 hAllowT
    have hAllowToNat : allowBv.toNat = allowVal := toNat_ofNat_of_lt64 hAllowLt
    have h2048T : truncateBits .i64 2048#128 = 2048#128 := rfl
    have hSatStep : evalStepV2 P (st 3 2 [N, m, sw, ev, N, D, N, sw, N, im (u64 qBv), D, N, D] cm mem) =
        .step (st 4 0 [N, m, sw, ev, N, D, N, sw, im (u64 allowBv), N, D, N, D] cm mem) := by
      refine evalStepV2_coreCall_contract_ok (callers := [])
        rfl rfl rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hAllowC rfl rfl)
      have hCall := coreCall_saturatingAdd_u64 mem h2048T hqT
      rw [hqToNat] at hCall
      exact hCall
    have hLtStep : evalStepV2 P (st 4 1 [N, m, sw, ev, N, D, N, sw, im (u64 allowBv), D, D, N, D] cm mem) =
        .step (st 4 2 [N, m, sw, ev, N, D,
          im (.bool (decide (Int.ofNat swB.toNat < Int.ofNat allowVal))),
          N, N, D, D, N, D] cm mem) := by
      rw [← hAllowToNat, ← decode_uint hswT, ← decode_uint hAllowT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    refine runsV2_step (s' := st 2 0 [N, m, sw, ev, N, N, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 2 1 [N, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 2 2 [N, m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 2 3 [N, m, sw, ev, N, D, N, N, D, D, D, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hswC rfl rfl)) <|
      runsV2_step (s' := st 2 5 [N, m, sw, ev, N, D, N, sw, N, D, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 2 6 [N, m, sw, ev, N, D, N, sw, N, N, D, N, D] cm mem) rfl <|
      runsV2_step (s' := st 2 7 [N, m, sw, ev, N, D, N, sw, N, N, N, N, D] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hevC rfl rfl)) <|
      runsV2_step (s' := st 2 9 [N, m, sw, ev, N, D, N, sw, N, N, ev, im (.bool false), D] cm mem) rfl <|
      runsV2_step (s' := st 3 0 [N, m, sw, ev, N, D, N, sw, N, N, ev, N, D] cm mem) rfl <|
      runsV2_step hDivStep <|
      runsV2_step (s' := st 3 2 [N, m, sw, ev, N, D, N, sw, N, im (u64 qBv), D, N, D] cm mem) rfl <|
      runsV2_step hSatStep <|
      runsV2_step (s' := st 4 1 [N, m, sw, ev, N, D, N, sw, im (u64 allowBv), D, D, N, D] cm mem) rfl <|
      runsV2_step hLtStep ?_
    cases hLt : decide (Int.ofNat swB.toNat < Int.ofNat allowVal) with
    | true =>
      have hSwLt : swB.toNat < allowVal := Int.ofNat_lt.mp (of_decide_eq_true hLt)
      have hSpec : Spec.budgetSpec mB.toNat swB.toNat evB.toNat = mB.toNat := by
        unfold Spec.budgetSpec
        rw [ite_prop_true (Or.inr hSwLt)]
      refine runsV2_step (s' := st 5 0 [N, m, sw, ev, N, D, N, N, N, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 5 1 [N, m, sw, ev, N, D, N, N, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 5 2 [N, m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 6 0 [N, m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 6 1 [m, m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem)
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
        runsV2_step (s' := st 9 0 [m, m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 9 1 [m, m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 9 2 [m, m, sw, ev, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_done rfl (by rw [hSpec, hMBv] at hRet; exact hRet)
    | false =>
      have hSwGe : ¬ (swB.toNat < allowVal) :=
        fun h => absurd (Int.ofNat_lt.mpr h) (of_decide_eq_false hLt)
      let resBv := if (8192#128 : BitVec 128).toNat < mB.toNat then mB else 8192#128
      have hResC : checkValV2 (u64 resBv) (.int .i64 false) = true := by
        dsimp only [resBv]
        split
        · exact hmC
        · exact checkVal_u64 h8192T
      have hMaxStep : evalStepV2 P (st 7 4 [N, m, sw, ev, N, D, N, D, D, D, D, N, m] cm mem) =
          .step (st 8 0 [im (u64 resBv), m, sw, ev, N, D, N, D, D, D, D, N, N] cm mem) := by
        refine evalStepV2_coreCall_contract_ok (callers := [])
          rfl rfl rfl rfl rfl rfl rfl rfl ?_
          (writePlaceV2_immediate_ok hResC rfl rfl)
        exact coreCall_cmpMax_u64 mem hmT h8192T
      have hSpecBv : BitVec.ofNat 128 (Spec.budgetSpec mB.toNat swB.toNat evB.toNat) = resBv := by
        unfold Spec.budgetSpec
        have hNot : ¬ (mB.toNat = 0 ∨ swB.toNat < allowVal) := fun h =>
          match h with
          | Or.inl h0 => hmNe0 h0
          | Or.inr hlt => hSwGe hlt
        rw [ite_prop_false hNot]
        dsimp only [resBv]
        if h : (8192#128 : BitVec 128).toNat < mB.toNat then
          rw [ite_prop_true h]
          have hGt : 8192 < mB.toNat := h
          have hMax : max mB.toNat 8192 = mB.toNat := by omega
          rw [hMax, hMBv]
        else
          rw [ite_prop_false h]
          have hLe : mB.toNat ≤ 8192 := by
            have h' : ¬ (8192 < mB.toNat) := h
            omega
          have hMax : max mB.toNat 8192 = 8192 := by omega
          rw [hMax]
      refine runsV2_step (s' := st 7 0 [N, m, sw, ev, N, D, N, N, N, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 7 1 [N, m, sw, ev, N, D, N, N, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 7 2 [N, m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 7 3 [N, m, sw, ev, N, D, N, D, D, D, D, N, N] cm mem) rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
        runsV2_step hMaxStep <|
        runsV2_step (s' := st 8 1 [im (u64 resBv), m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 9 0 [im (u64 resBv), m, sw, ev, N, D, N, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 9 1 [im (u64 resBv), m, sw, ev, N, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_step (s' := st 9 2 [im (u64 resBv), m, sw, ev, D, D, D, D, D, D, D, N, D] cm mem) rfl <|
        runsV2_done rfl (by rw [hSpecBv] at hRet; exact hRet)

theorem budget_correct (q : Query)
    (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P q ∧ ¬ DivergesV2 P q ∧
    match q.args with
    | [.scalar mean, .scalar switches, .scalar events] =>
      let r := Spec.budgetSpec mean.bits.toNat switches.bits.toNat events.bits.toNat
      ∃ out : Out, BehaviorV2 P q (.returned out) ∧
        mean.bits.toNat ≤ r ∧
        (mean.bits.toNat = 0 → r = 0) ∧
        out.ret = u64 (BitVec.ofNat 128 r)
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  let ⟨v2, vs2, hEq2, hv2, hvs2⟩ := checkArgsMatchV2_cons_split hvs1
  let ⟨v3, vs3, hEq3, hv3, hvs3⟩ := checkArgsMatchV2_cons_split hvs2
  have hNil := checkArgsMatchV2_nil_inv hvs3
  let ⟨mB, hmV, hmT⟩ := checkVal_scalar_uint_inv hv1
  let ⟨swB, hswV, hswT⟩ := checkVal_scalar_uint_inv hv2
  let ⟨evB, hevV, hevT⟩ := checkVal_scalar_uint_inv hv3
  have hArgs : q.args = [u64 mB, u64 swB, u64 evB] := by
    rw [hEq1, hEq2, hEq3, hNil, hmV, hswV, hevV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs
    subst hArgs
    let out : Out := ⟨u64 (BitVec.ofNat 128
      (Spec.budgetSpec mB.toNat swB.toNat evB.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P ⟨[u64 mB, u64 swB, u64 evB], cm⟩ =
        .ok (st 0 0 [N, im (u64 mB), im (u64 swB), im (u64 evB),
          D, D, D, D, D, D, D, N, D] cm (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := budget_run cm _ mB swB evB hmT hswT hevT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh,
      budgetSpec_ge_mean mB.toNat swB.toNat evB.toNat,
      fun h0 => by rw [h0]; exact budgetSpec_zero swB.toNat evB.toNat,
      rfl⟩

theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (budget_correct q hValid).1⟩
    | succ _ => cases hFound
  · exact ⟨rfl, rfl, fun q hValid => (budget_correct q hValid).2⟩

end Proof
