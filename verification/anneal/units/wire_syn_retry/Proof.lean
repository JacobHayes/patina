prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P : Program := entryProgForBody Captured.program 0

private theorem synRetrySpec_pos (n : Nat) : 1 ≤ Spec.synRetrySpec n := by
  unfold Spec.synRetrySpec
  split
  · have h1 : 1 ≤ 2 ^ n := Nat.one_le_two_pow
    omega
  · omega

theorem syn_retry_run (cm : CallerMemory) (m : MemoryState) (bits : BitVec 128)
    (hT : truncateBits .i64 bits = bits) (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128 (Spec.synRetrySpec bits.toNat)),
      extractReturnMemoryV2 cm m []⟩)) :
    RunsV2 P post (st 0 0 [N, im (u64 bits), D, D, D, D, N, N, D, D, D, N] cm m) := by
  have hC := checkVal_u64 hT
  have hBitsLt : bits.toNat < 2 ^ 64 := toNat_lt_of_truncateBits hT
  let x := im (u64 bits)
  have h7 : decodeScalar ⟨.i64, false, 7#128⟩ = Int.ofNat 7 := rfl
  have hLtStep : evalStepV2 P (st 0 3 [N, x, N, x, D, D, N, N, D, D, D, N] cm m) =
      .step (st 0 4 [N, x, im (.bool (decide (Int.ofNat bits.toNat < Int.ofNat 7))),
        N, D, D, N, N, D, D, D, N] cm m) := by
    rw [← h7, ← decode_uint hT]
    exact evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  refine runsV2_step (s' := st 0 1 [N, x, N, D, D, D, N, N, D, D, D, N] cm m) rfl <|
    runsV2_step (s' := st 0 2 [N, x, N, N, D, D, N, N, D, D, D, N] cm m) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hC rfl rfl)) <|
    runsV2_step hLtStep ?_
  cases hc : decide (Int.ofNat bits.toNat < Int.ofNat 7) with
  | true =>
    have hLt7 : bits.toNat < 7 := Int.ofNat_lt.mp (of_decide_eq_true hc)
    have hLt64 : bits.toNat < 64 := by omega
    have h64 : decodeScalar ⟨.i64, false, 64#128⟩ = Int.ofNat 64 := rfl
    have hShlCheck : evalStepV2 P (st 1 4 [N, x, N, D, N, x, N, N, D, D, D, N] cm m) =
        .step (st 1 5 [N, x, N, D, N, x, im (.bool true), N, D, D, D, N] cm m) := by
      have hDec : decide (Int.ofNat bits.toNat < Int.ofNat 64) = true :=
        decide_eq_true (Int.ofNat_lt.mpr hLt64)
      rw [← hDec, ← h64, ← decode_uint hT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    have hPowLt : 2 * 2 ^ bits.toNat < 2 ^ 64 := by
      have hLe : 2 ^ bits.toNat ≤ 2 ^ 6 := Nat.pow_le_pow_right (by decide) (by omega)
      omega
    have hShlMod : (2 * 2 ^ bits.toNat) % 2 ^ 64 = 2 * 2 ^ bits.toNat :=
      Nat.mod_eq_of_lt hPowLt
    let shBv := BitVec.ofNat 128 (2 * 2 ^ bits.toNat)
    have hShT : truncateBits .i64 shBv = shBv := truncateBits_ofNat_of_lt .i64 hPowLt
    have hShC : checkValV2 (u64 shBv) (.int .i64 false) = true := checkVal_u64 hShT
    have h2T : truncateBits .i64 2#128 = 2#128 := rfl
    have hShlStep : evalStepV2 P (st 2 0 [N, x, N, D, N, x, N, N, D, D, D, N] cm m) =
        .step (st 2 1 [N, x, N, D, im (u64 shBv), N, N, N, D, D, D, N] cm m) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok (locals := [N, x, N, D, N, N, N, N, D, D, D, N]) hShC rfl rfl)
      change (match evalBinOp .shl (u64 2#128) (u64 bits) with
        | .error k => Except.error k
        | .ok res => Except.ok (res, [N, x, N, D, N, N, N, N, D, D, D, N], m)) = _
      rw [shl_u64 h2T hT hLt64]
      change Except.ok (u64 (BitVec.ofNat 128 ((2 * 2 ^ bits.toNat) % 2 ^ 64)), _, _) = _
      rw [hShlMod]
    have hShToNat : shBv.toNat = 2 * 2 ^ bits.toNat := by
      change (2 * 2 ^ bits.toNat) % 2 ^ 128 = 2 * 2 ^ bits.toNat
      exact Nat.mod_eq_of_lt (Nat.lt_trans hPowLt (by decide))
    have h1Le : (1#128 : BitVec 128).toNat ≤ shBv.toNat := by
      have h1 : 1 ≤ 2 ^ bits.toNat := Nat.one_le_two_pow
      rw [hShToNat]
      change 1 ≤ 2 * 2 ^ bits.toNat
      omega
    let resBv := BitVec.ofNat 128 (2 * 2 ^ bits.toNat - 1)
    have hResLt : 2 * 2 ^ bits.toNat - 1 < 2 ^ 64 := by omega
    have hResC : checkValV2 (u64 resBv) (.int .i64 false) = true := checkVal_u64_ofNat hResLt
    have hTupC : checkValV2 (.tuple [u64 resBv, .bool false])
        (.tuple [.int .i64 false, .bool]) = true := by
      change (checkValV2 (u64 resBv) (.int .i64 false) && (true && true)) = true
      rw [hResC]; rfl
    have h1T : truncateBits .i64 1#128 = 1#128 := rfl
    have hSubStep : evalStepV2 P (st 2 2 [N, x, N, D, im (u64 shBv), D, N, N, D, D, D, N] cm m) =
        .step (st 2 3 [N, x, N, D, im (u64 shBv), D, N, im (.tuple [u64 resBv, .bool false]),
          D, D, D, N] cm m) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, x, N, D, im (u64 shBv), D, N, N, D, D, D, N]) hTupC rfl rfl)
      change (match evalBinOp .subWithOverflow (u64 shBv) (u64 1#128) with
        | .error k => Except.error k
        | .ok res => Except.ok (res, [N, x, N, D, im (u64 shBv), D, N, N, D, D, D, N], m)) = _
      rw [subWithOverflow_u64 hShT h1T h1Le, hShToNat]
      rfl
    have hSpecEq : Spec.synRetrySpec bits.toNat = 2 * 2 ^ bits.toNat - 1 := by
      unfold Spec.synRetrySpec
      rw [ite_prop_true hLt7]
    refine runsV2_step (s' := st 1 0 [N, x, N, N, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 1 1 [N, x, N, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 1 2 [N, x, N, D, N, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 1 3 [N, x, N, D, N, N, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hC rfl rfl)) <|
      runsV2_step hShlCheck <|
      runsV2_step (s' := st 2 0 [N, x, N, D, N, x, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step hShlStep <|
      runsV2_step (s' := st 2 2 [N, x, N, D, im (u64 shBv), D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step hSubStep <|
      runsV2_step (s' := st 3 0 [N, x, N, D, im (u64 shBv), D, N,
        .partialTuple [some (u64 resBv), none], D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 3 1 [im (u64 resBv), x, N, D, im (u64 shBv), D, N, N, D, D, D, N] cm m)
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hResC rfl rfl)) <|
      runsV2_step (s' := st 3 2 [im (u64 resBv), x, N, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 8 0 [im (u64 resBv), x, N, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 8 1 [im (u64 resBv), x, D, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_done rfl (by rw [hSpecEq] at hRet; exact hRet)
  | false =>
    have hGe7 : 7 ≤ bits.toNat := by
      have hNot : ¬ bits.toNat < 7 :=
        fun h => absurd (Int.ofNat_lt.mpr h) (of_decide_eq_false hc)
      omega
    have h6Le : (6#128 : BitVec 128).toNat ≤ bits.toNat := by
      change 6 ≤ bits.toNat; omega
    let diffBv := BitVec.ofNat 128 (bits.toNat - 6)
    have hDiffLt : bits.toNat - 6 < 2 ^ 64 := by omega
    have hDiffT : truncateBits .i64 diffBv = diffBv := truncateBits_ofNat_of_lt .i64 hDiffLt
    have hDiffC : checkValV2 (u64 diffBv) (.int .i64 false) = true := checkVal_u64 hDiffT
    have hTupC : checkValV2 (.tuple [u64 diffBv, .bool false])
        (.tuple [.int .i64 false, .bool]) = true := by
      change (checkValV2 (u64 diffBv) (.int .i64 false) && (true && true)) = true
      rw [hDiffC]; rfl
    have h6T : truncateBits .i64 6#128 = 6#128 := rfl
    have hSubStep : evalStepV2 P (st 4 5 [N, x, N, D, D, D, N, N, N, N, x, N] cm m) =
        .step (st 4 6 [N, x, N, D, D, D, N, N, N, N, x,
          im (.tuple [u64 diffBv, .bool false])] cm m) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, x, N, D, D, D, N, N, N, N, x, N]) hTupC rfl rfl)
      change (match evalBinOp .subWithOverflow (u64 bits) (u64 6#128) with
        | .error k => Except.error k
        | .ok res => Except.ok (res, [N, x, N, D, D, D, N, N, N, N, x, N], m)) = _
      rw [subWithOverflow_u64 hT h6T h6Le]
      rfl
    have hDiffToNat : diffBv.toNat = bits.toNat - 6 := by
      change (bits.toNat - 6) % 2 ^ 128 = bits.toNat - 6
      exact Nat.mod_eq_of_lt (Nat.lt_trans hDiffLt (by decide))
    let mulVal := min (2 ^ 64 - 1) ((bits.toNat - 6) * 120)
    let mulBv := BitVec.ofNat 128 mulVal
    have hMulLt : mulVal < 2 ^ 64 := by dsimp only [mulVal]; omega
    have hMulT : truncateBits .i64 mulBv = mulBv := truncateBits_ofNat_of_lt .i64 hMulLt
    have hMulC : checkValV2 (u64 mulBv) (.int .i64 false) = true := checkVal_u64 hMulT
    have h120T : truncateBits .i64 120#128 = 120#128 := rfl
    have hMulStep : evalStepV2 P (st 5 2 [N, x, N, D, D, D, N, N, N, im (u64 diffBv), D, N] cm m) =
        .step (st 6 0 [N, x, N, D, D, D, N, N, im (u64 mulBv), N, D, N] cm m) := by
      refine evalStepV2_coreCall_contract_ok (callers := [])
        rfl rfl rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hMulC rfl rfl)
      have hCall := coreCall_saturatingMul_u64 m hDiffT h120T
      rw [hDiffToNat] at hCall
      exact hCall
    have hMulToNat : mulBv.toNat = mulVal := by
      change mulVal % 2 ^ 128 = mulVal
      exact Nat.mod_eq_of_lt (Nat.lt_trans hMulLt (by decide))
    let addVal := min (2 ^ 64 - 1) (127 + mulVal)
    let addBv := BitVec.ofNat 128 addVal
    have hAddLt : addVal < 2 ^ 64 := by dsimp only [addVal]; omega
    have hAddC : checkValV2 (u64 addBv) (.int .i64 false) = true := checkVal_u64_ofNat hAddLt
    have h127T : truncateBits .i64 127#128 = 127#128 := rfl
    have hAddStep : evalStepV2 P (st 6 1 [N, x, N, D, D, D, N, N, im (u64 mulBv), D, D, N] cm m) =
        .step (st 7 0 [im (u64 addBv), x, N, D, D, D, N, N, N, D, D, N] cm m) := by
      refine evalStepV2_coreCall_contract_ok (callers := [])
        rfl rfl rfl rfl rfl rfl rfl rfl ?_
        (writePlaceV2_immediate_ok hAddC rfl rfl)
      have hCall := coreCall_saturatingAdd_u64 m h127T hMulT
      rw [hMulToNat] at hCall
      exact hCall
    have hSpecEq : Spec.synRetrySpec bits.toNat = addVal := by
      unfold Spec.synRetrySpec
      rw [ite_prop_false (by omega)]
      dsimp only [addVal, mulVal]
      omega
    refine runsV2_step (s' := st 4 0 [N, x, N, N, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 4 1 [N, x, N, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 4 2 [N, x, N, D, D, D, N, N, N, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 4 3 [N, x, N, D, D, D, N, N, N, N, D, N] cm m) rfl <|
      runsV2_step (s' := st 4 4 [N, x, N, D, D, D, N, N, N, N, N, N] cm m) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hC rfl rfl)) <|
      runsV2_step hSubStep <|
      runsV2_step (s' := st 5 0 [N, x, N, D, D, D, N, N, N, N, x,
        .partialTuple [some (u64 diffBv), none]] cm m) rfl <|
      runsV2_step (s' := st 5 1 [N, x, N, D, D, D, N, N, N, im (u64 diffBv), x, N] cm m)
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hDiffC rfl rfl)) <|
      runsV2_step (s' := st 5 2 [N, x, N, D, D, D, N, N, N, im (u64 diffBv), D, N] cm m) rfl <|
      runsV2_step hMulStep <|
      runsV2_step (s' := st 6 1 [N, x, N, D, D, D, N, N, im (u64 mulBv), D, D, N] cm m) rfl <|
      runsV2_step hAddStep <|
      runsV2_step (s' := st 7 1 [im (u64 addBv), x, N, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 8 0 [im (u64 addBv), x, N, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_step (s' := st 8 1 [im (u64 addBv), x, D, D, D, D, N, N, D, D, D, N] cm m) rfl <|
      runsV2_done rfl (by rw [hSpecEq] at hRet; exact hRet)

theorem syn_retry_correct (q : Query)
    (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P q ∧ ¬ DivergesV2 P q ∧
    match q.args with
    | [.scalar n] =>
      ∃ out : Out, BehaviorV2 P q (.returned out) ∧
        1 ≤ Spec.synRetrySpec n.bits.toNat ∧
        out.ret = u64 (BitVec.ofNat 128 (Spec.synRetrySpec n.bits.toNat))
    | _ => False := by
  let ⟨bits, hArgs, hT⟩ := args_u64 hValid.2.1
  cases q with
  | mk args cm =>
    dsimp only at hArgs
    subst hArgs
    let out : Out := ⟨u64 (BitVec.ofNat 128 (Spec.synRetrySpec bits.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P ⟨[u64 bits], cm⟩ =
        .ok (st 0 0 [N, im (u64 bits), D, D, D, D, N, N, D, D, D, N] cm
          (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := syn_retry_run cm _ bits hT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, synRetrySpec_pos bits.toNat, rfl⟩

theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (syn_retry_correct q hValid).1⟩
    | succ _ => cases hFound
  · exact ⟨rfl, rfl, fun q hValid => (syn_retry_correct q hValid).2⟩

end Proof
