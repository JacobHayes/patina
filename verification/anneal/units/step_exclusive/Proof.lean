prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P0 : Program := entryProgForBody Captured.program 0
noncomputable abbrev P1 : Program := entryProgForBody Captured.program 1
noncomputable abbrev P2 : Program := entryProgForBody Captured.program 2

private def optBoolVal : Option Bool → Val
  | none => .optionVal none
  | some b => .optionVal (some (.bool b))

private theorem checkVal_option_bool (o : Option Bool) :
    checkValV2 (optBoolVal o) (.option .bool) = true := by
  cases o <;> rfl

private theorem checkVal_isize_0 :
    checkValV2 (.scalar ⟨.isize, true, 0#128⟩) (.int .isize true) = true := by decide

private theorem checkVal_isize_1 :
    checkValV2 (.scalar ⟨.isize, true, 1#128⟩) (.int .isize true) = true := by decide

private theorem int_beq_eq_nat_beq (a b : Nat) :
    (Int.ofNat a == Int.ofNat b) = (a == b) := by
  cases h : (a == b) with
  | true =>
    rw [beq_iff_eq.mp h]
    exact beq_self_eq_true _
  | false =>
    cases h2 : (Int.ofNat a == Int.ofNat b) with
    | false => rfl
    | true =>
      have hEq := Int.ofNat.inj (beq_iff_eq.mp h2)
      have hSelf : (b == b) = true := beq_self_eq_true b
      rw [hEq, hSelf] at h
      cases h

private theorem int_bne_eq_nat_bne (a b : Nat) :
    (Int.ofNat a != Int.ofNat b) = (a != b) := by
  change (!(Int.ofNat a == Int.ofNat b)) = (!(a == b))
  rw [int_beq_eq_nat_beq]

private theorem runsToV2_step_of_eq {p : Program} {s s1 s2 : State}
    (h1 : evalStepV2 p s = .step s1) (h2 : RunsToV2 p s1 s2) :
    RunsToV2 p s s2 :=
  RunsToV2.step h1 h2

private theorem evalStepV2_storageDead_callers {p : Program} {body : Body}
    {bb : BasicBlock} {f : FrameState} {callers : List FrameState}
    {cm : CallerMemory} {m m' : MemoryState} {lid : LocalId} {old : LocalSlot}
    {l' : List LocalSlot}
    (hBody : activeFrameBody p f = some body)
    (hBB : Trusted.MirSemantics.getElem? body.basicBlocks f.blockIdx = some bb)
    (hStmt : Trusted.MirSemantics.getElem? bb.statements f.stmtIdx = some (.storageDead lid))
    (hNonZero : Nat.beq lid 0 = false)
    (hOld : Trusted.MirSemantics.getElem? f.locals lid = some old)
    (hSet : Trusted.MirSemantics.setElem? f.locals lid .dead = some l')
    (hFree : deallocateLocal m old = .ok m') :
    evalStepV2 p (stackStateV2 (f :: callers) cm m) =
      .step (stackStateV2 ({ f with stmtIdx := f.stmtIdx + 1, locals := l' } :: callers) cm m') := by
  refine evalStepV2_stmt_callers hBody hBB hStmt ?_
  unfold evalStatementV2
  dsimp only
  rw [ite_bool_false hNonZero, hOld]; dsimp only; rw [hFree]; dsimp only; rw [hSet]

private theorem stepC_rfl {p : Program} {f f' : FrameState} {callers : List FrameState}
    {cm : CallerMemory} {m : MemoryState} {s2 : State}
    (hNil : evalStepV2 p (stackStateV2 [f] cm m) = .step (stackStateV2 [f'] cm m))
    (hCons : ∀ c cs, evalStepV2 p (stackStateV2 (f :: c :: cs) cm m) =
      .step (stackStateV2 (f' :: c :: cs) cm m))
    (h2 : RunsToV2 p (stackStateV2 (f' :: callers) cm m) s2) :
    RunsToV2 p (stackStateV2 (f :: callers) cm m) s2 := by
  cases callers with
  | nil => exact RunsToV2.step hNil h2
  | cons c cs => exact RunsToV2.step (hCons c cs) h2

/-! ## Callee `body_2` (`step::exclusive`) execution under any caller stack -/

/-- Execute `body_2` (`step::exclusive`) from `bb 0 stmt 0` to `bb 11 stmt 0`
(`return_`) in `entryProgForBody Captured.program d`, above any caller stack
`callers` and return continuation `(rd, rt)`. -/
private theorem body2_runTo (d : Nat)
    (callers : List FrameState) (rd : Option Place) (rt : Option BasicBlockId)
    (cm : CallerMemory) (mem : MemoryState) (wB : BitVec 128)
    (hWT : truncateBits .i32 wB = wB) :
    let w := im (u32 wB)
    let retV := optBoolVal (Spec.exclusiveSpec wB.toNat)
    RunsToV2 (entryProgForBody Captured.program d)
      (stackStateV2 ({
        defId := 2, blockIdx := 0, stmtIdx := 0,
        locals := [N, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := rd, retTarget? := rt
      } :: callers) cm mem)
      (stackStateV2 ({
        defId := 2, blockIdx := 11, stmtIdx := 0,
        locals := [im retV, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := rd, retTarget? := rt
      } :: callers) cm mem) := by
  intro w retV
  let P : Program := entryProgForBody Captured.program d
  let mkS (b i : Nat) (ls : List LocalSlot) : State :=
    stackStateV2
      ({ defId := 2, blockIdx := b, stmtIdx := i, locals := ls,
         retDst? := rd, retTarget? := rt } :: callers) cm mem
  have hWC := checkVal_u32 hWT
  have hWLt : wB.toNat < 2 ^ 32 := toNat_lt_of_truncateBits hWT
  have h1T : truncateBits .i32 1#128 = 1#128 := rfl
  have hMaskT : truncateBits .i32 1065353216#128 = 1065353216#128 := rfl
  have hSh21Lt : wB.toNat / 2 ^ 21 < 2 ^ 32 := Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hWLt
  let sh21B := BitVec.ofNat 128 (wB.toNat / 2 ^ 21)
  have hSh21T : truncateBits .i32 sh21B = sh21B := truncateBits_ofNat_of_lt .i32 hSh21Lt
  have hSh21C := checkVal_u32 hSh21T
  have hSh21ToNat : sh21B.toNat = wB.toNat / 2 ^ 21 :=
    toNat_ofNat_of_lt64 (Nat.lt_trans hSh21Lt (by decide))
  let pBitNat := Nat.land sh21B.toNat 1
  let pBitB := BitVec.ofNat 128 pBitNat
  have hPBitEq : pBitNat = (wB.toNat / 2 ^ 21) % 2 := by
    dsimp only [pBitNat]; rw [hSh21ToNat]; exact and_1_eq_mod_2 _
  have hPBitLt : pBitNat < 2 ^ 32 := by rw [hPBitEq]; omega
  have hPBitT : truncateBits .i32 pBitB = pBitB := truncateBits_ofNat_of_lt .i32 hPBitLt
  have hPBitC := checkVal_u32 hPBitT
  have hPBitToNat : pBitB.toNat = (wB.toNat / 2 ^ 21) % 2 := by
    rw [toNat_ofNat_of_lt64 (Nat.lt_trans hPBitLt (by decide)), hPBitEq]
  let pairB : Bool := ((wB.toNat / 2 ^ 21) % 2 == 1)
  have hSh21Step : evalStepV2 P (mkS 1 0
      [N, w, N, N, N, w, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) =
      .step (mkS 1 1
        [N, w, N, N, im (u32 sh21B), N, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) := by
    refine evalStepV2_assign_local_callers rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, w, N, N, N, N, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N])
        hSh21C rfl rfl)
    change (match evalBinOp .shr (u32 wB) (.scalar ⟨.i32, true, 21#128⟩) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, _, mem)) = _
    rw [shr_uint_nat (k := 21) hWT rfl (by decide)]; rfl
  have hAnd1Step : evalStepV2 P (mkS 1 2
      [N, w, N, N, im (u32 sh21B), D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) =
      .step (mkS 1 3
        [N, w, N, im (u32 pBitB), N, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) := by
    refine evalStepV2_assign_local_callers rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, w, N, N, N, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N])
        hPBitC rfl rfl)
    change (match evalBinOp .bitAnd (u32 sh21B) (u32 1#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, _, mem)) = _
    rw [bitAnd_uint hSh21T h1T]; rfl
  have h1Dec : decodeScalar ⟨.i32, false, 1#128⟩ = Int.ofNat 1 := rfl
  have hEqPairStep : evalStepV2 P (mkS 1 4
      [N, w, N, im (u32 pBitB), D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) =
      .step (mkS 1 5
        [N, w, im (.bool pairB), N, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) := by
    dsimp only [pairB]
    rw [← int_beq_eq_nat_beq, ← h1Dec, ← hPBitToNat, ← decode_uint hPBitT]
    exact evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  let maskedNat := Nat.land wB.toNat 0x3f800000
  let maskedB := BitVec.ofNat 128 maskedNat
  have hMaskedLt : maskedNat < 2 ^ 32 :=
    Nat.and_lt_two_pow _ (by decide)
  have hMaskedT : truncateBits .i32 maskedB = maskedB := truncateBits_ofNat_of_lt .i32 hMaskedLt
  have hMaskedC := checkVal_u32 hMaskedT
  have hMaskedToNat : maskedB.toNat = maskedNat :=
    toNat_ofNat_of_lt64 (Nat.lt_trans hMaskedLt (by decide))
  have hMaskStep : evalStepV2 P (mkS 1 11
      [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, N, w, D, D, D, D, N, N, N, D, D, D, D, N, N]) =
      .step (mkS 1 12
        [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, im (u32 maskedB), N, D, D, D, D, N, N, N, D, D, D, D, N, N]) := by
    refine evalStepV2_assign_local_callers rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, N, N, D, D, D, D, N, N, N, D, D, D, D, N, N])
        hMaskedC rfl rfl)
    change (match evalBinOp .bitAnd (u32 wB) (u32 1065353216#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, _, mem)) = _
    rw [bitAnd_uint hWT hMaskT]; rfl
  have hExpDec : decodeScalar ⟨.i32, false, 134217728#128⟩ = Int.ofNat 0x08000000 := rfl
  have hNeStep : evalStepV2 P (mkS 1 13
      [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, im (u32 maskedB), D, D, D, D, D, N, N, N, D, D, D, D, N, N]) =
      .step (mkS 1 14
        [N, w, im (.bool pairB), D, D, D, N, N, im .unit,
         im (.bool (maskedNat != 0x08000000)), N, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) := by
    rw [← int_bne_eq_nat_bne, ← hExpDec, ← hMaskedToNat, ← decode_uint hMaskedT]
    exact evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  -- Helper: bb 7 -> bb 11 (returns `none`)
  have hBb7 : ∀ (s12 s13 : LocalSlot),
      deallocateLocal mem s12 = .ok mem →
      deallocateLocal mem s13 = .ok mem →
      Spec.exclusiveSpec wB.toNat = none →
      RunsToV2 P
        (mkS 7 0 [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, s12, s13, D, D, N, N, N, D, D, D, D, N, N])
        (mkS 11 0 [im retV, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) := by
    intro s12 s13 hF12 hF13 hNone
    have hRetEq : retV = .optionVal none := by dsimp only [retV]; rw [hNone]; rfl
    rw [hRetEq]
    have hD13 : evalStepV2 P (mkS 7 1
        [im (.optionVal none), w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, s12, s13, D, D, N, N, N, D, D, D, D, N, N]) =
        .step (mkS 7 2
          [im (.optionVal none), w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, s12, D, D, D, N, N, N, D, D, D, D, N, N]) :=
      evalStepV2_storageDead_callers rfl rfl rfl rfl rfl rfl hF13
    have hD12 : evalStepV2 P (mkS 7 2
        [im (.optionVal none), w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, s12, D, D, D, N, N, N, D, D, D, D, N, N]) =
        .step (mkS 7 3
          [im (.optionVal none), w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) :=
      evalStepV2_storageDead_callers rfl rfl rfl rfl rfl rfl hF12
    exact stepC_rfl rfl (fun _ _ => rfl) <|
      runsToV2_step_of_eq hD13 <|
      runsToV2_step_of_eq hD12 <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) (RunsToV2.refl _)
  -- Helper: bb 9 -> bb 10 -> bb 11 (returns `some ((w >> 22) & 1 == 1)`)
  have hBb9 : ∀ (s13 : LocalSlot),
      deallocateLocal mem s13 = .ok mem →
      Spec.exclusiveSpec wB.toNat = some ((wB.toNat / 2 ^ 22) % 2 == 1) →
      RunsToV2 P
        (mkS 9 0 [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, N, s13, D, D, N, N, N, D, D, D, D, N, N])
        (mkS 11 0 [im retV, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N]) := by
    intro s13 hF13 hSome
    have hSh22Lt : wB.toNat / 2 ^ 22 < 2 ^ 32 := Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hWLt
    let sh22B := BitVec.ofNat 128 (wB.toNat / 2 ^ 22)
    have hSh22T : truncateBits .i32 sh22B = sh22B := truncateBits_ofNat_of_lt .i32 hSh22Lt
    have hSh22C := checkVal_u32 hSh22T
    have hSh22ToNat : sh22B.toNat = wB.toNat / 2 ^ 22 :=
      toNat_ofNat_of_lt64 (Nat.lt_trans hSh22Lt (by decide))
    let lBitNat := Nat.land sh22B.toNat 1
    let lBitB := BitVec.ofNat 128 lBitNat
    have hLBitEq : lBitNat = (wB.toNat / 2 ^ 22) % 2 := by
      dsimp only [lBitNat]; rw [hSh22ToNat]; exact and_1_eq_mod_2 _
    have hLBitLt : lBitNat < 2 ^ 32 := by rw [hLBitEq]; omega
    have hLBitT : truncateBits .i32 lBitB = lBitB := truncateBits_ofNat_of_lt .i32 hLBitLt
    have hLBitC := checkVal_u32 hLBitT
    have hLBitToNat : lBitB.toNat = (wB.toNat / 2 ^ 22) % 2 := by
      rw [toNat_ofNat_of_lt64 (Nat.lt_trans hLBitLt (by decide)), hLBitEq]
    let loadB : Bool := ((wB.toNat / 2 ^ 22) % 2 == 1)
    have hRetEq : retV = .optionVal (some (.bool loadB)) := by
      dsimp only [retV, loadB]; rw [hSome]; rfl
    rw [hRetEq]
    have hD13 : evalStepV2 P (mkS 9 1
        [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, N, s13, D, D, N, N, N, D, D, D, D, N, N]) =
        .step (mkS 9 2
          [N, w, im (.bool pairB), D, D, D, N, N, im .unit, N, D, D, N, D, D, D, N, N, N, D, D, D, D, N, N]) :=
      evalStepV2_storageDead_callers rfl rfl rfl rfl rfl rfl hF13
    have hSh22Step : evalStepV2 P (mkS 10 0
        [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, N, N, N, w, N, N]) =
        .step (mkS 10 1
          [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, N, N, im (u32 sh22B), N, N, N]) := by
      refine evalStepV2_assign_local_callers rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, N, N, N, N, N, N])
          hSh22C rfl rfl)
      change (match evalBinOp .shr (u32 wB) (.scalar ⟨.i32, true, 22#128⟩) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, _, mem)) = _
      rw [shr_uint_nat (k := 22) hWT rfl (by decide)]; rfl
    have hAndLStep : evalStepV2 P (mkS 10 2
        [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, N, N, im (u32 sh22B), D, N, N]) =
        .step (mkS 10 3
          [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, N, im (u32 lBitB), N, D, N, N]) := by
      refine evalStepV2_assign_local_callers rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, N, N, N, D, N, N])
          hLBitC rfl rfl)
      change (match evalBinOp .bitAnd (u32 sh22B) (u32 1#128) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, _, mem)) = _
      rw [bitAnd_uint hSh22T h1T]; rfl
    have hEqLoadStep : evalStepV2 P (mkS 10 4
        [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, N, im (u32 lBitB), D, D, N, N]) =
        .step (mkS 10 5
          [N, w, im (.bool pairB), D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, im (.bool loadB), N, D, D, N, N]) := by
      dsimp only [loadB]
      rw [← int_beq_eq_nat_beq, ← h1Dec, ← hLBitToNat, ← decode_uint hLBitT]
      exact evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    exact stepC_rfl rfl (fun _ _ => rfl) <|
      runsToV2_step_of_eq hD13 <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      runsToV2_step_of_eq
        (evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hWC rfl rfl)) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      runsToV2_step_of_eq hSh22Step <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      runsToV2_step_of_eq hAndLStep <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      runsToV2_step_of_eq hEqLoadStep <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) (RunsToV2.refl _)
  -- Main flow: bb 0 -> bb 1
  refine stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    runsToV2_step_of_eq
      (evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hWC rfl rfl)) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    runsToV2_step_of_eq hSh21Step <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    runsToV2_step_of_eq hAnd1Step <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    runsToV2_step_of_eq hEqPairStep <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    runsToV2_step_of_eq
      (evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hWC rfl rfl)) <|
    runsToV2_step_of_eq hMaskStep <|
    stepC_rfl rfl (fun _ _ => rfl) <|
    runsToV2_step_of_eq hNeStep ?_
  cases hNe : (maskedNat != 0x08000000) with
  | true =>
    have hSpecNone : Spec.exclusiveSpec wB.toNat = none := by
      unfold Spec.exclusiveSpec
      change (if (maskedNat != 0x08000000) || _ then none else _) = none
      rw [hNe]; rfl
    exact stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      hBb7 D D rfl rfl hSpecNone
  | false =>
    refine stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) <|
      stepC_rfl rfl (fun _ _ => rfl) ?_
    cases hPair : pairB with
    | false =>
      have hSpecSome : Spec.exclusiveSpec wB.toNat = some ((wB.toNat / 2 ^ 22) % 2 == 1) := by
        unfold Spec.exclusiveSpec
        change (if (maskedNat != 0x08000000) || (pairB && _) then none else _) = _
        rw [hNe, hPair]; rfl
      rw [hPair] at hBb9
      exact stepC_rfl rfl (fun _ _ => rfl) <| hBb9 D rfl hSpecSome
    | true =>
      rw [hPair] at hBb7 hBb9
      have hSh31Lt : wB.toNat / 2 ^ 31 < 2 ^ 32 := Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hWLt
      let sh31B := BitVec.ofNat 128 (wB.toNat / 2 ^ 31)
      have hSh31T : truncateBits .i32 sh31B = sh31B := truncateBits_ofNat_of_lt .i32 hSh31Lt
      have hSh31C := checkVal_u32 hSh31T
      have hSh31ToNat : sh31B.toNat = wB.toNat / 2 ^ 31 :=
        toNat_ofNat_of_lt64 (Nat.lt_trans hSh31Lt (by decide))
      have hSh31Step : evalStepV2 P (mkS 5 0
          [N, w, im (.bool true), D, D, D, N, N, im .unit, N, D, D, N, N, N, w, N, N, N, D, D, D, D, N, N]) =
          .step (mkS 5 1
            [N, w, im (.bool true), D, D, D, N, N, im .unit, N, D, D, N, N, im (u32 sh31B), N, N, N, N, D, D, D, D, N, N]) := by
        refine evalStepV2_assign_local_callers rfl rfl rfl rfl ?_
          (writePlaceDestV2_immediate_ok
            (locals := [N, w, im (.bool true), D, D, D, N, N, im .unit, N, D, D, N, N, N, N, N, N, N, D, D, D, D, N, N])
            hSh31C rfl rfl)
        change (match evalBinOp .shr (u32 wB) (.scalar ⟨.i32, true, 31#128⟩) with
          | .error e => Except.error e
          | .ok v => Except.ok (v, _, mem)) = _
        rw [shr_uint_nat (k := 31) hWT rfl (by decide)]; rfl
      have h0Dec : decodeScalar ⟨.i32, false, 0#128⟩ = Int.ofNat 0 := rfl
      have hEq0Step : evalStepV2 P (mkS 5 2
          [N, w, im (.bool true), D, D, D, N, N, im .unit, N, D, D, N, N, im (u32 sh31B), D, N, N, N, D, D, D, D, N, N]) =
          .step (mkS 5 3
            [N, w, im (.bool true), D, D, D, N, N, im .unit, N, D, D, N,
             im (.bool (wB.toNat / 2 ^ 31 == 0)), N, D, N, N, N, D, D, D, D, N, N]) := by
        rw [← int_beq_eq_nat_beq, ← h0Dec, ← hSh31ToNat, ← decode_uint hSh31T]
        exact evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok rfl rfl rfl)
      refine stepC_rfl rfl (fun _ _ => rfl) <|
        stepC_rfl rfl (fun _ _ => rfl) <|
        stepC_rfl rfl (fun _ _ => rfl) <|
        stepC_rfl rfl (fun _ _ => rfl) <|
        runsToV2_step_of_eq
          (evalStepV2_assign_local_callers rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hWC rfl rfl)) <|
        stepC_rfl rfl (fun _ _ => rfl) <|
        stepC_rfl rfl (fun _ _ => rfl) <|
        stepC_rfl rfl (fun _ _ => rfl) <|
        runsToV2_step_of_eq hSh31Step <|
        stepC_rfl rfl (fun _ _ => rfl) <|
        runsToV2_step_of_eq hEq0Step ?_
      cases hTop0 : (wB.toNat / 2 ^ 31 == 0) with
      | true =>
        have hSpecNone : Spec.exclusiveSpec wB.toNat = none := by
          unfold Spec.exclusiveSpec
          change (if (maskedNat != 0x08000000) || (pairB && (wB.toNat / 2 ^ 31 == 0)) then none else _) = none
          rw [hNe, hPair, hTop0]; rfl
        exact stepC_rfl rfl (fun _ _ => rfl) <|
          stepC_rfl rfl (fun _ _ => rfl) <|
          stepC_rfl rfl (fun _ _ => rfl) <|
          hBb7 N N rfl rfl hSpecNone
      | false =>
        have hSpecSome : Spec.exclusiveSpec wB.toNat = some ((wB.toNat / 2 ^ 22) % 2 == 1) := by
          unfold Spec.exclusiveSpec
          change (if (maskedNat != 0x08000000) || (pairB && (wB.toNat / 2 ^ 31 == 0)) then none else _) = _
          rw [hNe, hPair, hTop0]; rfl
        exact stepC_rfl rfl (fun _ _ => rfl) <|
          stepC_rfl rfl (fun _ _ => rfl) <|
          stepC_rfl rfl (fun _ _ => rfl) <|
          hBb9 N rfl hSpecSome

/-! ## Standalone `body_2` (`step::exclusive`) well-formedness -/

private theorem exclusive_wf (q : Query) (hValid : ValidEntryArgsV2 Captured.body_2 q) :
    WellFormedV2 P2 q := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  have hNil := checkArgsMatchV2_nil_inv hvs1
  let ⟨wB, hWV, hWT⟩ := checkVal_scalar_uint_inv hv1
  have hArgs : q.args = [u32 wB] := by rw [hEq1, hNil, hWV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let retV := optBoolVal (Spec.exclusiveSpec wB.toNat)
    let out : Out := ⟨retV, extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P2 ⟨[u32 wB], cm⟩ =
        .ok (stackStateV2 [{
          defId := 2, blockIdx := 0, stmtIdx := 0,
          locals := [N, im (u32 wB), D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
          retDst? := none, retTarget? := none
        }] cm (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRunTo := body2_runTo 2 [] none none cm (entryMemoryWithCaller cm) wB hWT
    have hDone : evalStepV2 P2 (stackStateV2 [{
        defId := 2, blockIdx := 11, stmtIdx := 0,
        locals := [im retV, im (u32 wB), D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := none, retTarget? := none
      }] cm (entryMemoryWithCaller cm)) = .done (.returned out) := by
      dsimp only [retV, out]
      cases Spec.exclusiveSpec wB.toNat <;> rfl
    have hRuns : RunsV2 P2 (fun o => o = .returned out) (stackStateV2 [{
        defId := 2, blockIdx := 0, stmtIdx := 0,
        locals := [N, im (u32 wB), D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := none, retTarget? := none
      }] cm (entryMemoryWithCaller cm)) :=
      runsToV2_runsV2 hRunTo (runsV2_done hDone rfl)
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    exact (spec_and_behaviorV2_of_exec_eq hExec).1

/-! ## Root 0: `body_0` (`step::is_load_exclusive`) -/

private theorem is_load_exclusive_correct (q : Query)
    (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P0 q ∧ ¬ DivergesV2 P0 q ∧
    match q.args with
    | [.scalar w] =>
      ∃ out : Out,
        BehaviorV2 P0 q (.returned out) ∧
        out.ret = .bool (Spec.isLoadExclusiveSpec w.bits.toNat)
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  have hNil := checkArgsMatchV2_nil_inv hvs1
  let ⟨wB, hWV, hWT⟩ := checkVal_scalar_uint_inv hv1
  have hArgs : q.args = [u32 wB] := by rw [hEq1, hNil, hWV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let mem := entryMemoryWithCaller cm
    let w := im (u32 wB)
    have hWC := checkVal_u32 hWT
    let resOpt := Spec.exclusiveSpec wB.toNat
    let retV := optBoolVal resOpt
    let ansB := Spec.isLoadExclusiveSpec wB.toNat
    let out : Out := ⟨.bool ansB, extractReturnMemoryV2 cm mem []⟩
    have hInit : initStateV2 P0 ⟨[u32 wB], cm⟩ =
        .ok (stackStateV2 [{
          defId := 0, blockIdx := 0, stmtIdx := 0,
          locals := [N, w, D, D, N], retDst? := none, retTarget? := none
        }] cm mem) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    let callerF : FrameState :=
      { defId := 0, blockIdx := 0, stmtIdx := 3,
        locals := [N, w, N, N, N], retDst? := none, retTarget? := none }
    have hCall : evalStepV2 P0 (stackStateV2 [{
        defId := 0, blockIdx := 0, stmtIdx := 3,
        locals := [N, w, N, w, N], retDst? := none, retTarget? := none
      }] cm mem) =
      .step (stackStateV2 [{
        defId := 2, blockIdx := 0, stmtIdx := 0,
        locals := [N, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := some ⟨2, []⟩, retTarget? := some 1
      }, callerF] cm mem) := by
      refine evalStepV2_call_ok_imm (callers := []) (calleeBody := Captured.body_2)
        (typedArgs := [(.int .i32 false, u32 wB)]) (vals := [u32 wB])
        rfl rfl rfl rfl rfl rfl rfl (by decide) rfl rfl rfl rfl rfl ?_ rfl rfl rfl rfl rfl rfl
      change (checkValV2 (u32 wB) (.int .i32 false) && true) = true
      rw [hWC]; rfl
    have hCallee := body2_runTo 0 [callerF] (some ⟨2, []⟩) (some 1) cm mem wB hWT
    have hRetCall : evalStepV2 P0 (stackStateV2 [{
        defId := 2, blockIdx := 11, stmtIdx := 0,
        locals := [im retV, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := some ⟨2, []⟩, retTarget? := some 1
      }, callerF] cm mem) =
      .step (stackStateV2 [{
        defId := 0, blockIdx := 1, stmtIdx := 0,
        locals := [N, w, im retV, N, N], retDst? := none, retTarget? := none
      }] cm mem) := by
      refine evalStepV2_return_call_ok (rest := []) (retVal := retV)
        rfl rfl rfl rfl rfl rfl rfl rfl ?_ ?_ ?_ rfl rfl rfl rfl rfl rfl rfl rfl
        (writePlaceV2_immediate_ok (checkVal_option_bool resOpt) rfl rfl)
      · dsimp only [retV]; cases resOpt <;> rfl
      · dsimp only [retV]; cases resOpt <;> rfl
      · dsimp only [retV]; cases resOpt <;> rfl
    have hAfterCall : RunsV2 P0 (fun o => o = .returned out) (stackStateV2 [{
        defId := 0, blockIdx := 1, stmtIdx := 0,
        locals := [N, w, im retV, N, N], retDst? := none, retTarget? := none
      }] cm mem) := by
      have hAnsDef : ansB = (resOpt == some true) := rfl
      dsimp only [out, retV]
      rw [hAnsDef]
      cases resOpt with
      | none =>
        refine runsV2_step rfl <| runsV2_step rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok checkVal_isize_0 rfl rfl)) <|
          runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
          runsV2_done rfl rfl
      | some b =>
        cases b with
        | false =>
          refine runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step
              (evalStepV2_assign_local rfl rfl rfl rfl rfl
                (writePlaceDestV2_immediate_ok checkVal_isize_1 rfl rfl)) <|
            runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step rfl <| runsV2_done rfl rfl
        | true =>
          refine runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step
              (evalStepV2_assign_local rfl rfl rfl rfl rfl
                (writePlaceDestV2_immediate_ok checkVal_isize_1 rfl rfl)) <|
            runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step rfl <| runsV2_done rfl rfl
    have hRuns : RunsV2 P0 (fun o => o = .returned out) (stackStateV2 [{
        defId := 0, blockIdx := 0, stmtIdx := 0,
        locals := [N, w, D, D, N], retDst? := none, retTarget? := none
      }] cm mem) :=
      runsV2_step rfl <| runsV2_step rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hWC rfl rfl)) <|
        runsV2_step hCall <|
        runsToV2_runsV2 hCallee <|
        runsV2_step hRetCall hAfterCall
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

/-! ## Root 1: `body_1` (`step::ends_pair`) -/

private theorem ends_pair_correct (q : Query)
    (hValid : ValidEntryArgsV2 Captured.body_1 q) :
    WellFormedV2 P1 q ∧ ¬ DivergesV2 P1 q ∧
    match q.args with
    | [.scalar w] =>
      ∃ out : Out,
        BehaviorV2 P1 q (.returned out) ∧
        out.ret = .bool (Spec.endsPairSpec w.bits.toNat)
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  have hNil := checkArgsMatchV2_nil_inv hvs1
  let ⟨wB, hWV, hWT⟩ := checkVal_scalar_uint_inv hv1
  have hArgs : q.args = [u32 wB] := by rw [hEq1, hNil, hWV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let mem := entryMemoryWithCaller cm
    let w := im (u32 wB)
    have hWC := checkVal_u32 hWT
    let resOpt := Spec.exclusiveSpec wB.toNat
    let retV := optBoolVal resOpt
    let ansB := Spec.endsPairSpec wB.toNat
    let out : Out := ⟨.bool ansB, extractReturnMemoryV2 cm mem []⟩
    have hInit : initStateV2 P1 ⟨[u32 wB], cm⟩ =
        .ok (stackStateV2 [{
          defId := 1, blockIdx := 0, stmtIdx := 0,
          locals := [N, w, D, D, D, N, D, D], retDst? := none, retTarget? := none
        }] cm mem) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    let callerF : FrameState :=
      { defId := 1, blockIdx := 0, stmtIdx := 4,
        locals := [N, w, N, N, N, N, D, D], retDst? := none, retTarget? := none }
    have hCall : evalStepV2 P1 (stackStateV2 [{
        defId := 1, blockIdx := 0, stmtIdx := 4,
        locals := [N, w, N, N, w, N, D, D], retDst? := none, retTarget? := none
      }] cm mem) =
      .step (stackStateV2 [{
        defId := 2, blockIdx := 0, stmtIdx := 0,
        locals := [N, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := some ⟨3, []⟩, retTarget? := some 1
      }, callerF] cm mem) := by
      refine evalStepV2_call_ok_imm (callers := []) (calleeBody := Captured.body_2)
        (typedArgs := [(.int .i32 false, u32 wB)]) (vals := [u32 wB])
        rfl rfl rfl rfl rfl rfl rfl (by decide) rfl rfl rfl rfl rfl ?_ rfl rfl rfl rfl rfl rfl
      change (checkValV2 (u32 wB) (.int .i32 false) && true) = true
      rw [hWC]; rfl
    have hCallee := body2_runTo 1 [callerF] (some ⟨3, []⟩) (some 1) cm mem wB hWT
    have hRetCall : evalStepV2 P1 (stackStateV2 [{
        defId := 2, blockIdx := 11, stmtIdx := 0,
        locals := [im retV, w, D, D, D, D, N, N, D, D, D, D, D, D, D, D, N, N, N, D, D, D, D, N, N],
        retDst? := some ⟨3, []⟩, retTarget? := some 1
      }, callerF] cm mem) =
      .step (stackStateV2 [{
        defId := 1, blockIdx := 1, stmtIdx := 0,
        locals := [N, w, N, im retV, N, N, D, D], retDst? := none, retTarget? := none
      }] cm mem) := by
      refine evalStepV2_return_call_ok (rest := []) (retVal := retV)
        rfl rfl rfl rfl rfl rfl rfl rfl ?_ ?_ ?_ rfl rfl rfl rfl rfl rfl rfl rfl
        (writePlaceV2_immediate_ok (checkVal_option_bool resOpt) rfl rfl)
      · dsimp only [retV]; cases resOpt <;> rfl
      · dsimp only [retV]; cases resOpt <;> rfl
      · dsimp only [retV]; cases resOpt <;> rfl
    -- Helper: bb 7 -> bb 8 -> return_ (checks CLREX `(w & 0xffff_f0ff) == 0xd503_305f`)
    let clrexNat := Nat.land wB.toNat 0xfffff0ff
    let clrexB := BitVec.ofNat 128 clrexNat
    have hClrexLt : clrexNat < 2 ^ 32 :=
      Nat.and_lt_two_pow _ (by decide)
    have hClrexT : truncateBits .i32 clrexB = clrexB := truncateBits_ofNat_of_lt .i32 hClrexLt
    have hClrexC := checkVal_u32 hClrexT
    have hClrexToNat : clrexB.toNat = clrexNat :=
      toNat_ofNat_of_lt64 (Nat.lt_trans hClrexLt (by decide))
    have hClrexMaskT : truncateBits .i32 4294963455#128 = 4294963455#128 := rfl
    have hClrexAnd : evalStepV2 P1 (stackStateV2 [{
        defId := 1, blockIdx := 7, stmtIdx := 4,
        locals := [N, w, N, D, D, N, N, w], retDst? := none, retTarget? := none
      }] cm mem) =
      .step (stackStateV2 [{
        defId := 1, blockIdx := 7, stmtIdx := 5,
        locals := [N, w, N, D, D, N, im (u32 clrexB), N], retDst? := none, retTarget? := none
      }] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, w, N, D, D, N, N, N]) hClrexC rfl rfl)
      change (match evalBinOp .bitAnd (u32 wB) (u32 4294963455#128) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, _, mem)) = _
      rw [bitAnd_uint hWT hClrexMaskT]; rfl
    have hClrexExpDec : decodeScalar ⟨.i32, false, 3573755999#128⟩ = Int.ofNat 0xd503305f := rfl
    have hClrexEq : evalStepV2 P1 (stackStateV2 [{
        defId := 1, blockIdx := 7, stmtIdx := 6,
        locals := [N, w, N, D, D, N, im (u32 clrexB), D], retDst? := none, retTarget? := none
      }] cm mem) =
      .step (stackStateV2 [{
        defId := 1, blockIdx := 7, stmtIdx := 7,
        locals := [im (.bool (clrexNat == 0xd503305f)), w, N, D, D, N, N, D],
        retDst? := none, retTarget? := none
      }] cm mem) := by
      rw [← int_beq_eq_nat_beq, ← hClrexExpDec, ← hClrexToNat, ← decode_uint hClrexT]
      exact evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok rfl rfl rfl)
    have hBb7 : ∀ (s3 : LocalSlot),
        deallocateLocal mem s3 = .ok mem →
        ansB = (clrexNat == 0xd503305f) →
        RunsV2 P1 (fun o => o = .returned out) (stackStateV2 [{
          defId := 1, blockIdx := 7, stmtIdx := 0,
          locals := [N, w, N, s3, D, N, D, D], retDst? := none, retTarget? := none
        }] cm mem) := by
      intro s3 hF3 hAns
      have hD3 : evalStepV2 P1 (stackStateV2 [{
          defId := 1, blockIdx := 7, stmtIdx := 0,
          locals := [N, w, N, s3, D, N, D, D], retDst? := none, retTarget? := none
        }] cm mem) =
        .step (stackStateV2 [{
          defId := 1, blockIdx := 7, stmtIdx := 1,
          locals := [N, w, N, D, D, N, D, D], retDst? := none, retTarget? := none
        }] cm mem) := evalStepV2_storageDead rfl rfl rfl rfl rfl rfl hF3
      dsimp only [out]; rw [hAns]
      exact runsV2_step hD3 <| runsV2_step rfl <| runsV2_step rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hWC rfl rfl)) <|
        runsV2_step hClrexAnd <| runsV2_step rfl <| runsV2_step hClrexEq <|
        runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
        runsV2_done rfl rfl
    have hAfterCall : RunsV2 P1 (fun o => o = .returned out) (stackStateV2 [{
        defId := 1, blockIdx := 1, stmtIdx := 0,
        locals := [N, w, N, im retV, N, N, D, D], retDst? := none, retTarget? := none
      }] cm mem) := by
      have hAnsDef : ansB = ((resOpt == some false) || (clrexNat == 0xd503305f)) := rfl
      dsimp only [retV]
      cases hRes : resOpt with
      | none =>
        have hAns : ansB = (clrexNat == 0xd503305f) := by rw [hAnsDef, hRes]; rfl
        refine runsV2_step rfl <| runsV2_step rfl <|
          runsV2_step
            (evalStepV2_assign_local rfl rfl rfl rfl rfl
              (writePlaceDestV2_immediate_ok checkVal_isize_0 rfl rfl)) <|
          runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
          hBb7 (im (.optionVal none)) rfl hAns
      | some b =>
        cases b with
        | false =>
          have hAns : ansB = true := by rw [hAnsDef, hRes]; rfl
          dsimp only [out]; rw [hAns]
          refine runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step
              (evalStepV2_assign_local rfl rfl rfl rfl rfl
                (writePlaceDestV2_immediate_ok checkVal_isize_1 rfl rfl)) <|
            runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step rfl <| runsV2_done rfl rfl
        | true =>
          have hAns : ansB = (clrexNat == 0xd503305f) := by rw [hAnsDef, hRes]; rfl
          refine runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step
              (evalStepV2_assign_local rfl rfl rfl rfl rfl
                (writePlaceDestV2_immediate_ok checkVal_isize_1 rfl rfl)) <|
            runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
            runsV2_step rfl <|
            hBb7 (im (.optionVal (some (.bool true)))) rfl hAns
    have hRuns : RunsV2 P1 (fun o => o = .returned out) (stackStateV2 [{
        defId := 1, blockIdx := 0, stmtIdx := 0,
        locals := [N, w, D, D, D, N, D, D], retDst? := none, retTarget? := none
      }] cm mem) :=
      runsV2_step rfl <| runsV2_step rfl <| runsV2_step rfl <|
        runsV2_step
          (evalStepV2_assign_local rfl rfl rfl rfl rfl
            (writePlaceDestV2_immediate_ok hWC rfl rfl)) <|
        runsV2_step hCall <|
        runsToV2_runsV2 hCallee <|
        runsV2_step hRetCall hAfterCall
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

/-! ## Architectural mutual exclusion: no ARM64 word both starts and ends an LL/SC pair -/

private theorem mutual_exclusion (w : Nat) (_hLt : w < 2 ^ 32) :
    ¬ (Spec.isLoadExclusiveSpec w = true ∧ Spec.endsPairSpec w = true) := by
  intro ⟨hLoad, hEnd⟩
  have hExSome : Spec.exclusiveSpec w = some true := beq_iff_eq.mp hLoad
  have hMask : Nat.land w 0x3f800000 = 0x08000000 := by
    unfold Spec.exclusiveSpec at hExSome
    cases hNe : (Nat.land w 0x3f800000 != 0x08000000) with
    | true => rw [hNe] at hExSome; simp at hExSome
    | false =>
      change (!(Nat.land w 0x3f800000 == 0x08000000)) = false at hNe
      cases hEq : (Nat.land w 0x3f800000 == 0x08000000) with
      | true => exact beq_iff_eq.mp hEq
      | false => rw [hEq] at hNe; cases hNe
  have hClrex : Nat.land w 0xfffff0ff = 0xd503305f := by
    unfold Spec.endsPairSpec at hEnd
    rw [hExSome] at hEnd
    change (false || (Nat.land w 0xfffff0ff == 0xd503305f)) = true at hEnd
    exact beq_iff_eq.mp hEnd
  -- Bit 28 separates LDXR/STXR family (bits[29:23] = 0010000 -> bit 28 = 0)
  -- from CLREX (0xd503305f -> bit 28 = 1).
  have hBit0 : (Nat.land w 0x3f800000).testBit 28 = false := by rw [hMask]; decide
  have hBit1 : (Nat.land w 0xfffff0ff).testBit 28 = true := by rw [hClrex]; decide
  change (w &&& 0x3f800000).testBit 28 = false at hBit0
  change (w &&& 0xfffff0ff).testBit 28 = true at hBit1
  rw [Nat.testBit_and] at hBit0 hBit1
  have hM0 : (0x3f800000 : Nat).testBit 28 = true := by decide
  have hM1 : (0xfffff0ff : Nat).testBit 28 = true := by decide
  rw [hM0, Bool.and_true] at hBit0
  rw [hM1, Bool.and_true] at hBit1
  rw [hBit0] at hBit1
  cases hBit1

theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (is_load_exclusive_correct q hValid).1⟩
    | succ n =>
      cases n with
      | zero =>
        have hEq : Captured.body_1 = body := Option.some.inj hFound
        subst hEq
        exact ⟨hFound, rfl, fun q hValid _ => (ends_pair_correct q hValid).1⟩
      | succ m =>
        cases m with
        | zero =>
          have hEq : Captured.body_2 = body := Option.some.inj hFound
          subst hEq
          exact ⟨hFound, rfl, fun q hValid _ => exclusive_wf q hValid⟩
        | succ _ => cases hFound
  · exact ⟨rfl,
      ⟨rfl, fun q hValid => (is_load_exclusive_correct q hValid).2⟩,
      ⟨rfl, fun q hValid => (ends_pair_correct q hValid).2⟩,
      mutual_exclusion⟩

end Proof
