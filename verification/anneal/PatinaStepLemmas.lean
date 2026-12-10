prelude
import Init.Data.BitVec.Lemmas
import Init.Data.Nat.Bitwise.Lemmas
import Init.Omega
import Anneal.MirWp.V2StepShield

/-! Shared Profile v2 stepping and fixed-width arithmetic helpers for Patina
(`crates/patina-proto`) formal verification units. -/

namespace PatinaStepLemmas

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp

abbrev u64 (bits : BitVec 128) : Val := .scalar ⟨.i64, false, bits⟩
abbrev u32 (bits : BitVec 128) : Val := .scalar ⟨.i32, false, bits⟩
abbrev u8 (bits : BitVec 128) : Val := .scalar ⟨.i8, false, bits⟩
abbrev usize (bits : BitVec 128) : Val := .scalar ⟨.isize, false, bits⟩
abbrev im (v : Val) : LocalSlot := .immediate (some v)
abbrev N : LocalSlot := .immediate none
abbrev D : LocalSlot := .dead

/-- Single-frame state at statement `i` of block `b` of body `d`. -/
abbrev stDef (d b i : Nat) (l : List LocalSlot) (cm : CallerMemory)
    (m : MemoryState) : State :=
  stateV2 (frameV2 d b i l) cm m

/-- Single-frame state at statement `i` of block `b` of body `0`. -/
abbrev st (b i : Nat) (l : List LocalSlot) (cm : CallerMemory)
    (m : MemoryState) : State :=
  stateV2 (frameV2 0 b i l) cm m

/-- Entry state of `body` for a query it accepts (generic over `p.entryDefId`). -/
theorem initStateV2_ok {p : Program} {body : Body} {args : List Val}
    {cm : CallerMemory}
    (hPW : Nat.beq p.pointerWidthBits 64 = true)
    (hPV : Nat.beq p.mirProfileVersion 2 = true)
    (hEntry : Trusted.MirSemantics.getElem? p.bodies p.entryDefId = some body)
    (hNonEmpty : body.basicBlocks.isEmpty = false)
    (hArgLt : Nat.blt body.argumentCount body.locals.length = true)
    (hSto : storageAnnotationsInBounds body = true)
    (hDiscr : discriminantTypesValidV2 body = true)
    (hCast : castTypesValid body = true)
    (hLocs : body.locals.all isSupportedV2LocalTy = true)
    (hValid : ValidEntryArgsV2 body ⟨args, cm⟩)
    (hAct : assertConditionTypesValid body = true := by decide)
    (hNotExt : body.isExternal = false := by rfl)
    (hNoDyn : tyListHasDynV2
      ((body.locals.drop 1).take body.argumentCount) = false := by rfl)
    (hVt : ((p.vtables.isEmpty && body.vtables.isEmpty) ||
      vtableDescListBeq body.vtables p.vtables) = true := by rfl) :
    initStateV2 p ⟨args, cm⟩ = .ok (stateV2 (frameV2 p.entryDefId 0 0
      (initLocalsLoop body args 0 body.locals)) cm
      (entryMemoryForArgsV2 cm ((body.locals.drop 1).take body.argumentCount)
        args)) := by
  let ⟨hCM, hArgs, hRefs, hDisj, _⟩ := hValid
  exact Anneal.MirWp.initStateV2_ok_of hPW hPV hCM hEntry hNonEmpty hArgLt
    hSto hDiscr hCast hAct hLocs hArgs hRefs hDisj hNotExt hNoDyn hVt

/-! ## Width-generic scalar helpers -/

theorem bvOfInt_ofNat (k : Nat) :
    bvOfInt 128 (Int.ofNat k) = BitVec.ofNat 128 k := by
  apply bitVec_eq_of_toNat_eq
  change Nat.mod (Nat.mod k (Nat.pow 2 128)) (2 ^ 128) = Nat.mod k (2 ^ 128)
  exact Nat.mod_mod k (2 ^ 128)

theorem decode_uint {w : IntWidth} {bits : BitVec 128}
    (hT : truncateBits w bits = bits) :
    decodeScalar ⟨w, false, bits⟩ = Int.ofNat bits.toNat := by
  change Int.ofNat (truncateBits w bits).toNat = _
  rw [hT]

theorem toNat_lt_of_truncateBits {w : IntWidth} {bits : BitVec 128}
    (hT : truncateBits w bits = bits) :
    bits.toNat < 2 ^ w.bitWidth := by
  have hEq : bits.toNat = (truncateBits w bits).toNat := by rw [hT]
  rw [hEq, toNat_truncateBits]
  cases w <;> exact Nat.mod_lt _ (by decide)

theorem checkVal_u64 {bits : BitVec 128} (hT : truncateBits .i64 bits = bits) :
    checkValV2 (u64 bits) (.int .i64 false) = true :=
  checkVal_int_iff.mpr ⟨bits, rfl, hT⟩

theorem checkVal_u32 {bits : BitVec 128} (hT : truncateBits .i32 bits = bits) :
    checkValV2 (u32 bits) (.int .i32 false) = true :=
  checkVal_int_iff.mpr ⟨bits, rfl, hT⟩

theorem checkVal_u8 {bits : BitVec 128} (hT : truncateBits .i8 bits = bits) :
    checkValV2 (u8 bits) (.int .i8 false) = true :=
  checkVal_int_iff.mpr ⟨bits, rfl, hT⟩

theorem checkVal_usize {bits : BitVec 128} (hT : truncateBits .isize bits = bits) :
    checkValV2 (usize bits) (.int .isize false) = true :=
  checkVal_int_iff.mpr ⟨bits, rfl, hT⟩

theorem checkVal_u64_ofNat {k : Nat} (h : k < 2 ^ 64) :
    checkValV2 (u64 (BitVec.ofNat 128 k)) (.int .i64 false) = true :=
  checkVal_u64 (truncateBits_ofNat_of_lt .i64 h)

theorem checkVal_u32_ofNat {k : Nat} (h : k < 2 ^ 32) :
    checkValV2 (u32 (BitVec.ofNat 128 k)) (.int .i32 false) = true :=
  checkVal_u32 (truncateBits_ofNat_of_lt .i32 h)

theorem checkVal_u8_ofNat {k : Nat} (h : k < 256) :
    checkValV2 (u8 (BitVec.ofNat 128 k)) (.int .i8 false) = true :=
  checkVal_u8 (truncateBits_ofNat_of_lt .i8 h)

theorem checkVal_usize_ofNat {k : Nat} (h : k < 2 ^ 64) :
    checkValV2 (usize (BitVec.ofNat 128 k)) (.int .isize false) = true :=
  checkVal_usize (truncateBits_ofNat_of_lt .isize h)

theorem checkVal_scalar_uint_inv {v : Val} {w : IntWidth}
    (hv : checkValV2 v (.int w false) = true) :
    ∃ bits, v = .scalar ⟨w, false, bits⟩ ∧ truncateBits w bits = bits := by
  cases v with
  | scalar sv =>
    let ⟨bits, hSv, hT⟩ := checkVal_int_iff.mp hv
    exact ⟨bits, by rw [hSv], hT⟩
  | optionVal o => cases o <;> cases hv
  | boxPtr _ o => cases o <;> cases hv
  | _ => cases hv

theorem args_u64 {args : List Val}
    (h : checkArgsMatchV2 args [.int .i64 false] = true) :
    ∃ bits, args = [u64 bits] ∧ truncateBits .i64 bits = bits := by
  let ⟨v, hEq, hv⟩ := checkArgsMatchV2_singleton_inv h
  subst hEq
  let ⟨bits, hV, hT⟩ := checkVal_scalar_uint_inv hv
  exact ⟨bits, by rw [hV], hT⟩

theorem args_u32 {args : List Val}
    (h : checkArgsMatchV2 args [.int .i32 false] = true) :
    ∃ bits, args = [u32 bits] ∧ truncateBits .i32 bits = bits := by
  let ⟨v, hEq, hv⟩ := checkArgsMatchV2_singleton_inv h
  subst hEq
  let ⟨bits, hV, hT⟩ := checkVal_scalar_uint_inv hv
  exact ⟨bits, by rw [hV], hT⟩

theorem args_u8 {args : List Val}
    (h : checkArgsMatchV2 args [.int .i8 false] = true) :
    ∃ bits, args = [u8 bits] ∧ truncateBits .i8 bits = bits := by
  let ⟨v, hEq, hv⟩ := checkArgsMatchV2_singleton_inv h
  subst hEq
  let ⟨bits, hV, hT⟩ := checkVal_scalar_uint_inv hv
  exact ⟨bits, by rw [hV], hT⟩

theorem args_usize {args : List Val}
    (h : checkArgsMatchV2 args [.int .isize false] = true) :
    ∃ bits, args = [usize bits] ∧ truncateBits .isize bits = bits := by
  let ⟨v, hEq, hv⟩ := checkArgsMatchV2_singleton_inv h
  subst hEq
  let ⟨bits, hV, hT⟩ := checkVal_scalar_uint_inv hv
  exact ⟨bits, by rw [hV], hT⟩

theorem checkArgsMatchV2_cons_inv {v : Val} {vs : List Val} {t : MirTy}
    {ts : List MirTy} (h : checkArgsMatchV2 (v :: vs) (t :: ts) = true) :
    checkValV2 v t = true ∧ checkArgsMatchV2 vs ts = true := by
  unfold checkArgsMatchV2 at h
  exact (Bool.and_eq_true _ _).mp h

theorem checkArgsMatchV2_nil_inv {args : List Val}
    (h : checkArgsMatchV2 args [] = true) : args = [] := by
  cases args with
  | nil => rfl
  | cons _ _ => cases h

theorem checkArgsMatchV2_cons_split {args : List Val} {t : MirTy} {ts : List MirTy}
    (h : checkArgsMatchV2 args (t :: ts) = true) :
    ∃ v vs, args = v :: vs ∧ checkValV2 v t = true ∧ checkArgsMatchV2 vs ts = true := by
  cases args with
  | nil => cases h
  | cons v vs =>
    let ⟨hv, hvs⟩ := checkArgsMatchV2_cons_inv h
    exact ⟨v, vs, rfl, hv, hvs⟩

/-! ## Truncation & saturation for `u64` -/

theorem truncateScalar_u64 {k : Nat} (h : k < 2 ^ 64) :
    truncateScalar .i64 false (Int.ofNat k) =
      .ok (⟨.i64, false, BitVec.ofNat 128 k⟩, false) := by
  unfold truncateScalar
  rw [ite_bool_false rfl]
  dsimp only
  rw [bvOfInt_ofNat, truncateBits_ofNat_of_lt .i64 h, bne_self_eq_false]

theorem truncateScalar_u64_wrap (k : Nat) :
    truncateScalar .i64 false (Int.ofNat k) =
      .ok (⟨.i64, false, BitVec.ofNat 128 (k % 2 ^ 64)⟩,
        decide (k % 2 ^ 64 ≠ k % 2 ^ 128)) := by
  unfold truncateScalar
  rw [ite_bool_false rfl]
  dsimp only
  rw [bvOfInt_ofNat]
  have hT : truncateBits .i64 (BitVec.ofNat 128 k) = BitVec.ofNat 128 (k % 2 ^ 64) := by
    apply bitVec_eq_of_toNat_eq
    rw [toNat_truncateBits]
    change (k % 2 ^ 128) % 2 ^ 64 = (k % 2 ^ 64) % 2 ^ 128
    have h1 : k % 2 ^ 64 < 2 ^ 128 := Nat.lt_trans (Nat.mod_lt k (by decide)) (by decide)
    have hDiv : (2 ^ 64 : Nat) ∣ 2 ^ 128 := ⟨2 ^ 64, by decide⟩
    rw [Nat.mod_eq_of_lt h1, Nat.mod_mod_of_dvd k hDiv]
  rw [hT]
  congr 1
  congr 1
  change (BitVec.ofNat 128 (k % 2 ^ 64) != BitVec.ofNat 128 k) =
    decide (k % 2 ^ 64 ≠ k % 2 ^ 128)
  cases hEq : decide (k % 2 ^ 64 = k % 2 ^ 128) with
  | true =>
    have heq : k % 2 ^ 64 = k % 2 ^ 128 := of_decide_eq_true hEq
    have hbv : BitVec.ofNat 128 (k % 2 ^ 64) = BitVec.ofNat 128 k := by
      apply bitVec_eq_of_toNat_eq
      change (k % 2 ^ 64) % 2 ^ 128 = k % 2 ^ 128
      rw [Nat.mod_eq_of_lt (Nat.lt_trans (Nat.mod_lt k (by decide)) (by decide)), heq]
    rw [hbv, bne_self_eq_false]
    rw [decide_eq_false (by omega)]
  | false =>
    have hne : k % 2 ^ 64 ≠ k % 2 ^ 128 := of_decide_eq_false hEq
    have hbv : BitVec.ofNat 128 (k % 2 ^ 64) ≠ BitVec.ofNat 128 k := by
      intro h
      have ht := congrArg BitVec.toNat h
      change (k % 2 ^ 64) % 2 ^ 128 = k % 2 ^ 128 at ht
      rw [Nat.mod_eq_of_lt (Nat.lt_trans (Nat.mod_lt k (by decide)) (by decide))] at ht
      exact hne ht
    rw [bne_iff_ne.mpr hbv, decide_eq_true hne]

theorem saturateScalar_u64_ofNat (k : Nat) :
    saturateScalar .i64 false (Int.ofNat k) =
      .ok ⟨.i64, false, BitVec.ofNat 128 (min (2 ^ 64 - 1) k)⟩ := by
  unfold saturateScalar truncateScalarWithHostOverflow intHostOverflow
  if hLt : k < 2 ^ 64 then
    have hNotNeg : ¬ (Int.ofNat k < 0) := fun h => nomatch h
    have hNotGe : ¬ (HPow.hPow (2 : Int) 128 ≤ Int.ofNat k) := by
      intro h
      have h' : Int.ofNat (2 ^ 128) ≤ Int.ofNat k := h
      exact Nat.not_le_of_gt (Nat.lt_trans hLt (by decide)) (Int.ofNat_le.mp h')
    rw [truncateScalar_u64 hLt]
    dsimp only
    rw [ite_bool_false rfl, decide_eq_false hNotNeg, decide_eq_false hNotGe]
    have hMin : min (2 ^ 64 - 1) k = k := by omega
    rw [hMin]
    rfl
  else
    have hGe : 2 ^ 64 ≤ k := Nat.le_of_not_lt hLt
    have hNotNeg : ¬ (Int.ofNat k < 0) := fun h => nomatch h
    rw [truncateScalar_u64_wrap k]
    dsimp only
    rw [ite_bool_false rfl]
    have hOvf : (decide (Int.ofNat k < 0) || decide (HPow.hPow (2 : Int) 128 ≤ Int.ofNat k) ||
        decide (k % 2 ^ 64 ≠ k % 2 ^ 128)) = true := by
      if h128 : k < 2 ^ 128 then
        have hNe : k % 2 ^ 64 ≠ k % 2 ^ 128 := by
          rw [Nat.mod_eq_of_lt h128]
          have : k % 2 ^ 64 < 2 ^ 64 := Nat.mod_lt k (by decide)
          omega
        rw [decide_eq_true hNe, Bool.or_true]
      else
        have hGe128 : HPow.hPow (2 : Int) 128 ≤ Int.ofNat k :=
          Int.ofNat_le.mpr (Nat.le_of_not_lt h128)
        rw [decide_eq_true hGe128, Bool.or_true, Bool.true_or]
    rw [hOvf]
    rw [show (!true) = false from rfl, ite_bool_false rfl, decide_eq_false hNotNeg]
    have hMin : min (2 ^ 64 - 1) k = 2 ^ 64 - 1 := by omega
    rw [hMin]
    rfl

/-! ## `u64` binary arithmetic operators -/

theorem addWithOverflow_u64 {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b)
    (hLt : a.toNat + b.toNat < 2 ^ 64) :
    evalBinOp .addWithOverflow (u64 a) (u64 b) =
      .ok (.tuple [u64 (BitVec.ofNat 128 (a.toNat + b.toNat)), .bool false]) := by
  have hNotNeg : ¬ (Int.ofNat (a.toNat + b.toNat) < 0) := fun h => nomatch h
  have hNotGe : ¬ (Int.ofNat (a.toNat + b.toNat) ≥ HPow.hPow (2 : Int) 128) := by
    intro h
    have h' : Int.ofNat (2 ^ 128) ≤ Int.ofNat (a.toNat + b.toNat) := h
    exact Nat.not_le_of_gt (Nat.lt_trans hLt (by decide)) (Int.ofNat_le.mp h')
  have hAdd : Int.ofNat a.toNat + Int.ofNat b.toNat = Int.ofNat (a.toNat + b.toNat) := rfl
  unfold evalBinOp evalArithOp
  dsimp only
  rw [decode_uint ha, decode_uint hb, hAdd, truncateScalar_u64 hLt,
    decide_eq_false hNotNeg, decide_eq_false hNotGe]
  rfl

theorem subWithOverflow_u64 {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b)
    (hLe : b.toNat ≤ a.toNat) :
    evalBinOp .subWithOverflow (u64 a) (u64 b) =
      .ok (.tuple [u64 (BitVec.ofNat 128 (a.toNat - b.toNat)), .bool false]) := by
  have haLt : a.toNat < 2 ^ 64 := toNat_lt_of_truncateBits ha
  have hDiffLt : a.toNat - b.toNat < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.sub_le _ _) haLt
  have hNotNeg : ¬ (Int.ofNat (a.toNat - b.toNat) < 0) := fun h => nomatch h
  have hNotGe : ¬ (Int.ofNat (a.toNat - b.toNat) ≥ HPow.hPow (2 : Int) 128) := by
    intro h
    have h' : Int.ofNat (2 ^ 128) ≤ Int.ofNat (a.toNat - b.toNat) := h
    exact Nat.not_le_of_gt (Nat.lt_trans hDiffLt (by decide)) (Int.ofNat_le.mp h')
  have hSub : Int.ofNat a.toNat - Int.ofNat b.toNat = Int.ofNat (a.toNat - b.toNat) :=
    (Int.ofNat_sub hLe).symm
  unfold evalBinOp evalArithOp
  dsimp only
  rw [decode_uint ha, decode_uint hb, hSub, truncateScalar_u64 hDiffLt,
    decide_eq_false hNotNeg, decide_eq_false hNotGe]
  rfl

theorem add_u64 {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b) :
    evalBinOp .add (u64 a) (u64 b) =
      .ok (u64 (BitVec.ofNat 128 ((a.toNat + b.toNat) % 2 ^ 64))) := by
  have haLt : a.toNat < 2 ^ 64 := toNat_lt_of_truncateBits ha
  have hbLt : b.toNat < 2 ^ 64 := toNat_lt_of_truncateBits hb
  have hAdd : Int.ofNat a.toNat + Int.ofNat b.toNat = Int.ofNat (a.toNat + b.toNat) := rfl
  rw [evalBinOp_unsigned_add, decode_uint ha, decode_uint hb, hAdd, bvOfInt_ofNat]
  congr 1; congr 1; congr 1
  apply bitVec_eq_of_toNat_eq
  rw [toNat_truncateBits]
  change (a.toNat + b.toNat) % 2 ^ 128 % 2 ^ 64 = ((a.toNat + b.toNat) % 2 ^ 64) % 2 ^ 128
  have h1 : a.toNat + b.toNat < 2 ^ 128 := by omega
  have h2 : (a.toNat + b.toNat) % 2 ^ 64 < 2 ^ 128 :=
    Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  rw [Nat.mod_eq_of_lt h1, Nat.mod_eq_of_lt h2]

theorem shl_u64 {a s : BitVec 128}
    (ha : truncateBits .i64 a = a) (hs : truncateBits .i64 s = s)
    (hLt : s.toNat < 64) :
    evalBinOp .shl (u64 a) (u64 s) =
      .ok (u64 (BitVec.ofNat 128 ((a.toNat * 2 ^ s.toNat) % 2 ^ 64))) := by
  unfold evalBinOp evalShiftOp
  dsimp only
  rw [decode_uint ha, decode_uint hs]
  have hEmod : intEmod (Int.ofNat s.toNat) (Int.ofNat 64) = Int.ofNat s.toNat := by
    unfold intEmod
    change Int.ofNat (s.toNat % 64) = Int.ofNat s.toNat
    rw [Nat.mod_eq_of_lt hLt]
  have hShl : intShiftLeft (Int.ofNat a.toNat) (Int.ofNat s.toNat).toNat =
      Int.ofNat (a.toNat * 2 ^ s.toNat) := by
    unfold intShiftLeft
    change Int.ofNat (a.toNat <<< s.toNat) = Int.ofNat (a.toNat * 2 ^ s.toNat)
    rw [Nat.shiftLeft_eq]
  change (match truncateScalar .i64 false
      (intShiftLeft (Int.ofNat a.toNat)
        (intEmod (Int.ofNat s.toNat) (Int.ofNat 64)).toNat) with
    | Except.error k => Except.error k
    | Except.ok (res, _) =>
      if (intEmod (Int.ofNat s.toNat) (Int.ofNat 64) != Int.ofNat s.toNat) && false then
        Except.error FaultKind.undefined
      else Except.ok (Val.scalar res))
    = Except.ok (u64 (BitVec.ofNat 128 ((a.toNat * 2 ^ s.toNat) % 2 ^ 64)))
  rw [hEmod, hShl, truncateScalar_u64_wrap]
  dsimp only
  rw [Bool.and_false]
  rfl

theorem shr_u64 {a s : BitVec 128}
    (ha : truncateBits .i64 a = a) (hs : truncateBits .i64 s = s)
    (hLt : s.toNat < 64) :
    evalBinOp .shr (u64 a) (u64 s) =
      .ok (u64 (BitVec.ofNat 128 (a.toNat / 2 ^ s.toNat))) := by
  have haLt : a.toNat < 2 ^ 64 := toNat_lt_of_truncateBits ha
  have hDivLt : a.toNat / 2 ^ s.toNat < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) haLt
  unfold evalBinOp evalShiftOp
  dsimp only
  rw [decode_uint ha, decode_uint hs]
  have hEmod : intEmod (Int.ofNat s.toNat) (Int.ofNat 64) = Int.ofNat s.toNat := by
    unfold intEmod
    change Int.ofNat (s.toNat % 64) = Int.ofNat s.toNat
    rw [Nat.mod_eq_of_lt hLt]
  have hShr : intShiftRight (Int.ofNat a.toNat) (Int.ofNat s.toNat).toNat =
      Int.ofNat (a.toNat / 2 ^ s.toNat) := by
    unfold intShiftRight
    change Int.ofNat (a.toNat >>> s.toNat) = Int.ofNat (a.toNat / 2 ^ s.toNat)
    rw [Nat.shiftRight_eq_div_pow]
  change (match truncateScalar .i64 false
      (intShiftRight (Int.ofNat a.toNat)
        (intEmod (Int.ofNat s.toNat) (Int.ofNat 64)).toNat) with
    | Except.error k => Except.error k
    | Except.ok (res, _) =>
      if (intEmod (Int.ofNat s.toNat) (Int.ofNat 64) != Int.ofNat s.toNat) && false then
        Except.error FaultKind.undefined
      else Except.ok (Val.scalar res))
    = Except.ok (u64 (BitVec.ofNat 128 (a.toNat / 2 ^ s.toNat)))
  rw [hEmod, hShr, truncateScalar_u64 hDivLt]
  dsimp only
  rw [Bool.and_false]
  rfl

theorem div_u64 {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b)
    (hPos : 0 < b.toNat) :
    evalBinOp .div (u64 a) (u64 b) =
      .ok (u64 (BitVec.ofNat 128 (a.toNat / b.toNat))) := by
  have haLt : a.toNat < 2 ^ 64 := toNat_lt_of_truncateBits ha
  have hDivLt : a.toNat / b.toNat < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) haLt
  have hNe0 : (Int.ofNat b.toNat == 0) = false := by
    cases h : (Int.ofNat b.toNat == 0) with
    | false => rfl
    | true =>
      have : Int.ofNat b.toNat = Int.ofNat 0 := beq_iff_eq.mp h
      have : b.toNat = 0 := Int.ofNat.inj this
      omega
  have hTdiv : intTdiv (Int.ofNat a.toNat) (Int.ofNat b.toNat) =
      Int.ofNat (a.toNat / b.toNat) := rfl
  unfold evalBinOp evalArithOp
  dsimp only
  rw [decode_uint ha, decode_uint hb, hNe0, hTdiv, truncateScalar_u64 hDivLt]
  dsimp only
  simp only [BinOp.isUnchecked, BinOp.isShift, BinOp.isOverflowing,
    Bool.and_false, Bool.false_and]
  rfl

theorem rem_u64 {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b)
    (hPos : 0 < b.toNat) :
    evalBinOp .rem (u64 a) (u64 b) =
      .ok (u64 (BitVec.ofNat 128 (a.toNat % b.toNat))) := by
  have hbLt : b.toNat < 2 ^ 64 := toNat_lt_of_truncateBits hb
  have hRemLt : a.toNat % b.toNat < 2 ^ 64 :=
    Nat.lt_trans (Nat.mod_lt _ hPos) hbLt
  have hNe0 : (Int.ofNat b.toNat == 0) = false := by
    cases h : (Int.ofNat b.toNat == 0) with
    | false => rfl
    | true =>
      have : Int.ofNat b.toNat = Int.ofNat 0 := beq_iff_eq.mp h
      have : b.toNat = 0 := Int.ofNat.inj this
      omega
  have hTmod : intTmod (Int.ofNat a.toNat) (Int.ofNat b.toNat) =
      Int.ofNat (a.toNat % b.toNat) := rfl
  unfold evalBinOp evalArithOp
  dsimp only
  rw [decode_uint ha, decode_uint hb, hNe0, hTmod, truncateScalar_u64 hRemLt]
  dsimp only
  simp only [BinOp.isUnchecked, BinOp.isShift, BinOp.isOverflowing,
    Bool.and_false, Bool.false_and]
  rfl

/-! ## `u64` CoreCallOp contracts -/

theorem coreCall_saturatingAdd_u64 (m : MemoryState) {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b) :
    execCoreCallWithMemOutcome m (.numSaturatingAdd .i64 false)
      [(.int .i64 false, u64 a), (.int .i64 false, u64 b)] (.int .i64 false) =
      .ok (u64 (BitVec.ofNat 128 (min (2 ^ 64 - 1) (a.toNat + b.toNat)))) m := by
  unfold execCoreCallWithMemOutcome execCoreContractOpOutcome execCoreContractOpInfallible
  dsimp only
  rw [decode_uint ha, decode_uint hb]
  have hAdd : Int.ofNat a.toNat + Int.ofNat b.toNat = Int.ofNat (a.toNat + b.toNat) := rfl
  rw [hAdd, saturateScalar_u64_ofNat]
  rfl

theorem coreCall_saturatingMul_u64 (m : MemoryState) {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b) :
    execCoreCallWithMemOutcome m (.numSaturatingMul .i64 false)
      [(.int .i64 false, u64 a), (.int .i64 false, u64 b)] (.int .i64 false) =
      .ok (u64 (BitVec.ofNat 128 (min (2 ^ 64 - 1) (a.toNat * b.toNat)))) m := by
  unfold execCoreCallWithMemOutcome execCoreContractOpOutcome execCoreContractOpInfallible
  dsimp only
  rw [decode_uint ha, decode_uint hb]
  have hMul : Int.ofNat a.toNat * Int.ofNat b.toNat = Int.ofNat (a.toNat * b.toNat) := rfl
  rw [hMul, saturateScalar_u64_ofNat]
  rfl

theorem coreCall_saturatingSub_u64 (m : MemoryState) {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b) :
    execCoreCallWithMemOutcome m (.numSaturatingSub .i64 false)
      [(.int .i64 false, u64 a), (.int .i64 false, u64 b)] (.int .i64 false) =
      .ok (u64 (BitVec.ofNat 128 (a.toNat - b.toNat))) m := by
  unfold execCoreCallWithMemOutcome execCoreContractOpOutcome execCoreContractOpInfallible
  dsimp only
  rw [decode_uint ha, decode_uint hb]
  if hLe : b.toNat ≤ a.toNat then
    have hSub : Int.ofNat a.toNat - Int.ofNat b.toNat = Int.ofNat (a.toNat - b.toNat) :=
      (Int.ofNat_sub hLe).symm
    have hDiffLt : a.toNat - b.toNat < 2 ^ 64 :=
      Nat.lt_of_le_of_lt (Nat.sub_le _ _) (toNat_lt_of_truncateBits ha)
    have hMin : min (2 ^ 64 - 1) (a.toNat - b.toNat) = a.toNat - b.toNat := by omega
    rw [hSub, saturateScalar_u64_ofNat, hMin]
    rfl
  else
    have hLt : a.toNat < b.toNat := Nat.lt_of_not_ge hLe
    have hSubZero : a.toNat - b.toNat = 0 := Nat.sub_eq_zero_of_le (Nat.le_of_lt hLt)
    have hNeg : Int.ofNat a.toNat - Int.ofNat b.toNat < 0 := by
      change (a.toNat : Int) - (b.toNat : Int) < 0
      omega
    have hSat : saturateScalar .i64 false (Int.ofNat a.toNat - Int.ofNat b.toNat) =
        .ok ⟨.i64, false, 0⟩ := by
      unfold saturateScalar truncateScalarWithHostOverflow intHostOverflow
      cases hTr : truncateScalar .i64 false (Int.ofNat a.toNat - Int.ofNat b.toNat) with
      | error k =>
        unfold truncateScalar at hTr
        rw [ite_bool_false rfl] at hTr
        cases hTr
      | ok p =>
        dsimp only
        rw [ite_bool_false rfl, decide_eq_true hNeg]
        rfl
    rw [hSat, hSubZero]
    rfl

theorem coreCall_cmpMin_u64 (m : MemoryState) {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b) :
    execCoreCallWithMemOutcome m (.cmpMin .i64 false)
      [(.int .i64 false, u64 a), (.int .i64 false, u64 b)] (.int .i64 false) =
      .ok (u64 (if a.toNat ≤ b.toNat then a else b)) m := by
  unfold execCoreCallWithMemOutcome execCoreContractOpOutcome execCoreContractOpInfallible
  dsimp only
  rw [decode_uint ha, decode_uint hb]
  if h : a.toNat ≤ b.toNat then
    have hi : Int.ofNat a.toNat ≤ Int.ofNat b.toNat := Int.ofNat_le.mpr h
    rw [decide_eq_true hi, ite_prop_true h]
    rfl
  else
    have hi : ¬ (Int.ofNat a.toNat ≤ Int.ofNat b.toNat) := fun h' => h (Int.ofNat_le.mp h')
    rw [decide_eq_false hi, ite_prop_false h]
    rfl

theorem coreCall_cmpMax_u64 (m : MemoryState) {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b) :
    execCoreCallWithMemOutcome m (.cmpMax .i64 false)
      [(.int .i64 false, u64 a), (.int .i64 false, u64 b)] (.int .i64 false) =
      .ok (u64 (if b.toNat < a.toNat then a else b)) m := by
  unfold execCoreCallWithMemOutcome execCoreContractOpOutcome execCoreContractOpInfallible
  dsimp only
  rw [decode_uint ha, decode_uint hb]
  if h : b.toNat < a.toNat then
    have hi : Int.ofNat b.toNat < Int.ofNat a.toNat := Int.ofNat_lt.mpr h
    rw [decide_eq_true hi, ite_prop_true h]
    rfl
  else
    have hi : ¬ (Int.ofNat b.toNat < Int.ofNat a.toNat) := fun h' => h (Int.ofNat_lt.mp h')
    rw [decide_eq_false hi, ite_prop_false h]
    rfl

theorem coreCall_divCeil_u64 (m : MemoryState) {a b : BitVec 128}
    (ha : truncateBits .i64 a = a) (hb : truncateBits .i64 b = b)
    (hPos : 0 < b.toNat) :
    execCoreCallWithMemOutcome m (.numDivCeil .i64 false)
      [(.int .i64 false, u64 a), (.int .i64 false, u64 b)] (.int .i64 false) =
      .ok (u64 (BitVec.ofNat 128
        (if 0 < a.toNat % b.toNat then a.toNat / b.toNat + 1 else a.toNat / b.toNat))) m := by
  have haLt : a.toNat < 2 ^ 64 := toNat_lt_of_truncateBits ha
  have hResLt : (if 0 < a.toNat % b.toNat then a.toNat / b.toNat + 1 else a.toNat / b.toNat) < 2 ^ 64 := by
    if hMod : 0 < a.toNat % b.toNat then
      rw [ite_prop_true hMod]
      have hB2 : 2 ≤ b.toNat := by
        if hb1 : b.toNat = 1 then
          rw [hb1, Nat.mod_one] at hMod
          omega
        else
          omega
      have hDiv : a.toNat / b.toNat ≤ a.toNat / 2 := Nat.div_le_div_left hB2 (by decide)
      omega
    else
      rw [ite_prop_false hMod]
      exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) haLt
  unfold execCoreCallWithMemOutcome execCoreContractOpOutcome execCoreContractOpInfallible
  dsimp only
  rw [ha, hb]
  have hNe0 : Nat.beq b.toNat 0 = false := by
    cases h : Nat.beq b.toNat 0 with
    | false => rfl
    | true =>
      have : b.toNat = 0 := Nat.eq_of_beq_eq_true h
      omega
  rw [hNe0]
  if hMod : 0 < a.toNat % b.toNat then
    have hBlt : Nat.blt 0 (Nat.mod a.toNat b.toNat) = true := Nat.blt_eq.mpr hMod
    rw [hBlt, ite_prop_true hMod]
    rw [truncateBits_ofNat_of_lt .i64 (by rw [ite_prop_true hMod] at hResLt; exact hResLt)]
    rfl
  else
    have hBlt : Nat.blt 0 (Nat.mod a.toNat b.toNat) = false := by
      cases h : Nat.blt 0 (Nat.mod a.toNat b.toNat) with
      | false => rfl
      | true => exact False.elim (hMod (Nat.blt_eq.mp h))
    rw [hBlt, ite_prop_false hMod]
    rw [truncateBits_ofNat_of_lt .i64 (by rw [ite_prop_false hMod] at hResLt; exact hResLt)]
    rfl

/-! ## Width-generic unsigned bitwise, shift, cast, and overflow helpers -/

theorem intWidthModulus_eq (w : IntWidth) : intWidthModulus w = 2 ^ w.bitWidth := by
  cases w <;> rfl

theorem toNat_ofNat_of_lt64 {k : Nat} (h : k < 2 ^ 64) :
    (BitVec.ofNat 128 k).toNat = k := by
  change k % 2 ^ 128 = k
  exact Nat.mod_eq_of_lt (Nat.lt_trans h (by decide))

theorem truncateBits_ofNat_mod (w : IntWidth) (k : Nat) :
    truncateBits w (BitVec.ofNat 128 k) = BitVec.ofNat 128 (k % 2 ^ w.bitWidth) := by
  apply bitVec_eq_of_toNat_eq
  rw [toNat_truncateBits, intWidthModulus_eq]
  change (k % 2 ^ 128) % 2 ^ w.bitWidth = (k % 2 ^ w.bitWidth) % 2 ^ 128
  have hLe128 : 2 ^ w.bitWidth ≤ 2 ^ 128 := by cases w <;> decide
  have hPos : 0 < 2 ^ w.bitWidth := by cases w <;> decide
  have hModLt : k % 2 ^ w.bitWidth < 2 ^ 128 := Nat.lt_of_lt_of_le (Nat.mod_lt k hPos) hLe128
  have hDvd : 2 ^ w.bitWidth ∣ 2 ^ 128 := by
    cases w with
    | i8 => exact ⟨2 ^ 120, by decide⟩
    | i16 => exact ⟨2 ^ 112, by decide⟩
    | i32 => exact ⟨2 ^ 96, by decide⟩
    | i64 => exact ⟨2 ^ 64, by decide⟩
    | i128 => exact ⟨1, by decide⟩
    | isize => exact ⟨2 ^ 64, by decide⟩
  rw [Nat.mod_eq_of_lt hModLt, Nat.mod_mod_of_dvd k hDvd]

theorem truncateScalar_uint {w : IntWidth} {k : Nat} (h : k < 2 ^ w.bitWidth) :
    truncateScalar w false (Int.ofNat k) =
      .ok (⟨w, false, BitVec.ofNat 128 k⟩, false) := by
  have hM : k < intWidthModulus w := by rw [intWidthModulus_eq]; exact h
  unfold truncateScalar
  rw [ite_bool_false rfl]
  dsimp only
  rw [bvOfInt_ofNat, truncateBits_ofNat_of_lt w hM, bne_self_eq_false]

theorem truncateScalar_uint_wrap (w : IntWidth) (k : Nat) :
    truncateScalar w false (Int.ofNat k) =
      .ok (⟨w, false, BitVec.ofNat 128 (k % 2 ^ w.bitWidth)⟩,
        decide (k % 2 ^ w.bitWidth ≠ k % 2 ^ 128)) := by
  unfold truncateScalar
  rw [ite_bool_false rfl]
  dsimp only
  rw [bvOfInt_ofNat, truncateBits_ofNat_mod]
  congr 1; congr 1
  change (BitVec.ofNat 128 (k % 2 ^ w.bitWidth) != BitVec.ofNat 128 k) =
    decide (k % 2 ^ w.bitWidth ≠ k % 2 ^ 128)
  have hLe128 : 2 ^ w.bitWidth ≤ 2 ^ 128 := by cases w <;> decide
  have hPos : 0 < 2 ^ w.bitWidth := by cases w <;> decide
  have hModLt : k % 2 ^ w.bitWidth < 2 ^ 128 := Nat.lt_of_lt_of_le (Nat.mod_lt k hPos) hLe128
  cases hEq : decide (k % 2 ^ w.bitWidth = k % 2 ^ 128) with
  | true =>
    have heq : k % 2 ^ w.bitWidth = k % 2 ^ 128 := of_decide_eq_true hEq
    have hbv : BitVec.ofNat 128 (k % 2 ^ w.bitWidth) = BitVec.ofNat 128 k := by
      apply bitVec_eq_of_toNat_eq
      change (k % 2 ^ w.bitWidth) % 2 ^ 128 = k % 2 ^ 128
      rw [Nat.mod_eq_of_lt hModLt, heq]
    rw [hbv, bne_self_eq_false, decide_eq_false (by omega)]
  | false =>
    have hne : k % 2 ^ w.bitWidth ≠ k % 2 ^ 128 := of_decide_eq_false hEq
    have hbv : BitVec.ofNat 128 (k % 2 ^ w.bitWidth) ≠ BitVec.ofNat 128 k := by
      intro h
      have ht := congrArg BitVec.toNat h
      change (k % 2 ^ w.bitWidth) % 2 ^ 128 = k % 2 ^ 128 at ht
      rw [Nat.mod_eq_of_lt hModLt] at ht
      exact hne ht
    rw [bne_iff_ne.mpr hbv, decide_eq_true hne]

theorem evalIntToIntCast_uint {w1 w2 : IntWidth} {bits : BitVec 128}
    (hT : truncateBits w1 bits = bits) :
    evalIntToIntCast (.scalar ⟨w1, false, bits⟩) (.int w2 false) =
      .ok (.scalar ⟨w2, false, BitVec.ofNat 128 (bits.toNat % 2 ^ w2.bitWidth)⟩) := by
  unfold evalIntToIntCast intLikeBits
  dsimp only
  rw [ite_bool_false rfl]
  dsimp only
  rw [hT, truncateBits_ofNat_mod]

theorem evalIntToIntCast_uint_of_lt {w1 w2 : IntWidth} {bits : BitVec 128}
    (hT : truncateBits w1 bits = bits) (hLt : bits.toNat < 2 ^ w2.bitWidth) :
    evalIntToIntCast (.scalar ⟨w1, false, bits⟩) (.int w2 false) =
      .ok (.scalar ⟨w2, false, bits⟩) := by
  rw [evalIntToIntCast_uint hT, Nat.mod_eq_of_lt hLt]
  congr 1; congr 1; congr 1
  apply bitVec_eq_of_toNat_eq
  change bits.toNat % 2 ^ 128 = bits.toNat
  exact Nat.mod_eq_of_lt bits.isLt

theorem addWithOverflow_u8 {a b : BitVec 128}
    (ha : truncateBits .i8 a = a) (hb : truncateBits .i8 b = b)
    (hLt : a.toNat + b.toNat < 256) :
    evalBinOp .addWithOverflow (u8 a) (u8 b) =
      .ok (.tuple [u8 (BitVec.ofNat 128 (a.toNat + b.toNat)), .bool false]) := by
  have hNotNeg : ¬ (Int.ofNat (a.toNat + b.toNat) < 0) := fun h => nomatch h
  have hNotGe : ¬ (Int.ofNat (a.toNat + b.toNat) ≥ HPow.hPow (2 : Int) 128) := by
    intro h
    have h' : Int.ofNat (2 ^ 128) ≤ Int.ofNat (a.toNat + b.toNat) := h
    exact Nat.not_le_of_gt (Nat.lt_trans hLt (by decide)) (Int.ofNat_le.mp h')
  have hAdd : Int.ofNat a.toNat + Int.ofNat b.toNat = Int.ofNat (a.toNat + b.toNat) := rfl
  unfold evalBinOp evalArithOp
  dsimp only
  rw [decode_uint ha, decode_uint hb, hAdd, truncateScalar_uint (w := .i8) hLt,
    decide_eq_false hNotNeg, decide_eq_false hNotGe]
  rfl

theorem subWithOverflow_u8 {a b : BitVec 128}
    (ha : truncateBits .i8 a = a) (hb : truncateBits .i8 b = b)
    (hLe : b.toNat ≤ a.toNat) :
    evalBinOp .subWithOverflow (u8 a) (u8 b) =
      .ok (.tuple [u8 (BitVec.ofNat 128 (a.toNat - b.toNat)), .bool false]) := by
  have haLt : a.toNat < 256 := toNat_lt_of_truncateBits ha
  have hDiffLt : a.toNat - b.toNat < 256 := Nat.lt_of_le_of_lt (Nat.sub_le _ _) haLt
  have hNotNeg : ¬ (Int.ofNat (a.toNat - b.toNat) < 0) := fun h => nomatch h
  have hNotGe : ¬ (Int.ofNat (a.toNat - b.toNat) ≥ HPow.hPow (2 : Int) 128) := by
    intro h
    have h' : Int.ofNat (2 ^ 128) ≤ Int.ofNat (a.toNat - b.toNat) := h
    exact Nat.not_le_of_gt (Nat.lt_trans hDiffLt (by decide)) (Int.ofNat_le.mp h')
  have hSub : Int.ofNat a.toNat - Int.ofNat b.toNat = Int.ofNat (a.toNat - b.toNat) :=
    (Int.ofNat_sub hLe).symm
  unfold evalBinOp evalArithOp
  dsimp only
  rw [decode_uint ha, decode_uint hb, hSub, truncateScalar_uint (w := .i8) hDiffLt,
    decide_eq_false hNotNeg, decide_eq_false hNotGe]
  rfl

theorem bitAnd_uint {w : IntWidth} {a b : BitVec 128}
    (ha : truncateBits w a = a) (hb : truncateBits w b = b) :
    evalBinOp .bitAnd (.scalar ⟨w, false, a⟩) (.scalar ⟨w, false, b⟩) =
      .ok (.scalar ⟨w, false, BitVec.ofNat 128 (a.toNat &&& b.toNat)⟩) := by
  have haLt : a.toNat < 2 ^ w.bitWidth := toNat_lt_of_truncateBits ha
  have hAndLt : (a.toNat &&& b.toNat) < intWidthModulus w := by
    rw [intWidthModulus_eq]
    exact Nat.lt_of_le_of_lt Nat.and_le_left haLt
  have hGuard : (!(IntWidth.beq w w && (false == false))) = false := by cases w <;> rfl
  unfold evalBinOp
  dsimp only
  rw [ite_bool_false (show BinOp.bitAnd.isShift = false from rfl), ite_bool_false hGuard]
  rw [ha, hb]
  congr 1; congr 1; congr 1
  have hBv : bvAnd a b = BitVec.ofNat 128 (a.toNat &&& b.toNat) := rfl
  rw [hBv, truncateBits_ofNat_of_lt w hAndLt]

theorem bitOr_uint {w : IntWidth} {a b : BitVec 128}
    (ha : truncateBits w a = a) (hb : truncateBits w b = b) :
    evalBinOp .bitOr (.scalar ⟨w, false, a⟩) (.scalar ⟨w, false, b⟩) =
      .ok (.scalar ⟨w, false, BitVec.ofNat 128 (a.toNat ||| b.toNat)⟩) := by
  have haLt : a.toNat < 2 ^ w.bitWidth := toNat_lt_of_truncateBits ha
  have hbLt : b.toNat < 2 ^ w.bitWidth := toNat_lt_of_truncateBits hb
  have hOrLt : (a.toNat ||| b.toNat) < intWidthModulus w := by
    rw [intWidthModulus_eq]
    exact Nat.or_lt_two_pow haLt hbLt
  have hGuard : (!(IntWidth.beq w w && (false == false))) = false := by cases w <;> rfl
  unfold evalBinOp
  dsimp only
  rw [ite_bool_false (show BinOp.bitOr.isShift = false from rfl), ite_bool_false hGuard]
  rw [ha, hb]
  congr 1; congr 1; congr 1
  have hBv : bvOr a b = BitVec.ofNat 128 (a.toNat ||| b.toNat) := rfl
  rw [hBv, truncateBits_ofNat_of_lt w hOrLt]

theorem bitXor_uint {w : IntWidth} {a b : BitVec 128}
    (ha : truncateBits w a = a) (hb : truncateBits w b = b) :
    evalBinOp .bitXor (.scalar ⟨w, false, a⟩) (.scalar ⟨w, false, b⟩) =
      .ok (.scalar ⟨w, false, BitVec.ofNat 128 (a.toNat ^^^ b.toNat)⟩) := by
  have haLt : a.toNat < 2 ^ w.bitWidth := toNat_lt_of_truncateBits ha
  have hbLt : b.toNat < 2 ^ w.bitWidth := toNat_lt_of_truncateBits hb
  have hXorLt : (a.toNat ^^^ b.toNat) < intWidthModulus w := by
    rw [intWidthModulus_eq]
    exact Nat.xor_lt_two_pow haLt hbLt
  have hGuard : (!(IntWidth.beq w w && (false == false))) = false := by cases w <;> rfl
  unfold evalBinOp
  dsimp only
  rw [ite_bool_false (show BinOp.bitXor.isShift = false from rfl), ite_bool_false hGuard]
  rw [ha, hb]
  congr 1; congr 1; congr 1
  have hBv : bvXor a b = BitVec.ofNat 128 (a.toNat ^^^ b.toNat) := rfl
  rw [hBv, truncateBits_ofNat_of_lt w hXorLt]

theorem shl_uint_nat {w : IntWidth} {a : BitVec 128} {r : ScalarVal} {k : Nat}
    (ha : truncateBits w a = a) (hr : decodeScalar r = Int.ofNat k)
    (hLt : k < w.bitWidth) :
    evalBinOp .shl (.scalar ⟨w, false, a⟩) (.scalar r) =
      .ok (.scalar ⟨w, false, BitVec.ofNat 128 ((a.toNat * 2 ^ k) % 2 ^ w.bitWidth)⟩) := by
  unfold evalBinOp evalShiftOp
  dsimp only
  rw [ite_bool_true (show BinOp.shl.isShift = true from rfl)]
  rw [decode_uint ha, hr]
  have hEmod : intEmod (Int.ofNat k) (Int.ofNat w.bitWidth) = Int.ofNat k := by
    unfold intEmod
    change Int.ofNat (k % w.bitWidth) = Int.ofNat k
    rw [Nat.mod_eq_of_lt hLt]
  have hShl : intShiftLeft (Int.ofNat a.toNat) (Int.ofNat k).toNat =
      Int.ofNat (a.toNat * 2 ^ k) := by
    unfold intShiftLeft
    change Int.ofNat (a.toNat <<< k) = Int.ofNat (a.toNat * 2 ^ k)
    rw [Nat.shiftLeft_eq]
  change (match truncateScalar w false
      (intShiftLeft (Int.ofNat a.toNat)
        (intEmod (Int.ofNat k) (Int.ofNat w.bitWidth)).toNat) with
    | Except.error k => Except.error k
    | Except.ok (res, _) =>
      if (intEmod (Int.ofNat k) (Int.ofNat w.bitWidth) != Int.ofNat k) && false then
        Except.error FaultKind.undefined
      else Except.ok (Val.scalar res))
    = Except.ok (.scalar ⟨w, false, BitVec.ofNat 128 ((a.toNat * 2 ^ k) % 2 ^ w.bitWidth)⟩)
  rw [hEmod, hShl, truncateScalar_uint_wrap w]
  dsimp only
  rw [Bool.and_false]
  rfl

theorem shr_uint_nat {w : IntWidth} {a : BitVec 128} {r : ScalarVal} {k : Nat}
    (ha : truncateBits w a = a) (hr : decodeScalar r = Int.ofNat k)
    (hLt : k < w.bitWidth) :
    evalBinOp .shr (.scalar ⟨w, false, a⟩) (.scalar r) =
      .ok (.scalar ⟨w, false, BitVec.ofNat 128 (a.toNat / 2 ^ k)⟩) := by
  have haLt : a.toNat < 2 ^ w.bitWidth := toNat_lt_of_truncateBits ha
  have hDivLt : a.toNat / 2 ^ k < 2 ^ w.bitWidth :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) haLt
  unfold evalBinOp evalShiftOp
  dsimp only
  rw [ite_bool_true (show BinOp.shr.isShift = true from rfl)]
  rw [decode_uint ha, hr]
  have hEmod : intEmod (Int.ofNat k) (Int.ofNat w.bitWidth) = Int.ofNat k := by
    unfold intEmod
    change Int.ofNat (k % w.bitWidth) = Int.ofNat k
    rw [Nat.mod_eq_of_lt hLt]
  have hShr : intShiftRight (Int.ofNat a.toNat) (Int.ofNat k).toNat =
      Int.ofNat (a.toNat / 2 ^ k) := by
    unfold intShiftRight
    change Int.ofNat (a.toNat >>> k) = Int.ofNat (a.toNat / 2 ^ k)
    rw [Nat.shiftRight_eq_div_pow]
  change (match truncateScalar w false
      (intShiftRight (Int.ofNat a.toNat)
        (intEmod (Int.ofNat k) (Int.ofNat w.bitWidth)).toNat) with
    | Except.error k => Except.error k
    | Except.ok (res, _) =>
      if (intEmod (Int.ofNat k) (Int.ofNat w.bitWidth) != Int.ofNat k) && false then
        Except.error FaultKind.undefined
      else Except.ok (Val.scalar res))
    = Except.ok (.scalar ⟨w, false, BitVec.ofNat 128 (a.toNat / 2 ^ k)⟩)
  rw [hEmod, hShr, truncateScalar_uint hDivLt]
  dsimp only
  rw [Bool.and_false]
  rfl

/-! ## Pure Nat bitwise helpers -/

theorem and_255_eq_mod_256 (x : Nat) : x &&& 255 = x % 256 := by
  have h : 255 = 2 ^ 8 - 1 := rfl
  rw [h, Nat.and_two_pow_sub_one_eq_mod]

theorem and_1_eq_mod_2 (x : Nat) : x &&& 1 = x % 2 := by
  have h : 1 = 2 ^ 1 - 1 := rfl
  rw [h, Nat.and_two_pow_sub_one_eq_mod]

theorem or_shifted_eq_add (lo hi k : Nat) (hLo : lo < 2 ^ k) :
    lo ||| (hi * 2 ^ k) = lo + hi * 2 ^ k := by
  have hShift : hi * 2 ^ k = hi <<< k := (Nat.shiftLeft_eq hi k).symm
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_or, hShift]
  if hi_lt : i < k then
    have hLoBit : (lo + hi * 2 ^ k).testBit i = lo.testBit i := by
      rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
      have hPow : 2 ^ k = 2 ^ i * 2 ^ (k - i) := by
        rw [← Nat.pow_add]; congr 1; omega
      have hDiv : (lo + hi * 2 ^ k) / 2 ^ i = lo / 2 ^ i + hi * 2 ^ (k - i) := by
        have hEq : lo + hi * 2 ^ k = lo + (hi * 2 ^ (k - i)) * 2 ^ i := by
          rw [hPow, Nat.mul_comm (2 ^ i), ← Nat.mul_assoc]
        rw [hEq, Nat.add_mul_div_right _ _ (Nat.two_pow_pos i)]
      rw [hDiv]
      have hPow2 : 2 ^ (k - i) = 2 ^ (k - i - 1) * 2 := by
        rw [← Nat.pow_succ]; congr 1; omega
      have hEven : hi * 2 ^ (k - i) = (hi * 2 ^ (k - i - 1)) * 2 := by
        rw [hPow2, ← Nat.mul_assoc]
      rw [hEven, Nat.add_mul_mod_self_right]
    have hShFalse : (hi <<< k).testBit i = false := by
      rw [Nat.testBit_shiftLeft]
      have : ¬ (k ≤ i) := by omega
      simp [this]
    rw [← hShift, hLoBit, hShift, hShFalse, Bool.or_false]
  else
    have hGe : k ≤ i := by omega
    have hHiBit : (lo + hi * 2 ^ k).testBit i = hi.testBit (i - k) := by
      rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
      have hPow : 2 ^ i = 2 ^ k * 2 ^ (i - k) := by
        rw [← Nat.pow_add]; congr 1; omega
      rw [hPow, ← Nat.div_div_eq_div_mul]
      have hD1 : (lo + hi * 2 ^ k) / 2 ^ k = hi := by
        rw [Nat.add_mul_div_right _ _ (Nat.two_pow_pos k), Nat.div_eq_of_lt hLo, Nat.zero_add]
      rw [hD1]
    have hLoFalse : lo.testBit i = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hLo (Nat.pow_le_pow_right (by decide) hGe))
    have hShTrue : (hi <<< k).testBit i = hi.testBit (i - k) := by
      rw [Nat.testBit_shiftLeft]; simp [hGe]
    rw [← hShift, hHiBit, hShift, hLoFalse, hShTrue, Bool.false_or]

theorem evalStepV2_switchInt_scalar {p : Program} {body : Body} {bb : BasicBlock}
    {defId : DefId} {b i : Nat} {l l1 : List LocalSlot}
    {cm : CallerMemory} {m m1 : MemoryState} {discr : Operand}
    {targets : SwitchTargets} {sv : ScalarVal} {target : BasicBlockId}
    (hBody : Trusted.MirSemantics.getElem? p.bodies defId = some body)
    (hBB : Trusted.MirSemantics.getElem? body.basicBlocks b = some bb)
    (hStmt : Trusted.MirSemantics.getElem? bb.statements i = none)
    (hEnd : Nat.beq i bb.statements.length = true)
    (hTerm : bb.terminator = .switchInt discr targets)
    (hOp : evalPrimitiveOperandV2 body.locals l m discr = .ok (.scalar sv, l1, m1))
    (hBr : evalSwitchBranches sv.width sv.bits targets.otherwise targets.branches = .ok target) :
    evalStepV2 p (stateV2 (frameV2 defId b i l) cm m) =
      .step (stateV2 (frameV2 defId target 0 l1) cm m1) := by
  refine (evalStepV2_term hBody hBB hStmt hEnd (by rw [hTerm]; rfl)).trans ?_
  unfold evalTerminatorV2
  rw [hTerm]
  dsimp only
  rw [hOp]
  dsimp only
  rw [hBr]
  rfl

theorem evalSwitchBranches_cons_ne {w : IntWidth} {d v : BitVec 128}
    {ow tgt : BasicBlockId} {rest : List (BitVec 128 × BasicBlockId)}
    (hd : truncateBits w d = d) (hv : truncateBits w v = v)
    (hne : (d == v) = false) :
    evalSwitchBranches w d ow ((v, tgt) :: rest) = evalSwitchBranches w d ow rest := by
  change (if (truncateBits w v != v) = true then .error .unsupported
    else if (truncateBits w d == truncateBits w v) = true then .ok tgt
    else evalSwitchBranches w d ow rest) = evalSwitchBranches w d ow rest
  have hSelf : (v != v) = false := by
    change (!(v == v)) = false
    rw [beq_self_eq_true]; rfl
  rw [hv, hd, hne, hSelf, ite_bool_false rfl, ite_bool_false rfl]

end PatinaStepLemmas
