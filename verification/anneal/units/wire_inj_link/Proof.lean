prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P0 : Program := entryProgForBody Captured.program 0
noncomputable abbrev P1 : Program := entryProgForBody Captured.program 1

/-! ## Pure bit-packing & round-trip lemmas -/

private theorem inj_link_round_trip (f t : Nat) :
    Spec.injLinkOfSpec (Spec.injLinkSpec f t) = some (f % 256, t % 256) := by
  unfold Spec.injLinkOfSpec Spec.injLinkSpec
  have hMod2 : (1 + (f % 256) * 256 + (t % 256) * 65536) % 2 = 1 := by omega
  rw [ite_prop_false (by omega)]
  congr 1; congr 1
  · have : (1 + (f % 256) * 256 + (t % 256) * 65536) / 256 =
        f % 256 + (t % 256) * 256 := by omega
    rw [this]; omega
  · have : (1 + (f % 256) * 256 + (t % 256) * 65536) / 65536 = t % 256 := by omega
    rw [this]; omega

private theorem usize_trunc_i64 {b : BitVec 128} (hT : truncateBits .isize b = b) :
    truncateBits .i64 b = b := by
  have hLt : b.toNat < 2 ^ 64 := toNat_lt_of_truncateBits hT
  have hEq := truncateBits_ofNat_of_lt .i64 hLt
  have hBv : BitVec.ofNat 128 b.toNat = b := by
    apply bitVec_eq_of_toNat_eq
    change b.toNat % 2 ^ 128 = b.toNat
    exact Nat.mod_eq_of_lt b.isLt
  rw [hBv] at hEq
  exact hEq

/-! ## Body 0: `wire::inj_link` -/

theorem inj_link_run (cm : CallerMemory) (mem : MemoryState)
    (fB tB : BitVec 128)
    (hfT : truncateBits .isize fB = fB)
    (htT : truncateBits .isize tB = tB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128 (Spec.injLinkSpec fB.toNat tB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P0 post (stDef 0 0 0 [N, im (usize fB), im (usize tB),
      D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) := by
  have hfC := checkVal_usize hfT
  have htC := checkVal_usize htT
  have hf64T := usize_trunc_i64 hfT
  have ht64T := usize_trunc_i64 htT
  have hf64C := checkVal_u64 hf64T
  have ht64C := checkVal_u64 ht64T
  let f := im (usize fB)
  let t := im (usize tB)
  have hCastF : evalStepV2 P0 (stDef 0 0 6 [N, f, t, N, N, N, N, f, N, N, D, D, D, D, N, N] cm mem) =
      .step (stDef 0 0 7 [N, f, t, N, N, N, im (u64 fB), N, N, N, D, D, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, N, N, N, N, N, N, N, D, D, D, D, N, N]) hf64C rfl rfl)
    change (match evalIntToIntCast (usize fB) (.int .i64 false) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, N, N, N, N, N, N, N, D, D, D, D, N, N], mem)) = _
    rw [evalIntToIntCast_uint_of_lt (w2 := .i64) hfT (toNat_lt_of_truncateBits hfT)]
  let f8Val := fB.toNat % 256
  let f8 := BitVec.ofNat 128 f8Val
  have hf8Lt : f8Val < 2 ^ 64 := Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  have hf8T : truncateBits .i64 f8 = f8 := truncateBits_ofNat_of_lt .i64 hf8Lt
  have hf8C := checkVal_u64 hf8T
  have hf8ToNat : f8.toNat = f8Val := toNat_ofNat_of_lt64 hf8Lt
  have h255T : truncateBits .i64 255#128 = 255#128 := rfl
  have hAndF : evalStepV2 P0 (stDef 0 0 8 [N, f, t, N, N, N, im (u64 fB), D, N, N, D, D, D, D, N, N] cm mem) =
      .step (stDef 0 0 9 [N, f, t, N, N, im (u64 f8), N, D, N, N, D, D, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, N, N, N, N, D, N, N, D, D, D, D, N, N]) hf8C rfl rfl)
    change (match evalBinOp .bitAnd (u64 fB) (u64 255#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, N, N, N, N, D, N, N, D, D, D, D, N, N], mem)) = _
    rw [bitAnd_uint hf64T h255T]
    change Except.ok (u64 (BitVec.ofNat 128 (fB.toNat &&& 255)), _, _) = _
    rw [and_255_eq_mod_256]
  let fShVal := f8Val * 256
  let fSh := BitVec.ofNat 128 fShVal
  have hfShLt : fShVal < 2 ^ 64 := by
    have h1 : f8Val < 256 := Nat.mod_lt _ (by decide)
    exact Nat.lt_trans (Nat.mul_lt_mul_of_pos_right h1 (by decide)) (by decide)
  have hfShT : truncateBits .i64 fSh = fSh := truncateBits_ofNat_of_lt .i64 hfShLt
  have hfShC := checkVal_u64 hfShT
  have hfShToNat : fSh.toNat = fShVal := toNat_ofNat_of_lt64 hfShLt
  have h8 : decodeScalar ⟨.i32, true, 8#128⟩ = Int.ofNat 8 := rfl
  have hShlF : evalStepV2 P0 (stDef 0 1 0 [N, f, t, N, N, im (u64 f8), D, D, N, N, D, D, D, D, N, N] cm mem) =
      .step (stDef 0 1 1 [N, f, t, N, im (u64 fSh), N, D, D, N, N, D, D, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, N, N, N, D, D, N, N, D, D, D, D, N, N]) hfShC rfl rfl)
    change (match evalBinOp .shl (u64 f8) (.scalar ⟨.i32, true, 8#128⟩) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, N, N, N, D, D, N, N, D, D, D, D, N, N], mem)) = _
    rw [shl_uint_nat hf8T h8 (by decide), hf8ToNat]
    change Except.ok (u64 (BitVec.ofNat 128 ((f8Val * 256) % 2 ^ 64)), _, _) = _
    rw [Nat.mod_eq_of_lt hfShLt]
  let lowVal := 1 + fShVal
  let low := BitVec.ofNat 128 lowVal
  have hLowLt : lowVal < 2 ^ 64 := by
    have h1 : f8Val < 256 := Nat.mod_lt _ (by decide)
    have h2 : 1 + f8Val * 256 < 65536 := by omega
    exact Nat.lt_trans h2 (by decide)
  have hLowT : truncateBits .i64 low = low := truncateBits_ofNat_of_lt .i64 hLowLt
  have hLowC := checkVal_u64 hLowT
  have hLowToNat : low.toNat = lowVal := toNat_ofNat_of_lt64 hLowLt
  have h1T : truncateBits .i64 1#128 = 1#128 := rfl
  have hOr1 : evalStepV2 P0 (stDef 0 1 2 [N, f, t, N, im (u64 fSh), D, D, D, N, N, D, D, D, D, N, N] cm mem) =
      .step (stDef 0 1 3 [N, f, t, im (u64 low), N, D, D, D, N, N, D, D, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, N, N, D, D, D, N, N, D, D, D, D, N, N]) hLowC rfl rfl)
    change (match evalBinOp .bitOr (u64 1#128) (u64 fSh) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, N, N, D, D, D, N, N, D, D, D, D, N, N], mem)) = _
    rw [bitOr_uint h1T hfShT, hfShToNat]
    change Except.ok (u64 (BitVec.ofNat 128 (1 ||| (f8Val * 2 ^ 8))), _, _) = _
    rw [or_shifted_eq_add 1 f8Val 8 (by decide)]
  have hCastT : evalStepV2 P0 (stDef 0 1 9 [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, N, t, N, N] cm mem) =
      .step (stDef 0 1 10 [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, im (u64 tB), N, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, N, N, N, N]) ht64C rfl rfl)
    change (match evalIntToIntCast (usize tB) (.int .i64 false) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, N, N, N, N], mem)) = _
    rw [evalIntToIntCast_uint_of_lt (w2 := .i64) htT (toNat_lt_of_truncateBits htT)]
  let t8Val := tB.toNat % 256
  let t8 := BitVec.ofNat 128 t8Val
  have ht8Lt : t8Val < 2 ^ 64 := Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  have ht8T : truncateBits .i64 t8 = t8 := truncateBits_ofNat_of_lt .i64 ht8Lt
  have ht8C := checkVal_u64 ht8T
  have ht8ToNat : t8.toNat = t8Val := toNat_ofNat_of_lt64 ht8Lt
  have hAndT : evalStepV2 P0 (stDef 0 1 11 [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, im (u64 tB), D, N, N] cm mem) =
      .step (stDef 0 1 12 [N, f, t, im (u64 low), D, D, D, D, N, N, N, im (u64 t8), N, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, N, D, N, N]) ht8C rfl rfl)
    change (match evalBinOp .bitAnd (u64 tB) (u64 255#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, N, D, N, N], mem)) = _
    rw [bitAnd_uint ht64T h255T]
    change Except.ok (u64 (BitVec.ofNat 128 (tB.toNat &&& 255)), _, _) = _
    rw [and_255_eq_mod_256]
  let tShVal := t8Val * 65536
  let tSh := BitVec.ofNat 128 tShVal
  have htShLt : tShVal < 2 ^ 64 := by
    have h1 : t8Val < 256 := Nat.mod_lt _ (by decide)
    exact Nat.lt_trans (Nat.mul_lt_mul_of_pos_right h1 (by decide)) (by decide)
  have htShT : truncateBits .i64 tSh = tSh := truncateBits_ofNat_of_lt .i64 htShLt
  have htShC := checkVal_u64 htShT
  have htShToNat : tSh.toNat = tShVal := toNat_ofNat_of_lt64 htShLt
  have h16 : decodeScalar ⟨.i32, true, 16#128⟩ = Int.ofNat 16 := rfl
  have hShlT : evalStepV2 P0 (stDef 0 2 0 [N, f, t, im (u64 low), D, D, D, D, N, N, N, im (u64 t8), D, D, N, N] cm mem) =
      .step (stDef 0 2 1 [N, f, t, im (u64 low), D, D, D, D, N, N, im (u64 tSh), N, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, D, D, N, N]) htShC rfl rfl)
    change (match evalBinOp .shl (u64 t8) (.scalar ⟨.i32, true, 16#128⟩) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, D, D, N, N], mem)) = _
    rw [shl_uint_nat ht8T h16 (by decide), ht8ToNat]
    change Except.ok (u64 (BitVec.ofNat 128 ((t8Val * 65536) % 2 ^ 64)), _, _) = _
    rw [Nat.mod_eq_of_lt htShLt]
  let resVal := Spec.injLinkSpec fB.toNat tB.toNat
  let res := BitVec.ofNat 128 resVal
  have hResLt : resVal < 2 ^ 64 := by
    have h1 : f8Val < 256 := Nat.mod_lt _ (by decide)
    have h2 : t8Val < 256 := Nat.mod_lt _ (by decide)
    have hSum : 1 + f8Val * 256 + t8Val * 65536 < 2 ^ 24 := by omega
    exact Nat.lt_trans hSum (by decide)
  have hResC := checkVal_u64_ofNat hResLt
  have hLowLt16 : lowVal < 2 ^ 16 := by
    have h1 : f8Val < 256 := Nat.mod_lt _ (by decide)
    change 1 + f8Val * 256 < 65536; omega
  have hOr2 : evalStepV2 P0 (stDef 0 2 2 [N, f, t, im (u64 low), D, D, D, D, N, N, im (u64 tSh), D, D, D, N, N] cm mem) =
      .step (stDef 0 2 3 [im (u64 res), f, t, N, D, D, D, D, N, N, N, D, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, f, t, N, D, D, D, D, N, N, N, D, D, D, N, N]) hResC rfl rfl)
    change (match evalBinOp .bitOr (u64 low) (u64 tSh) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, f, t, N, D, D, D, D, N, N, N, D, D, D, N, N], mem)) = _
    rw [bitOr_uint hLowT htShT, hLowToNat, htShToNat]
    change Except.ok (u64 (BitVec.ofNat 128 (lowVal ||| (t8Val * 2 ^ 16))), _, _) = _
    rw [or_shifted_eq_add lowVal t8Val 16 hLowLt16]
    rfl
  refine runsV2_step (s' := stDef 0 0 1 [N, f, t, N, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 2 [N, f, t, N, N, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 3 [N, f, t, N, N, N, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 4 [N, f, t, N, N, N, N, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 5 [N, f, t, N, N, N, N, N, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hfC rfl rfl)) <|
    runsV2_step hCastF <|
    runsV2_step (s' := stDef 0 0 8 [N, f, t, N, N, N, im (u64 fB), D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step hAndF <|
    runsV2_step (s' := stDef 0 0 10 [N, f, t, N, N, im (u64 f8), D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 11 [N, f, t, N, N, im (u64 f8), D, D, im (u32 8#128), N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 12 [N, f, t, N, N, im (u64 f8), D, D, N, im (.bool true), D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 0 [N, f, t, N, N, im (u64 f8), D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step hShlF <|
    runsV2_step (s' := stDef 0 1 2 [N, f, t, N, im (u64 fSh), D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step hOr1 <|
    runsV2_step (s' := stDef 0 1 4 [N, f, t, im (u64 low), D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 5 [N, f, t, im (u64 low), D, D, D, D, N, N, N, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 6 [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 7 [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, N, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 8 [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, N, N, N, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok htC rfl rfl)) <|
    runsV2_step hCastT <|
    runsV2_step (s' := stDef 0 1 11 [N, f, t, im (u64 low), D, D, D, D, N, N, N, N, im (u64 tB), D, N, N] cm mem) rfl <|
    runsV2_step hAndT <|
    runsV2_step (s' := stDef 0 1 13 [N, f, t, im (u64 low), D, D, D, D, N, N, N, im (u64 t8), D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 14 [N, f, t, im (u64 low), D, D, D, D, N, N, N, im (u64 t8), D, D, im (u32 16#128), N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 15 [N, f, t, im (u64 low), D, D, D, D, N, N, N, im (u64 t8), D, D, N, im (.bool true)] cm mem) rfl <|
    runsV2_step (s' := stDef 0 2 0 [N, f, t, im (u64 low), D, D, D, D, N, N, N, im (u64 t8), D, D, N, N] cm mem) rfl <|
    runsV2_step hShlT <|
    runsV2_step (s' := stDef 0 2 2 [N, f, t, im (u64 low), D, D, D, D, N, N, im (u64 tSh), D, D, D, N, N] cm mem) rfl <|
    runsV2_step hOr2 <|
    runsV2_step (s' := stDef 0 2 4 [im (u64 res), f, t, N, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 2 5 [im (u64 res), f, t, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_done rfl hRet

/-! ## Body 1: `wire::inj_link_of` -/

theorem inj_link_of_run (cm : CallerMemory) (mem : MemoryState)
    (mB : BitVec 128) (hmT : truncateBits .i64 mB = mB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨Spec.injLinkOfVal mB.toNat,
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P1 post (stDef 1 0 0 [N, im (u64 mB),
      D, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) := by
  have hmC := checkVal_u64 hmT
  let m := im (u64 mB)
  let bit0Val := mB.toNat % 2
  let bit0 := BitVec.ofNat 128 bit0Val
  have hBit0Lt : bit0Val < 2 ^ 64 := Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  have hBit0T : truncateBits .i64 bit0 = bit0 := truncateBits_ofNat_of_lt .i64 hBit0Lt
  have hBit0C := checkVal_u64 hBit0T
  have hBit0ToNat : bit0.toNat = bit0Val := toNat_ofNat_of_lt64 hBit0Lt
  have h1T : truncateBits .i64 1#128 = 1#128 := rfl
  have hAnd1 : evalStepV2 P1 (stDef 1 0 4 [N, m, N, N, m, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) =
      .step (stDef 1 0 5 [N, m, N, im (u64 bit0), N, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok
        (locals := [N, m, N, N, N, D, D, D, D, D, N, N, D, D, D, D, N, N]) hBit0C rfl rfl)
    change (match evalBinOp .bitAnd (u64 mB) (u64 1#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, m, N, N, N, D, D, D, D, D, N, N, D, D, D, D, N, N], mem)) = _
    rw [bitAnd_uint hmT h1T]
    change Except.ok (u64 (BitVec.ofNat 128 (mB.toNat &&& 1)), _, _) = _
    rw [and_1_eq_mod_2]
  have h0 : decodeScalar ⟨.i64, false, 0#128⟩ = Int.ofNat 0 := rfl
  have hEq0Step : evalStepV2 P1 (stDef 1 0 6 [N, m, N, im (u64 bit0), D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) =
      .step (stDef 1 0 7 [N, m, im (.bool (Int.ofNat bit0Val == Int.ofNat 0)), N, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) := by
    rw [← h0, ← hBit0ToNat, ← decode_uint hBit0T]
    exact evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok rfl rfl rfl)
  refine runsV2_step (s' := stDef 1 0 1 [N, m, N, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 1 0 2 [N, m, N, N, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 1 0 3 [N, m, N, N, N, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
    runsV2_step hAnd1 <|
    runsV2_step (s' := stDef 1 0 6 [N, m, N, im (u64 bit0), D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_step hEq0Step ?_
  cases hEq0 : (Int.ofNat bit0Val == Int.ofNat 0) with
  | true =>
    have hmEven : mB.toNat % 2 = 0 := Int.ofNat.inj (beq_iff_eq.mp hEq0)
    have hSpec : Spec.injLinkOfVal mB.toNat = .adtVal 0 (.tuple []) := by
      unfold Spec.injLinkOfVal Spec.injLinkOfSpec
      rw [ite_prop_true hmEven]
    refine runsV2_step (s' := stDef 1 1 0 [N, m, N, N, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 1 1 [N, m, N, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 1 2 [im (.adtVal 0 (.tuple [])), m, N, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 5 0 [im (.adtVal 0 (.tuple [])), m, N, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 5 1 [im (.adtVal 0 (.tuple [])), m, D, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec] at hRet; exact hRet)
  | false =>
    have hmOdd : mB.toNat % 2 ≠ 0 := by
      intro h; rw [show bit0Val = 0 from h] at hEq0; cases hEq0
    let q1Val := mB.toNat / 256
    let q1 := BitVec.ofNat 128 q1Val
    have hq1Lt : q1Val < 2 ^ 64 :=
      Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (toNat_lt_of_truncateBits hmT)
    have hq1T : truncateBits .i64 q1 = q1 := truncateBits_ofNat_of_lt .i64 hq1Lt
    have hq1C := checkVal_u64 hq1T
    have hq1ToNat : q1.toNat = q1Val := toNat_ofNat_of_lt64 hq1Lt
    have h8 : decodeScalar ⟨.i32, true, 8#128⟩ = Int.ofNat 8 := rfl
    have hShr8 : evalStepV2 P1 (stDef 1 3 0 [N, m, N, D, D, N, N, N, N, m, N, N, D, D, D, D, N, N] cm mem) =
        .step (stDef 1 3 1 [N, m, N, D, D, N, N, N, im (u64 q1), N, N, N, D, D, D, D, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, N, N, N, N, N, N, D, D, D, D, N, N]) hq1C rfl rfl)
      change (match evalBinOp .shr (u64 mB) (.scalar ⟨.i32, true, 8#128⟩) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, [N, m, N, D, D, N, N, N, N, N, N, N, D, D, D, D, N, N], mem)) = _
      rw [shr_uint_nat hmT h8 (by decide)]
    let fVal := q1Val % 256
    let fBv := BitVec.ofNat 128 fVal
    have hfLt : fVal < 256 := Nat.mod_lt _ (by decide)
    have hf64T : truncateBits .i64 fBv = fBv :=
      truncateBits_ofNat_of_lt .i64 (Nat.lt_trans hfLt (by decide))
    have hf64C := checkVal_u64 hf64T
    have hfUsC := checkVal_usize_ofNat (Nat.lt_trans hfLt (by decide))
    have hfToNat : fBv.toNat = fVal := toNat_ofNat_of_lt64 (Nat.lt_trans hfLt (by decide))
    have h255T : truncateBits .i64 255#128 = 255#128 := rfl
    have hAndF : evalStepV2 P1 (stDef 1 3 2 [N, m, N, D, D, N, N, N, im (u64 q1), D, N, N, D, D, D, D, N, N] cm mem) =
        .step (stDef 1 3 3 [N, m, N, D, D, N, N, im (u64 fBv), N, D, N, N, D, D, D, D, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, N, N, N, D, N, N, D, D, D, D, N, N]) hf64C rfl rfl)
      change (match evalBinOp .bitAnd (u64 q1) (u64 255#128) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, [N, m, N, D, D, N, N, N, N, D, N, N, D, D, D, D, N, N], mem)) = _
      rw [bitAnd_uint hq1T h255T, hq1ToNat]
      change Except.ok (u64 (BitVec.ofNat 128 (q1Val &&& 255)), _, _) = _
      rw [and_255_eq_mod_256]
    have hCastF : evalStepV2 P1 (stDef 1 3 4 [N, m, N, D, D, N, N, im (u64 fBv), D, D, N, N, D, D, D, D, N, N] cm mem) =
        .step (stDef 1 3 5 [N, m, N, D, D, N, im (usize fBv), N, D, D, N, N, D, D, D, D, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, N, N, D, D, N, N, D, D, D, D, N, N]) hfUsC rfl rfl)
      change (match evalIntToIntCast (u64 fBv) (.int .isize false) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, [N, m, N, D, D, N, N, N, D, D, N, N, D, D, D, D, N, N], mem)) = _
      rw [evalIntToIntCast_uint_of_lt (w2 := .isize) hf64T (by rw [hfToNat]; exact Nat.lt_trans hfLt (by decide))]
    let q2Val := mB.toNat / 65536
    let q2 := BitVec.ofNat 128 q2Val
    have hq2Lt : q2Val < 2 ^ 64 :=
      Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (toNat_lt_of_truncateBits hmT)
    have hq2T : truncateBits .i64 q2 = q2 := truncateBits_ofNat_of_lt .i64 hq2Lt
    have hq2C := checkVal_u64 hq2T
    have hq2ToNat : q2.toNat = q2Val := toNat_ofNat_of_lt64 hq2Lt
    have h16 : decodeScalar ⟨.i32, true, 16#128⟩ = Int.ofNat 16 := rfl
    have hShr16 : evalStepV2 P1 (stDef 1 4 0 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, m, N, N] cm mem) =
        .step (stDef 1 4 1 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, im (u64 q2), N, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, N, N, N]) hq2C rfl rfl)
      change (match evalBinOp .shr (u64 mB) (.scalar ⟨.i32, true, 16#128⟩) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, N, N, N], mem)) = _
      rw [shr_uint_nat hmT h16 (by decide)]
    let tVal := q2Val % 256
    let tBv := BitVec.ofNat 128 tVal
    have htLt : tVal < 256 := Nat.mod_lt _ (by decide)
    have ht64T : truncateBits .i64 tBv = tBv :=
      truncateBits_ofNat_of_lt .i64 (Nat.lt_trans htLt (by decide))
    have ht64C := checkVal_u64 ht64T
    have htUsC := checkVal_usize_ofNat (Nat.lt_trans htLt (by decide))
    have htToNat : tBv.toNat = tVal := toNat_ofNat_of_lt64 (Nat.lt_trans htLt (by decide))
    have hAndT : evalStepV2 P1 (stDef 1 4 2 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, im (u64 q2), D, N, N] cm mem) =
        .step (stDef 1 4 3 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, im (u64 tBv), N, D, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, D, N, N]) ht64C rfl rfl)
      change (match evalBinOp .bitAnd (u64 q2) (u64 255#128) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, D, N, N], mem)) = _
      rw [bitAnd_uint hq2T h255T, hq2ToNat]
      change Except.ok (u64 (BitVec.ofNat 128 (q2Val &&& 255)), _, _) = _
      rw [and_255_eq_mod_256]
    have hCastT : evalStepV2 P1 (stDef 1 4 4 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, im (u64 tBv), D, D, N, N] cm mem) =
        .step (stDef 1 4 5 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, im (usize tBv), N, D, D, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, D, D, N, N]) htUsC rfl rfl)
      change (match evalIntToIntCast (u64 tBv) (.int .isize false) with
        | .error e => Except.error e
        | .ok v => Except.ok (v, [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, D, D, N, N], mem)) = _
      rw [evalIntToIntCast_uint_of_lt (w2 := .isize) ht64T (by rw [htToNat]; exact Nat.lt_trans htLt (by decide))]
    let pairVal : Val := .tuple [usize fBv, usize tBv]
    have hPairListC : checkValV2List [usize fBv, usize tBv] [.int .isize false, .int .isize false] = true := by
      change (checkValV2 (usize fBv) (.int .isize false) &&
        (checkValV2 (usize tBv) (.int .isize false) && true)) = true
      rw [hfUsC, htUsC]; rfl
    have hPairC : checkValV2 pairVal Captured.ty_1 = true := by
      change checkValV2List [usize fBv, usize tBv] [.int .isize false, .int .isize false] = true
      exact hPairListC
    have hAggPair : evalStepV2 P1 (stDef 1 4 6 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, im (usize tBv), D, D, D, N, N] cm mem) =
        .step (stDef 1 4 7 [N, m, N, D, D, im pairVal, N, D, D, D, N, N, N, D, D, D, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, N, D, D, D, N, N, N, D, D, D, N, N]) hPairC rfl rfl)
      change (if (!true || !checkValV2List [usize fBv, usize tBv]
          [.int .isize false, .int .isize false]) = true then
        Except.error FaultKind.unsupported
      else Except.ok (pairVal, [N, m, N, D, D, N, N, D, D, D, N, N, N, D, D, D, N, N], mem)) = _
      rw [hPairListC]
      rfl
    let someVal : Val := .adtVal 1 (.tuple [pairVal])
    have hSomePayloadC : checkValV2List [pairVal] [Captured.ty_1] = true := by
      change (checkValV2 pairVal Captured.ty_1 && true) = true
      rw [hPairC]; rfl
    have hSomeC : checkValV2 someVal Captured.ty_3 = true := by
      change checkValV2List [pairVal] [Captured.ty_1] = true
      exact hSomePayloadC
    have hAggSome : evalStepV2 P1 (stDef 1 4 9 [N, m, N, D, D, im pairVal, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) =
        .step (stDef 1 4 10 [im someVal, m, N, D, D, N, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) := by
      refine evalStepV2_assign_local rfl rfl rfl rfl ?_
        (writePlaceDestV2_immediate_ok
          (locals := [N, m, N, D, D, N, D, D, D, D, N, N, D, D, D, D, N, N]) hSomeC rfl rfl)
      change (if (!true || !checkValV2List [pairVal] [Captured.ty_1]) = true then
        Except.error FaultKind.unsupported
      else Except.ok (someVal, [N, m, N, D, D, N, D, D, D, D, N, N, D, D, D, D, N, N], mem)) = _
      rw [hSomePayloadC]
      rfl
    have hSpec : Spec.injLinkOfVal mB.toNat = someVal := by
      unfold Spec.injLinkOfVal Spec.injLinkOfSpec
      rw [ite_prop_false hmOdd]
    refine runsV2_step (s' := stDef 1 2 0 [N, m, N, N, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 2 1 [N, m, N, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 2 2 [N, m, N, D, D, N, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 2 3 [N, m, N, D, D, N, N, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 2 4 [N, m, N, D, D, N, N, N, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 2 5 [N, m, N, D, D, N, N, N, N, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 2 6 [N, m, N, D, D, N, N, N, N, N, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
      runsV2_step (s' := stDef 1 2 8 [N, m, N, D, D, N, N, N, N, m, im (u32 8#128), N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 2 9 [N, m, N, D, D, N, N, N, N, m, N, im (.bool true), D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 3 0 [N, m, N, D, D, N, N, N, N, m, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step hShr8 <|
      runsV2_step (s' := stDef 1 3 2 [N, m, N, D, D, N, N, N, im (u64 q1), D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step hAndF <|
      runsV2_step (s' := stDef 1 3 4 [N, m, N, D, D, N, N, im (u64 fBv), D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step hCastF <|
      runsV2_step (s' := stDef 1 3 6 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 3 7 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 3 8 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 3 9 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 3 10 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, N, N, N] cm mem) rfl <|
      runsV2_step
        (evalStepV2_assign_local rfl rfl rfl rfl rfl
          (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
      runsV2_step (s' := stDef 1 3 12 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, m, im (u32 16#128), N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 3 13 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, m, N, im (.bool true)] cm mem) rfl <|
      runsV2_step (s' := stDef 1 4 0 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, N, m, N, N] cm mem) rfl <|
      runsV2_step hShr16 <|
      runsV2_step (s' := stDef 1 4 2 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, N, im (u64 q2), D, N, N] cm mem) rfl <|
      runsV2_step hAndT <|
      runsV2_step (s' := stDef 1 4 4 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, N, im (u64 tBv), D, D, N, N] cm mem) rfl <|
      runsV2_step hCastT <|
      runsV2_step (s' := stDef 1 4 6 [N, m, N, D, D, N, im (usize fBv), D, D, D, N, N, im (usize tBv), D, D, D, N, N] cm mem) rfl <|
      runsV2_step hAggPair <|
      runsV2_step (s' := stDef 1 4 8 [N, m, N, D, D, im pairVal, N, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 4 9 [N, m, N, D, D, im pairVal, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step hAggSome <|
      runsV2_step (s' := stDef 1 4 11 [im someVal, m, N, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 5 0 [im someVal, m, N, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_step (s' := stDef 1 5 1 [im someVal, m, D, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm mem) rfl <|
      runsV2_done rfl (by rw [hSpec] at hRet; exact hRet)

/-! ## Top-level body theorems and `verify` -/

theorem inj_link_correct (q : Query) (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P0 q ∧ ¬ DivergesV2 P0 q ∧
    match q.args with
    | [.scalar from_, .scalar to_] =>
      ∃ out : Out, BehaviorV2 P0 q (.returned out) ∧
        out.ret = u64 (BitVec.ofNat 128 (Spec.injLinkSpec from_.bits.toNat to_.bits.toNat))
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  let ⟨v2, vs2, hEq2, hv2, hvs2⟩ := checkArgsMatchV2_cons_split hvs1
  have hNil := checkArgsMatchV2_nil_inv hvs2
  let ⟨fB, hfV, hfT⟩ := checkVal_scalar_uint_inv hv1
  let ⟨tB, htV, htT⟩ := checkVal_scalar_uint_inv hv2
  have hArgs : q.args = [usize fB, usize tB] := by rw [hEq1, hEq2, hNil, hfV, htV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let out : Out := ⟨u64 (BitVec.ofNat 128 (Spec.injLinkSpec fB.toNat tB.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P0 ⟨[usize fB, usize tB], cm⟩ =
        .ok (stDef 0 0 0 [N, im (usize fB), im (usize tB),
          D, D, D, D, D, N, N, D, D, D, D, N, N] cm (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := inj_link_run cm _ fB tB hfT htT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

theorem inj_link_of_correct (q : Query) (hValid : ValidEntryArgsV2 Captured.body_1 q) :
    WellFormedV2 P1 q ∧ ¬ DivergesV2 P1 q ∧
    match q.args with
    | [.scalar mask] =>
      ∃ out : Out, BehaviorV2 P1 q (.returned out) ∧
        out.ret = Spec.injLinkOfVal mask.bits.toNat
    | _ => False := by
  let ⟨mB, hArgs, hmT⟩ := args_u64 hValid.2.1
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let out : Out := ⟨Spec.injLinkOfVal mB.toNat,
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P1 ⟨[u64 mB], cm⟩ =
        .ok (stDef 1 0 0 [N, im (u64 mB),
          D, D, D, D, D, D, D, D, N, N, D, D, D, D, N, N] cm (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := inj_link_of_run cm _ mB hmT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound; subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (inj_link_correct q hValid).1⟩
    | succ d1 =>
      cases d1 with
      | zero =>
        have hEq : Captured.body_1 = body := Option.some.inj hFound; subst hEq
        exact ⟨hFound, rfl, fun q hValid _ => (inj_link_of_correct q hValid).1⟩
      | succ _ => cases hFound
  · exact ⟨rfl, inj_link_round_trip, rfl, rfl, rfl,
      fun q hValid => (inj_link_correct q hValid).2,
      fun q hValid => (inj_link_of_correct q hValid).2⟩

end Proof
