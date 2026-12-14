prelude
import Spec
import Expected
import PatinaStepLemmas

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp PatinaStepLemmas

noncomputable abbrev P0 : Program := entryProgForBody Captured.program 0
noncomputable abbrev P1 : Program := entryProgForBody Captured.program 1
noncomputable abbrev P2 : Program := entryProgForBody Captured.program 2

/-! ## Pure algebraic invariants -/

private theorem tag_round_trip (k m : Nat) (hk : k < 65536) :
    Spec.kindMachineSpec (Spec.tagKindSpec k m) = m % 256 ∧
    Spec.tagKindSpec k m % 65536 = k := by
  unfold Spec.kindMachineSpec Spec.tagKindSpec
  have hOr : k ||| ((m % 256) * 65536) = k + (m % 256) * 65536 :=
    or_shifted_eq_add k (m % 256) 16 hk
  rw [hOr]
  constructor
  · have hDiv : (k + (m % 256) * 65536) / 65536 = m % 256 := by
      rw [Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt hk, Nat.zero_add]
    rw [hDiv, Nat.mod_eq_of_lt (Nat.mod_lt m (by decide))]
  · rw [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hk]

private theorem machine_key_algebra (ino m : Nat) (_hIno : ino < 2 ^ 64) :
    Spec.machineKeySpec (Spec.machineKeySpec ino m) m = ino ∧
    Spec.machineKeySpec ino 0 = ino := by
  unfold Spec.machineKeySpec
  constructor
  · rw [Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]
  · simp [Nat.xor_zero]

/-! ## Body 0: `oplog::tag_kind` -/

theorem tag_kind_run (cm : CallerMemory) (mem : MemoryState)
    (kB mB : BitVec 128)
    (hkT : truncateBits .i32 kB = kB)
    (hmT : truncateBits .isize mB = mB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u32 (BitVec.ofNat 128 (Spec.tagKindSpec kB.toNat mB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P0 post (stDef 0 0 0 [N, im (u32 kB), im (usize mB), D, D, D, D, D, N] cm mem) := by
  have hkC := checkVal_u32 hkT
  have hmC := checkVal_usize hmT
  let k := im (u32 kB)
  let m := im (usize mB)
  let m32 := BitVec.ofNat 128 (mB.toNat % 2 ^ 32)
  have hm32Lt : mB.toNat % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hm32T : truncateBits .i32 m32 = m32 := truncateBits_ofNat_of_lt .i32 hm32Lt
  have hm32C := checkVal_u32 hm32T
  have hm32ToNat : m32.toNat = mB.toNat % 2 ^ 32 :=
    toNat_ofNat_of_lt64 (Nat.lt_trans hm32Lt (by decide))
  have hCastStep : evalStepV2 P0 (stDef 0 0 7 [N, k, m, k, N, N, N, m, N] cm mem) =
      .step (stDef 0 0 8 [N, k, m, k, N, N, im (u32 m32), N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, k, m, k, N, N, N, N, N]) hm32C rfl rfl)
    change (match evalIntToIntCast (usize mB) (.int .i32 false) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, k, m, k, N, N, N, N, N], mem)) = _
    rw [evalIntToIntCast_uint hmT]
    rfl
  let m8Val := mB.toNat % 256
  let m8 := BitVec.ofNat 128 m8Val
  have hm8Lt : m8Val < 2 ^ 32 := Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  have hm8T : truncateBits .i32 m8 = m8 := truncateBits_ofNat_of_lt .i32 hm8Lt
  have hm8C := checkVal_u32 hm8T
  have hm8ToNat : m8.toNat = m8Val := toNat_ofNat_of_lt64 (Nat.lt_trans hm8Lt (by decide))
  have h255T : truncateBits .i32 255#128 = 255#128 := rfl
  have hAndEq : (mB.toNat % 2 ^ 32) &&& 255 = m8Val := by
    rw [and_255_eq_mod_256]
    have hDvd : (256 : Nat) ∣ 2 ^ 32 := ⟨2 ^ 24, by decide⟩
    exact Nat.mod_mod_of_dvd mB.toNat hDvd
  have hAndStep : evalStepV2 P0 (stDef 0 0 9 [N, k, m, k, N, N, im (u32 m32), D, N] cm mem) =
      .step (stDef 0 0 10 [N, k, m, k, N, im (u32 m8), N, D, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, k, m, k, N, N, N, D, N]) hm8C rfl rfl)
    change (match evalBinOp .bitAnd (u32 m32) (u32 255#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, k, m, k, N, N, N, D, N], mem)) = _
    rw [bitAnd_uint hm32T h255T, hm32ToNat]
    change Except.ok (u32 (BitVec.ofNat 128 ((mB.toNat % 2 ^ 32) &&& 255)), _, _) = _
    rw [hAndEq]
  let shVal := m8Val * 65536
  let sh := BitVec.ofNat 128 shVal
  have hShLt : shVal < 2 ^ 32 := by
    have : m8Val < 256 := Nat.mod_lt _ (by decide)
    dsimp only [shVal]; omega
  have hShT : truncateBits .i32 sh = sh := truncateBits_ofNat_of_lt .i32 hShLt
  have hShC := checkVal_u32 hShT
  have hShToNat : sh.toNat = shVal := toNat_ofNat_of_lt64 (Nat.lt_trans hShLt (by decide))
  have h16 : decodeScalar ⟨.i32, false, 16#128⟩ = Int.ofNat 16 := rfl
  have hShlStep : evalStepV2 P0 (stDef 0 1 0 [N, k, m, k, N, im (u32 m8), D, D, N] cm mem) =
      .step (stDef 0 1 1 [N, k, m, k, im (u32 sh), N, D, D, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, k, m, k, N, N, D, D, N]) hShC rfl rfl)
    change (match evalBinOp .shl (u32 m8) (u32 16#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, k, m, k, N, N, D, D, N], mem)) = _
    rw [shl_uint_nat hm8T h16 (by decide), hm8ToNat]
    change Except.ok (u32 (BitVec.ofNat 128 ((m8Val * 65536) % 2 ^ 32)), _, _) = _
    rw [Nat.mod_eq_of_lt hShLt]
  let resVal := Spec.tagKindSpec kB.toNat mB.toNat
  let res := BitVec.ofNat 128 resVal
  have hResLt : resVal < 2 ^ 32 :=
    Nat.or_lt_two_pow (toNat_lt_of_truncateBits hkT) hShLt
  have hResC := checkVal_u32_ofNat hResLt
  have hOrStep : evalStepV2 P0 (stDef 0 1 2 [N, k, m, k, im (u32 sh), D, D, D, N] cm mem) =
      .step (stDef 0 1 3 [im (u32 res), k, m, N, N, D, D, D, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, k, m, N, N, D, D, D, N]) hResC rfl rfl)
    change (match evalBinOp .bitOr (u32 kB) (u32 sh) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, k, m, N, N, D, D, D, N], mem)) = _
    rw [bitOr_uint hkT hShT, hShToNat]
    rfl
  refine runsV2_step (s' := stDef 0 0 1 [N, k, m, N, D, D, D, D, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hkC rfl rfl)) <|
    runsV2_step (s' := stDef 0 0 3 [N, k, m, k, N, D, D, D, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 4 [N, k, m, k, N, N, D, D, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 5 [N, k, m, k, N, N, N, D, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 6 [N, k, m, k, N, N, N, N, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
    runsV2_step hCastStep <|
    runsV2_step (s' := stDef 0 0 9 [N, k, m, k, N, N, im (u32 m32), D, N] cm mem) rfl <|
    runsV2_step hAndStep <|
    runsV2_step (s' := stDef 0 0 11 [N, k, m, k, N, im (u32 m8), D, D, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 0 12 [N, k, m, k, N, im (u32 m8), D, D, im (.bool true)] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 0 [N, k, m, k, N, im (u32 m8), D, D, N] cm mem) rfl <|
    runsV2_step hShlStep <|
    runsV2_step (s' := stDef 0 1 2 [N, k, m, k, im (u32 sh), D, D, D, N] cm mem) rfl <|
    runsV2_step hOrStep <|
    runsV2_step (s' := stDef 0 1 4 [im (u32 res), k, m, N, D, D, D, D, N] cm mem) rfl <|
    runsV2_step (s' := stDef 0 1 5 [im (u32 res), k, m, D, D, D, D, D, N] cm mem) rfl <|
    runsV2_done rfl hRet

/-! ## Body 1: `oplog::kind_machine` -/

theorem kind_machine_run (cm : CallerMemory) (mem : MemoryState)
    (kB : BitVec 128) (hkT : truncateBits .i32 kB = kB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨usize (BitVec.ofNat 128 (Spec.kindMachineSpec kB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P1 post (stDef 1 0 0 [N, im (u32 kB), D, D, D, N] cm mem) := by
  have hkC := checkVal_u32 hkT
  let k := im (u32 kB)
  let qVal := kB.toNat / 65536
  let q := BitVec.ofNat 128 qVal
  have hqLt : qVal < 2 ^ 32 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (toNat_lt_of_truncateBits hkT)
  have hqT : truncateBits .i32 q = q := truncateBits_ofNat_of_lt .i32 hqLt
  have hqC := checkVal_u32 hqT
  have hqToNat : q.toNat = qVal := toNat_ofNat_of_lt64 (Nat.lt_trans hqLt (by decide))
  have h16 : decodeScalar ⟨.i32, false, 16#128⟩ = Int.ofNat 16 := rfl
  have hShrStep : evalStepV2 P1 (stDef 1 1 0 [N, k, N, N, k, N] cm mem) =
      .step (stDef 1 1 1 [N, k, N, im (u32 q), N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, k, N, N, N, N]) hqC rfl rfl)
    change (match evalBinOp .shr (u32 kB) (u32 16#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, k, N, N, N, N], mem)) = _
    rw [shr_uint_nat hkT h16 (by decide)]
  let rVal := Spec.kindMachineSpec kB.toNat
  let r32 := BitVec.ofNat 128 rVal
  have hrLt : rVal < 256 := Nat.mod_lt _ (by decide)
  have hr32T : truncateBits .i32 r32 = r32 :=
    truncateBits_ofNat_of_lt .i32 (Nat.lt_trans hrLt (by decide))
  have hr32C := checkVal_u32 hr32T
  have hr32ToNat : r32.toNat = rVal := toNat_ofNat_of_lt64 (Nat.lt_trans hrLt (by decide))
  have h255T : truncateBits .i32 255#128 = 255#128 := rfl
  have hAndStep : evalStepV2 P1 (stDef 1 1 2 [N, k, N, im (u32 q), D, N] cm mem) =
      .step (stDef 1 1 3 [N, k, im (u32 r32), N, D, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, k, N, N, D, N]) hr32C rfl rfl)
    change (match evalBinOp .bitAnd (u32 q) (u32 255#128) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, k, N, N, D, N], mem)) = _
    rw [bitAnd_uint hqT h255T, hqToNat]
    change Except.ok (u32 (BitVec.ofNat 128 (qVal &&& 255)), _, _) = _
    rw [and_255_eq_mod_256]
    rfl
  have hrUsC := checkVal_usize_ofNat (Nat.lt_trans hrLt (by decide))
  have hCastStep : evalStepV2 P1 (stDef 1 1 4 [N, k, im (u32 r32), D, D, N] cm mem) =
      .step (stDef 1 1 5 [im (usize r32), k, N, D, D, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, k, N, D, D, N]) hrUsC rfl rfl)
    change (match evalIntToIntCast (u32 r32) (.int .isize false) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, k, N, D, D, N], mem)) = _
    rw [evalIntToIntCast_uint_of_lt (w2 := .isize) hr32T (by rw [hr32ToNat]; exact Nat.lt_trans hrLt (by decide))]
  refine runsV2_step (s' := stDef 1 0 1 [N, k, N, D, D, N] cm mem) rfl <|
    runsV2_step (s' := stDef 1 0 2 [N, k, N, N, D, N] cm mem) rfl <|
    runsV2_step (s' := stDef 1 0 3 [N, k, N, N, N, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hkC rfl rfl)) <|
    runsV2_step (s' := stDef 1 0 5 [N, k, N, N, k, im (.bool true)] cm mem) rfl <|
    runsV2_step (s' := stDef 1 1 0 [N, k, N, N, k, N] cm mem) rfl <|
    runsV2_step hShrStep <|
    runsV2_step (s' := stDef 1 1 2 [N, k, N, im (u32 q), D, N] cm mem) rfl <|
    runsV2_step hAndStep <|
    runsV2_step (s' := stDef 1 1 4 [N, k, im (u32 r32), D, D, N] cm mem) rfl <|
    runsV2_step hCastStep <|
    runsV2_step (s' := stDef 1 1 6 [im (usize r32), k, D, D, D, N] cm mem) rfl <|
    runsV2_done rfl hRet

/-! ## Body 2: `oplog::machine_key` -/

theorem machine_key_run (cm : CallerMemory) (mem : MemoryState)
    (inoB mB : BitVec 128)
    (hInoT : truncateBits .i64 inoB = inoB)
    (hmT : truncateBits .isize mB = mB)
    (post : TerminalOut → Prop)
    (hRet : post (.returned ⟨u64 (BitVec.ofNat 128 (Spec.machineKeySpec inoB.toNat mB.toNat)),
      extractReturnMemoryV2 cm mem []⟩)) :
    RunsV2 P2 post (stDef 2 0 0 [N, im (u64 inoB), im (usize mB), D, D, D, D, N, N] cm mem) := by
  have hInoC := checkVal_u64 hInoT
  have hmC := checkVal_usize hmT
  let ino := im (u64 inoB)
  let m := im (usize mB)
  have hm64T : truncateBits .i64 mB = mB := by
    have hLt : mB.toNat < 2 ^ 64 := toNat_lt_of_truncateBits hmT
    have hEq := truncateBits_ofNat_of_lt .i64 hLt
    have hBv : BitVec.ofNat 128 mB.toNat = mB := by
      apply bitVec_eq_of_toNat_eq
      change mB.toNat % 2 ^ 128 = mB.toNat
      exact Nat.mod_eq_of_lt mB.isLt
    rw [hBv] at hEq
    exact hEq
  have hm64C := checkVal_u64 hm64T
  have hCastStep : evalStepV2 P2 (stDef 2 0 6 [N, ino, m, ino, N, N, m, N, N] cm mem) =
      .step (stDef 2 0 7 [N, ino, m, ino, N, im (u64 mB), N, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, ino, m, ino, N, N, N, N, N]) hm64C rfl rfl)
    change (match evalIntToIntCast (usize mB) (.int .i64 false) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, ino, m, ino, N, N, N, N, N], mem)) = _
    rw [evalIntToIntCast_uint_of_lt (w2 := .i64) hmT (toNat_lt_of_truncateBits hmT)]
  let shVal := (mB.toNat * 2 ^ 56) % 2 ^ 64
  let sh := BitVec.ofNat 128 shVal
  have hShLt : shVal < 2 ^ 64 := Nat.mod_lt _ (by decide)
  have hShT : truncateBits .i64 sh = sh := truncateBits_ofNat_of_lt .i64 hShLt
  have hShC := checkVal_u64 hShT
  have hShToNat : sh.toNat = shVal := toNat_ofNat_of_lt64 hShLt
  have h56 : decodeScalar ⟨.i32, true, 56#128⟩ = Int.ofNat 56 := rfl
  have hShlStep : evalStepV2 P2 (stDef 2 1 0 [N, ino, m, ino, N, im (u64 mB), D, N, N] cm mem) =
      .step (stDef 2 1 1 [N, ino, m, ino, im (u64 sh), N, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, ino, m, ino, N, N, D, N, N]) hShC rfl rfl)
    change (match evalBinOp .shl (u64 mB) (.scalar ⟨.i32, true, 56#128⟩) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, ino, m, ino, N, N, D, N, N], mem)) = _
    rw [shl_uint_nat hm64T h56 (by decide)]
    rfl
  let resVal := Spec.machineKeySpec inoB.toNat mB.toNat
  let res := BitVec.ofNat 128 resVal
  have hResLt : resVal < 2 ^ 64 :=
    Nat.xor_lt_two_pow (toNat_lt_of_truncateBits hInoT) hShLt
  have hResC := checkVal_u64_ofNat hResLt
  have hXorStep : evalStepV2 P2 (stDef 2 1 2 [N, ino, m, ino, im (u64 sh), D, D, N, N] cm mem) =
      .step (stDef 2 1 3 [im (u64 res), ino, m, N, N, D, D, N, N] cm mem) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl ?_
      (writePlaceDestV2_immediate_ok (locals := [N, ino, m, N, N, D, D, N, N]) hResC rfl rfl)
    change (match evalBinOp .bitXor (u64 inoB) (u64 sh) with
      | .error e => Except.error e
      | .ok v => Except.ok (v, [N, ino, m, N, N, D, D, N, N], mem)) = _
    rw [bitXor_uint hInoT hShT, hShToNat]
    rfl
  refine runsV2_step (s' := stDef 2 0 1 [N, ino, m, N, D, D, D, N, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hInoC rfl rfl)) <|
    runsV2_step (s' := stDef 2 0 3 [N, ino, m, ino, N, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 2 0 4 [N, ino, m, ino, N, N, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 2 0 5 [N, ino, m, ino, N, N, N, N, N] cm mem) rfl <|
    runsV2_step
      (evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hmC rfl rfl)) <|
    runsV2_step hCastStep <|
    runsV2_step (s' := stDef 2 0 8 [N, ino, m, ino, N, im (u64 mB), D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 2 0 9 [N, ino, m, ino, N, im (u64 mB), D, im (u32 56#128), N] cm mem) rfl <|
    runsV2_step (s' := stDef 2 0 10 [N, ino, m, ino, N, im (u64 mB), D, N, im (.bool true)] cm mem) rfl <|
    runsV2_step (s' := stDef 2 1 0 [N, ino, m, ino, N, im (u64 mB), D, N, N] cm mem) rfl <|
    runsV2_step hShlStep <|
    runsV2_step (s' := stDef 2 1 2 [N, ino, m, ino, im (u64 sh), D, D, N, N] cm mem) rfl <|
    runsV2_step hXorStep <|
    runsV2_step (s' := stDef 2 1 4 [im (u64 res), ino, m, N, D, D, D, N, N] cm mem) rfl <|
    runsV2_step (s' := stDef 2 1 5 [im (u64 res), ino, m, D, D, D, D, N, N] cm mem) rfl <|
    runsV2_done rfl hRet

/-! ## Top-level body theorems and `verify` -/

theorem tag_kind_correct (q : Query) (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 P0 q ∧ ¬ DivergesV2 P0 q ∧
    match q.args with
    | [.scalar kind, .scalar machine] =>
      ∃ out : Out, BehaviorV2 P0 q (.returned out) ∧
        out.ret = u32 (BitVec.ofNat 128 (Spec.tagKindSpec kind.bits.toNat machine.bits.toNat))
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  let ⟨v2, vs2, hEq2, hv2, hvs2⟩ := checkArgsMatchV2_cons_split hvs1
  have hNil := checkArgsMatchV2_nil_inv hvs2
  let ⟨kB, hkV, hkT⟩ := checkVal_scalar_uint_inv hv1
  let ⟨mB, hmV, hmT⟩ := checkVal_scalar_uint_inv hv2
  have hArgs : q.args = [u32 kB, usize mB] := by rw [hEq1, hEq2, hNil, hkV, hmV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let out : Out := ⟨u32 (BitVec.ofNat 128 (Spec.tagKindSpec kB.toNat mB.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P0 ⟨[u32 kB, usize mB], cm⟩ =
        .ok (stDef 0 0 0 [N, im (u32 kB), im (usize mB), D, D, D, D, D, N] cm
          (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := tag_kind_run cm _ kB mB hkT hmT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

theorem kind_machine_correct (q : Query) (hValid : ValidEntryArgsV2 Captured.body_1 q) :
    WellFormedV2 P1 q ∧ ¬ DivergesV2 P1 q ∧
    match q.args with
    | [.scalar kind] =>
      ∃ out : Out, BehaviorV2 P1 q (.returned out) ∧
        out.ret = usize (BitVec.ofNat 128 (Spec.kindMachineSpec kind.bits.toNat))
    | _ => False := by
  let ⟨kB, hArgs, hkT⟩ := args_u32 hValid.2.1
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let out : Out := ⟨usize (BitVec.ofNat 128 (Spec.kindMachineSpec kB.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P1 ⟨[u32 kB], cm⟩ =
        .ok (stDef 1 0 0 [N, im (u32 kB), D, D, D, N] cm (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := kind_machine_run cm _ kB hkT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

theorem machine_key_correct (q : Query) (hValid : ValidEntryArgsV2 Captured.body_2 q) :
    WellFormedV2 P2 q ∧ ¬ DivergesV2 P2 q ∧
    match q.args with
    | [.scalar ino, .scalar machine] =>
      ∃ out : Out, BehaviorV2 P2 q (.returned out) ∧
        out.ret = u64 (BitVec.ofNat 128 (Spec.machineKeySpec ino.bits.toNat machine.bits.toNat))
    | _ => False := by
  let ⟨v1, vs1, hEq1, hv1, hvs1⟩ := checkArgsMatchV2_cons_split hValid.2.1
  let ⟨v2, vs2, hEq2, hv2, hvs2⟩ := checkArgsMatchV2_cons_split hvs1
  have hNil := checkArgsMatchV2_nil_inv hvs2
  let ⟨inoB, hInoV, hInoT⟩ := checkVal_scalar_uint_inv hv1
  let ⟨mB, hmV, hmT⟩ := checkVal_scalar_uint_inv hv2
  have hArgs : q.args = [u64 inoB, usize mB] := by rw [hEq1, hEq2, hNil, hInoV, hmV]
  cases q with
  | mk args cm =>
    dsimp only at hArgs; subst hArgs
    let out : Out := ⟨u64 (BitVec.ofNat 128 (Spec.machineKeySpec inoB.toNat mB.toNat)),
      extractReturnMemoryV2 cm (entryMemoryWithCaller cm) []⟩
    have hInit : initStateV2 P2 ⟨[u64 inoB, usize mB], cm⟩ =
        .ok (stDef 2 0 0 [N, im (u64 inoB), im (usize mB), D, D, D, D, N, N] cm
          (entryMemoryWithCaller cm)) :=
      initStateV2_ok rfl rfl rfl rfl rfl rfl rfl rfl rfl hValid
    have hRuns := machine_key_run cm _ inoB mB hInoT hmT (fun o => o = .returned out) rfl
    let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
    let ⟨hWf, hBeh, hNDiv, _⟩ := spec_and_behaviorV2_of_exec_eq hExec
    exact ⟨hWf, hNDiv, out, hBeh, rfl⟩

theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound; subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (tag_kind_correct q hValid).1⟩
    | succ d1 =>
      cases d1 with
      | zero =>
        have hEq : Captured.body_1 = body := Option.some.inj hFound; subst hEq
        exact ⟨hFound, rfl, fun q hValid _ => (kind_machine_correct q hValid).1⟩
      | succ d2 =>
        cases d2 with
        | zero =>
          have hEq : Captured.body_2 = body := Option.some.inj hFound; subst hEq
          exact ⟨hFound, rfl, fun q hValid _ => (machine_key_correct q hValid).1⟩
        | succ _ => cases hFound
  · exact ⟨rfl, tag_round_trip, machine_key_algebra, rfl, rfl, rfl,
      fun q hValid => (tag_kind_correct q hValid).2,
      fun q hValid => (kind_machine_correct q hValid).2,
      fun q hValid => (machine_key_correct q hValid).2⟩

end Proof
