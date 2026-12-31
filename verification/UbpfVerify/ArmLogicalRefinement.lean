import UbpfVerify.ArmRefinement
import Arm.Insts.DPR.Logical_shifted_reg
import Bpf.Semantics

/-!
# ARM64 JIT logical-shift emitter refinement (ORR/AND/EOR)

`vm/ubpf_jit_arm64.c`'s `emit_logical_register` emits
`sf | opc | 01010 | shift | N | Rm | imm6 | Rn | Rd` with shift 0, N = 0, and
`LOG_AND = 0`, `LOG_ORR = 0x20000000`, `LOG_EOR = 0x40000000`.  This module
shows those words decode through LNSym's `Arm.Decode.decode_raw_inst`, execute
through `Arm.Exec.exec_inst`, and write `Bpf.Semantics.evalAlu`'s result for
`.w32`/`.w64` `and`/`or`/`xor` into the `register_map` destination.
-/

namespace UbpfVerify.Arm64.Logical

open BitVec ArmInst DataProcRegInst
open UbpfVerify.Arm64

theorem peel (n m : Nat) (x : BitVec n) (y : BitVec m) (start len : Nat)
    (h : start + len ≤ m) :
    (x ++ y).extractLsb' start len = y.extractLsb' start len :=
  BitVec.extractLsb'_append_right_of_le h x y

/-- The bit layout of `Logical_shifted_reg` (shift 0, N = 0). -/
def logicalWord (sf : BitVec 1) (opc : BitVec 2) (rm rn rd : BitVec 5) : BitVec 32 :=
  sf ++ (opc ++ (0b01010#5 ++ (0#2 ++ (0#1 ++ (rm ++ (0#6 ++ (rn ++ rd)))))))

/-- `emit_logical_register` for a 64-bit instruction with opcode `opc`. -/
def emitLogical (opc : BitVec 2) (rd rn rm : BitVec 5) : BitVec 32 :=
  (1#32 <<< 31) ||| (opc.setWidth 32 <<< 29) ||| 0x0A000000#32
    ||| (rm.setWidth 32 <<< 16) ||| (rn.setWidth 32 <<< 5) ||| rd.setWidth 32

set_option linter.unusedSimpArgs false in
theorem emitLogical_and : emitLogical 0b00#2 = fun rd rn rm =>
    logicalWord 1#1 0b00#2 rm rn rd := by
  funext rd rn rm
  unfold emitLogical logicalWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hc with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp [BitVec.getLsbD_append, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth]

set_option linter.unusedSimpArgs false in
theorem emitLogical_or : emitLogical 0b01#2 = fun rd rn rm =>
    logicalWord 1#1 0b01#2 rm rn rd := by
  funext rd rn rm
  unfold emitLogical logicalWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hc with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp [BitVec.getLsbD_append, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth]

set_option linter.unusedSimpArgs false in
theorem emitLogical_eor : emitLogical 0b10#2 = fun rd rn rm =>
    logicalWord 1#1 0b10#2 rm rn rd := by
  funext rd rn rm
  unfold emitLogical logicalWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hc with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp [BitVec.getLsbD_append, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth]


theorem logical_word_bits (sf : BitVec 1) (opc : BitVec 2) (rm rn rd : BitVec 5) :
    (logicalWord sf opc rm rn rd).extractLsb' 31 1 = sf ∧
    (logicalWord sf opc rm rn rd).extractLsb' 29 2 = opc ∧
    (logicalWord sf opc rm rn rd).extractLsb' 24 5 = 0b01010#5 ∧
    (logicalWord sf opc rm rn rd).extractLsb' 22 2 = 0#2 ∧
    (logicalWord sf opc rm rn rd).extractLsb' 21 1 = 0#1 ∧
    (logicalWord sf opc rm rn rd).extractLsb' 16 5 = rm ∧
    (logicalWord sf opc rm rn rd).extractLsb' 10 6 = 0#6 ∧
    (logicalWord sf opc rm rn rd).extractLsb' 5 5 = rn ∧
    (logicalWord sf opc rm rn rd).extractLsb' 0 5 = rd := by
  unfold logicalWord
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [peel' _ _ _ _ _ _ (by decide)]; exact BitVec.extractLsb'_eq _
  · rw [peel _ _ _ _ _ _ (by decide), peel' _ _ _ _ _ _ (by decide)]; exact BitVec.extractLsb'_eq _
  · rw [peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel' _ _ _ _ _ _ (by decide)]; decide
  · rw [peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel' _ _ _ _ _ _ (by decide)]; decide
  · rw [peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel' _ _ _ _ _ _ (by decide)]; decide
  · rw [peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel' _ _ _ _ _ _ (by decide)]; exact BitVec.extractLsb'_eq _
  · rw [peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel' _ _ _ _ _ _ (by decide)]; decide
  · rw [peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel' _ _ _ _ _ _ (by decide)]; exact BitVec.extractLsb'_eq _
  · rw [peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide), peel _ _ _ _ _ _ (by decide)]; exact BitVec.extractLsb'_eq _

set_option linter.unusedSimpArgs false in
theorem decodeLogical (sf : BitVec 1) (opc : BitVec 2) (rm rn rd : BitVec 5) :
    decode_raw_inst (logicalWord sf opc rm rn rd) =
      some (DPR (Logical_shifted_reg {sf := sf, opc := opc, shift := 0#2, N := 0#1, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) := by
  unfold decode_raw_inst decode_data_proc_reg
  dsimp only
  obtain ⟨h31, h29, h24, h22, h21, h16, h10, h5, h0⟩ := logical_word_bits sf opc rm rn rd
  simp only [h31, h29, h24, h22, h21, h16, h10, h5, h0]
  simp [BitVec.reduceEq, show (0b01010#5) = (0b01010#5) from rfl]
  have h25 : (logicalWord sf opc rm rn rd).extractLsb' 25 4 = 0b0101#4 := by
    have h1 : (logicalWord sf opc rm rn rd).extractLsb' 25 4 =
        ((logicalWord sf opc rm rn rd).extractLsb' 24 5).extractLsb' 1 4 := by
      apply BitVec.eq_of_getLsbD_eq
      intro i hi
      simp only [BitVec.getLsbD_extractLsb']
      have hlt : 1 + i < 5 := by omega
      have hlt25 : 25 + i < 32 := by omega
      simp only [hi, hlt, hlt25, decide_true, Bool.true_and]
      rw [show 24 + (1 + i) = 25 + i from by omega]
    rw [h1, h24]
    decide
  have h218 : (logicalWord sf opc rm rn rd).extractLsb' 21 8 = 0b01010000#8 := by
    unfold logicalWord
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
    have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 := by omega
    rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp
  have h30 : (logicalWord sf opc rm rn rd).extractLsb' 30 1 = opc.extractLsb' 1 1 := by
    unfold logicalWord
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
    have hi1 : i = 0 := by omega
    subst hi1
    simp
  have h29 : (logicalWord sf opc rm rn rd).extractLsb' 29 1 = opc.extractLsb' 0 1 := by
    unfold logicalWord
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
    have hi1 : i = 0 := by omega
    subst hi1
    simp
  rw [h25, h218, h30, h29]
  cases sf <;> cases opc <;> simp [decode_raw_inst, decode_data_proc_reg] <;> decide
theorem execLogical (s : ArmState) (opc : BitVec 2) (rm rn rd : BitVec 5)
    (hrd : rd ≠ 31#5) (hrn : rn ≠ 31#5) (hrm : rm ≠ 31#5) (q : BitVec 5)
    (hopc : opc = 0b00#2 ∨ opc = 0b01#2 ∨ opc = 0b10#2) :
    read_gpr 64 q (exec_inst (DPR (Logical_shifted_reg {sf := 1#1, opc := opc, shift := 0#2, N := 0#1, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) s) =
      if q = rd then
        (if opc = 0b00#2 then read_gpr_zr 64 rn s &&& read_gpr_zr 64 rm s
         else if opc = 0b01#2 then read_gpr_zr 64 rn s ||| read_gpr_zr 64 rm s
         else read_gpr_zr 64 rn s ^^^ read_gpr_zr 64 rm s)
      else read_gpr 64 q s := by
  rcases hopc with rfl | rfl | rfl
  all_goals
    have hne0 : ¬ ((1#1 : BitVec 1) = 0#1 ∧ (0#6 : BitVec 6) &&& 32 ≠ 0) := by
      simp [BitVec.and_zero]
    have hz : decode_shift 0#2 = .LSL := rfl
    have hmem : ∀ x : BitVec 64, shift_reg x .LSL 0#6 = x := fun x => shift_reg_zero x
    unfold exec_inst DPR.exec_logical_shifted_reg
    simp only [hne0, ite_false, hz, hmem]
    simp only [DPR.decode_op, DPR.exec_logical_shifted_reg_op]
  · by_cases hq : q = rd
    · subst hq
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hrd, hrn, hrm]
    · have hne : StateField.GPR q ≠ StateField.GPR rd := by
        intro he; exact hq (StateField.GPR.inj he)
      have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hq, hne, hpc, hrd]
  · by_cases hq : q = rd
    · subst hq
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hrd, hrn, hrm]
    · have hne : StateField.GPR q ≠ StateField.GPR rd := by
        intro he; exact hq (StateField.GPR.inj he)
      have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hq, hne, hpc, hrd]
  · by_cases hq : q = rd
    · subst hq
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hrd, hrn, hrm]
    · have hne : StateField.GPR q ≠ StateField.GPR rd := by
        intro he; exact hq (StateField.GPR.inj he)
      have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hq, hne, hpc, hrd]

/-- The eBPF ALU64 `and reg` form refines to `emit_logical_register(LOG_AND)`. -/
theorem arm_and_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q
      (exec_inst ((decode_raw_inst (emitLogical 0b00#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .and (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  have hw : emitLogical 0b00#2 (mapReg d) (mapReg d) (mapReg rm) =
      logicalWord 1#1 0b00#2 (mapReg rm) (mapReg d) (mapReg d) := by simp only [emitLogical_and]
  rw [hw, decodeLogical]
  simp only [Option.getD_some]
  rw [execLogical s 0b00#2 (mapReg rm) (mapReg d) (mapReg d) hd hd hrm q (Or.inl rfl)]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, read_gpr_zr, hd, hrm]
    rfl
  · simp [hq]

/-- The eBPF ALU64 `or reg` form refines to `emit_logical_register(LOG_ORR)`. -/
theorem arm_or_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q
      (exec_inst ((decode_raw_inst (emitLogical 0b01#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .or (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  have hw : emitLogical 0b01#2 (mapReg d) (mapReg d) (mapReg rm) =
      logicalWord 1#1 0b01#2 (mapReg rm) (mapReg d) (mapReg d) := by simp only [emitLogical_or]
  rw [hw, decodeLogical]
  simp only [Option.getD_some]
  rw [execLogical s 0b01#2 (mapReg rm) (mapReg d) (mapReg d) hd hd hrm q (Or.inr (Or.inl rfl))]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, read_gpr_zr, hd, hrm]
    rfl
  · simp [hq]

/-- The eBPF ALU64 `xor reg` form refines to `emit_logical_register(LOG_EOR)`. -/
theorem arm_xor_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q
      (exec_inst ((decode_raw_inst (emitLogical 0b10#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .xor (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  have hw : emitLogical 0b10#2 (mapReg d) (mapReg d) (mapReg rm) =
      logicalWord 1#1 0b10#2 (mapReg rm) (mapReg d) (mapReg d) := by simp only [emitLogical_eor]
  rw [hw, decodeLogical]
  simp only [Option.getD_some]
  rw [execLogical s 0b10#2 (mapReg rm) (mapReg d) (mapReg d) hd hd hrm q (Or.inr (Or.inr rfl))]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, read_gpr_zr, hd, hrm]
    rfl
  · simp [hq]


/-! ## ALU32 logical forms -/

def emitLogical32 (opc : BitVec 2) (rd rn rm : BitVec 5) : BitVec 32 :=
  (opc.setWidth 32 <<< 29) ||| 0x0A000000#32
    ||| (rm.setWidth 32 <<< 16) ||| (rn.setWidth 32 <<< 5) ||| rd.setWidth 32

set_option linter.unusedSimpArgs false in
theorem emitLogical32_eq (opc : BitVec 2) (rd rn rm : BitVec 5) :
    emitLogical32 opc rd rn rm = logicalWord 0#1 opc rm rn rd := by
  unfold emitLogical32 logicalWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hc with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp [BitVec.getLsbD_append, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth]

theorem execLogical32 (s : ArmState) (opc : BitVec 2) (rm rn rd : BitVec 5)
    (hrd : rd ≠ 31#5) (hrn : rn ≠ 31#5) (hrm : rm ≠ 31#5) (q : BitVec 5)
    (hopc : opc = 0b00#2 ∨ opc = 0b01#2 ∨ opc = 0b10#2) :
    read_gpr 64 q (exec_inst (DPR (Logical_shifted_reg {sf := 0#1, opc := opc, shift := 0#2, N := 0#1, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) s) =
      if q = rd then
        (if opc = 0b00#2 then (read_gpr_zr 32 rn s &&& read_gpr_zr 32 rm s)
         else if opc = 0b01#2 then (read_gpr_zr 32 rn s ||| read_gpr_zr 32 rm s)
         else (read_gpr_zr 32 rn s ^^^ read_gpr_zr 32 rm s)).setWidth 64
      else read_gpr 64 q s := by
  rcases hopc with rfl | rfl | rfl
  all_goals
    have hz : decode_shift 0#2 = .LSL := rfl
    have hmem : ∀ (n : Nat) (x : BitVec n), shift_reg x .LSL 0#6 = x := fun n x => by simp [shift_reg]
    have hz6 : (((0#6 : BitVec 6) &&& (32 : BitVec 6))) = (0#6 : BitVec 6) := by decide
    unfold exec_inst DPR.exec_logical_shifted_reg
    simp [hz6, hz, hmem, DPR.decode_op, DPR.exec_logical_shifted_reg_op]
  · by_cases hq : q = rd
    · subst hq
      have hW : read_gpr 64 q (write_gpr_zr 32 q (read_gpr_zr 32 rn s &&& read_gpr_zr 32 rm s) (write_pc (read_pc s + 4#64) s)) =
          (read_gpr_zr 32 rn s &&& read_gpr_zr 32 rm s).setWidth 64 := by
        simp [read_gpr, write_gpr_zr, write_gpr, read_gpr_zr, hrd, state_simp_rules]
      rw [hW]
      simp [hrd, hrn, hrm]
    · have hne : StateField.GPR q ≠ StateField.GPR rd := by
        intro he; exact hq (StateField.GPR.inj he)
      have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hq, hne, hpc, hrd]
  · by_cases hq : q = rd
    · subst hq
      have hW : read_gpr 64 q (write_gpr_zr 32 q (read_gpr_zr 32 rn s ||| read_gpr_zr 32 rm s) (write_pc (read_pc s + 4#64) s)) =
          (read_gpr_zr 32 rn s ||| read_gpr_zr 32 rm s).setWidth 64 := by
        simp [read_gpr, write_gpr_zr, write_gpr, read_gpr_zr, hrd, state_simp_rules]
      rw [hW]
      simp [hrd, hrn, hrm]
    · have hne : StateField.GPR q ≠ StateField.GPR rd := by
        intro he; exact hq (StateField.GPR.inj he)
      have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hq, hne, hpc, hrd]
  · by_cases hq : q = rd
    · subst hq
      have hW : read_gpr 64 q (write_gpr_zr 32 q (read_gpr_zr 32 rn s ^^^ read_gpr_zr 32 rm s) (write_pc (read_pc s + 4#64) s)) =
          (read_gpr_zr 32 rn s ^^^ read_gpr_zr 32 rm s).setWidth 64 := by
        simp [read_gpr, write_gpr_zr, write_gpr, read_gpr_zr, hrd, state_simp_rules]
      rw [hW]
      simp [hrd, hrn, hrm]
    · have hne : StateField.GPR q ≠ StateField.GPR rd := by
        intro he; exact hq (StateField.GPR.inj he)
      have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
      simp [read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hq, hne, hpc, hrd]

/-- ALU32 `and reg` refines to the `sf = 0` `emit_logical_register(LOG_AND)` word. -/
theorem arm_and32_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitLogical32 0b00#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w32 .and (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  rw [emitLogical32_eq, decodeLogical]
  simp only [Option.getD_some]
  rw [execLogical32 s 0b00#2 (mapReg rm) (mapReg d) (mapReg d) hd hd hrm q (Or.inl rfl)]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp only [ite_true, Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits]
    rw [← rgz32_eq (mapReg d) s, ← rgz32_eq (mapReg rm) s]
    rfl
  · simp [hq]

/-- ALU32 `or reg` refines to the `sf = 0` `emit_logical_register(LOG_ORR)` word. -/
theorem arm_or32_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitLogical32 0b01#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w32 .or (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  rw [emitLogical32_eq, decodeLogical]
  simp only [Option.getD_some]
  rw [execLogical32 s 0b01#2 (mapReg rm) (mapReg d) (mapReg d) hd hd hrm q (Or.inr (Or.inl rfl))]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp only [ite_true, Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits]
    have h10 : ((1#2 : BitVec 2) = 0#2) = False := by decide
    simp only [h10, ite_false]
    rw [← rgz32_eq (mapReg d) s, ← rgz32_eq (mapReg rm) s]
    rfl
  · simp [hq]

/-- ALU32 `xor reg` refines to the `sf = 0` `emit_logical_register(LOG_EOR)` word. -/
theorem arm_xor32_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitLogical32 0b10#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w32 .xor (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  rw [emitLogical32_eq, decodeLogical]
  simp only [Option.getD_some]
  rw [execLogical32 s 0b10#2 (mapReg rm) (mapReg d) (mapReg d) hd hd hrm q (Or.inr (Or.inr rfl))]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp only [ite_true, Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits]
    have h20 : ((2#2 : BitVec 2) = 0#2) = False := by decide
    have h21 : ((2#2 : BitVec 2) = 1#2) = False := by decide
    simp only [h20, h21, ite_false]
    rw [← rgz32_eq (mapReg d) s, ← rgz32_eq (mapReg rm) s]
    rfl
  · simp [hq]

end UbpfVerify.Arm64.Logical
