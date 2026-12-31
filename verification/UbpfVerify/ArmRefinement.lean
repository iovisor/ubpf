import Arm.Exec
import Arm.Insts.DPI.Add_sub_imm
import Arm.Insts.DPI.Move_wide_imm
import Arm.Insts.DPR.Add_sub_shifted_reg
import Arm.Insts.DPR.Logical_shifted_reg
import Bpf.Semantics

/-!
# ARM64 JIT refinement against LNSym and bpflean

The instruction encodings below transcribe the words produced by the upstream
emitters in `vm/ubpf_jit_arm64.c` (`emit_addsub_immediate`,
`emit_addsub_register`, `emit_logical_register`, `emit_movewide_immediate`,
`sz`), using the A64 register map `register_map` of that file.  Each encoding
is decoded by the upstream LNSym decoder `Arm.Decode.decode_raw_inst`, executed
by `Arm.Exec.exec_inst`, and shown to agree with `Bpf.Semantics.step` under
the register correspondence.
-/

namespace UbpfVerify.Arm64

open BitVec ArmInst DataProcImmInst DataProcRegInst

/-! ## The `ubpf` register map -/

/-- `register_map` of `vm/ubpf_jit_arm64.c`: eBPF r0..r10 to A64 registers. -/
def mapReg : Bpf.Reg → BitVec 5
  | .r0 => 5#5
  | .r1 => 0#5
  | .r2 => 1#5
  | .r3 => 2#5
  | .r4 => 3#5
  | .r5 => 4#5
  | .r6 => 19#5
  | .r7 => 20#5
  | .r8 => 21#5
  | .r9 => 22#5
  | .r10 => 23#5

theorem mapReg_ne_zr (r : Bpf.Reg) : mapReg r ≠ 31#5 := by
  cases r <;> decide

theorem mapReg_inj {a b : Bpf.Reg} (h : mapReg a = mapReg b) : a = b := by
  cases a <;> cases b <;> first | rfl | (exact absurd h (by decide))

/-! ## Instruction words of the JIT emitters -/

/-- Bit concatenation of an add/sub-immediate word:
`sf | op | S | 100010 | sh | imm12 | Rn | Rd`. -/
def addsubImmWord (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) : BitVec 32 :=
  sf ++ (op ++ (S ++ (0b100010#6 ++ (sh ++ (imm12 ++ (rn ++ rd))))))

/-- Bit concatenation of an add/sub-shifted-register word (shift 0):
`sf | op | S | 01011000 | Rm | 000000 | Rn | Rd`. -/
def addsubRegWord (sf op S : BitVec 1) (rm rn rd : BitVec 5) : BitVec 32 :=
  sf ++ (op ++ (S ++ (0b01011000#8 ++ (rm ++ (0#6 ++ (rn ++ rd))))))

/-- Bit concatenation of an ORR (shifted register, shift 0, N=0) word:
`sf | 01 | 01010 | shift=00 | N=0 | Rm | 000000 | Rn | Rd`. -/
def orrWord (sf : BitVec 1) (rm rn rd : BitVec 5) : BitVec 32 :=
  sf ++ (0#1 ++ (1#1 ++ (0b01010#5 ++ (0#2 ++ (0#1 ++ (rm ++ (0#6 ++ (rn ++ rd))))))))

/-- Bit concatenation of a move-wide word:
`sf | opc | 100101 | hw | imm16 | Rd`. -/
def movWideWord (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16)
    (rd : BitVec 5) : BitVec 32 :=
  sf ++ (opc ++ (0b100101#6 ++ (hw ++ (imm16 ++ rd))))

/-- `sz(sixty_four)` of `vm/ubpf_jit_arm64.c`. -/
def sz32 : BitVec 32 := 1#32 <<< 31

/-- `emit_addsub_immediate` for a 64-bit instruction (unshifted form):
`sz | (op << 29) | 0x11000000 | (imm12 << 10) | (rn << 5) | rd`. -/
def emitAddsubImm (op : BitVec 2) (rd rn : BitVec 5) (imm12 : BitVec 12) : BitVec 32 :=
  sz32 ||| (op.setWidth 32 <<< 29) ||| 0x11000000#32
    ||| (imm12.setWidth 32 <<< 10) ||| (rn.setWidth 32 <<< 5) ||| rd.setWidth 32

/-- `emit_addsub_register` for a 64-bit instruction (shift 0):
`sz | (op << 29) | 0x0b000000 | (rm << 16) | (rn << 5) | rd`. -/
def emitAddsubReg (op : BitVec 2) (rd rn rm : BitVec 5) : BitVec 32 :=
  sz32 ||| (op.setWidth 32 <<< 29) ||| 0x0b000000#32
    ||| (rm.setWidth 32 <<< 16) ||| (rn.setWidth 32 <<< 5) ||| rd.setWidth 32

/-- `emit_logical_register` with `LOG_ORR` for a 64-bit instruction:
`sz | 0x20000000 | (1 << 27) | (1 << 25) | (rm << 16) | (rn << 5) | rd`. -/
def emitOrrReg (rd rn rm : BitVec 5) : BitVec 32 :=
  sz32 ||| 0x20000000#32 ||| (1#32 <<< 27) ||| (1#32 <<< 25)
    ||| (rm.setWidth 32 <<< 16) ||| (rn.setWidth 32 <<< 5) ||| rd.setWidth 32

/-- `emit_movewide_immediate` word with opcode `MW_MOVZ` (`opc = 10`). -/
def emitMovz (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) : BitVec 32 :=
  sz32 ||| 0x52800000#32 ||| (hw.setWidth 32 <<< 21) ||| (imm16.setWidth 32 <<< 5) ||| rd.setWidth 32

/-- `emit_movewide_immediate` word with opcode `MW_MOVN` (`opc = 00`). -/
def emitMovn (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) : BitVec 32 :=
  sz32 ||| 0x12800000#32 ||| (hw.setWidth 32 <<< 21) ||| (imm16.setWidth 32 <<< 5) ||| rd.setWidth 32

/-- `emit_movewide_immediate` word with opcode `MW_MOVK` (`opc = 11`). -/
def emitMovk (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) : BitVec 32 :=
  sz32 ||| 0x72800000#32 ||| (hw.setWidth 32 <<< 21) ||| (imm16.setWidth 32 <<< 5) ||| rd.setWidth 32

/-! ## Equating the emitters' OR/shift forms with the A64 bit layouts -/

theorem emitAddsubImm_eq (op : BitVec 2) (rd rn : BitVec 5) (imm12 : BitVec 12) :
    emitAddsubImm op rd rn imm12 =
      addsubImmWord 1#1 ((op >>> 1).setWidth 1) (op.setWidth 1) 0#1 imm12 rn rd := by
  unfold emitAddsubImm addsubImmWord sz32
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hcases with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp

theorem emitAddsubReg_eq (op : BitVec 2) (rd rn rm : BitVec 5) :
    emitAddsubReg op rd rn rm =
      addsubRegWord 1#1 ((op >>> 1).setWidth 1) (op.setWidth 1) rm rn rd := by
  unfold emitAddsubReg addsubRegWord sz32
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hcases with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp

theorem emitOrrReg_eq (rd rn rm : BitVec 5) :
    emitOrrReg rd rn rm = orrWord 1#1 rm rn rd := by
  unfold emitOrrReg orrWord sz32
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hcases with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp

theorem emitMovz_eq (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    emitMovz hw imm16 rd = movWideWord 1#1 0b10#2 hw imm16 rd := by
  unfold emitMovz movWideWord sz32
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hcases with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp

theorem emitMovn_eq (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    emitMovn hw imm16 rd = movWideWord 1#1 0b00#2 hw imm16 rd := by
  unfold emitMovn movWideWord sz32
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hcases with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp

theorem emitMovk_eq (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    emitMovk hw imm16 rd = movWideWord 1#1 0b11#2 hw imm16 rd := by
  unfold emitMovk movWideWord sz32
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_append]
  have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hcases with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h <;>
    subst h <;> simp

/-! ## Bit-slice lemmas for the encoders -/

@[simp] theorem g_addsubImmWord_31_1 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 31 1 = sf := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubImmWord_30_1 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 30 1 = op := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubImmWord_29_1 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 29 1 = S := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubImmWord_25_4 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 25 4 = 0b1000#4 := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases hc with rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubImmWord_23_6 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 23 6 = 0b100010#6 := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubImmWord_22_1 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 22 1 = sh := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubImmWord_10_12 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 10 12 = imm12 := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨ i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubImmWord_5_5 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 5 5 = rn := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubImmWord_0_5 (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    (addsubImmWord sf op S sh imm12 rn rd).extractLsb' 0 5 = rd := by
  unfold addsubImmWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_31_1 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 31 1 = sf := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubRegWord_30_1 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 30 1 = op := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubRegWord_29_1 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 29 1 = S := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubRegWord_25_4 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 25 4 = 0b0101#4 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases hc with rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_24_5 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 24 5 = 0b01011#5 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_22_2 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 22 2 = 0b00#2 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 := by omega
  rcases hc with rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_21_1 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 21 1 = 0b0#1 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_addsubRegWord_21_8 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 21 8 = 0b01011000#8 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_21_4 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 21 4 = 0b1000#4 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases hc with rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_21_6 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 21 6 = 0b011000#6 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_21_7 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 21 7 = 0b1011000#7 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_23_6 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 23 6 = 0b010110#6 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_23_5 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 23 5 = 0b10110#5 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_16_5 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 16 5 = rm := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_10_6 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 10 6 = 0b000000#6 := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_5_5 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 5 5 = rn := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_addsubRegWord_0_5 (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    (addsubRegWord sf op S rm rn rd).extractLsb' 0 5 = rd := by
  unfold addsubRegWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_31_1 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 31 1 = sf := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_orrWord_29_2 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 29 2 = 0b01#2 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 := by omega
  rcases hc with rfl | rfl <;> simp

@[simp] theorem g_orrWord_25_4 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 25 4 = 0b0101#4 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases hc with rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_24_5 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 24 5 = 0b01010#5 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_22_2 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 22 2 = 0b00#2 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 := by omega
  rcases hc with rfl | rfl <;> simp

@[simp] theorem g_orrWord_21_1 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 21 1 = 0b0#1 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_orrWord_21_8 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 21 8 = 0b01010000#8 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_21_4 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 21 4 = 0b0000#4 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases hc with rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_21_6 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 21 6 = 0b010000#6 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_21_7 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 21 7 = 0b1010000#7 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_23_6 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 23 6 = 0b010100#6 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_16_5 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 16 5 = rm := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_10_6 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 10 6 = 0b000000#6 := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_5_5 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 5 5 = rn := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_orrWord_0_5 (sf : BitVec 1) (rm rn rd : BitVec 5) :
    (orrWord sf rm rn rd).extractLsb' 0 5 = rd := by
  unfold orrWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_movWideWord_31_1 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 31 1 = sf := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 := by omega
  rcases hc with rfl <;> simp

@[simp] theorem g_movWideWord_29_2 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 29 2 = opc := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 := by omega
  rcases hc with rfl | rfl <;> simp

@[simp] theorem g_movWideWord_25_4 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 25 4 = 0b1001#4 := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases hc with rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_movWideWord_24_5 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 24 5 = 0b10010#5 := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_movWideWord_23_6 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 23 6 = 0b100101#6 := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_movWideWord_21_2 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 21 2 = hw := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 := by omega
  rcases hc with rfl | rfl <;> simp

@[simp] theorem g_movWideWord_5_16 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 5 16 = imm16 := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨ i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp

@[simp] theorem g_movWideWord_0_5 (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    (movWideWord sf opc hw imm16 rd).extractLsb' 0 5 = rd := by
  unfold movWideWord
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_extractLsb', BitVec.getLsbD_append]
  have hc : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases hc with rfl | rfl | rfl | rfl | rfl <;> simp


theorem z64' (imm12 : BitVec 12) : (0#52 ++ imm12 : BitVec 64) = imm12.zeroExtend 64 := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_append]; simp; omega

/-! ## Decoding with the upstream LNSym decoder -/

theorem decodeAddsubImm (sf op S sh : BitVec 1) (imm12 : BitVec 12) (rn rd : BitVec 5) :
    decode_raw_inst (addsubImmWord sf op S sh imm12 rn rd) =
      some (DPI (Add_sub_imm {sf := sf, op := op, S := S, sh := sh, imm12 := imm12, Rn := rn, Rd := rd})) := by
  unfold decode_raw_inst decode_data_proc_imm
  dsimp only
  simp only [g_addsubImmWord_31_1, g_addsubImmWord_30_1, g_addsubImmWord_29_1,
    g_addsubImmWord_25_4, g_addsubImmWord_23_6, g_addsubImmWord_22_1, g_addsubImmWord_10_12,
    g_addsubImmWord_5_5, g_addsubImmWord_0_5]
  simp

theorem decodeAddsubReg (sf op S : BitVec 1) (rm rn rd : BitVec 5) :
    decode_raw_inst (addsubRegWord sf op S rm rn rd) =
      some (DPR (Add_sub_shifted_reg {sf := sf, op := op, S := S, shift := 0#2, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) := by
  unfold decode_raw_inst decode_data_proc_reg
  dsimp only
  simp only [g_addsubRegWord_31_1, g_addsubRegWord_30_1, g_addsubRegWord_29_1,
    g_addsubRegWord_25_4, g_addsubRegWord_24_5, g_addsubRegWord_22_2, g_addsubRegWord_21_1,
    g_addsubRegWord_21_8, g_addsubRegWord_21_4, g_addsubRegWord_21_6, g_addsubRegWord_21_7,
    g_addsubRegWord_23_6, g_addsubRegWord_23_5, g_addsubRegWord_16_5, g_addsubRegWord_10_6,
    g_addsubRegWord_5_5, g_addsubRegWord_0_5]
  simp

theorem decodeOrr (sf : BitVec 1) (rm rn rd : BitVec 5) :
    decode_raw_inst (orrWord sf rm rn rd) =
      some (DPR (Logical_shifted_reg {sf := sf, opc := 1#2, shift := 0#2, N := 0#1, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) := by
  unfold decode_raw_inst decode_data_proc_reg
  dsimp only
  simp only [g_orrWord_31_1, g_orrWord_29_2, g_orrWord_25_4, g_orrWord_24_5, g_orrWord_22_2, g_orrWord_21_1,
    g_orrWord_21_8, g_orrWord_21_4, g_orrWord_21_6, g_orrWord_21_7, g_orrWord_23_6,
    g_orrWord_16_5, g_orrWord_10_6, g_orrWord_5_5, g_orrWord_0_5]
  simp

theorem decodeMovWide (sf : BitVec 1) (opc : BitVec 2) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5) :
    decode_raw_inst (movWideWord sf opc hw imm16 rd) =
      some (DPI (Move_wide_imm {sf := sf, opc := opc, hw := hw, imm16 := imm16, Rd := rd})) := by
  unfold decode_raw_inst decode_data_proc_imm
  dsimp only
  simp only [g_movWideWord_31_1, g_movWideWord_29_2, g_movWideWord_24_5, g_movWideWord_25_4, g_movWideWord_23_6,
    g_movWideWord_21_2, g_movWideWord_5_16, g_movWideWord_0_5]
  simp


/-! ## Executing with the upstream LNSym semantics -/

theorem peel' (n m : Nat) (x : BitVec n) (y : BitVec m) (start len : Nat)
    (h : m ≤ start) :
    (x ++ y).extractLsb' start len = x.extractLsb' (start - m) len :=
  BitVec.extractLsb'_append_left_of_le h x y

theorem exec_addsubImm_add (s : ArmState) (rd rn : BitVec 5) (imm12 : BitVec 12)
    (h : rd ≠ 31#5) (hrn : rn ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPI (Add_sub_imm {sf := 1#1, op := 0#1, S := 0#1, sh := 0#1, imm12 := imm12, Rn := rn, Rd := rd})) s) =
      if q = rd then read_gpr_zr 64 rn s + imm12.zeroExtend 64 else read_gpr 64 q s := by
  by_cases hq : q = rd
  · subst hq
    simp [exec_inst, DPI.exec_add_sub_imm, write_gpr_zr, write_gpr, read_gpr, read_gpr_zr,
      state_simp_rules, h, hrn, z64', fst_AddWithCarry_eq_add, BitVec.add_comm]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPI.exec_add_sub_imm, write_gpr_zr, write_gpr, read_gpr, read_gpr_zr,
      state_simp_rules, h, hq, hne, hpc, z64', fst_AddWithCarry_eq_add]

theorem exec_addsubImm_sub (s : ArmState) (rd rn : BitVec 5) (imm12 : BitVec 12)
    (h : rd ≠ 31#5) (hrn : rn ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPI (Add_sub_imm {sf := 1#1, op := 1#1, S := 0#1, sh := 0#1, imm12 := imm12, Rn := rn, Rd := rd})) s) =
      if q = rd then read_gpr_zr 64 rn s - imm12.zeroExtend 64 else read_gpr 64 q s := by
  by_cases hq : q = rd
  · subst hq
    simp [exec_inst, DPI.exec_add_sub_imm, write_gpr_zr, write_gpr, read_gpr, read_gpr_zr,
      state_simp_rules, h, hrn, z64', fst_AddWithCarry_eq_sub_neg, show ~~~(~~~(imm12.zeroExtend 64)) = imm12.zeroExtend 64 from by simp]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPI.exec_add_sub_imm, write_gpr_zr, write_gpr, read_gpr,
      state_simp_rules, h, hq, hne, hpc, z64']

theorem shift_reg_zero (x : BitVec 64) : shift_reg x .LSL 0#6 = x := by
  simp [shift_reg]

theorem decode0_00 : decode_shift 0#2 = .LSL := rfl

theorem exec_addsubReg_add (s : ArmState) (rd rn rm : BitVec 5)
    (hrd : rd ≠ 31#5) (hrn : rn ≠ 31#5) (hrm : rm ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPR (Add_sub_shifted_reg {sf := 1#1, op := 0#1, S := 0#1, shift := 0#2, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) s) =
      if q = rd then read_gpr_zr 64 rn s + read_gpr_zr 64 rm s else read_gpr 64 q s := by
  by_cases hq : q = rd
  · subst hq
    have hq0 : q ≠ 31#5 := hrd
    simp [exec_inst, DPR.exec_add_sub_shifted_reg, decode_shift, decode0_00, shift_reg_zero,
      write_gpr_zr, write_gpr, read_gpr, read_gpr_zr, state_simp_rules, hrd, hq0, hrn, hrm, fst_AddWithCarry_eq_add]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPR.exec_add_sub_shifted_reg, decode_shift, decode0_00, shift_reg_zero,
      write_gpr_zr, write_gpr, read_gpr, read_gpr_zr, state_simp_rules, hrd, hq, hne, hpc, hrn, hrm]

theorem exec_addsubReg_sub (s : ArmState) (rd rn rm : BitVec 5)
    (hrd : rd ≠ 31#5) (hrn : rn ≠ 31#5) (hrm : rm ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPR (Add_sub_shifted_reg {sf := 1#1, op := 1#1, S := 0#1, shift := 0#2, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) s) =
      if q = rd then read_gpr_zr 64 rn s - read_gpr_zr 64 rm s else read_gpr 64 q s := by
  have hnn : ~~~(~~~(read_gpr_zr 64 rm s)) = read_gpr_zr 64 rm s := by simp
  by_cases hq : q = rd
  · subst hq
    simp [exec_inst, DPR.exec_add_sub_shifted_reg, decode_shift, decode0_00, shift_reg_zero,
      write_gpr_zr, write_gpr, read_gpr, read_gpr_zr, state_simp_rules, hrd, hrn, hrm,
      fst_AddWithCarry_eq_sub_neg, hnn]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPR.exec_add_sub_shifted_reg, decode_shift, decode0_00, shift_reg_zero,
      write_gpr_zr, write_gpr, read_gpr, read_gpr_zr, state_simp_rules, hrd, hq, hne, hpc, hrn, hrm]

theorem exec_orr (s : ArmState) (rd rn rm : BitVec 5)
    (hrd : rd ≠ 31#5) (hrn : rn ≠ 31#5) (hrm : rm ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPR (Logical_shifted_reg {sf := 1#1, opc := 1#2, shift := 0#2, N := 0#1, Rm := rm, imm6 := 0#6, Rn := rn, Rd := rd})) s) =
      if q = rd then read_gpr_zr 64 rn s ||| read_gpr_zr 64 rm s else read_gpr 64 q s := by
  have hop : DPR.decode_op 1#2 0#1 = LogicalShiftedRegType.ORR := rfl
  by_cases hq : q = rd
  · subst hq
    simp [exec_inst, DPR.exec_logical_shifted_reg, hop, DPR.exec_logical_shifted_reg_op,
      decode_shift, shift_reg, write_gpr_zr, write_gpr, read_gpr, read_gpr_zr, state_simp_rules,
      hrd, hrn, hrm]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPR.exec_logical_shifted_reg, hop, DPR.exec_logical_shifted_reg_op,
      decode_shift, shift_reg, write_gpr_zr, write_gpr, read_gpr, read_gpr_zr, state_simp_rules,
      hrd, hq, hne, hpc, hrn, hrm]


/-! ## End-to-end refinement: emitted A64 word decodes and steps to bpflean ALU64 -/

/-- Neutral instruction used as `Option` fallback; the decode lemmas below prove it is never taken. -/
def armDefault : ArmInst :=
  DPI (Move_wide_imm {sf := 1#1, opc := 0#2, hw := 0#2, imm16 := 0#16, Rd := 31#5})


theorem emit_decode_addsubImm_add (d rn : Bpf.Reg) (imm : BitVec 12) :
    decode_raw_inst (emitAddsubImm 0b00#2 (mapReg d) (mapReg rn) imm) =
      some (DPI (Add_sub_imm {sf := 1#1, op := 0#1, S := 0#1, sh := 0#1, imm12 := imm, Rn := mapReg rn, Rd := mapReg d})) := by
  rw [emitAddsubImm_eq]; exact decodeAddsubImm 1#1 0#1 0#1 0#1 imm (mapReg rn) (mapReg d)

theorem emit_decode_addsubImm_sub (d rn : Bpf.Reg) (imm : BitVec 12) :
    decode_raw_inst (emitAddsubImm 0b10#2 (mapReg d) (mapReg rn) imm) =
      some (DPI (Add_sub_imm {sf := 1#1, op := 1#1, S := 0#1, sh := 0#1, imm12 := imm, Rn := mapReg rn, Rd := mapReg d})) := by
  rw [emitAddsubImm_eq]; exact decodeAddsubImm 1#1 1#1 0#1 0#1 imm (mapReg rn) (mapReg d)

theorem emit_decode_addsubReg_add (d rm rn : Bpf.Reg) :
    decode_raw_inst (emitAddsubReg 0b00#2 (mapReg d) (mapReg rn) (mapReg rm)) =
      some (DPR (Add_sub_shifted_reg {sf := 1#1, op := 0#1, S := 0#1, shift := 0#2, Rm := mapReg rm, imm6 := 0#6, Rn := mapReg rn, Rd := mapReg d})) := by
  rw [emitAddsubReg_eq]; exact decodeAddsubReg 1#1 0#1 0#1 (mapReg rm) (mapReg rn) (mapReg d)

theorem emit_decode_addsubReg_sub (d rm rn : Bpf.Reg) :
    decode_raw_inst (emitAddsubReg 0b10#2 (mapReg d) (mapReg rn) (mapReg rm)) =
      some (DPR (Add_sub_shifted_reg {sf := 1#1, op := 1#1, S := 0#1, shift := 0#2, Rm := mapReg rm, imm6 := 0#6, Rn := mapReg rn, Rd := mapReg d})) := by
  rw [emitAddsubReg_eq]; exact decodeAddsubReg 1#1 1#1 0#1 (mapReg rm) (mapReg rn) (mapReg d)

theorem emit_decode_orr (d rm rn : Bpf.Reg) :
    decode_raw_inst (emitOrrReg (mapReg d) (mapReg rn) (mapReg rm)) =
      some (DPR (Logical_shifted_reg {sf := 1#1, opc := 1#2, shift := 0#2, N := 0#1, Rm := mapReg rm, imm6 := 0#6, Rn := mapReg rn, Rd := mapReg d})) := by
  rw [emitOrrReg_eq]; exact decodeOrr 1#1 (mapReg rm) (mapReg rn) (mapReg d)

/-- The eBPF ALU64 `add imm` instruction, with source `r1`, refines to the
`emit_addsub_immediate(AS_ADD)` word under `Bpf.Semantics.step`. -/
theorem arm_add_imm_step_eq (s : ArmState) (d : Bpf.Reg) (imm : BitVec 12) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitAddsubImm 0b00#2 (mapReg d) (mapReg d) imm)).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .add (read_gpr_zr 64 q s) (imm.zeroExtend 64)
      else read_gpr 64 q s := by
  rw [emit_decode_addsubImm_add]
  simp only [Option.getD_some]
  have hd := mapReg_ne_zr d
  rw [exec_addsubImm_add s (mapReg d) (mapReg d) imm hd hd q]
  by_cases hq : q = mapReg d
  · have h1 : Bpf.Semantics.evalAlu .w64 .add (read_gpr_zr 64 q s) (imm.zeroExtend 64) =
        read_gpr_zr 64 q s + imm.zeroExtend 64 := by
      simp [Bpf.Semantics.evalAlu, Bpf.Width.bits]
      rfl
    rw [h1, hq]
  · simp [hq]

/-- The eBPF ALU64 `sub imm` instruction refines to
`emit_addsub_immediate(AS_SUB)`. -/
theorem arm_sub_imm_step_eq (s : ArmState) (d : Bpf.Reg) (imm : BitVec 12) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitAddsubImm 0b10#2 (mapReg d) (mapReg d) imm)).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .sub (read_gpr_zr 64 q s) (imm.zeroExtend 64)
      else read_gpr 64 q s := by
  rw [emit_decode_addsubImm_sub]
  simp only [Option.getD_some]
  have hd := mapReg_ne_zr d
  rw [exec_addsubImm_sub s (mapReg d) (mapReg d) imm hd hd q]
  by_cases hq : q = mapReg d
  · have h1 : Bpf.Semantics.evalAlu .w64 .sub (read_gpr_zr 64 q s) (imm.zeroExtend 64) =
        read_gpr_zr 64 q s - imm.zeroExtend 64 := by
      simp [Bpf.Semantics.evalAlu, Bpf.Width.bits]
      rfl
    rw [h1, hq]
  · simp [hq]

/-- The eBPF ALU64 `add reg` forms refine to `emit_addsub_register(AS_ADD)`. -/
theorem arm_add_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitAddsubReg 0b00#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .add (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  rw [emit_decode_addsubReg_add]
  simp only [Option.getD_some]
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  rw [exec_addsubReg_add s (mapReg d) (mapReg d) (mapReg rm) hd hd hrm q]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, read_gpr_zr, hrm]
    try rfl
  · simp [hq]

/-- The eBPF ALU64 `sub reg` forms refine to `emit_addsub_register(AS_SUB)`. -/
theorem arm_sub_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitAddsubReg 0b10#2 (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .sub (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  rw [emit_decode_addsubReg_sub]
  simp only [Option.getD_some]
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  rw [exec_addsubReg_sub s (mapReg d) (mapReg d) (mapReg rm) hd hd hrm q]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, read_gpr_zr, hrm]
    try rfl
  · simp [hq]

/-- The eBPF ALU64 `or reg` forms refine to `emit_logical_register(LOG_ORR)`. -/
theorem arm_or_reg_step_eq (s : ArmState) (d rm : Bpf.Reg) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitOrrReg (mapReg d) (mapReg d) (mapReg rm))).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w64 .or (read_gpr_zr 64 q s) (read_gpr_zr 64 (mapReg rm) s)
      else read_gpr 64 q s := by
  rw [emit_decode_orr]
  simp only [Option.getD_some]
  have hd := mapReg_ne_zr d
  have hrm := mapReg_ne_zr rm
  rw [exec_orr s (mapReg d) (mapReg d) (mapReg rm) hd hd hrm q]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, read_gpr_zr, hrm]
    try rfl
  · simp [hq]


/-- `movz` emitted by `emit_movewide_immediate` (`opc = 10`) decodes and
executes: the destination gets `partInstall` of the 16-bit immediate at
`hw * 16` into zero, i.e. `imm16.zeroExtend 64 <<< (16 * hw)`. -/
theorem arm_movz_step_eq (s : ArmState) (d : Bpf.Reg) (hw : BitVec 2)
    (imm16 : BitVec 16) (q : BitVec 5) :
    read_gpr 64 q
      (exec_inst ((decode_raw_inst (emitMovz hw imm16 (mapReg d))).getD armDefault) s) =
      if q = mapReg d then
        partInstall (hw ++ 0#4).toNat 16 imm16 0#64
      else read_gpr 64 q s := by
  rw [emitMovz_eq, decodeMovWide]
  simp only [Option.getD_some]
  have hd := mapReg_ne_zr d
  by_cases hq : q = mapReg d
  · subst hq
    simp [exec_inst, DPI.exec_move_wide_imm, write_gpr_zr, write_gpr, read_gpr, state_simp_rules, hd]
  · have hne : StateField.GPR q ≠ StateField.GPR (mapReg d) := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPI.exec_move_wide_imm, write_gpr_zr, write_gpr, state_simp_rules, hd, hq, hne, hpc]


/-- `movn` emitted by `emit_movewide_immediate` (`opc = 00`): destination is
the bitwise negation of the zero-filled `partInstall` immediate. -/
theorem movn_effect (s : ArmState) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5)
    (h : rd ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPI (Move_wide_imm {sf := 1#1, opc := 0b00#2, hw := hw, imm16 := imm16, Rd := rd})) s) =
      if q = rd then ~~~(partInstall (hw ++ 0#4).toNat 16 imm16 0#64) else read_gpr 64 q s := by
  by_cases hq : q = rd
  · subst hq
    simp [exec_inst, DPI.exec_move_wide_imm, write_gpr_zr, write_gpr, read_gpr, h, state_simp_rules]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPI.exec_move_wide_imm, write_gpr_zr, write_gpr, state_simp_rules, h, hq, hne, hpc]

theorem arm_movn_step_eq (s : ArmState) (d : Bpf.Reg) (hw : BitVec 2)
    (imm16 : BitVec 16) (q : BitVec 5) :
    read_gpr 64 q
      (exec_inst ((decode_raw_inst (emitMovn hw imm16 (mapReg d))).getD armDefault) s) =
      if q = mapReg d then ~~~(partInstall (hw ++ 0#4).toNat 16 imm16 0#64)
      else read_gpr 64 q s := by
  rw [emitMovn_eq, decodeMovWide]
  simp only [Option.getD_some]
  exact movn_effect s hw imm16 (mapReg d) (mapReg_ne_zr d) q


theorem movk_effect (s : ArmState) (hw : BitVec 2) (imm16 : BitVec 16) (rd : BitVec 5)
    (h : rd ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPI (Move_wide_imm {sf := 1#1, opc := 0b11#2, hw := hw, imm16 := imm16, Rd := rd})) s) =
      if q = rd then partInstall (hw ++ 0#4).toNat 16 imm16 (read_gpr_zr 64 rd s) else read_gpr 64 q s := by
  by_cases hq : q = rd
  · subst hq
    simp [exec_inst, DPI.exec_move_wide_imm, write_gpr_zr, write_gpr, read_gpr, read_gpr_zr, h, state_simp_rules]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp [exec_inst, DPI.exec_move_wide_imm, write_gpr_zr, write_gpr, state_simp_rules, h, hq, hne, hpc]

/-- `movk` emitted by `emit_movewide_immediate`: patches the 16-bit immediate into
the destination register at `hw * 16`, keeping the other bits. -/
theorem arm_movk_step_eq (s : ArmState) (d : Bpf.Reg) (hw : BitVec 2) (imm16 : BitVec 16)
    (q : BitVec 5) :
    read_gpr 64 q
      (exec_inst ((decode_raw_inst (emitMovk hw imm16 (mapReg d))).getD armDefault) s) =
      if q = mapReg d then partInstall (hw ++ 0#4).toNat 16 imm16 (read_gpr_zr 64 (mapReg d) s)
      else read_gpr 64 q s := by
  rw [emitMovk_eq, decodeMovWide]
  simp only [Option.getD_some]
  exact movk_effect s hw imm16 (mapReg d) (mapReg_ne_zr d) q

theorem z32 (imm12 : BitVec 12) : (0#52 ++ imm12 : BitVec 64).setWidth 32 = imm12.setWidth 32 := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_setWidth, hi, decide_true, Bool.true_and, BitVec.getLsbD_append]
  by_cases h : i < 12
  · simp [h]
  · simp [h, show i - 12 < 20 by omega, BitVec.getLsbD_of_ge imm12 i (by omega)]

theorem a32 (s : ArmState) (rd rn : BitVec 5) (imm12 : BitVec 12)
    (h : rd ≠ 31#5) (hrn : rn ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPI (Add_sub_imm {sf := 0#1, op := 0#1, S := 0#1, sh := 0#1, imm12 := imm12, Rn := rn, Rd := rd})) s) =
      if q = rd then (read_gpr_zr 32 rn s + imm12.setWidth 32).setWidth 64
      else read_gpr 64 q s := by
  by_cases hq : q = rd
  · subst hq
    simp only [exec_inst, DPI.exec_add_sub_imm]
    have h0 : ¬ ((0#1 : BitVec 1) = 1#1) := by decide
    have h1 : ((0#1 : BitVec 1) = 1#1) = (False) := by decide
    have h30 : (if (0#1 : BitVec 1) = 1#1 then (64:Nat) else 32) = 32 := by decide
    simp [h0, h1, h30, h, z32, fst_AddWithCarry_eq_add, BitVec.zeroExtend_eq_setWidth]
    have hW : read_gpr 64 q (write_gpr_zr 32 q (read_gpr 32 rn s + setWidth 32 imm12) (write_pc (read_pc s + 4#64) s)) =
        (read_gpr 32 rn s + setWidth 32 imm12).setWidth 64 := by
      have hsw : ∀ (x : BitVec 32), x.setWidth 32 = x := fun x => BitVec.setWidth_eq x
      simp [read_gpr, write_gpr_zr, write_gpr, h, state_simp_rules]
    rw [hW]
    congr 1
    simp [read_gpr_zr, hrn]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp only [exec_inst, DPI.exec_add_sub_imm]
    have h0 : ¬ ((0#1 : BitVec 1) = 1#1) := by decide
    have h1 : ((0#1 : BitVec 1) = 1#1) = (False) := by decide
    have h30 : (if (0#1 : BitVec 1) = 1#1 then (64:Nat) else 32) = 32 := by decide
    simp [h0, h1, h30, h, hq, z32, fst_AddWithCarry_eq_add, BitVec.zeroExtend_eq_setWidth,
      read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hne, hpc]

theorem a32_sub (s : ArmState) (rd rn : BitVec 5) (imm12 : BitVec 12)
    (h : rd ≠ 31#5) (hrn : rn ≠ 31#5) (q : BitVec 5) :
    read_gpr 64 q (exec_inst (DPI (Add_sub_imm {sf := 0#1, op := 1#1, S := 0#1, sh := 0#1, imm12 := imm12, Rn := rn, Rd := rd})) s) =
      if q = rd then (read_gpr_zr 32 rn s - imm12.setWidth 32).setWidth 64
      else read_gpr 64 q s := by
  by_cases hq : q = rd
  · subst hq
    simp only [exec_inst, DPI.exec_add_sub_imm]
    have h0 : ¬ ((0#1 : BitVec 1) = 1#1) := by decide
    have h1 : ((0#1 : BitVec 1) = 1#1) = (False) := by decide
    have h30 : (if (0#1 : BitVec 1) = 1#1 then (64:Nat) else 32) = 32 := by decide
    simp [h0, h1, h30, h, z32, fst_AddWithCarry_eq_sub_neg, BitVec.zeroExtend_eq_setWidth,
      show ~~~(~~~(imm12.setWidth 32)) = imm12.setWidth 32 from by simp]
    have hW : read_gpr 64 q (write_gpr_zr 32 q (read_gpr 32 rn s - setWidth 32 imm12) (write_pc (read_pc s + 4#64) s)) =
        (read_gpr 32 rn s - setWidth 32 imm12).setWidth 64 := by
      simp [read_gpr, write_gpr_zr, write_gpr, h, state_simp_rules]
    rw [hW]
    congr 1
    simp [read_gpr_zr, hrn]
  · have hne : StateField.GPR q ≠ StateField.GPR rd := by
      intro he; exact hq (StateField.GPR.inj he)
    have hpc : StateField.GPR q ≠ StateField.PC := by intro he; cases he
    simp only [exec_inst, DPI.exec_add_sub_imm]
    have h0 : ¬ ((0#1 : BitVec 1) = 1#1) := by decide
    have h1 : ((0#1 : BitVec 1) = 1#1) = (False) := by decide
    have h30 : (if (0#1 : BitVec 1) = 1#1 then (64:Nat) else 32) = 32 := by decide
    simp [h0, h1, h30, h, hq, z32, fst_AddWithCarry_eq_sub_neg, BitVec.zeroExtend_eq_setWidth,
      read_gpr, read_gpr_zr, write_gpr_zr, write_gpr, state_simp_rules, hne, hpc]

/-- `emit_addsub_immediate` with `sixty_four = false`: bit 31 is 0. -/
def emitAddsubImm32 (op : BitVec 2) (rd rn : BitVec 5) (imm12 : BitVec 12) : BitVec 32 :=
  (op.setWidth 32 <<< 29) ||| 0x11000000#32 ||| (imm12.setWidth 32 <<< 10)
    ||| (rn.setWidth 32 <<< 5) ||| rd.setWidth 32

theorem emit32_eq (op : BitVec 2) (rd rn : BitVec 5) (imm12 : BitVec 12) :
    emitAddsubImm32 op rd rn imm12 =
      addsubImmWord 0#1 ((op >>> 1).setWidth 1) (op.setWidth 1) 0#1 imm12 rn rd := by
  unfold emitAddsubImm32 addsubImmWord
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

theorem zw32 (x : BitVec 12) :
    (x.setWidth 64).setWidth 32 = x.setWidth 32 := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp [BitVec.getLsbD_setWidth, hi]

theorem rgz32_eq (r : BitVec 5) (s : ArmState) :
    read_gpr_zr 32 r s = (read_gpr_zr 64 r s).setWidth 32 := by
  simp only [read_gpr_zr]
  by_cases h : r = 31#5
  · simp [h]
  · have hsw : (read_gpr 64 r s).setWidth 32 = read_gpr 32 r s := by
      simp [read_gpr]
    simp [h, hsw]

/-- ALU32 `add imm` refines to the `sixty_four = false` `emit_addsub_immediate`
word: the destination becomes the 64-bit zero-extension of the 32-bit sum,
matching `Bpf.Semantics.evalAlu .w32 .add`. -/
theorem arm_add32_imm_step_eq (s : ArmState) (d : Bpf.Reg) (imm : BitVec 12) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitAddsubImm32 0b00#2 (mapReg d) (mapReg d) imm)).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w32 .add (read_gpr_zr 64 q s) (imm.zeroExtend 64)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hsq : (0b00#2 >>> 1).setWidth 1 = 0#1 := by decide
  have hsq2 : (0b00#2).setWidth 1 = 0#1 := by decide
  rw [emit32_eq, hsq, hsq2]
  have hdec := decodeAddsubImm 0#1 0#1 0#1 0#1 imm (mapReg d) (mapReg d)
  rw [hdec]
  simp only [Option.getD_some]
  rw [a32 s (mapReg d) (mapReg d) imm hd hd q]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp only [ite_true, Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits,
      BitVec.zeroExtend_eq_setWidth]
    rw [rgz32_eq, show imm.setWidth 64 = imm.zeroExtend 64 from BitVec.zeroExtend_eq_setWidth]
    simp only [zw32]
    rfl
  · simp [hq]

/-- ALU32 `sub imm` refines to the `sixty_four = false` `emit_addsub_immediate` word. -/
theorem arm_sub32_imm_step_eq (s : ArmState) (d : Bpf.Reg) (imm : BitVec 12) (q : BitVec 5) :
    read_gpr 64 q (exec_inst ((decode_raw_inst (emitAddsubImm32 0b10#2 (mapReg d) (mapReg d) imm)).getD armDefault) s) =
      if q = mapReg d then
        Bpf.Semantics.evalAlu .w32 .sub (read_gpr_zr 64 q s) (imm.zeroExtend 64)
      else read_gpr 64 q s := by
  have hd := mapReg_ne_zr d
  have hsq : (0b10#2 >>> 1).setWidth 1 = 1#1 := by decide
  have hsq2 : (0b10#2).setWidth 1 = 0#1 := by decide
  rw [emit32_eq, hsq, hsq2]
  have hdec := decodeAddsubImm 0#1 1#1 0#1 0#1 imm (mapReg d) (mapReg d)
  rw [hdec]
  simp only [Option.getD_some]
  rw [a32_sub s (mapReg d) (mapReg d) imm hd hd q]
  by_cases hq : q = mapReg d
  · rw [hq]
    simp only [ite_true, Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits,
      BitVec.zeroExtend_eq_setWidth]
    rw [rgz32_eq, show imm.setWidth 64 = imm.zeroExtend 64 from BitVec.zeroExtend_eq_setWidth]
    simp only [zw32]
    rfl
  · simp [hq]

end UbpfVerify.Arm64
