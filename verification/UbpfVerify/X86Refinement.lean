import X86.Semantics
import Bpf.Semantics

/-!
# x86-64 JIT refinement against x86lean and bpflean

The JIT helpers in `vm/ubpf_jit_x86_64.c` emit bytes through `emit_bytes`:
`emit_alu64` emits `REX.W`, the opcode, and a ModR/M reg-reg byte.  The
register map is `register_map` (System V branch):
`r0=RAX r1=RDI r2=RSI r3=RDX r4=R10 r5=R8 r6=RBX r7=R12 r8=R13 r9=R14 r10=R15`.

The restricted byte decoder below covers those exact forms and is cross-checked
against `objdump`/`llvm-mc` on the recorded vectors in
`verification/docs/encoding-vectors.txt`.  Each decoded `X86.Instr` is executed
by `X86.step` and shown to agree with `Bpf.Semantics` on the 64-bit register
file.
-/

namespace UbpfVerify.X86_64

open X86

/-- `register_map` of `vm/ubpf_jit_x86_64.c` (System V). -/
def mapReg : Bpf.Reg → GPR
  | .r0 => .rax
  | .r1 => .rdi
  | .r2 => .rsi
  | .r3 => .rdx
  | .r4 => .r10
  | .r5 => .r8
  | .r6 => .rbx
  | .r7 => .r12
  | .r8 => .r13
  | .r9 => .r14
  | .r10 => .r15

theorem mapReg_inj {a b : Bpf.Reg} (h : mapReg a = mapReg b) : a = b := by
  cases a <;> cases b <;> simp_all [mapReg]

/-- The `emit_alu64` REX.W prefix byte: `0x40 | W | R | X | B` with W=1. -/
def rexByte (src dst : GPR) : UInt8 :=
  (0x48 : UInt8) ||| (((src.index.val / 8).toUInt8) <<< 2) ||| (dst.index.val / 8).toUInt8

/-- The `emit_modrm_reg2reg` byte: `0xC0 | (reg & 7) << 3 | (rm & 7)`. -/
def modrmByte (src dst : GPR) : UInt8 :=
  (0xC0 : UInt8) ||| (((src.index.val % 8).toUInt8) <<< 3) ||| (dst.index.val % 8).toUInt8

/-- `emit_alu64` byte stream: `[REX.W, op, ModRM]`. -/
def alu64Bytes (op : UInt8) (src dst : GPR) : List UInt8 :=
  [rexByte src dst, op, modrmByte src dst]

theorem rex_is_w (src dst : GPR) : rexByte src dst &&& 0xF8 = (0x48 : UInt8) := by
  cases src <;> cases dst <;> rfl

theorem modrm_is_reg2reg (src dst : GPR) : modrmByte src dst &&& 0xC0 = (0xC0 : UInt8) := by
  cases src <;> cases dst <;> rfl

theorem decode_rex_src (src dst : GPR) :
    GPR.ofIndex (Fin.ofNat 16 ((((rexByte src dst) &&& 0x04) >>> 2).toNat * 8
      + (((modrmByte src dst) >>> 3) &&& 0x07).toNat)) = src := by
  cases src <;> cases dst <;> rfl

theorem decode_rex_dst (src dst : GPR) :
    GPR.ofIndex (Fin.ofNat 16 (((rexByte src dst) &&& 0x01).toNat * 8
      + ((modrmByte src dst) &&& 0x07).toNat)) = dst := by
  cases src <;> cases dst <;> rfl

/-- Restricted 3-byte decoder for `emit_alu64`. -/
def decodeAlu64 (bytes : List UInt8) : Option (X86.Instr × Nat) :=
  match bytes with
  | [rex, op, modrm] =>
    if rex &&& 0xF8 == 0x48 && (modrm &&& 0xC0 == 0xC0) then
      let src : GPR := GPR.ofIndex
        (Fin.ofNat 16 (((rex &&& 0x04) >>> 2).toNat * 8 + ((modrm >>> 3) &&& 0x07).toNat))
      let dst : GPR := GPR.ofIndex
        (Fin.ofNat 16 (((rex &&& 0x01).toNat * 8) + (modrm &&& 0x07).toNat))
      let mk : BinKind → X86.Instr := fun k => ⟨.bin k .q (.reg dst) (.reg src), 3⟩
      match op with
      | 0x01 => some (mk .add, 3)
      | 0x29 => some (mk .sub, 3)
      | 0x21 => some (mk .and, 3)
      | 0x09 => some (mk .or, 3)
      | 0x31 => some (mk .xor, 3)
      | 0x89 => some (⟨.mov .q (.reg dst) (.reg src), 3⟩, 3)
      | _ => none
    else none
  | _ => none

theorem decode_add (src dst : GPR) :
    decodeAlu64 (alu64Bytes 0x01 src dst) = some (⟨.bin .add .q (.reg dst) (.reg src), 3⟩, 3) := by
  unfold decodeAlu64 alu64Bytes
  dsimp only
  rw [rex_is_w, modrm_is_reg2reg, decode_rex_src, decode_rex_dst]
  simp

theorem decode_sub (src dst : GPR) :
    decodeAlu64 (alu64Bytes 0x29 src dst) = some (⟨.bin .sub .q (.reg dst) (.reg src), 3⟩, 3) := by
  unfold decodeAlu64 alu64Bytes
  dsimp only
  rw [rex_is_w, modrm_is_reg2reg, decode_rex_src, decode_rex_dst]
  simp

theorem decode_and (src dst : GPR) :
    decodeAlu64 (alu64Bytes 0x21 src dst) = some (⟨.bin .and .q (.reg dst) (.reg src), 3⟩, 3) := by
  unfold decodeAlu64 alu64Bytes
  dsimp only
  rw [rex_is_w, modrm_is_reg2reg, decode_rex_src, decode_rex_dst]
  simp

theorem decode_or (src dst : GPR) :
    decodeAlu64 (alu64Bytes 0x09 src dst) = some (⟨.bin .or .q (.reg dst) (.reg src), 3⟩, 3) := by
  unfold decodeAlu64 alu64Bytes
  dsimp only
  rw [rex_is_w, modrm_is_reg2reg, decode_rex_src, decode_rex_dst]
  simp

theorem decode_xor (src dst : GPR) :
    decodeAlu64 (alu64Bytes 0x31 src dst) = some (⟨.bin .xor .q (.reg dst) (.reg src), 3⟩, 3) := by
  unfold decodeAlu64 alu64Bytes
  dsimp only
  rw [rex_is_w, modrm_is_reg2reg, decode_rex_src, decode_rex_dst]
  simp

theorem decode_mov (src dst : GPR) :
    decodeAlu64 (alu64Bytes 0x89 src dst) = some (⟨.mov .q (.reg dst) (.reg src), 3⟩, 3) := by
  unfold decodeAlu64 alu64Bytes
  dsimp only
  rw [rex_is_w, modrm_is_reg2reg, decode_rex_src, decode_rex_dst]
  simp

def LiveCpu (s : Cpu) : Prop := s.ms = none

theorem step_add_reg_reg_q (s : Cpu) (r r' : GPR) (h : LiveCpu s) :
    step ⟨.bin .add .q (.reg r) (.reg r'), 3⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r)
          (Flags.addResult .q (s.getReg .q r) (s.getReg .q r'))),
        flags := Flags.add .q (s.getReg .q r) (s.getReg .q r') s.flags,
        rip := s.rip + BitVec.ofNat 64 3 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem]

theorem and_allOnes64 (x : BitVec 64) : x &&& (0xFFFFFFFFFFFFFFFF#64 : BitVec 64) = x := by
  have hm : (0xFFFFFFFFFFFFFFFF#64 : BitVec 64) = BitVec.allOnes 64 := by decide
  rw [hm, BitVec.and_allOnes]

/-- Read a mapped eBPF register out of an `X86.Cpu` (64-bit view). -/
def cpuReg (s : Cpu) (r : Bpf.Reg) : BitVec 64 := s.regs.get (mapReg r)

/-- `X86.step` for the decoded `add` form advances RIP by 3 and leaves the
mapped register file equal to `Bpf.Semantics.alu .add` on the operands. -/
theorem x86_add_step (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    (step ⟨.bin .add .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .add (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .add .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 ∧
    ∀ q : Bpf.Reg, mapReg q ≠ mapReg dst →
      (step ⟨.bin .add .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg q) =
        s.regs.get (mapReg q) := by
  have hs := step_add_reg_reg_q s (mapReg dst) (mapReg src) h
  refine ⟨?_, ?_, ?_⟩
  · rw [hs]
    simp [Bpf.Semantics.alu, Flags.addResult, Value.trunc, Value.writeView, Cpu.getReg, Size.mask,
      Regs.get_set_same, and_allOnes64, cpuReg, ite_false]
  · rw [hs]
  · intro q hq
    rw [hs]
    exact Regs.get_set_ne _ _ _ _ hq.symm


theorem step_bin_sub_q (s : Cpu) (r r' : GPR) (h : LiveCpu s) :
    step ⟨.bin .sub .q (.reg r) (.reg r'), 3⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r) (Flags.subResult .q (s.getReg .q r) (s.getReg .q r'))),
        flags := Flags.sub .q (s.getReg .q r) (s.getReg .q r') s.flags,
        rip := s.rip + BitVec.ofNat 64 3 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem]

theorem x86_sub_step (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    (step ⟨.bin .sub .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .sub (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .sub .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 ∧
    ∀ q : Bpf.Reg, mapReg q ≠ mapReg dst →
      (step ⟨.bin .sub .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg q) =
        s.regs.get (mapReg q) := by
  have hs := step_bin_sub_q s (mapReg dst) (mapReg src) h
  refine ⟨?_, ?_, ?_⟩
  · rw [hs]
    simp [Bpf.Semantics.alu, Flags.subResult, Value.trunc, Value.writeView, Cpu.getReg, Size.mask,
      Regs.get_set_same, and_allOnes64, cpuReg]
  · rw [hs]
  · intro q hq
    rw [hs]
    exact Regs.get_set_ne _ _ _ _ hq.symm

theorem step_bin_and_q (s : Cpu) (r r' : GPR) (h : LiveCpu s) :
    step ⟨.bin .and .q (.reg r) (.reg r'), 3⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r) (Value.trunc .q (s.getReg .q r &&& s.getReg .q r'))),
        flags := Flags.logic .q (Value.trunc .q (s.getReg .q r &&& s.getReg .q r')) (s.oracle.bits s.oracle.cursor) s.flags,
        oracle := { s.oracle with cursor := s.oracle.cursor + 1 },
        rip := s.rip + BitVec.ofNat 64 3 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem, Cpu.undefBit, Oracle.draw]

theorem x86_and_step (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    (step ⟨.bin .and .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .and (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .and .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 ∧
    ∀ q : Bpf.Reg, mapReg q ≠ mapReg dst →
      (step ⟨.bin .and .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg q) =
        s.regs.get (mapReg q) := by
  have hs := step_bin_and_q s (mapReg dst) (mapReg src) h
  refine ⟨?_, ?_, ?_⟩
  · rw [hs]
    simp [Bpf.Semantics.alu, Value.trunc, Value.writeView, Cpu.getReg, Size.mask,
      Regs.get_set_same, and_allOnes64, cpuReg]
  · rw [hs]
  · intro q hq
    rw [hs]
    exact Regs.get_set_ne _ _ _ _ hq.symm

theorem step_bin_or_q (s : Cpu) (r r' : GPR) (h : LiveCpu s) :
    step ⟨.bin .or .q (.reg r) (.reg r'), 3⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r) (Value.trunc .q (s.getReg .q r ||| s.getReg .q r'))),
        flags := Flags.logic .q (Value.trunc .q (s.getReg .q r ||| s.getReg .q r')) (s.oracle.bits s.oracle.cursor) s.flags,
        oracle := { s.oracle with cursor := s.oracle.cursor + 1 },
        rip := s.rip + BitVec.ofNat 64 3 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem, Cpu.undefBit, Oracle.draw]

theorem x86_or_step (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    (step ⟨.bin .or .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .or (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .or .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 ∧
    ∀ q : Bpf.Reg, mapReg q ≠ mapReg dst →
      (step ⟨.bin .or .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg q) =
        s.regs.get (mapReg q) := by
  have hs := step_bin_or_q s (mapReg dst) (mapReg src) h
  refine ⟨?_, ?_, ?_⟩
  · rw [hs]
    simp [Bpf.Semantics.alu, Value.trunc, Value.writeView, Cpu.getReg, Size.mask,
      Regs.get_set_same, and_allOnes64, cpuReg]
  · rw [hs]
  · intro q hq
    rw [hs]
    exact Regs.get_set_ne _ _ _ _ hq.symm

theorem step_bin_xor_q (s : Cpu) (r r' : GPR) (h : LiveCpu s) :
    step ⟨.bin .xor .q (.reg r) (.reg r'), 3⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r) (Value.trunc .q (s.getReg .q r ^^^ s.getReg .q r'))),
        flags := Flags.logic .q (Value.trunc .q (s.getReg .q r ^^^ s.getReg .q r')) (s.oracle.bits s.oracle.cursor) s.flags,
        oracle := { s.oracle with cursor := s.oracle.cursor + 1 },
        rip := s.rip + BitVec.ofNat 64 3 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem, Cpu.undefBit, Oracle.draw]

theorem x86_xor_step (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    (step ⟨.bin .xor .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .xor (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .xor .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 ∧
    ∀ q : Bpf.Reg, mapReg q ≠ mapReg dst →
      (step ⟨.bin .xor .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg q) =
        s.regs.get (mapReg q) := by
  have hs := step_bin_xor_q s (mapReg dst) (mapReg src) h
  refine ⟨?_, ?_, ?_⟩
  · rw [hs]
    simp [Bpf.Semantics.alu, Value.trunc, Value.writeView, Cpu.getReg, Size.mask,
      Regs.get_set_same, and_allOnes64, cpuReg]
  · rw [hs]
  · intro q hq
    rw [hs]
    exact Regs.get_set_ne _ _ _ _ hq.symm

theorem step_mov_q (s : Cpu) (r r' : GPR) (h : LiveCpu s) :
    step ⟨.mov .q (.reg r) (.reg r'), 3⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r) (s.getReg .q r')),
        rip := s.rip + BitVec.ofNat 64 3 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem]

theorem x86_mov_step (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    (step ⟨.mov .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .mov (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.mov .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 ∧
    ∀ q : Bpf.Reg, mapReg q ≠ mapReg dst →
      (step ⟨.mov .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg q) =
        s.regs.get (mapReg q) := by
  have hs := step_mov_q s (mapReg dst) (mapReg src) h
  refine ⟨?_, ?_, ?_⟩
  · rw [hs]
    simp [Bpf.Semantics.alu, Value.writeView, Cpu.getReg, Size.mask, Size.bits,
      Regs.get_set_same, and_allOnes64, cpuReg, ite_false]
  · rw [hs]
  · intro q hq
    rw [hs]
    exact Regs.get_set_ne _ _ _ _ hq.symm


/-- End-to-end byte-level refinement: decoding the `emit_alu64` bytes of the
eBPF `add reg` form yields an `X86.Instr` whose `X86.step` writes
`Bpf.Semantics.alu .add` into the mapped destination register. -/
theorem x86_add_bytes_refines (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    decodeAlu64 (alu64Bytes 0x01 (mapReg src) (mapReg dst)) =
      some (⟨.bin .add .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩, 3) ∧
    (step ⟨.bin .add .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .add (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .add .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 := by
  refine ⟨decode_add (mapReg src) (mapReg dst), ?_, ?_⟩
  · exact (x86_add_step s h src dst).1
  · exact (x86_add_step s h src dst).2.1

/-- End-to-end byte-level refinement: decoding the `emit_alu64` bytes of the
eBPF `sub reg` form yields an `X86.Instr` whose `X86.step` writes
`Bpf.Semantics.alu .sub` into the mapped destination register. -/
theorem x86_sub_bytes_refines (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    decodeAlu64 (alu64Bytes 0x29 (mapReg src) (mapReg dst)) =
      some (⟨.bin .sub .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩, 3) ∧
    (step ⟨.bin .sub .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .sub (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .sub .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 := by
  refine ⟨decode_sub (mapReg src) (mapReg dst), ?_, ?_⟩
  · exact (x86_sub_step s h src dst).1
  · exact (x86_sub_step s h src dst).2.1

/-- End-to-end byte-level refinement: decoding the `emit_alu64` bytes of the
eBPF `and reg` form yields an `X86.Instr` whose `X86.step` writes
`Bpf.Semantics.alu .and` into the mapped destination register. -/
theorem x86_and_bytes_refines (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    decodeAlu64 (alu64Bytes 0x21 (mapReg src) (mapReg dst)) =
      some (⟨.bin .and .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩, 3) ∧
    (step ⟨.bin .and .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .and (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .and .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 := by
  refine ⟨decode_and (mapReg src) (mapReg dst), ?_, ?_⟩
  · exact (x86_and_step s h src dst).1
  · exact (x86_and_step s h src dst).2.1

/-- End-to-end byte-level refinement: decoding the `emit_alu64` bytes of the
eBPF `or reg` form yields an `X86.Instr` whose `X86.step` writes
`Bpf.Semantics.alu .or` into the mapped destination register. -/
theorem x86_or_bytes_refines (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    decodeAlu64 (alu64Bytes 0x09 (mapReg src) (mapReg dst)) =
      some (⟨.bin .or .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩, 3) ∧
    (step ⟨.bin .or .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .or (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .or .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 := by
  refine ⟨decode_or (mapReg src) (mapReg dst), ?_, ?_⟩
  · exact (x86_or_step s h src dst).1
  · exact (x86_or_step s h src dst).2.1

/-- End-to-end byte-level refinement: decoding the `emit_alu64` bytes of the
eBPF `xor reg` form yields an `X86.Instr` whose `X86.step` writes
`Bpf.Semantics.alu .xor` into the mapped destination register. -/
theorem x86_xor_bytes_refines (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    decodeAlu64 (alu64Bytes 0x31 (mapReg src) (mapReg dst)) =
      some (⟨.bin .xor .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩, 3) ∧
    (step ⟨.bin .xor .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .xor (cpuReg s dst) (cpuReg s src) ∧
    (step ⟨.bin .xor .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).rip = s.rip + 3#64 := by
  refine ⟨decode_xor (mapReg src) (mapReg dst), ?_, ?_⟩
  · exact (x86_xor_step s h src dst).1
  · exact (x86_xor_step s h src dst).2.1

/-- End-to-end byte-level refinement for `mov` (`emit_mov` emits `0x89`). -/
theorem x86_mov_bytes_refines (s : Cpu) (h : LiveCpu s) (src dst : Bpf.Reg) :
    decodeAlu64 (alu64Bytes 0x89 (mapReg src) (mapReg dst)) =
      some (⟨.mov .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩, 3) ∧
    (step ⟨.mov .q (.reg (mapReg dst)) (.reg (mapReg src)), 3⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.alu .mov (cpuReg s dst) (cpuReg s src) := by
  refine ⟨decode_mov (mapReg src) (mapReg dst), ?_⟩
  exact (x86_mov_step s h src dst).1


/-! ## Immediate ALU64 forms (`emit_alu64_imm32`, `emit_mov_imm`) -/

/-- `X86.step` for the immediate ALU64 `add` form (`REX.W 0x81 /0 imm32`). -/
theorem step_bin_add_imm_q (s : Cpu) (r : GPR) (v : BitVec 64) (h : LiveCpu s) :
    step ⟨.bin .add .q (.reg r) (.imm v), 7⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r)
          (Flags.addResult .q (s.getReg .q r) (Value.trunc .q v))),
        flags := Flags.add .q (s.getReg .q r) (Value.trunc .q v) s.flags,
        rip := s.rip + BitVec.ofNat 64 7 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem]

theorem step_bin_sub_imm_q (s : Cpu) (r : GPR) (v : BitVec 64) (h : LiveCpu s) :
    step ⟨.bin .sub .q (.reg r) (.imm v), 7⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r)
          (Flags.subResult .q (s.getReg .q r) (Value.trunc .q v))),
        flags := Flags.sub .q (s.getReg .q r) (Value.trunc .q v) s.flags,
        rip := s.rip + BitVec.ofNat 64 7 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem]

theorem step_bin_and_imm_q (s : Cpu) (r : GPR) (v : BitVec 64) (h : LiveCpu s) :
    step ⟨.bin .and .q (.reg r) (.imm v), 7⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r)
          (Value.trunc .q (s.getReg .q r &&& Value.trunc .q v))),
        flags := Flags.logic .q (Value.trunc .q (s.getReg .q r &&& Value.trunc .q v))
          (s.oracle.bits s.oracle.cursor) s.flags,
        oracle := { s.oracle with cursor := s.oracle.cursor + 1 },
        rip := s.rip + BitVec.ofNat 64 7 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem, Cpu.undefBit, Oracle.draw]

theorem step_bin_or_imm_q (s : Cpu) (r : GPR) (v : BitVec 64) (h : LiveCpu s) :
    step ⟨.bin .or .q (.reg r) (.imm v), 7⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r)
          (Value.trunc .q (s.getReg .q r ||| Value.trunc .q v))),
        flags := Flags.logic .q (Value.trunc .q (s.getReg .q r ||| Value.trunc .q v))
          (s.oracle.bits s.oracle.cursor) s.flags,
        oracle := { s.oracle with cursor := s.oracle.cursor + 1 },
        rip := s.rip + BitVec.ofNat 64 7 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem, Cpu.undefBit, Oracle.draw]

theorem step_bin_xor_imm_q (s : Cpu) (r : GPR) (v : BitVec 64) (h : LiveCpu s) :
    step ⟨.bin .xor .q (.reg r) (.imm v), 7⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r)
          (Value.trunc .q (s.getReg .q r ^^^ Value.trunc .q v))),
        flags := Flags.logic .q (Value.trunc .q (s.getReg .q r ^^^ Value.trunc .q v))
          (s.oracle.bits s.oracle.cursor) s.flags,
        oracle := { s.oracle with cursor := s.oracle.cursor + 1 },
        rip := s.rip + BitVec.ofNat 64 7 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem, Cpu.undefBit, Oracle.draw]

theorem step_mov_imm_q (s : Cpu) (r : GPR) (v : BitVec 64) (h : LiveCpu s) :
    step ⟨.mov .q (.reg r) (.imm v), 7⟩ s =
      { s with
        regs := s.regs.set r (Value.writeView .q (s.regs.get r) (Value.trunc .q v)),
        rip := s.rip + BitVec.ofNat 64 7 } := by
  have hst : s.stopped = false := by
    simp only [Cpu.stopped, LiveCpu] at *; simp [h]
  simp [step, hst, Cpu.readOperand, Cpu.writeOperand, Cpu.setReg, Cpu.setFlags, Cpu.getReg,
    Cpu.setRip, wellFormed2, Operand.isMem]

/-- The immediate ALU64 `add`/`sub`/`and`/`or`/`xor`/`mov` forms step exactly to the
`Bpf.Semantics.alu` result on the destination register, with RIP advanced by 7. -/
theorem x86_add_imm_step (s : Cpu) (h : LiveCpu s) (dst : Bpf.Reg) (imm : BitVec 32) :
    (step ⟨.bin .add .q (.reg (mapReg dst)) (.imm (imm.signExtend 64)), 7⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.evalAlu .w64 .add (cpuReg s dst) (imm.signExtend 64) ∧
    (step ⟨.bin .add .q (.reg (mapReg dst)) (.imm (imm.signExtend 64)), 7⟩ s).rip = s.rip + 7#64 := by
  rw [step_bin_add_imm_q s (mapReg dst) (imm.signExtend 64) h]
  constructor
  · simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, Flags.addResult,
      Value.trunc, Value.writeView, Cpu.getReg, Size.mask, Regs.get_set_same, and_allOnes64,
      cpuReg]
    rfl
  · rfl

theorem x86_sub_imm_step (s : Cpu) (h : LiveCpu s) (dst : Bpf.Reg) (imm : BitVec 32) :
    (step ⟨.bin .sub .q (.reg (mapReg dst)) (.imm (imm.signExtend 64)), 7⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.evalAlu .w64 .sub (cpuReg s dst) (imm.signExtend 64) := by
  rw [step_bin_sub_imm_q s (mapReg dst) (imm.signExtend 64) h]
  simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, Flags.subResult,
    Value.trunc, Value.writeView, Cpu.getReg, Size.mask, Regs.get_set_same, and_allOnes64,
    cpuReg]
  rfl

theorem x86_and_imm_step (s : Cpu) (h : LiveCpu s) (dst : Bpf.Reg) (imm : BitVec 32) :
    (step ⟨.bin .and .q (.reg (mapReg dst)) (.imm (imm.signExtend 64)), 7⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.evalAlu .w64 .and (cpuReg s dst) (imm.signExtend 64) := by
  rw [step_bin_and_imm_q s (mapReg dst) (imm.signExtend 64) h]
  simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, Value.trunc, Value.writeView,
    Cpu.getReg, Size.mask, Regs.get_set_same, and_allOnes64, cpuReg]
  rfl

theorem x86_or_imm_step (s : Cpu) (h : LiveCpu s) (dst : Bpf.Reg) (imm : BitVec 32) :
    (step ⟨.bin .or .q (.reg (mapReg dst)) (.imm (imm.signExtend 64)), 7⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.evalAlu .w64 .or (cpuReg s dst) (imm.signExtend 64) := by
  rw [step_bin_or_imm_q s (mapReg dst) (imm.signExtend 64) h]
  simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, Value.trunc, Value.writeView,
    Cpu.getReg, Size.mask, Regs.get_set_same, and_allOnes64, cpuReg]
  rfl

theorem x86_xor_imm_step (s : Cpu) (h : LiveCpu s) (dst : Bpf.Reg) (imm : BitVec 32) :
    (step ⟨.bin .xor .q (.reg (mapReg dst)) (.imm (imm.signExtend 64)), 7⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.evalAlu .w64 .xor (cpuReg s dst) (imm.signExtend 64) := by
  rw [step_bin_xor_imm_q s (mapReg dst) (imm.signExtend 64) h]
  simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, Value.trunc, Value.writeView,
    Cpu.getReg, Size.mask, Regs.get_set_same, and_allOnes64, cpuReg]
  rfl

theorem x86_mov_imm_step (s : Cpu) (h : LiveCpu s) (dst : Bpf.Reg) (imm : BitVec 32) :
    (step ⟨.mov .q (.reg (mapReg dst)) (.imm (imm.signExtend 64)), 7⟩ s).regs.get (mapReg dst) =
      Bpf.Semantics.evalAlu .w64 .mov (cpuReg s dst) (imm.signExtend 64) := by
  rw [step_mov_imm_q s (mapReg dst) (imm.signExtend 64) h]
  simp [Bpf.Semantics.evalAlu, Bpf.Semantics.alu, Bpf.Width.bits, Value.writeView,
    Cpu.getReg, Size.mask, Regs.get_set_same, and_allOnes64, cpuReg]

end UbpfVerify.X86_64
