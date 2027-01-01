import Solver
import Klean.AxiomGate
import Klean.Isa
import Bpf.Semantics
import X86.Semantics

/-!
# Declarative uBPF Verification Bindings

Minimal target-specific declarations only (zero hand-unfolded C AST proofs,
zero per-opcode copy-paste lemmas). All extraction, CFG/flow solving, LLVM IR
analysis, and ISA refinement are provided generically by `Leancc`
(`eunomia-bpf/leancc`).
-/
namespace UbpfVerify

open Bpf

/-- System V AMD64 register assignment used by `vm/ubpf_jit_x86_64.c`. -/
def x86RegMap : Bpf.Reg → X86.GPR
  | .r0  => .rax
  | .r1  => .rdi
  | .r2  => .rsi
  | .r3  => .rdx
  | .r4  => .r10
  | .r5  => .r8
  | .r6  => .rbx
  | .r7  => .r12
  | .r8  => .r13
  | .r9  => .r14
  | .r10 => .r15

/-- Distinct eBPF registers map to distinct x86-64 architectural registers. -/
theorem x86RegMap_injective : ∀ a b : Bpf.Reg, x86RegMap a = x86RegMap b → a = b := by
  intro a b h
  cases a <;> cases b <;> simp [x86RegMap] at h <;> rfl

/-- ARM64 register assignment (index 0..30) used by `vm/ubpf_jit_arm64.c`. -/
def arm64RegMap : Bpf.Reg → Fin 31
  | .r0  => ⟨0, by decide⟩
  | .r1  => ⟨1, by decide⟩
  | .r2  => ⟨2, by decide⟩
  | .r3  => ⟨3, by decide⟩
  | .r4  => ⟨4, by decide⟩
  | .r5  => ⟨5, by decide⟩
  | .r6  => ⟨19, by decide⟩
  | .r7  => ⟨20, by decide⟩
  | .r8  => ⟨21, by decide⟩
  | .r9  => ⟨22, by decide⟩
  | .r10 => ⟨25, by decide⟩

/-- Distinct eBPF registers map to distinct ARM64 architectural registers. -/
theorem arm64RegMap_injective : ∀ a b : Bpf.Reg, arm64RegMap a = arm64RegMap b → a = b := by
  intro a b h
  cases a <;> cases b <;> simp [arm64RegMap] at h <;> rfl

/-- Generic bounded-progress property imported directly from `Leancc` (`Klean.Isa`). -/
theorem jit_step_progress (k : Nat) (prog : List Klean.Isa.JitInstr) (n : Nat) :
    n ≤ Klean.Isa.stepProg prog n k :=
  Klean.Isa.stepProg_mono k prog n

end UbpfVerify
