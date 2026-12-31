import UbpfVerify.CSrc.ArmJitProg
import UbpfVerify.CSrc.UbpfInsnValidProg
import UbpfVerify.ArmJitCProof
import UbpfVerify.InsnValidProof
import SafeCompCert.CsemDirect.Exec.Run
import SafeCompCert.CsemDirect.Exec.Basic
import SafeCompCert.CallRun

/-!
# Non-vacuity witnesses

`Spec.OK` only constrains calls that satisfy the precondition.  Each function
whose WP proof is in `ArmJitCProof.lean` / `InsnValidProof.lean` is shown
here to be *reached and returning* by a kernel-checked run of a witness
caller (`checkPreReachedId`) and, for the witness programs, to return from
`main` (`checkMainReturns`).  The witness caller is a `main` that calls the
unmodified extracted C function once with a concrete argument, so the run is
an actual `CompCert.Step` execution of the CompCert C semantics.
-/

namespace UbpfVerify.NonVacuous

open CompCert SafeCompCert SafeCompCert.CsemDirect SafeCompCert.CsemDirect.WP
open SafeCompCert.CsemDirect.Exec
open UbpfVerify.CSrc.ArmJit
open UbpfVerify.CSrc.ArmJitSrc

set_option maxRecDepth 200000

/-! ## ARM64 JIT `sz` and `align_to` -/

/-- Witness `main` for `ubpf_jit_arm64.c`: calls `sz(1)` and `align_to(3, 8)`,
stores the results in locals and returns 0. -/
def fn_witMain : CompCert.Function :=
  { fnReturn := T0, fnCallconv := ccDefault, fnParams := [],
    fnVars := [(430, T20), (431, T20)],
    fnBody :=
      Statement.Ssequence
        (Statement.Ssequence
          (Statement.Sdo (Expr.Eassign (Expr.Evar 430 T20)
            (Expr.Ecall (Expr.Evalof (Expr.Evar 207 T99) T99)
              (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 1)) T21) Exprlist.Enil) T20) T20))
          (Statement.Sdo (Expr.Eassign (Expr.Evar 431 T20)
            (Expr.Ecall (Expr.Evalof (Expr.Evar 197 T114) T114)
              (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 3)) T20)
                (Exprlist.Econs (Expr.Eval (Val.Vlong (Wrd.repr 64 8)) T22) Exprlist.Enil)) T20) T20)))
        (Statement.Sreturn (some (Expr.Eval (Val.Vint (Wrd.repr 32 0)) T0))) }

/-- The extracted ARM64 JIT unit with the witness `main` (the C file has no `main`). -/
def pWit : CsyntaxProgram :=
  { progDefs := (430, Globdef.Gfun (CFundef.Internal fn_witMain)) ::
      (defs.filter (fun d => d.1 != 430)),
    progPublic := 430 :: pub, progMain := 430,
    progTypes := types, progCompEnv := p.progCompEnv }

/-- Argument check for `sz`: the single `bool` argument is `true` (as `uint32_t 1`). -/
def szChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a] => decide (a = (Wrd.repr 32 1 : Wrd 32))
  | _ => false

theorem szChk_sound (m : Mem) (args : List Val) (h : szChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.szSpec.Pre m args x := by
  unfold szChk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 1 : Wrd 32) := of_decide_eq_true h
    refine ⟨true, ?_⟩
    simp [UbpfVerify.ArmJitC.szSpec, hv]
  · cases h

theorem sz_check :
    checkPreReachedId noExt pWit 207 szChk 50 50 = true := by decide +kernel

/-- `sz` is reached (from `main`'s call, argument `true`) and `sz_specOK`'s
precondition holds there; the call returns. -/
theorem sz_pre_reached (S : ExtSpec) :
    FunPreReachedId S pWit 207 UbpfVerify.ArmJitC.szSpec.Pre :=
  preReachedId_of_check (noExt_sound S) szChk_sound sz_check

/-- Argument check for `align_to`: `(3, 8)`. -/
def alignChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a, Val.Vlong b] =>
      decide (a = (Wrd.repr 32 3 : Wrd 32)) && decide (b = (Wrd.repr 64 8 : Wrd 64))
  | _ => false

theorem alignChk_sound (m : Mem) (args : List Val) (h : alignChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.alignSpec.Pre m args x := by
  unfold alignChk at h
  split at h
  · rename_i a b
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨ha', hb'⟩ := h
    refine ⟨(3, 8), ?_⟩
    simp only [UbpfVerify.ArmJitC.alignSpec, ha', hb', and_true]
    exact ⟨⟨by decide, by decide⟩, ⟨by decide, by decide⟩⟩
  · cases h

theorem align_check :
    checkPreReachedId noExt pWit 197 alignChk 50 50 = true := by decide +kernel

/-- `align_to` is reached (from `main`'s call, `(3, 8)`) and its precondition
holds there; the call returns. -/
theorem align_pre_reached (S : ExtSpec) :
    FunPreReachedId S pWit 197 UbpfVerify.ArmJitC.alignSpec.Pre :=
  preReachedId_of_check (noExt_sound S) alignChk_sound align_check

/-- A successful `checkMainReturns` for a program whose `main` returns `0`:
from the initial state there is a complete returning run of `CompCert.Step`. -/
theorem main_returns_sound (S : ExtSpec) {p : CsyntaxProgram} {fuel : Nat}
    (h : checkMainReturns noExt p fuel
      (fun v => match v with
        | Val.Vint a => decide (a = (Wrd.repr 32 0 : Wrd 32))
        | _ => false) = true) :
    ∃ s₀ t v m',
      CompCert.InitialState p s₀ ∧
      CallRun.RunUntil (CompCert.Step S (globalenvC p)) (fun s => ∃ v m', s = .Returnstate v .Kstop m')
        s₀ t (.Returnstate v .Kstop m') ∧
      v = Val.Vint (Wrd.repr 32 0) := by
  obtain ⟨s₀, t, v, m', hinit, hrun, hres⟩ := mainReturns_of_check (noExt_sound S) h
  cases v with
  | Vint a =>
    simp only [decide_eq_true_eq] at hres
    exact ⟨s₀, t, Val.Vint a, m', hinit, hrun, congrArg Val.Vint hres⟩
  | Vlong a => simp at hres
  | Vptr b o => simp at hres
  | Vfloat f => simp at hres
  | Vsingle f => simp at hres
  | Vundef => simp at hres

/-! ## ARM64 JIT witness `main` returns -/

/-- The witness `main` returns `0` to `Kstop` within 100 steps of the
initial state of `pWit`: a complete `CompCert.Step` execution of the
extracted ARM64 JIT unit. -/
theorem witMain_returns :
    checkMainReturns noExt pWit 100 (fun v => match v with | Val.Vint a => decide (a = (Wrd.repr 32 0 : Wrd 32)) | _ => false)
      = true := by decide +kernel

theorem witMain_returns_sound (S : ExtSpec) :
    ∃ s₀ t v m',
      CompCert.InitialState pWit s₀ ∧
      CallRun.RunUntil (CompCert.Step S (globalenvC pWit)) (fun s => ∃ v m', s = .Returnstate v .Kstop m')
        s₀ t (.Returnstate v .Kstop m') ∧
      v = Val.Vint (Wrd.repr 32 0) :=
  main_returns_sound S witMain_returns

/-! ## `ubpf_instruction_valid.c` `_in_range` -/

/-- Witness `main` for `ubpf_instruction_valid.c`: calls `_in_range(5, 0, 10)`,
stores the result in a local and returns 0. -/
def fn_validMain : CompCert.Function :=
  { fnReturn := UbpfVerify.CSrc.UbpfInsnValidSrc.T2, fnCallconv := ccDefault, fnParams := [],
    fnVars := [(140, UbpfVerify.CSrc.UbpfInsnValidSrc.T19)],
    fnBody :=
      Statement.Ssequence
        (Statement.Sdo (Expr.Eassign (Expr.Evar 140 UbpfVerify.CSrc.UbpfInsnValidSrc.T19)
          (Expr.Ecall
            (Expr.Evalof (Expr.Evar 69 UbpfVerify.CSrc.UbpfInsnValidSrc.T34) UbpfVerify.CSrc.UbpfInsnValidSrc.T34)
            (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 5)) UbpfVerify.CSrc.UbpfInsnValidSrc.T2)
              (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 0)) UbpfVerify.CSrc.UbpfInsnValidSrc.T2)
                (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 10)) UbpfVerify.CSrc.UbpfInsnValidSrc.T2) Exprlist.Enil)))
            UbpfVerify.CSrc.UbpfInsnValidSrc.T19) UbpfVerify.CSrc.UbpfInsnValidSrc.T19))
        (Statement.Sreturn (some (Expr.Eval (Val.Vint (Wrd.repr 32 0)) UbpfVerify.CSrc.UbpfInsnValidSrc.T2))) }

/-- The extracted `ubpf_instruction_valid.c` unit with the witness `main`. -/
def pValid : CsyntaxProgram :=
  { progDefs := (140, Globdef.Gfun (CFundef.Internal fn_validMain)) ::
      (UbpfVerify.CSrc.UbpfInsnValidSrc.defs.filter (fun d => d.1 != 140)),
    progPublic := 140 :: UbpfVerify.CSrc.UbpfInsnValidSrc.pub, progMain := 140,
    progTypes := UbpfVerify.CSrc.UbpfInsnValidSrc.types,
    progCompEnv := UbpfVerify.CSrc.UbpfInsnValid.p.progCompEnv }

/-- Argument check for `_in_range`: `(5, 0, 10)`. -/
def rangeChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a, Val.Vint b, Val.Vint c] =>
      decide (a = (Wrd.repr 32 5 : Wrd 32)) && decide (b = (Wrd.repr 32 0 : Wrd 32)) &&
        decide (c = (Wrd.repr 32 10 : Wrd 32))
  | _ => false

theorem rangeChk_sound (m : Mem) (args : List Val) (h : rangeChk m args = true) :
    ∃ x, UbpfVerify.InsnValid.rangeSpec.Pre m args x := by
  unfold rangeChk at h
  split at h
  · rename_i a b c
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨⟨ha', hb'⟩, hc'⟩ := h
    refine ⟨(5, 0, 10), ?_⟩
    simp only [UbpfVerify.InsnValid.rangeSpec, ha', hb', hc']
    exact ⟨⟨by decide, by decide⟩, ⟨by decide, by decide⟩,
      ⟨by decide, by decide⟩, by simp⟩
  · cases h

theorem range_check :
    checkPreReachedId noExt pValid 69 rangeChk 200 200 = true := by decide +kernel

/-- `_in_range` is reached (from `main`'s call, `(5, 0, 10)`) and its
precondition holds there; the call returns. -/
theorem range_pre_reached (S : ExtSpec) :
    FunPreReachedId S pValid 69 UbpfVerify.InsnValid.rangeSpec.Pre :=
  preReachedId_of_check (noExt_sound S) rangeChk_sound range_check

/-- The witness `main` for `ubpf_instruction_valid.c` returns `0`. -/
theorem validMain_returns :
    checkMainReturns noExt pValid 200 (fun v => match v with | Val.Vint a => decide (a = (Wrd.repr 32 0 : Wrd 32)) | _ => false)
      = true := by decide +kernel

theorem validMain_returns_sound (S : ExtSpec) :
    ∃ s₀ t v m',
      CompCert.InitialState pValid s₀ ∧
      CallRun.RunUntil (CompCert.Step S (globalenvC pValid)) (fun s => ∃ v m', s = .Returnstate v .Kstop m')
        s₀ t (.Returnstate v .Kstop m') ∧
      v = Val.Vint (Wrd.repr 32 0) :=
  main_returns_sound S validMain_returns

end UbpfVerify.NonVacuous
