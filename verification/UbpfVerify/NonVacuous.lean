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

/-! ## Selector witnesses (`to_logical_opcode`, `to_addsub_opcode`, `to_dp1_opcode`,
`to_dp2_opcode`, `to_loadstore_opcode`, `to_condition`) -/

def fn_selMain : CompCert.Function :=
  { fnReturn := T0, fnCallconv := ccDefault, fnParams := [],
    fnVars := [(440, T0), (441, T0), (442, T0), (443, T0), (444, T0), (445, T0)],
    fnBody :=
      Statement.Ssequence
        (Statement.Ssequence
          (Statement.Ssequence
            (Statement.Ssequence
              (Statement.Ssequence
                (Statement.Sdo (Expr.Eassign (Expr.Evar 440 T0)
                  (Expr.Ecall (Expr.Evalof (Expr.Evar 332 T109) T109)
                    (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 79)) T0) Exprlist.Enil) T0) T0))
                (Statement.Sdo (Expr.Eassign (Expr.Evar 441 T0)
                  (Expr.Ecall (Expr.Evalof (Expr.Evar 330 T109) T109)
                    (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 12)) T0) Exprlist.Enil) T0) T0)))
              (Statement.Sdo (Expr.Eassign (Expr.Evar 442 T0)
                (Expr.Ecall (Expr.Evalof (Expr.Evar 334 T133) T133)
                  (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 215)) T0)
                    (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 16)) T20) Exprlist.Enil)) T0) T0)))
            (Statement.Sdo (Expr.Eassign (Expr.Evar 443 T0)
              (Expr.Ecall (Expr.Evalof (Expr.Evar 336 T109) T109)
                (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 100)) T0) Exprlist.Enil) T0) T0)))
          (Statement.Sdo (Expr.Eassign (Expr.Evar 444 T0)
            (Expr.Ecall (Expr.Evalof (Expr.Evar 338 T109) T109)
              (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 97)) T0) Exprlist.Enil) T0) T0)))
        (Statement.Ssequence
          (Statement.Sdo (Expr.Eassign (Expr.Evar 445 T0)
            (Expr.Ecall (Expr.Evalof (Expr.Evar 341 T109) T109)
              (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 16)) T0) Exprlist.Enil) T0) T0))
          (Statement.Sreturn (some (Expr.Eval (Val.Vint (Wrd.repr 32 0)) T0)))) }

def pSel : CsyntaxProgram :=
  { progDefs := (440, Globdef.Gfun (CFundef.Internal fn_selMain)) ::
      (defs.filter (fun d => d.1 != 440)),
    progPublic := 440 :: pub, progMain := 440,
    progTypes := types, progCompEnv := p.progCompEnv }



def lcChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a] => decide (a = (Wrd.repr 32 79 : Wrd 32))
  | _ => false

theorem lcChk_sound (m : Mem) (args : List Val) (h : lcChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.logicalOpcodeSpec.Pre m args x := by
  unfold lcChk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 79 : Wrd 32) := of_decide_eq_true h
    refine ⟨(79 : Int), ?_⟩
    refine ⟨?_, ?_⟩
    · simp
    · simp [hv]
  · cases h

theorem lc_check : checkPreReachedId noExt pSel 332 lcChk 300 100 = true := by decide +kernel
theorem sel_main : checkMainReturns noExt pSel 400 (fun v => match v with | Val.Vint a => decide (a = (Wrd.repr 32 0 : Wrd 32)) | _ => false) = true := by decide +kernel

/-- `to_logical_opcode` is reached (witness `main` calls it with `79` = AND64_REG)
and returns; the precondition of `logicalOpcodeSpec` holds. -/
theorem logicalOpcode_pre_reached (S : ExtSpec) :
    FunPreReachedId S pSel 332 UbpfVerify.ArmJitC.logicalOpcodeSpec.Pre :=
  preReachedId_of_check (noExt_sound S) lcChk_sound lc_check

/-- The selector witness `main` returns `0` from the initial state. -/
theorem selMain_returns_sound (S : ExtSpec) :
    ∃ s₀ t v m',
      CompCert.InitialState pSel s₀ ∧
      CallRun.RunUntil (CompCert.Step S (globalenvC pSel)) (fun s => ∃ v m', s = .Returnstate v .Kstop m')
        s₀ t (.Returnstate v .Kstop m') ∧
      v = Val.Vint (Wrd.repr 32 0) :=
  main_returns_sound S sel_main

def addsubChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a] => decide (a = (Wrd.repr 32 12 : Wrd 32))
  | _ => false

def dp1Chk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a, Val.Vint b] =>
      decide (a = (Wrd.repr 32 215 : Wrd 32)) && decide (b = (Wrd.repr 32 16 : Wrd 32))
  | _ => false

def dp2Chk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a] => decide (a = (Wrd.repr 32 100 : Wrd 32))
  | _ => false

def lsChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a] => decide (a = (Wrd.repr 32 97 : Wrd 32))
  | _ => false

def condChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a] => decide (a = (Wrd.repr 32 16 : Wrd 32))
  | _ => false

theorem addsubChk_sound (m : Mem) (args : List Val) (h : addsubChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.addsubOpcodeSpec.Pre m args x := by
  unfold addsubChk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 12 : Wrd 32) := of_decide_eq_true h
    refine ⟨(12 : Int), ⟨?_, ?_⟩⟩
    · simp
    · simp [hv]
  · cases h

theorem dp1Chk_sound (m : Mem) (args : List Val) (h : dp1Chk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.dp1Spec.Pre m args x := by
  unfold dp1Chk at h
  split at h
  · rename_i a b
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨ha, hb⟩ := h
    refine ⟨(215, 16), ?_⟩
    simp [UbpfVerify.ArmJitC.dp1Spec, ha, hb]
  · cases h

theorem dp2Chk_sound (m : Mem) (args : List Val) (h : dp2Chk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.dp2Spec.Pre m args x := by
  unfold dp2Chk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 100 : Wrd 32) := of_decide_eq_true h
    refine ⟨(100 : Int), ⟨?_, ?_⟩⟩
    · simp
    · simp [hv]
  · cases h

theorem lsChk_sound (m : Mem) (args : List Val) (h : lsChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.loadStoreSpec.Pre m args x := by
  unfold lsChk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 97 : Wrd 32) := of_decide_eq_true h
    refine ⟨(97 : Int), ⟨?_, ?_⟩⟩
    · simp
    · simp [hv]
  · cases h

theorem condChk_sound (m : Mem) (args : List Val) (h : condChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.conditionSpec.Pre m args x := by
  unfold condChk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 16 : Wrd 32) := of_decide_eq_true h
    refine ⟨(16 : Int), ⟨?_, ?_⟩⟩
    · simp
    · simp [hv]
  · cases h

theorem addsub_sel_check : checkPreReachedId noExt pSel 330 addsubChk 400 100 = true := by decide +kernel
theorem dp1_sel_check : checkPreReachedId noExt pSel 334 dp1Chk 400 100 = true := by decide +kernel
theorem dp2_sel_check : checkPreReachedId noExt pSel 336 dp2Chk 400 100 = true := by decide +kernel
theorem ls_sel_check : checkPreReachedId noExt pSel 338 lsChk 400 100 = true := by decide +kernel
theorem cond_sel_check : checkPreReachedId noExt pSel 341 condChk 400 100 = true := by decide +kernel

theorem addsub_pre_reached (S : ExtSpec) :
    FunPreReachedId S pSel 330 UbpfVerify.ArmJitC.addsubOpcodeSpec.Pre :=
  preReachedId_of_check (noExt_sound S) addsubChk_sound addsub_sel_check
theorem dp1_pre_reached (S : ExtSpec) :
    FunPreReachedId S pSel 334 UbpfVerify.ArmJitC.dp1Spec.Pre :=
  preReachedId_of_check (noExt_sound S) dp1Chk_sound dp1_sel_check
theorem dp2_pre_reached (S : ExtSpec) :
    FunPreReachedId S pSel 336 UbpfVerify.ArmJitC.dp2Spec.Pre :=
  preReachedId_of_check (noExt_sound S) dp2Chk_sound dp2_sel_check
theorem loadStore_pre_reached (S : ExtSpec) :
    FunPreReachedId S pSel 338 UbpfVerify.ArmJitC.loadStoreSpec.Pre :=
  preReachedId_of_check (noExt_sound S) lsChk_sound ls_sel_check
theorem condition_pre_reached (S : ExtSpec) :
    FunPreReachedId S pSel 341 UbpfVerify.ArmJitC.conditionSpec.Pre :=
  preReachedId_of_check (noExt_sound S) condChk_sound cond_sel_check

def gvarI : Globvar CType :=
  { gvarInfo := T23
    gvarInit := [(InitData.Init_int8 (Wrd.repr 32 7)), (InitData.Init_int8 0), (InitData.Init_int8 0), (InitData.Init_int8 0),
      (InitData.Init_int8 0), (InitData.Init_int8 0), (InitData.Init_int8 0), (InitData.Init_int8 0)]
    gvarReadonly := false
    gvarVolatile := false }

def fn_aluMain : CompCert.Function :=
  { fnReturn := T0, fnCallconv := ccDefault, fnParams := [],
    fnVars := [(453, T24), (451, T21)],
    fnBody :=
      Statement.Ssequence
        (Statement.Ssequence
          (Statement.Sdo (Expr.Eassign (Expr.Evar 453 T24)
            (Expr.Eaddrof (Expr.Evar 452 T23) T24) T24))
          (Statement.Sdo (Expr.Eassign (Expr.Evar 451 T21)
            (Expr.Ecall (Expr.Evalof (Expr.Evar 323 T127) T127)
              (Exprlist.Econs (Expr.Evalof (Expr.Evar 453 T24) T24) Exprlist.Enil) T21) T21)))
        (Statement.Sreturn (some (Expr.Eval (Val.Vint (Wrd.repr 32 0)) T0))) }

def pAlu : CsyntaxProgram :=
  { progDefs := [(450, Globdef.Gfun (CFundef.Internal fn_aluMain)),
                 (452, Globdef.Gvar gvarI)] ++ defs,
    progPublic := 450 :: 452 :: pub, progMain := 450,
    progTypes := types, progCompEnv := p.progCompEnv }



def aluChk (m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vptr b ofs] =>
    (match Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) with
     | some (Val.Vint v) => decide (v = (Wrd.repr 32 7 : Wrd 32))
     | _ => false)
  | _ => false
theorem aluChk_sound (m : Mem) (args : List Val) (h : aluChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.alu64Spec.Pre m args x := by
  unfold aluChk at h
  split at h
  · rename_i b ofs
    split at h
    · rename_i v hv
      rw [decide_eq_true_eq] at h
      subst h
      exact ⟨Wrd.repr 32 7, b, ofs, rfl, hv⟩
    · cases h
  · cases h

theorem alu_check : checkPreReachedId noExt pAlu 323 aluChk 500 100 = true := by decide +kernel

/-- A witness `main` for `is_alu64_op`: calls it on a global `ebpf_inst`
whose opcode byte is 7 (ALU64). -/
theorem alu64_op_pre_reached (S : ExtSpec) :
    FunPreReachedId S pAlu 323 UbpfVerify.ArmJitC.alu64Spec.Pre :=
  preReachedId_of_check (noExt_sound S) aluChk_sound alu_check


/-! ## `to_reg_op` witness -/

/-- Witness `main` calling `to_reg_op(79)` (ALU64, class 7) and returning 0. -/
def fn_regMain : CompCert.Function :=
  { fnReturn := T0, fnCallconv := ccDefault, fnParams := [],
    fnVars := [(450, T18)],
    fnBody :=
      Statement.Ssequence
        (Statement.Sdo (Expr.Eassign (Expr.Evar 450 T18)
          (Expr.Ecall (Expr.Evalof (Expr.Evar 328 T128) T128)
            (Exprlist.Econs (Expr.Eval (Val.Vint (Wrd.repr 32 79)) T18) Exprlist.Enil) T18) T18))
        (Statement.Sreturn (some (Expr.Eval (Val.Vint (Wrd.repr 32 0)) T0))) }

def pReg : CsyntaxProgram :=
  { progDefs := (450, Globdef.Gfun (CFundef.Internal fn_regMain)) ::
      (defs.filter (fun d => d.1 != 450)),
    progPublic := 450 :: 328 :: pub, progMain := 450,
    progTypes := types, progCompEnv := p.progCompEnv }

def regChk (_m : Mem) (args : List Val) : Bool :=
  match args with
  | [Val.Vint a] => decide (a = (Wrd.repr 32 79 : Wrd 32))
  | _ => false

theorem regChk_sound (m : Mem) (args : List Val) (h : regChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.regOpSpec.Pre m args x := by
  unfold regChk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 79 : Wrd 32) := of_decide_eq_true h
    refine ⟨(Wrd.repr 32 79 : Wrd 32), ?_⟩
    refine ⟨?_ze, ?_args, ?_cls⟩
    · exact (UbpfVerify.ArmJitC.zeroExt8_eq_of_lt _ (by decide)).symm

    · simp [hv]
    · decide
  · cases h

theorem reg_check : checkPreReachedId noExt pReg 328 regChk 100 100 = true := by decide +kernel

theorem regMain_returns : checkMainReturns noExt pReg 200
    (fun v => match v with | Val.Vint a => decide (a = (Wrd.repr 32 0 : Wrd 32)) | _ => false) = true := by
  decide +kernel

/-- `to_reg_op` is reached with argument 79 and returns; `regOpSpec.Pre` holds. -/
theorem to_reg_op_pre_reached (S : ExtSpec) :
    FunPreReachedId S pReg 328 UbpfVerify.ArmJitC.regOpSpec.Pre :=
  preReachedId_of_check (noExt_sound S) regChk_sound reg_check

theorem regMain_returns_sound (S : ExtSpec) :
    ∃ s₀ t v m',
      CompCert.InitialState pReg s₀ ∧
      CallRun.RunUntil (CompCert.Step S (globalenvC pReg)) (fun s => ∃ v m', s = .Returnstate v .Kstop m')
        s₀ t (.Returnstate v .Kstop m') ∧
      v = Val.Vint (Wrd.repr 32 0) :=
  main_returns_sound S regMain_returns


/-- The class-4/5/6/7 `to_reg_op` spec is reached by the same `pReg` witness. -/
theorem regChk_soundG (m : Mem) (args : List Val) (h : regChk m args = true) :
    ∃ x, UbpfVerify.ArmJitC.regOpSpecG.Pre m args x := by
  unfold regChk at h
  split at h
  · rename_i a
    have hv : a = (Wrd.repr 32 79 : Wrd 32) := of_decide_eq_true h
    refine ⟨(Wrd.repr 32 79 : Wrd 32), ?_, ?_, ?_⟩
    · exact (UbpfVerify.ArmJitC.zeroExt8_eq_of_lt _ (by decide)).symm
    · simp [hv]
    · decide
  · cases h

theorem to_reg_op_pre_reachedG (S : ExtSpec) :
    FunPreReachedId S pReg 328 UbpfVerify.ArmJitC.regOpSpecG.Pre :=
  preReachedId_of_check (noExt_sound S) regChk_soundG reg_check

end UbpfVerify.NonVacuous
