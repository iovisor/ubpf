import UbpfVerify.CSrc.ArmJitProg
import SafeCompCert.CsemDirect.WP.Tactics
import SafeCompCert.CsemDirect.WP.Ints
import SafeCompCert.LibcSpecMay
import SafeCompCert.CsemDirect.AnyClient.Wrappers
import SafeCompCert.VerifierWF

/-!
# ProofCert `CsemDirect` proofs over the unmodified `vm/ubpf_jit_arm64.c`

`UbpfVerify/CSrc/ArmJitSrc.lean` is auto-extracted from the unmodified
upstream `vm/ubpf_jit_arm64.c` by `scripts/extract-c.sh`; `ArmJitProg.lean`
is its `CsyntaxProgram`.  This file proves the functional specification of

* `sz(bool)` — returns `0x80000000` for `true`, `0` for `false`;
* `emit_addsub_immediate` word construction (unshifted immediate) — the
  on-path used by ALU64 `add`/`sub` immediate on registers `r0..r10`, where
  the `sz`/`op`/`base`/`imm12`/`rn`/`rd` fields are the exact `BitVec 32`
  word proved against LNSym in `ArmRefinement.lean`.

The proofs are WP judgements in ProofCert's `CsemDirect` and are lifted to
whole-program `CSem_fun_spec_holds` / `CSem_fun_safe` by `AnyClient`.
-/

namespace UbpfVerify.ArmJitC

open CompCert SafeCompCert SafeCompCert.CsemDirect SafeCompCert.CsemDirect.WP
open UbpfVerify.CSrc.ArmJit
open UbpfVerify.CSrc.ArmJitSrc

set_option maxRecDepth 200000

theorem local_check : SafeCompCert.CsemDirect.LocalStore.checkProgram pMain = true := by decide +kernel

/-- `sz(true) = 0x80000000`. -/
def szSpec : Spec.{0} where
  X := Bool
  Pre := fun _ args x => args = [Val.Vint (Wrd.repr 32 (if x = true then 1 else 0))]
  Post := fun x _ _ t v _ =>
    t = E0 ∧ v = Val.Vint (Wrd.repr 32 (if x = true then 2147483648 else 0))

theorem semShl_32 (ce : CompositeEnv) (a b : Wrd 32) (hb : b.ltu (Wrd.iwordsize 32) = true)
    (m : Mem) :
    semBinaryOperation ce BinaryOperation.Oshl (Val.Vint a) T20 (Val.Vint b) T0 m =
      some (Val.Vint (Wrd.shl a b)) := by
  unfold semBinaryOperation semShl semShift
  have hcs : classifyShift T20 T0 = ShiftCase.ii Signedness.Unsigned := rfl
  simp only [semCast, classifyCast, semShift, hcs, if_pos hb]

theorem semShl_32_31 : ∀ a : Wrd 32,
    semBinaryOperation (globalenvC pMain).genvCenv BinaryOperation.Oshl
      (Val.Vint a) T20 (Val.Vint (Wrd.repr 32 31)) T0 Mem.empty =
      some (Val.Vint (Wrd.shl a (Wrd.repr 32 31))) := by
  intro a
  apply semShl_32; decide

theorem sz_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, szSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_sz) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (szSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_sz) args .Kstop m) := by
  intro m args x hargs hflat n
  cases x with
  | true =>
    subst hargs
    apply wp_entry_loc (f := fn_sz)
    · show entryCheck (globalenvC pMain).genvCenv fn_sz = true; decide
    · show frameCheck (globalenvC pMain).genvCenv fn_sz = true; decide
    · rfl
    · exact hflat.1
    · intro e m₂ hL
      unfold fn_sz
      csp_steps
      have hidx : idx fn_sz 206 = 0 := by rfl
      have hget : e.get 206 = some (m.nextblock + 0, T21) := by
        have h := hL.get (x := 206) (ty := T21) (by decide) (by rfl) (by rfl)
        simpa [hidx] using h
      have hvs : (entryVals fn_sz [Val.Vint (Wrd.repr 32 1)])[0]? =
          some (some (Val.Vint (Wrd.repr 32 1))) := by rfl
      have harg : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
          (.Evalof (.Evar 206 T21) T21) (Val.Vint (Wrd.repr 32 1)) :=
        ev_frame hL.frame hget (by decide) (by rfl) (by rfl) (by rfl) hvs
      apply wp_condition_at
        (C := fun x => Expr.Ebinop BinaryOperation.Oshl x (Expr.Eval (Val.Vint (Wrd.repr 32 31)) T0) T20)
        (r1 := (Expr.Evar 206 T21).Evalof T21)
        (r2 := Expr.Eval (Val.Vint (Wrd.repr 32 1)) T20)
        (r3 := Expr.Eval (Val.Vint (Wrd.repr 32 0)) T20) (ty := T20)
        (v := Val.Vint (Wrd.repr 32 1)) (b := true)
      · rfl
      · exact harg
      · rfl
      · simp
        apply wp_paren_at (C := fun x => Expr.Ebinop BinaryOperation.Oshl x (Expr.Eval (Val.Vint (Wrd.repr 32 31)) T0) T20)
          (r := Expr.Eval (Val.Vint (Wrd.repr 32 1)) T20)
          (tycast := T20) (ty := T20)
          (v1 := Val.Vint (Wrd.repr 32 1)) (v := Val.Vint (Wrd.repr 32 1))
        · rfl
        · exact ev_val _ _
        · rfl
        apply wp_simple (r := Expr.Ebinop BinaryOperation.Oshl (Expr.Eval (Val.Vint (Wrd.repr 32 1)) T20)
            (Expr.Eval (Val.Vint (Wrd.repr 32 31)) T0) T20)
          (v := Val.Vint (Wrd.repr 32 2147483648))
        · rfl
        · intro _ _ h; cases h
        · apply ev_binop (ev_val _ _) (ev_val _ _)
          exact semShl_32_31 _
        · csp_ret
          intro m' h1 h2
          exact ⟨rfl, rfl⟩
  | false =>
    subst hargs
    apply wp_entry_loc (f := fn_sz)
    · show entryCheck (globalenvC pMain).genvCenv fn_sz = true; decide
    · show frameCheck (globalenvC pMain).genvCenv fn_sz = true; decide
    · rfl
    · exact hflat.1
    · intro e m₂ hL
      unfold fn_sz
      csp_steps
      have hidx : idx fn_sz 206 = 0 := by rfl
      have hget : e.get 206 = some (m.nextblock + 0, T21) := by
        have h := hL.get (x := 206) (ty := T21) (by decide) (by rfl) (by rfl)
        simpa [hidx] using h
      have hvs : (entryVals fn_sz [Val.Vint (Wrd.repr 32 0)])[0]? =
          some (some (Val.Vint (Wrd.repr 32 0))) := by rfl
      have harg : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
          (.Evalof (.Evar 206 T21) T21) (Val.Vint (Wrd.repr 32 0)) :=
        ev_frame hL.frame hget (by decide) (by rfl) (by rfl) (by rfl) hvs
      apply wp_condition_at
        (C := fun x => Expr.Ebinop BinaryOperation.Oshl x (Expr.Eval (Val.Vint (Wrd.repr 32 31)) T0) T20)
        (r1 := (Expr.Evar 206 T21).Evalof T21)
        (r2 := Expr.Eval (Val.Vint (Wrd.repr 32 1)) T20)
        (r3 := Expr.Eval (Val.Vint (Wrd.repr 32 0)) T20) (ty := T20)
        (v := Val.Vint (Wrd.repr 32 0)) (b := false)
      · rfl
      · exact harg
      · rfl
      · simp
        apply wp_paren_at (C := fun x => Expr.Ebinop BinaryOperation.Oshl x (Expr.Eval (Val.Vint (Wrd.repr 32 31)) T0) T20)
          (r := Expr.Eval (Val.Vint (Wrd.repr 32 0)) T20)
          (tycast := T20) (ty := T20)
          (v1 := Val.Vint (Wrd.repr 32 0)) (v := Val.Vint (Wrd.repr 32 0))
        · rfl
        · exact ev_val _ _
        · rfl
        apply wp_simple (r := Expr.Ebinop BinaryOperation.Oshl (Expr.Eval (Val.Vint (Wrd.repr 32 0)) T20)
            (Expr.Eval (Val.Vint (Wrd.repr 32 31)) T0) T20)
          (v := Val.Vint (Wrd.repr 32 0))
        · rfl
        · intro _ _ h; cases h
        · apply ev_binop (ev_val _ _) (ev_val _ _)
          exact semShl_32_31 _
        · csp_ret
          intro m' h1 h2
          exact ⟨rfl, rfl⟩

theorem sz_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_sz)
      (szSpec.full (globalenvC pMain) (CFundef.Internal fn_sz)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (sz_body S hS (LocalStore.genvOk_of_check local_check))

/-- `align_to(amount, boundary) = (amount + (boundary-1)) & ~(boundary-1)` for
all in-range `int`/`uint64_t` pairs (the JIT's stack-alignment helper). -/
def alignVal (x1 x2 : Int) : Val :=
  let t1 := Wrd.sub (Wrd.repr 64 x2) (Wrd.repr 64 1)
  let a := Wrd.add (Wrd.repr 64 (Wrd.unsigned (Wrd.repr 32 x1))) t1
  Val.Vint (Wrd.repr 32 (Wrd.unsigned (Wrd.and a (Wrd.not t1))))

def alignSpec : Spec.{0} where
  X := Int × Int
  Pre := fun _ args x => InInt x.1 ∧ InInt x.2 ∧
    args = [Val.Vint (Wrd.repr 32 x.1), Val.Vlong (Wrd.repr 64 x.2)]
  Post := fun x _ _ t v _ => t = E0 ∧ v = alignVal x.1 x.2

theorem align_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, alignSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_align_to) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (alignSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_align_to) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases hargs with ⟨hx1, hx2, rfl⟩
  apply wp_entry_loc (f := fn_align_to)
  · show entryCheck (globalenvC pMain).genvCenv fn_align_to = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_align_to = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_align_to
    csp_steps
    have hidx1 : idx fn_align_to 195 = 0 := by rfl
    have hidx2 : idx fn_align_to 196 = 1 := by rfl
    have hget1 : e.get 195 = some (m.nextblock + 0, T20) := by
      have h := hL.get (x := 195) (ty := T20) (by decide) (by rfl) (by rfl)
      simpa [hidx1] using h
    have hget2 : e.get 196 = some (m.nextblock + 1, T22) := by
      have h := hL.get (x := 196) (ty := T22) (by decide) (by rfl) (by rfl)
      simpa [hidx2] using h
    have hvs1 : (entryVals fn_align_to [Val.Vint (Wrd.repr 32 x.1), Val.Vlong (Wrd.repr 64 x.2)])[0]? =
        some (some (Val.Vint (Wrd.repr 32 x.1))) := by rfl
    have hvs2 : (entryVals fn_align_to [Val.Vint (Wrd.repr 32 x.1), Val.Vlong (Wrd.repr 64 x.2)])[1]? =
        some (some (Val.Vlong (Wrd.repr 64 x.2))) := by rfl
    have ha1 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
        (.Evalof (.Evar 195 T20) T20) (Val.Vint (Wrd.repr 32 x.1)) :=
      ev_frame hL.frame hget1 (by decide) (by rfl) (by rfl) (by rfl) hvs1
    have ha2 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
        (.Evalof (.Evar 196 T22) T22) (Val.Vlong (Wrd.repr 64 x.2)) :=
      ev_frame hL.frame hget2 (by decide) (by rfl) (by rfl) (by rfl) hvs2
    csp_simple
    csp_ret
    intro m' h1 h2
    dsimp [alignSpec, alignVal]
    exact ⟨rfl, rfl⟩


theorem align_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_align_to)
      (alignSpec.full (globalenvC pMain) (CFundef.Internal fn_align_to)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (align_body S hS (LocalStore.genvOk_of_check local_check))

/-- `to_logical_opcode(opcode)` of `vm/ubpf_jit_arm64.c`: the ARM64 logical
opcode word (`LOG_ORR = 0x20000000`, `LOG_AND = 0`, `LOG_EOR = 0x40000000`)
selected from a 32-bit eBPF ALU/ALU64 logical opcode. -/
def logicalOpcodeVal (x : Int) : Val :=
  if x = 79 ∨ x = 76 ∨ x = 71 ∨ x = 68 then Val.Vint (Wrd.repr 32 536870912)
  else if x = 95 ∨ x = 92 ∨ x = 87 ∨ x = 84 then Val.Vint (Wrd.repr 32 0)
  else Val.Vint (Wrd.repr 32 1073741824)

def logicalOpcodeSpec : Spec.{0} where
  X := Int
  Pre := fun _ args x =>
    (x = 79 ∨ x = 95 ∨ x = 175 ∨ x = 76 ∨ x = 92 ∨ x = 172 ∨ x = 68 ∨ x = 84 ∨
      x = 164 ∨ x = 71 ∨ x = 87 ∨ x = 167) ∧
      args = [Val.Vint (Wrd.repr 32 x)]
  Post := fun x _ _ t v _ => t = E0 ∧ v = logicalOpcodeVal x

theorem to_logical_opcode_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, logicalOpcodeSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_logical_opcode) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (logicalOpcodeSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_logical_opcode) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases hargs with ⟨hx, rfl⟩
  apply wp_entry_loc (f := fn_to_logical_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_logical_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_logical_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_logical_opcode
    csp_steps
    rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    · csp_steps
      csp_simple
      refine wp_det (det_val_switch (n := _) (v := Val.Vint (Wrd.repr 32 _)) (ty := T0) rfl) ?_
      csp_steps
      csp_ret
      intro m' h1 h2
      try simp [logicalOpcodeSpec, logicalOpcodeVal]

theorem to_logical_opcode_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_logical_opcode)
      (logicalOpcodeSpec.full (globalenvC pMain) (CFundef.Internal fn_to_logical_opcode)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_logical_opcode_body S hS (LocalStore.genvOk_of_check local_check))

/-- `to_addsub_opcode(opcode)` of `vm/ubpf_jit_arm64.c`: `AS_ADD = 0` for
`add` (4, 12, 7, 15), `AS_SUB = 2` for `sub` (20, 28, 23, 31). -/
def addsubOpcodeVal (x : Int) : Val :=
  if x = 4 ∨ x = 12 ∨ x = 7 ∨ x = 15 then Val.Vint (Wrd.repr 32 0)
  else Val.Vint (Wrd.repr 32 2)

def addsubOpcodeSpec : Spec.{0} where
  X := Int
  Pre := fun _ args x =>
    (x = 4 ∨ x = 12 ∨ x = 7 ∨ x = 15 ∨ x = 20 ∨ x = 28 ∨ x = 23 ∨ x = 31) ∧
      args = [Val.Vint (Wrd.repr 32 x)]
  Post := fun x _ _ t v _ => t = E0 ∧ v = addsubOpcodeVal x

theorem to_addsub_opcode_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, addsubOpcodeSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_addsub_opcode) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (addsubOpcodeSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_addsub_opcode) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases hargs with ⟨hx, rfl⟩
  apply wp_entry_loc (f := fn_to_addsub_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_addsub_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_addsub_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_addsub_opcode
    csp_steps
    rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    · csp_steps
      csp_simple
      refine wp_det (det_val_switch (n := _) (v := Val.Vint (Wrd.repr 32 _)) (ty := T0) rfl) ?_
      csp_steps
      csp_ret
      intro m' h1 h2
      try simp [addsubOpcodeSpec, addsubOpcodeVal]

theorem to_addsub_opcode_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_addsub_opcode)
      (addsubOpcodeSpec.full (globalenvC pMain) (CFundef.Internal fn_to_addsub_opcode)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_addsub_opcode_body S hS (LocalStore.genvOk_of_check local_check))

/-- `to_dp1_opcode(opcode, imm)` of `vm/ubpf_jit_arm64.c`: eBPF `BE`/`LE`/
`BSWAP` (opcode 215) map to `REV16`/`REV32`/`REV64` by the imm width
(16/32/64) these are `0x5ac00000`-family words. -/
def dp1Val (x imm : Int) : Val :=
  if x = 215 then
    if imm = 16 then Val.Vint (Wrd.repr 32 1522533376)
    else if imm = 32 then Val.Vint (Wrd.repr 32 1522534400)
    else Val.Vint (Wrd.repr 32 3670019072)
  else Val.Vint (Wrd.repr 32 0)

def dp1Spec : Spec.{0} where
  X := Int × Int
  Pre := fun _ args x =>
    x.1 = 215 ∧ (x.2 = 16 ∨ x.2 = 32 ∨ x.2 = 64) ∧
      args = [Val.Vint (Wrd.repr 32 x.1), Val.Vint (Wrd.repr 32 x.2)]
  Post := fun x _ _ t v _ => t = E0 ∧ v = dp1Val x.1 x.2

theorem to_dp1_opcode_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, dp1Spec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_dp1_opcode) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (dp1Spec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_dp1_opcode) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases x with ⟨x1, x2⟩
  rcases hargs with ⟨hx, himm, rfl⟩
  subst hx
  apply wp_entry_loc (f := fn_to_dp1_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_dp1_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_dp1_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_dp1_opcode
    csp_steps
    csp_simple
    refine wp_det (det_val_switch (n := 215) (v := Val.Vint (Wrd.repr 32 215)) (ty := T0) rfl) ?_
    rcases himm with rfl | rfl | rfl <;>
    · csp_steps
      csp_simple
      refine wp_det (det_val_switch (n := _) (v := Val.Vint (Wrd.repr 32 _)) (ty := T20) rfl) ?_
      csp_steps
      csp_ret
      intro m' h1 h2
      try simp [dp1Spec, dp1Val]

theorem to_dp1_opcode_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_dp1_opcode)
      (dp1Spec.full (globalenvC pMain) (CFundef.Internal fn_to_dp1_opcode)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_dp1_opcode_body S hS (LocalStore.genvOk_of_check local_check))

/-- `to_dp2_opcode(opcode)`: shift/divide opcodes map to `LSLV`/`LSRV`/`ASRV`/
`UDIV` words. -/
def dp2Val (x : Int) : Val :=
  if x = 100 ∨ x = 108 ∨ x = 103 ∨ x = 111 then Val.Vint (Wrd.repr 32 448798720)
  else if x = 116 ∨ x = 124 ∨ x = 119 ∨ x = 127 then Val.Vint (Wrd.repr 32 448799744)
  else if x = 196 ∨ x = 204 ∨ x = 199 ∨ x = 207 then Val.Vint (Wrd.repr 32 448800768)
  else Val.Vint (Wrd.repr 32 448792576)

def dp2Spec : Spec.{0} where
  X := Int
  Pre := fun _ args x =>
    (x = 100 ∨ x = 108 ∨ x = 103 ∨ x = 111 ∨ x = 116 ∨ x = 124 ∨ x = 119 ∨ x = 127 ∨
      x = 196 ∨ x = 204 ∨ x = 199 ∨ x = 207 ∨ x = 52 ∨ x = 60 ∨ x = 55 ∨ x = 63) ∧
      args = [Val.Vint (Wrd.repr 32 x)]
  Post := fun x _ _ t v _ => t = E0 ∧ v = dp2Val x

theorem to_dp2_opcode_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, dp2Spec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_dp2_opcode) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (dp2Spec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_dp2_opcode) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases hargs with ⟨hx, rfl⟩
  apply wp_entry_loc (f := fn_to_dp2_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_dp2_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_dp2_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_dp2_opcode
    csp_steps
    rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      | rfl | rfl | rfl | rfl <;>
    · csp_steps
      csp_simple
      refine wp_det (det_val_switch (n := _) (v := Val.Vint (Wrd.repr 32 _)) (ty := T0) rfl) ?_
      csp_steps
      csp_ret
      intro m' h1 h2
      try simp [dp2Spec, dp2Val]

theorem to_dp2_opcode_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_dp2_opcode)
      (dp2Spec.full (globalenvC pMain) (CFundef.Internal fn_to_dp2_opcode)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_dp2_opcode_body S hS (LocalStore.genvOk_of_check local_check))

/-- `to_loadstore_opcode(opcode)`: load/store opcodes map to the ARM64
`LS_*` load/store word. -/
def loadStoreVal (x : Int) : Val :=
  if x = 97 then Val.Vint (Wrd.repr 32 2151677952)
  else if x = 105 then Val.Vint (Wrd.repr 32 1077936128)
  else if x = 113 then Val.Vint (Wrd.repr 32 4194304)
  else if x = 121 then Val.Vint (Wrd.repr 32 3225419776)
  else if x = 129 then Val.Vint (Wrd.repr 32 2155872256)
  else if x = 137 then Val.Vint (Wrd.repr 32 1082130432)
  else if x = 145 then Val.Vint (Wrd.repr 32 8388608)
  else if x = 98 ∨ x = 99 then Val.Vint (Wrd.repr 32 2147483648)
  else if x = 106 ∨ x = 107 then Val.Vint (Wrd.repr 32 1073741824)
  else if x = 114 ∨ x = 115 then Val.Vint (Wrd.repr 32 0)
  else Val.Vint (Wrd.repr 32 3221225472)

def loadStoreSpec : Spec.{0} where
  X := Int
  Pre := fun _ args x =>
    (x = 97 ∨ x = 105 ∨ x = 113 ∨ x = 121 ∨ x = 129 ∨ x = 137 ∨ x = 145 ∨
      x = 98 ∨ x = 99 ∨ x = 106 ∨ x = 107 ∨ x = 114 ∨ x = 115 ∨ x = 122 ∨ x = 123) ∧
      args = [Val.Vint (Wrd.repr 32 x)]
  Post := fun x _ _ t v _ => t = E0 ∧ v = loadStoreVal x

theorem to_loadstore_opcode_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, loadStoreSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_loadstore_opcode) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (loadStoreSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_loadstore_opcode) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases hargs with ⟨hx, rfl⟩
  apply wp_entry_loc (f := fn_to_loadstore_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_loadstore_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_loadstore_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_loadstore_opcode
    csp_steps
    rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      | rfl | rfl | rfl <;>
    · csp_steps
      csp_simple
      refine wp_det (det_val_switch (n := _) (v := Val.Vint (Wrd.repr 32 _)) (ty := T0) rfl) ?_
      csp_steps
      csp_ret
      intro m' h1 h2
      try simp [loadStoreSpec, loadStoreVal]

theorem to_loadstore_opcode_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_loadstore_opcode)
      (loadStoreSpec.full (globalenvC pMain) (CFundef.Internal fn_to_loadstore_opcode)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_loadstore_opcode_body S hS (LocalStore.genvOk_of_check local_check))

/-- `to_condition(opcode)` of `vm/ubpf_jit_arm64.c`: maps the 11 conditional
jump opcodes (`opcode & 0xf0` = 16..208 minus CALL/EXIT 128/144) to the ARM64
`Condition` code (`COND_EQ` = 0, `COND_NE` = 1, `COND_HS` = 2, `COND_LO` = 3,
`COND_HI` = 8, `COND_LS` = 9, `COND_GE` = 10, `COND_LT` = 11, `COND_GT` = 12,
`COND_LE` = 13). -/
def conditionVal (x : Int) : Val :=
  if x = 16 then Val.Vint (Wrd.repr 32 0)
  else if x = 32 then Val.Vint (Wrd.repr 32 8)
  else if x = 48 then Val.Vint (Wrd.repr 32 2)
  else if x = 160 then Val.Vint (Wrd.repr 32 3)
  else if x = 176 then Val.Vint (Wrd.repr 32 9)
  else if x = 64 then Val.Vint (Wrd.repr 32 1)
  else if x = 80 then Val.Vint (Wrd.repr 32 1)
  else if x = 96 then Val.Vint (Wrd.repr 32 12)
  else if x = 112 then Val.Vint (Wrd.repr 32 10)
  else if x = 192 then Val.Vint (Wrd.repr 32 11)
  else Val.Vint (Wrd.repr 32 13)

def conditionSpec : Spec.{0} where
  X := Int
  Pre := fun _ args x =>
    (x = 16 ∨ x = 32 ∨ x = 48 ∨ x = 160 ∨ x = 176 ∨ x = 64 ∨ x = 80 ∨ x = 96 ∨
      x = 112 ∨ x = 192 ∨ x = 208) ∧
      args = [Val.Vint (Wrd.repr 32 x)]
  Post := fun x _ _ t v _ => t = E0 ∧ v = conditionVal x

theorem to_condition_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, conditionSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_condition) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (conditionSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_condition) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases hargs with ⟨hx, rfl⟩
  apply wp_entry_loc (f := fn_to_condition)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_condition = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_condition = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_condition
    csp_steps
    csp_set
    intro m1 hL1
    csp_steps
    rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    · csp_simple
      refine wp_det (det_val_switch (n := _) (v := Val.Vint (Wrd.repr 32 _)) (ty := T18) rfl) ?_
      csp_steps
      csp_ret
      intro m' h1 h2
      try simp [conditionSpec, conditionVal]

theorem to_condition_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_condition)
      (conditionSpec.full (globalenvC pMain) (CFundef.Internal fn_to_condition)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_condition_body S hS (LocalStore.genvOk_of_check local_check))


def compBEq (a b : Composite) : Bool :=
  a.coSu == b.coSu && membersBEq a.coMembers b.coMembers && a.coAttr == b.coAttr &&
  decide (a.coSizeof = b.coSizeof) && decide (a.coAlignof = b.coAlignof) &&
  decide (a.coRank = b.coRank)
where
  memberBEq : Member → Member → Bool
  | .Member_plain i t, .Member_plain i' t' => i == i' && (t == t')
  | .Member_bitfield i sz sg a w pd, .Member_bitfield i' sz' sg' a' w' pd' =>
      i == i' && sz == sz' && sg == sg' && a == a' && w == w' && pd == pd'
  | _, _ => false
  membersBEq : List Member → List Member → Bool
  | [], [] => true
  | a :: as, b :: bs => memberBEq a b && membersBEq as bs
  | _, _ => false

theorem memberBEq_eq {a b : Member} (h : compBEq.memberBEq a b = true) : a = b := by
  cases a <;> cases b <;> simp_all [compBEq.memberBEq, beq_iff_eq]

theorem membersBEq_eq {a b : List Member} (h : compBEq.membersBEq a b = true) : a = b := by
  induction a generalizing b with
  | nil => cases b <;> simp_all [compBEq.membersBEq]
  | cons x xs ih =>
    cases b with
    | nil => simp_all [compBEq.membersBEq]
    | cons y ys =>
      simp only [compBEq.membersBEq, Bool.and_eq_true] at h
      rw [memberBEq_eq h.1, ih h.2]

theorem compBEq_eq {a b : Composite} (h : compBEq a b = true) : a = b := by
  simp only [compBEq, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩
  have hm := membersBEq_eq h2
  cases a; cases b; simp_all

def co35v : Composite :=
  { coSu := StructOrUnion.Struct,
    coMembers := [Member.Member_plain 36 T18, Member.Member_bitfield 37 Intsize.I8 Signedness.Unsigned noattr 4 false,
      Member.Member_bitfield 38 Intsize.I8 Signedness.Unsigned noattr 4 false,
      Member.Member_plain 39 T19, Member.Member_plain 40 T0],
    coAttr := noattr, coSizeof := 8, coAlignof := 4, coRank := 0 }

theorem co35_wit : ((globalenvC pMain).genvCenv.get 35).map (compBEq co35v) = some true := by
  decide +kernel

theorem co35_ok : (globalenvC pMain).genvCenv.get 35 = some co35v := by
  have h := co35_wit
  cases hg : (globalenvC pMain).genvCenv.get 35 with
  | none => simp [hg] at h
  | some c =>
    simp [hg] at h
    have hc : co35v = c := compBEq_eq h
    rw [hc]

theorem ptrofs_add_zero_ (ofs : Ptrofs) : Ptrofs.add ofs (Ptrofs.repr 0) = ofs := by
  rw [show Ptrofs.repr 0 = 0#64 from rfl]
  simp [Ptrofs.add, Wrd.add]

theorem arg_ptr_eval_ (e : CEnv) (m : Mem) (m₂ : Mem) (vs : List (Option Val))
    (b : Block) (ofs : Ptrofs)
    (hL : Loc (globalenvC pMain) fn_is_alu64_op e m (fun _ _ => False) m₂ vs)
    (hvs : vs[0]? = some (some (Val.Vptr b ofs))) :
    Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
      (.Evalof (.Evar 174 T24) T24) (Val.Vptr b ofs) := by
  have hj : idx fn_is_alu64_op 174 < (decls fn_is_alu64_op).length := by decide
  have hx : (decls fn_is_alu64_op)[idx fn_is_alu64_op 174].1 = 174 := by rfl
  have ht : (decls fn_is_alu64_op)[idx fn_is_alu64_op 174].2 = T24 := by rfl
  have hget : e.get 174 = some (m.nextblock + 0, T24) := by
    have h := hL.get hj hx ht
    have hidx : idx fn_is_alu64_op 174 = 0 := by rfl
    simpa [hidx] using h
  exact ev_frame (e := e) (f := fn_is_alu64_op) (m := m₂) (nb := m.nextblock)
    (vs := vs) (x := 174) (ty := T24) (j := 0) (chunk := MemoryChunk.Mptr)
    (v := Val.Vptr b ofs)
    hL.frame hget (by decide) (by rfl) (by rfl) (by rfl) (by simpa using hvs)

theorem opcode_eval_ (e : CEnv) (m : Mem) (m₂ : Mem) (vs : List (Option Val))
    (b : Block) (ofs : Ptrofs) (v : Val)
    (hL : Loc (globalenvC pMain) fn_is_alu64_op e m (fun _ _ => False) m₂ vs)
    (hvs : vs[0]? = some (some (Val.Vptr b ofs)))
    (hv : Mem.load .Mint8unsigned m₂ b (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.repr 0))) = some v) :
    Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
      (Expr.Evalof (Expr.Efield (Expr.Evalof (Expr.Ederef (Expr.Evalof (Expr.Evar 174 T24) T24) T23) T23) 36 T18) T18) v := by
  have h1 := arg_ptr_eval_ e m m₂ vs b ofs hL hvs
  have hd : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
      (.Evalof (.Ederef (.Evalof (.Evar 174 T24) T24) T23) T23) (Val.Vptr b ofs) := by
    apply ev_copy
    · apply lv_deref; exact h1
    · rfl
    · rfl
    · rfl
  have hl1 : Cstrategy.EvalSimpleLvalue (globalenvC pMain) e m₂
      (.Efield (.Evalof (.Ederef (.Evalof (.Evar 174 T24) T24) T23) T23) 36 T18) b
      (Ptrofs.add ofs (Ptrofs.repr 0)) .Full := by
    apply lv_field
    · exact hd
    · rfl
    · exact co35_ok
    · rfl
  exact ev_load hl1 rfl rfl rfl (by simpa [Mem.loadv] using hv)

theorem frame_mem_ {f : Function} (e : CEnv) (m : Mem) (m₂ : Mem) (vs : List (Option Val))
    (hL : Loc (globalenvC pMain) f e m (fun _ _ => False) m₂ vs) :
    Mem.UnchangedOn (fun b _ => b < m.nextblock) m m₂ := by
  have h := hL.fr
  exact ⟨h.nextblock, fun b o k p hP hv => h.perm b o k p ⟨hP, fun hf => hf⟩ hv,
    fun b o hP hv hp => h.contents b o ⟨hP, fun hf => hf⟩ hv hp⟩

theorem cast_u8_ (m : Mem) (a : Wrd 32) :
    semCast (Val.Vint a) T18 T0 m = some (Val.Vint a) := by
  unfold semCast classifyCast
  simp [T18, T0, noattr, Archi.ptr64, castIntInt]

theorem cast_32_ (m : Mem) (a : Wrd 32) :
    semCast (Val.Vint a) T0 T0 m = some (Val.Vint a) := by
  unfold semCast classifyCast
  simp [T0, noattr, Archi.ptr64, castIntInt]

theorem semAnd_32_ (m : Mem) (a c : Wrd 32) :
    semBinaryOperation (globalenvC pMain).genvCenv BinaryOperation.Oand
      (Val.Vint a) T18 (Val.Vint c) T0 m =
      some (Val.Vint (Wrd.and a c)) := by
  have hcb : classifyBinarith T18 T0 = BinarithCase.i Signedness.Signed := rfl
  have hbt : binarithType (BinarithCase.i Signedness.Signed) = CType.Tint Intsize.I32 Signedness.Signed noattr := rfl
  simp only [semBinaryOperation, semAnd, semBinarith, hcb]
  simp only [hbt, cast_u8_, cast_32_]
  rfl

theorem cmp_eq_32 (m : Mem) (a c : Wrd 32) :
    semBinaryOperation (globalenvC pMain).genvCenv BinaryOperation.Oeq
      (Val.Vint a) T0 (Val.Vint c) T0 m =
      some (Val.ofBool (Wrd.cmp Comparison.Ceq a c)) := by
  have hc : classifyCmp T0 T0 = CmpCase.default := rfl
  unfold semBinaryOperation semCmp
  rw [hc]
  unfold semBinarith
  simp only [classifyBinarith, binarithType, T0, cast_32_]
  rfl

theorem cast_bool_out_1 (m : Mem) :
    semCast (Val.ofBool true) T0 T21 m = some (Val.Vint (Wrd.repr 32 1)) := by
  unfold semCast classifyCast
  simp only [T0, T21, noattr, Archi.ptr64]
  rfl

theorem cast_bool_out_0 (m : Mem) :
    semCast (Val.ofBool false) T0 T21 m = some (Val.Vint (Wrd.repr 32 0)) := by
  unfold semCast classifyCast
  simp only [T0, T21, noattr, Archi.ptr64]
  rfl

theorem cast_bool_ibool (m : Mem) (b : Bool) :
    semCast (Val.ofBool b) T0 typeBool m = some (Val.ofBool b) := by
  unfold semCast classifyCast
  cases b <;> rfl

theorem and7_eq7 (a : Wrd 32) :
    (Wrd.and a (Wrd.repr 32 7) = Wrd.repr 32 7) ↔ (a.toNat % 8 = 7) := by
  have hand : Wrd.and a (Wrd.repr 32 7) = a &&& 7#32 := rfl
  have hrepr : (Wrd.repr 32 7 : Wrd 32) = 7#32 := rfl
  rw [hand, hrepr]
  have h7 : (7#32 : BitVec 32).toNat = 7 := rfl
  constructor
  · intro h
    have h' := congrArg (fun x : BitVec 32 => x.toNat) h
    rw [BitVec.toNat_and, h7] at h'
    have hmod : a.toNat &&& 7 = a.toNat % 8 := Nat.and_two_pow_sub_one_eq_mod a.toNat 3
    omega
  · intro h
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, h7]
    have hmod : a.toNat &&& 7 = a.toNat % 8 := Nat.and_two_pow_sub_one_eq_mod a.toNat 3
    omega

theorem and7_eq5 (a : Wrd 32) :
    (Wrd.and a (Wrd.repr 32 7) = Wrd.repr 32 5) ↔ (a.toNat % 8 = 5) := by
  have hand : Wrd.and a (Wrd.repr 32 7) = a &&& 7#32 := rfl
  have hrepr : (Wrd.repr 32 5 : Wrd 32) = 5#32 := rfl
  rw [hand, hrepr]
  have h5 : (5#32 : BitVec 32).toNat = 5 := rfl
  have h7 : (7#32 : BitVec 32).toNat = 7 := rfl
  constructor
  · intro h
    have h' := congrArg (fun x : BitVec 32 => x.toNat) h
    rw [BitVec.toNat_and, h7, h5] at h'
    have hmod : a.toNat &&& 7 = a.toNat % 8 := Nat.and_two_pow_sub_one_eq_mod a.toNat 3
    omega
  · intro h
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, h7, h5]
    have hmod : a.toNat &&& 7 = a.toNat % 8 := Nat.and_two_pow_sub_one_eq_mod a.toNat 3
    omega

theorem cmp_ceq_eq (p q : Wrd 32) :
    Wrd.cmp Comparison.Ceq p q = decide (p = q) := by
  rw [Wrd.cmp]; rfl

-- spec: the loaded byte `x` (zero-extended uint8) of `inst->opcode`
def alu64Spec : Spec.{0} where
  X := Wrd 32
  Pre := fun m args x =>
    ∃ b ofs, args = [Val.Vptr b ofs] ∧
      Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) = some (Val.Vint x)
  Post := fun x _ _ t v _ =>
    t = E0 ∧ v = Val.Vint (Wrd.repr 32 (if decide (x.toNat % 8 = 7 ∨ x.toNat % 8 = 5) then 1 else 0))

theorem is_alu64_op_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, alu64Spec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_is_alu64_op) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (alu64Spec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_is_alu64_op) args .Kstop m) := by
  intro m args x hpre hflat n
  rcases hpre with ⟨b, ofs, rfl, hload⟩
  apply wp_entry_loc (f := fn_is_alu64_op)
  · show entryCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_is_alu64_op
    have hu := frame_mem_ e m m₂ _ hL
    have hbval : Mem.validBlock m b = true := by
      have hwf : Mem.Wf m := hflat.1
      exact valid_of_load hwf hload
    have hbn : b < m.nextblock := by
      simpa [Mem.validBlock] using hbval
    have hs₂ : Mem.load .Mint8unsigned m₂ b (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.repr 0))) =
        some (Val.Vint x) := by
      rw [ptrofs_add_zero_ ofs]
      exact Mem.load_unchangedOn hu hbval (fun o _ _ => by omega) hload
    have hvs0 : (entryVals fn_is_alu64_op [Val.Vptr b ofs])[0]? =
        some (some (Val.Vptr b ofs)) := by rfl
    have hfieldE := opcode_eval_ e m m₂ _ b ofs (Val.Vint x) hL hvs0 hs₂
    csp_steps
    csp_set
    intro m1 hL1
    have hget311 : e.get 311 = some (m.nextblock + 1, T0) := by
      have h := hL1.get (x := 311) (ty := T0) (by decide) (by rfl) (by rfl)
      exact h
    have hvs311 : (((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set (idx fn_is_alu64_op 311)
        (some (Val.loadResult MemoryChunk.Mint32 (Val.Vint (Wrd.and x (Wrd.repr 32 7))))))[idx fn_is_alu64_op 311]?) =
        some (some (Val.Vint (Wrd.and x (Wrd.repr 32 7)))) := by
      rw [show idx fn_is_alu64_op 311 = 1 from rfl]
      show (((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set 1 _)[1]?) = _
      simp only [entryVals, fn_is_alu64_op]
      rfl
    have hregE : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        (.Evalof (.Evar 311 T0) T0) (Val.Vint (Wrd.and x (Wrd.repr 32 7))) := by
      have hj : idx fn_is_alu64_op 311 < (decls fn_is_alu64_op).length := by decide
      have h1 : (decls fn_is_alu64_op)[idx fn_is_alu64_op 311].1 = 311 := by rfl
      have h2 : (decls fn_is_alu64_op)[idx fn_is_alu64_op 311].2 = T0 := by rfl
      have hc : declChunk (globalenvC pMain).genvCenv T0 = some .Mint32 := by decide
      have hvol : typeIsVolatile T0 = false := by decide
      exact ev_frame hL1.frame hget311 hj h2 hc hvol hvs311
    csp_steps
    have heq7 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        (Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0)
          (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
        (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7))) :=
      ev_binop hregE (ev_val _ _) (cmp_eq_32 m1 (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7))
    have hseq : Exec.findRedex .RV
        ((Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0).Eseqor
          (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0) T0) =
        some ((fun x => x),
          ((Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0).Eseqor
          (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0) T0)) := rfl
    have hb7 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)))
        T0 m1 = some (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)) :=
      boolVal_ofBool _ Signedness.Signed noattr m1
    apply wp_seqor_at (C := fun x => x)
      (r1 := Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0)
        (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
      (r2 := Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0)
        (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
      (ty := T0)
      (v := Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)))
      (b := Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7))
    · exact hseq
    · exact heq7
    · exact hb7
    · cases h7b : Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7) with
      | true =>
        simp only [h7b, ite_true]
        have hcast := cast_bool_out_1 m1
        apply wp_ret_loc ‹_› (by rfl) hcast
        intro m2 h1 h2
        have hx7 : x.toNat % 8 = 7 := by
          rw [cmp_ceq_eq, decide_eq_true_eq] at h7b
          exact (and7_eq7 x).1 h7b
        simp only [alu64Spec]
        simp [hx7]
      | false =>
        simp only [h7b, Bool.false_eq_true, ite_false]
        have heq5 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
            (Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0)
              (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
            (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5))) :=
          ev_binop hregE (ev_val _ _) (cmp_eq_32 m1 (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5))
        have hbt := cast_bool_ibool m1
          (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5))
        apply wp_paren_at (C := fun x => x)
          (r := Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
          (tycast := typeBool) (ty := T0)
          (v1 := Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
          (v := Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
        · rfl
        · exact heq5
        · exact hbt
        · cases h5b : Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5) with
          | true =>
            have hcast := cast_bool_out_1 m1
            apply wp_ret_loc ‹_› (by rfl) hcast
            intro m2 h1 h2
            have hx5 : x.toNat % 8 = 5 := by
              rw [cmp_ceq_eq, decide_eq_true_eq] at h5b
              exact (and7_eq5 x).1 h5b
            have hx7 : x.toNat % 8 ≠ 7 := by
              intro h
              have h7eq : Wrd.and x (Wrd.repr 32 7) = Wrd.repr 32 7 := (and7_eq7 x).2 h
              rw [h7eq] at h7b
              simp only [cmp_ceq_eq, decide_true] at h7b
              exact absurd h7b (by decide)
            simp only [alu64Spec]
            simp [hx5]
          | false =>
            have hcast := cast_bool_out_0 m1
            apply wp_ret_loc ‹_› (by rfl) hcast
            intro m2 h1 h2
            have hx5f : ¬ (Wrd.and x (Wrd.repr 32 7) = Wrd.repr 32 5) := by
              rw [cmp_ceq_eq] at h5b; exact of_decide_eq_false h5b
            have hx5 : x.toNat % 8 ≠ 5 := by
              intro h; exact hx5f ((and7_eq5 x).2 h)
            have hx7f : ¬ (Wrd.and x (Wrd.repr 32 7) = Wrd.repr 32 7) := by
              rw [cmp_ceq_eq] at h7b; exact of_decide_eq_false h7b
            have hx7 : x.toNat % 8 ≠ 7 := by
              intro h; exact hx7f ((and7_eq7 x).2 h)
            simp only [alu64Spec]
            simp [hx5, hx7]

theorem is_alu64_op_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_is_alu64_op)
      (alu64Spec.full (globalenvC pMain) (CFundef.Internal fn_is_alu64_op)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (is_alu64_op_body S hS (LocalStore.genvOk_of_check local_check))


theorem and7_eq_gen (a : Wrd 32) (n : Nat) (hn : n < 8) :
    (Wrd.and a (Wrd.repr 32 7) = Wrd.repr 32 n) ↔ (a.toNat % 8 = n) := by
  have hand : Wrd.and a (Wrd.repr 32 7) = a &&& 7#32 := rfl
  rw [hand]
  have h7 : (7#32 : BitVec 32).toNat = 7 := rfl
  have hrepr : (Wrd.repr 32 n : BitVec 32) = BitVec.ofNat 32 n := rfl
  have hn' : (BitVec.ofNat 32 n).toNat = n := by
    rw [BitVec.toNat_ofNat]; exact Nat.mod_eq_of_lt (by omega)
  constructor
  · intro h
    have h' := congrArg (fun x : BitVec 32 => x.toNat) h
    rw [BitVec.toNat_and, h7, hrepr, hn'] at h'
    have hmod : a.toNat &&& 7 = a.toNat % 8 := Nat.and_two_pow_sub_one_eq_mod a.toNat 3
    omega
  · intro h
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, h7, hrepr, hn']
    have hmod : a.toNat &&& 7 = a.toNat % 8 := Nat.and_two_pow_sub_one_eq_mod a.toNat 3
    omega

theorem semOr_32_ (m : Mem) (a c : Wrd 32) :
    semBinaryOperation (globalenvC pMain).genvCenv BinaryOperation.Oor
      (Val.Vint a) T18 (Val.Vint c) T0 m =
      some (Val.Vint (Wrd.or a c)) := by
  have hcb : classifyBinarith T18 T0 = BinarithCase.i Signedness.Signed := rfl
  have hbt : binarithType (BinarithCase.i Signedness.Signed) =
      CType.Tint Intsize.I32 Signedness.Signed noattr := rfl
  simp only [semBinaryOperation, semOr, semBinarith, hcb]
  simp only [hbt, cast_u8_, cast_32_]
  rfl

theorem semNot_32_ (m : Mem) (c : Wrd 32) :
    semUnaryOperation UnaryOperation.Onotint (Val.Vint c) T0 m =
      some (Val.Vint (Wrd.not c)) := by
  unfold semUnaryOperation semNotint
  simp only [T0, Wrd.not]
  simp [classifyNotint]

theorem cast_32_to_u8 (m : Mem) (a : Wrd 32) :
    semCast (Val.Vint a) T0 T18 m = some (Val.Vint (Wrd.zeroExt 8 a)) := by
  unfold semCast classifyCast
  simp [T0, T18, noattr, castIntInt]
theorem repr32_toNat' (a : Wrd 32) : Wrd.repr 32 (a.toNat : Int) = a := by
  apply BitVec.eq_of_toNat_eq
  rw [Wrd.repr, BitVec.toNat_ofInt]
  have hlt := a.isLt
  have h2 : (a.toNat : Int) % ((2^32 : Nat) : Int) = (a.toNat : Int) := by
    apply Int.emod_eq_of_lt (by omega) (by omega)
  rw [h2, Int.toNat_natCast]


theorem zeroExt8_toNat (a : Wrd 32) : (Wrd.zeroExt 8 a).toNat = a.toNat % 256 := by
  have h810 : ((8 : Int)).toNat = 8 := by decide
  have h := zeroExt_repr (w := 32) (n := 8) (by decide) (by decide) (x := (a.toNat : Int))
  rw [h810] at h
  have h2 : (2 : Int) ^ 8 = ((256 : Nat) : Int) := by decide
  have hm : ((a.toNat : Int) % 2 ^ 8) = ((a.toNat % 256 : Nat) : Int) := by
    rw [h2, ← Int.natCast_emod]
  have hg : Wrd.zeroExt 8 a = Wrd.repr 32 ((a.toNat % 256 : Nat) : Int) := by
    calc Wrd.zeroExt 8 a = Wrd.zeroExt 8 (Wrd.repr 32 (a.toNat : Int)) := by
          rw [repr32_toNat']
      _ = Wrd.repr 32 ((a.toNat : Int) % 2 ^ 8) := h
      _ = Wrd.repr 32 ((a.toNat % 256 : Nat) : Int) := by rw [hm]
  rw [hg, Wrd.repr, BitVec.toNat_ofInt]
  have hlt := Nat.mod_lt a.toNat (show 0 < 256 by decide)
  have hlt2 := a.isLt
  have h3 : ((a.toNat % 256 : Nat) : Int) % ((2^32 : Nat) : Int) = ((a.toNat % 256 : Nat) : Int) := by
    apply Int.emod_eq_of_lt (by omega) (by norm_cast; omega)
  rw [h3, Int.toNat_natCast]

theorem zeroExt8_idem (a : Wrd 32) : Wrd.zeroExt 8 (Wrd.zeroExt 8 a) = Wrd.zeroExt 8 a := by
  apply BitVec.eq_of_toNat_eq
  rw [zeroExt8_toNat, zeroExt8_toNat]
  have h : (a.toNat % 256) % 256 = a.toNat % 256 := Nat.mod_mod_of_dvd _ (by decide)
  exact h

theorem zx_mod8 (x : Wrd 32) : (Wrd.zeroExt 8 x).toNat % 8 = x.toNat % 8 := by
  rw [zeroExt8_toNat]
  have : (256 : Nat) = 8 * 32 := by decide
  rw [this]
  exact Nat.mod_mod_of_dvd x.toNat ⟨32, rfl⟩



theorem wp_or_step (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (e : CEnv) (m1 : Mem) (x : Wrd 32)
    (hargE : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        (Expr.Evalof (Expr.Evar 36 T18) T18) (Val.Vint (Wrd.zeroExt 8 x)))
    (Q : Trace → Val → Mem → Prop) (k : Cont) (n : Nat) (tr : Trace) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        Q n tr
        (.ExprState fn_to_reg_op (Expr.Eval (Val.Vint (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8))) T0) k e m1)
      → Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        Q n tr
        (.ExprState fn_to_reg_op
          (Expr.Ebinop BinaryOperation.Oor (.Evalof (.Evar 36 T18) T18)
            (Expr.Eval (Val.Vint (Wrd.repr 32 8)) T0) T0) k e m1) := by
  intro hw
  apply wp_simple (r := Expr.Ebinop BinaryOperation.Oor (.Evalof (.Evar 36 T18) T18)
      (Expr.Eval (Val.Vint (Wrd.repr 32 8)) T0) T0)
    (v := Val.Vint (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))
    (hs := rfl) (hnv := by intro v ty h; cases h)
  · exact ev_binop (v1 := Val.Vint (Wrd.zeroExt 8 x)) (v2 := Val.Vint (Wrd.repr 32 8))
      hargE (ev_val _ _) (semOr_32_ m1 (Wrd.zeroExt 8 x) (Wrd.repr 32 8))
  · exact hw

def regOpSpec : Spec.{0} where
  X := Wrd 32
  Pre := fun _ args x => x = Wrd.zeroExt 8 x ∧ args = [Val.Vint x] ∧ x.toNat % 8 = 7
  Post := fun x _ _ t v _ =>
    t = E0 ∧ v = Val.Vint (Wrd.zeroExt 8 (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))

theorem to_reg_op_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, regOpSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_reg_op) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (regOpSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_reg_op) args .Kstop m) := by
  intro m args x hpre hflat n
  rcases hpre with ⟨hze, hargs, hcls⟩
  subst hargs
  apply wp_entry_loc (f := fn_to_reg_op)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_reg_op = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_reg_op = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_reg_op
    csp_steps
    csp_set
    intro m1 hL1
    csp_steps
    have hget311 : e.get 311 = some (m.nextblock + idx fn_to_reg_op 311, T0) :=
      hL1.get (x := 311) (ty := T0) (by decide) (by rfl) (by rfl)
    have hvs311 : (((entryVals fn_to_reg_op [Val.Vint (Wrd.zeroExt 8 x)]).set (idx fn_to_reg_op 311)
        (some (Val.Vint (Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7)))))[idx fn_to_reg_op 311]?) =
        some (some (Val.Vint (Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7)))) := by
      rw [show idx fn_to_reg_op 311 = 1 from rfl]
      show (((entryVals fn_to_reg_op [Val.Vint (Wrd.zeroExt 8 x)]).set 1 _)[1]?) = _
      simp only [entryVals, fn_to_reg_op]
      rfl
    have hreg : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        (.Evalof (.Evar 311 T0) T0) (Val.Vint (Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7))) := by
      have hj : idx fn_to_reg_op 311 < (decls fn_to_reg_op).length := by decide
      have h2 : (decls fn_to_reg_op)[idx fn_to_reg_op 311].2 = T0 := by rfl
      have hc : declChunk (globalenvC pMain).genvCenv T0 = some .Mint32 := by decide
      have hvol : typeIsVolatile T0 = false := by decide
      exact ev_frame hL1.frame hget311 hj h2 hc hvol hvs311
    have hget36 : e.get 36 = some (m.nextblock + idx fn_to_reg_op 36, T18) :=
      hL1.get (x := 36) (ty := T18) (by decide) (by rfl) (by rfl)
    have hvs36 : (entryVals fn_to_reg_op [Val.Vint x])[0]? =
        some (some (Val.Vint (Wrd.zeroExt 8 x))) := by
      unfold entryVals
      simp [fn_to_reg_op, argVal, accessMode, T18, Val.loadResult]
    have hargE : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        (.Evalof (.Evar 36 T18) T18) (Val.Vint (Wrd.zeroExt 8 x)) := by
      have hj : idx fn_to_reg_op 36 < (decls fn_to_reg_op).length := by decide
      have h2 : (decls fn_to_reg_op)[idx fn_to_reg_op 36].2 = T18 := by rfl
      have hc : declChunk (globalenvC pMain).genvCenv T18 = some .Mint8unsigned := by decide
      have hvol : typeIsVolatile T18 = false := by decide
      exact ev_frame hL1.frame hget36 hj h2 hc hvol hvs36
    have h7 : Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 7 :=
      (and7_eq_gen (Wrd.zeroExt 8 (x : Wrd 32)) 7 (by decide)).2
        ((zx_mod8 (x : Wrd 32)).trans hcls)
    have heq_iff : ((Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7)).eq (Wrd.repr 32 7)) = true ↔
        Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 7 := by
      rw [Wrd.eq]; simp
    csp_seqor
    simp only [heq_iff, h7, if_true]
    apply wp_seqor_at (C := fun e => e.Eseqor (Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0) (Expr.Eval (Val.Vint (Wrd.repr 32 6)) T0) T0) T0)
      (r1 := Expr.Eval (Val.Vint 1) T0)
      (r2 := Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0) (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
      (ty := T0) (v := Val.Vint 1) (b := true)
    · rfl
    · exact ev_val _ _
    · exact boolVal_int (x := 1) Signedness.Signed noattr m1 (by decide)
    · simp only [if_true]
      csp_seqor
      csp_steps
      refine wp_or_step S hS hge e m1 x hargE _ _ n _ ?_
      · csp_steps
        have hcast : semCast (Val.Vint (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8))) T0 T18 m1 =
            some (Val.Vint (Wrd.zeroExt 8 (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))) :=
          cast_32_to_u8 m1 _
        apply wp_ret_loc ‹_› (by rfl) hcast
        intro m2 _ _
        simp [regOpSpec]

theorem to_reg_op_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_reg_op)
      (regOpSpec.full (globalenvC pMain) (CFundef.Internal fn_to_reg_op)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_reg_op_body S hS (LocalStore.genvOk_of_check local_check))


theorem zeroExt8_eq_of_lt (a : Wrd 32) (h : a.toNat < 256) : Wrd.zeroExt 8 a = a := by
  apply BitVec.eq_of_toNat_eq
  rw [zeroExt8_toNat, Nat.mod_eq_of_lt h]

def regOpSpecG : Spec.{0} where
  X := Wrd 32
  Pre := fun _ args x => x = Wrd.zeroExt 8 x ∧ args = [Val.Vint x] ∧
    (x.toNat % 8 = 4 ∨ x.toNat % 8 = 5 ∨ x.toNat % 8 = 6 ∨ x.toNat % 8 = 7)
  Post := fun x _ _ t v _ =>
    t = E0 ∧ v = Val.Vint (Wrd.zeroExt 8 (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))

theorem to_reg_op_bodyG (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, regOpSpecG.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn_to_reg_op) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (regOpSpecG.Post x args m) n E0
        (.Callstate (CFundef.Internal fn_to_reg_op) args .Kstop m) := by
  intro m args x hpre hflat n
  rcases hpre with ⟨hze, hargs, hcls⟩
  change args = [Val.Vint (x : Wrd 32)] at hargs
  subst hargs
  apply wp_entry_loc (f := fn_to_reg_op)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_reg_op = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_reg_op = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_reg_op
    csp_steps
    csp_set
    intro m1 hL1
    csp_steps
    -- build register eval etc.
    have hget : e.get 311 = some (m.nextblock + idx fn_to_reg_op 311, T0) := by
      have h := hL1.get (x := 311) (ty := T0) (by decide) (by rfl) (by rfl)
      exact h
    have hvs : ((entryVals fn_to_reg_op [Val.Vint (Wrd.zeroExt 8 x)]).set (idx fn_to_reg_op 311)
        (some (Val.Vint (Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7)))))[idx fn_to_reg_op 311]? =
        some (some (Val.Vint (Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7)))) := by
      rw [show idx fn_to_reg_op 311 = 1 from rfl]
      simp only [entryVals, fn_to_reg_op]
      rfl
    have hreg : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        (.Evalof (.Evar 311 T0) T0) (Val.Vint (Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7))) := by
      have hj : idx fn_to_reg_op 311 < (decls fn_to_reg_op).length := by decide
      have h2 : (decls fn_to_reg_op)[idx fn_to_reg_op 311].2 = T0 := by rfl
      have hc : declChunk (globalenvC pMain).genvCenv T0 = some .Mint32 := by decide
      have hvol : typeIsVolatile T0 = false := by decide
      exact ev_frame hL1.frame hget hj h2 hc hvol hvs
    have heq_iff : ((Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7)).eq (Wrd.repr 32 7)) = true ↔
        Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 7 := by
      rw [Wrd.eq]; simp
    have hget36 : e.get 36 = some (m.nextblock + idx fn_to_reg_op 36, T18) := by
      have h := hL1.get (x := 36) (ty := T18) (by decide) (by rfl) (by rfl)
      exact h
    have hvs36 : (entryVals fn_to_reg_op [Val.Vint x])[0]? =
        some (some (Val.Vint (Wrd.zeroExt 8 x))) := by
      unfold entryVals
      simp [fn_to_reg_op, argVal, accessMode, T18, Val.loadResult]
    have hargE : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        (.Evalof (.Evar 36 T18) T18) (Val.Vint (Wrd.zeroExt 8 x)) := by
      have hj : idx fn_to_reg_op 36 < (decls fn_to_reg_op).length := by decide
      have h2 : (decls fn_to_reg_op)[idx fn_to_reg_op 36].2 = T18 := by rfl
      have hc : declChunk (globalenvC pMain).genvCenv T18 = some .Mint8unsigned := by decide
      have hvol : typeIsVolatile T18 = false := by decide
      exact ev_frame hL1.frame hget36 hj h2 hc hvol hvs36
    csp_seqor
    simp only [heq_iff]
    by_cases h7 : Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 7
    · simp only [h7, if_true]
      apply wp_seqor_at (C := fun e => e.Eseqor (Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0) (Expr.Eval (Val.Vint (Wrd.repr 32 6)) T0) T0) T0)
        (r1 := Expr.Eval (Val.Vint 1) T0)
        (r2 := Expr.Ebinop BinaryOperation.Oeq (.Evalof (.Evar 311 T0) T0) (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
        (ty := T0) (v := Val.Vint 1) (b := true)
      · rfl
      · exact ev_val _ _
      · exact boolVal_int (x := 1) Signedness.Signed noattr m1 (by decide)
      · simp only [if_true]
        csp_seqor
        csp_steps
        refine wp_or_step S hS hge e m1 x hargE _ _ n _ ?_
        csp_steps
        have hcast : semCast (Val.Vint (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8))) T0 T18 m1 =
            some (Val.Vint (Wrd.zeroExt 8 (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))) := by
          unfold semCast classifyCast
          simp [T0, T18, noattr, castIntInt]
        apply wp_ret_loc ‹_› (by rfl) hcast
        intro m2 _ _
        simp only [regOpSpecG]
        simp
    · simp only [h7, decide_false, if_false, Bool.false_eq_true]
      csp_paren
      have h4e : ((Wrd.zeroExt 8 x).and (Wrd.repr 32 7)).eq (Wrd.repr 32 4) =
          decide ((Wrd.zeroExt 8 x).and (Wrd.repr 32 7) = Wrd.repr 32 4) := by
        rw [Wrd.eq]; rfl
      have h4b : ((Wrd.zeroExt 8 x).and (Wrd.repr 32 7)).eq (Wrd.repr 32 4) = true ↔
          Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 4 := by
        rw [h4e, decide_eq_true_eq]
      csp_seqor
      simp only [h4b]
      by_cases h4c : Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 4
      · simp only [h4c, if_true]
        csp_seqor
        csp_steps
        refine wp_or_step S hS hge e m1 x hargE _ _ n _ ?_
        csp_steps
        have hcast : semCast (Val.Vint (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8))) T0 T18 m1 =
            some (Val.Vint (Wrd.zeroExt 8 (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))) := by
          unfold semCast classifyCast
          simp [T0, T18, noattr, castIntInt]
        apply wp_ret_loc ‹_› (by rfl) hcast
        intro m2 _ _
        have hx : (Wrd.zeroExt 8 x).toNat % 8 = 4 := (and7_eq_gen (Wrd.zeroExt 8 x) 4 (by decide)).1 h4c
        simp only [regOpSpecG]
        simp [hx]
      · simp only [h4c, if_false, Bool.false_eq_true]
        csp_paren
        csp_seqor
        have h5e : ((Wrd.zeroExt 8 x).and (Wrd.repr 32 7)).eq (Wrd.repr 32 5) =
            decide ((Wrd.zeroExt 8 x).and (Wrd.repr 32 7) = Wrd.repr 32 5) := by
          rw [Wrd.eq]; rfl
        have h5b : ((Wrd.zeroExt 8 x).and (Wrd.repr 32 7)).eq (Wrd.repr 32 5) = true ↔
            Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 5 := by
          rw [h5e, decide_eq_true_eq]
        simp only [h5b]
        by_cases h5c : Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 5
        · simp only [h5c, if_true]
          csp_steps
          refine wp_or_step S hS hge e m1 x hargE _ _ n _ ?_
          csp_steps
          have hcast : semCast (Val.Vint (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8))) T0 T18 m1 =
              some (Val.Vint (Wrd.zeroExt 8 (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))) := by
            unfold semCast classifyCast
            simp [T0, T18, noattr, castIntInt]
          apply wp_ret_loc ‹_› (by rfl) hcast
          intro m2 _ _
          simp only [regOpSpecG]
          simp
        · simp only [h5c, if_false, Bool.false_eq_true]
          csp_paren
          apply wp_val_if (boolVal_ofBool _ Signedness.Signed noattr m1)
          · intro hbt
            csp_steps
            refine wp_or_step S hS hge e m1 x hargE _ _ n _ ?_
            csp_steps
            have hcast : semCast (Val.Vint (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8))) T0 T18 m1 =
                some (Val.Vint (Wrd.zeroExt 8 (Wrd.or (Wrd.zeroExt 8 x) (Wrd.repr 32 8)))) := by
              unfold semCast classifyCast
              simp [T0, T18, noattr, castIntInt]
            apply wp_ret_loc ‹_› (by rfl) hcast
            intro m2 _ _
            simp only [regOpSpecG]
            simp
          · intro hbf
            exfalso
            have hm6 : Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) ≠ Wrd.repr 32 6 := by
              intro h
              have e6 : ((Wrd.zeroExt 8 x).and (Wrd.repr 32 7)).eq (Wrd.repr 32 6) =
                  decide (Wrd.and (Wrd.zeroExt 8 x) (Wrd.repr 32 7) = Wrd.repr 32 6) := by
                rw [Wrd.eq]; rfl
              rw [e6, decide_eq_true h] at hbf
              exact absurd hbf (by decide)
            rcases hcls with h4v | h5v | h6v | h7v
            · exact h4c ((and7_eq_gen (Wrd.zeroExt 8 x) 4 (by decide)).2 (by rw [zx_mod8 (x : Wrd 32)]; exact h4v))
            · exact h5c ((and7_eq_gen (Wrd.zeroExt 8 x) 5 (by decide)).2 (by rw [zx_mod8 (x : Wrd 32)]; exact h5v))
            · exact hm6 ((and7_eq_gen (Wrd.zeroExt 8 x) 6 (by decide)).2 (by rw [zx_mod8 (x : Wrd 32)]; exact h6v))
            · exact h7 ((and7_eq_gen (Wrd.zeroExt 8 x) 7 (by decide)).2 (by rw [zx_mod8 (x : Wrd 32)]; exact h7v))

theorem to_reg_op_specOKG (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn_to_reg_op)
      (regOpSpecG.full (globalenvC pMain) (CFundef.Internal fn_to_reg_op)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check local_check,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (to_reg_op_bodyG S hS (LocalStore.genvOk_of_check local_check))


end UbpfVerify.ArmJitC
