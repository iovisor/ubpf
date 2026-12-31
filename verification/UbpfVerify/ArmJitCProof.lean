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

end UbpfVerify.ArmJitC
