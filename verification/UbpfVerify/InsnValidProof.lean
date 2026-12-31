import UbpfVerify.CSrc.UbpfInsnValidProg
import SafeCompCert.CsemDirect.WP.Tactics
import SafeCompCert.CsemDirect.WP.Ints
import SafeCompCert.LibcSpecMay
open CompCert SafeCompCert SafeCompCert.CsemDirect SafeCompCert.CsemDirect.WP
open UbpfVerify.CSrc.UbpfInsnValid
open UbpfVerify.CSrc.UbpfInsnValidSrc
set_option maxRecDepth 100000
namespace UbpfVerify.InsnValid

/-- The extracted translation unit with an `int main(void)` entry returning 0
(the C file has no `main`; the function-of-interest `_in_range` is unchanged). -/
def fn_main0 : CompCert.Function :=
  { fnReturn := T2, fnCallconv := ccDefault, fnParams := [], fnVars := [],
    fnBody := Statement.Sreturn (some (Expr.Eval (Val.Vint (Wrd.repr 32 0)) T2)) }

def pMain : CsyntaxProgram :=
  { progDefs := [(69, Globdef.Gfun (CFundef.Internal fn__in_range)),
                 (101, Globdef.Gfun (CFundef.Internal fn_main0))],
    progPublic := [69, 101], progMain := 101,
    progTypes := types, progCompEnv := p.progCompEnv }

theorem wf : VerifierWF.Wf firstUnused pMain := by decide +kernel
theorem check_p : LocalStore.checkProgram pMain = true := by decide +kernel


def rangeSpec : Spec.{0} where
  X := Int × Int × Int
  Pre := fun _ args x =>
    InInt x.1 ∧ InInt x.2.1 ∧ InInt x.2.2 ∧
      args = [Val.Vint (Wrd.repr 32 x.1), Val.Vint (Wrd.repr 32 x.2.1),
              Val.Vint (Wrd.repr 32 x.2.2)]
  Post := fun x _ _ t v _ =>
    t = E0 ∧ v = (if x.2.1 ≤ x.1 ∧ x.1 ≤ x.2.2 then Val.Vint (Wrd.repr 32 1)
                  else Val.Vint (Wrd.repr 32 0))

theorem cast_id_s (m : Mem) (v : Wrd 32) :
    semCast (Val.Vint v) T2 T2 m = some (Val.Vint v) := by
  unfold semCast classifyCast
  simp only [T2, CType.removeAttributes, CType.changeAttributes, noattr, Archi.ptr64]
  have h1 : ((Intsize.I32 == Intsize.IBool) = true) = false := by decide
  simp [h1, castIntInt]

theorem cmp_signed (m : Mem) (a b : Wrd 32) (op : BinaryOperation) (c : Comparison)
    (hop : op = BinaryOperation.Oge ∧ c = Comparison.Cge ∨ op = BinaryOperation.Ole ∧ c = Comparison.Cle) :
    True := trivial

theorem cmp_ge_32 (m : Mem) (a b : Wrd 32) :
    semBinaryOperation (globalenvC p).genvCenv BinaryOperation.Oge
      (Val.Vint a) T2 (Val.Vint b) T2 m =
      some (Val.ofBool (Wrd.cmp Comparison.Cge a b)) := by
  have hc : classifyCmp T2 T2 = CmpCase.default := rfl
  unfold semBinaryOperation
  unfold semCmp
  rw [hc]
  unfold semBinarith
  simp only [classifyBinarith, binarithType, cast_id_s]
  rfl

theorem cast_bool (m : Mem) (b : Bool) :
    semCast (Val.ofBool b) T2 typeBool m = some (Val.ofBool b) := by
  unfold semCast classifyCast
  cases b <;> rfl

theorem cast_bool_s_1 (m : Mem) :
    semCast Val.Vtrue T2 T19 m = some (Val.Vint (Wrd.repr 32 1)) := by rfl

theorem cast_bool_s_0 (m : Mem) :
    semCast Val.Vfalse T2 T19 m = some (Val.Vint (Wrd.repr 32 0)) := by rfl

theorem cast_bool_s (a b : CType) (m : Mem) (x : Bool) : True := trivial

theorem cmp_le_32 (m : Mem) (a b : Wrd 32) :
    semBinaryOperation (globalenvC p).genvCenv BinaryOperation.Ole
      (Val.Vint a) T2 (Val.Vint b) T2 m =
      some (Val.ofBool (Wrd.cmp Comparison.Cle a b)) := by
  have hc : classifyCmp T2 T2 = CmpCase.default := rfl
  unfold semBinaryOperation
  unfold semCmp
  rw [hc]
  unfold semBinarith
  simp only [classifyBinarith, binarithType, cast_id_s]
  rfl

theorem range_body (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) :
    ∀ m args x, rangeSpec.Pre m args x →
      Flat (globalenvC pMain) (CFundef.Internal fn__in_range) m args → ∀ n,
      Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True,
                 E_mono := fun _ hn => hn })
        (rangeSpec.Post x args m) n E0
        (.Callstate (CFundef.Internal fn__in_range) args .Kstop m) := by
  intro m args x hargs hflat n
  rcases hargs with ⟨hx, hlo, hhi, rfl⟩
  apply wp_entry_loc (f := fn__in_range)
  · show entryCheck (globalenvC pMain).genvCenv fn__in_range = true
    decide
  · show frameCheck (globalenvC pMain).genvCenv fn__in_range = true
    decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn__in_range
    have hget66 : e.get 66 = some (m.nextblock + 0, T2) := by
      have h := hL.get (x := 66) (ty := T2) (by decide) (by rfl) (by rfl)
      have hidx : idx fn__in_range 66 = 0 := by rfl
      simpa [hidx] using h
    have hget67 : e.get 67 = some (m.nextblock + 1, T2) := by
      have h := hL.get (x := 67) (ty := T2) (by decide) (by rfl) (by rfl)
      have hidx : idx fn__in_range 67 = 1 := by rfl
      simpa [hidx] using h
    have hget68 : e.get 68 = some (m.nextblock + 2, T2) := by
      have h := hL.get (x := 68) (ty := T2) (by decide) (by rfl) (by rfl)
      have hidx : idx fn__in_range 68 = 2 := by rfl
      simpa [hidx] using h
    have hvs : (entryVals fn__in_range [Val.Vint (Wrd.repr 32 x.1), Val.Vint (Wrd.repr 32 x.2.1),
        Val.Vint (Wrd.repr 32 x.2.2)])[0]? = some (some (Val.Vint (Wrd.repr 32 x.1))) := by rfl
    have hvs1 : (entryVals fn__in_range [Val.Vint (Wrd.repr 32 x.1), Val.Vint (Wrd.repr 32 x.2.1),
        Val.Vint (Wrd.repr 32 x.2.2)])[1]? = some (some (Val.Vint (Wrd.repr 32 x.2.1))) := by rfl
    have hvs2 : (entryVals fn__in_range [Val.Vint (Wrd.repr 32 x.1), Val.Vint (Wrd.repr 32 x.2.1),
        Val.Vint (Wrd.repr 32 x.2.2)])[2]? = some (some (Val.Vint (Wrd.repr 32 x.2.2))) := by rfl
    have harg66 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
        (.Evalof (.Evar 66 T2) T2) (Val.Vint (Wrd.repr 32 x.1)) :=
      ev_frame hL.frame hget66 (by decide) (by rfl) (by rfl) (by rfl) hvs
    have harg67 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
        (.Evalof (.Evar 67 T2) T2) (Val.Vint (Wrd.repr 32 x.2.1)) :=
      ev_frame hL.frame hget67 (by decide) (by rfl) (by rfl) (by rfl) hvs1
    have harg68 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
        (.Evalof (.Evar 68 T2) T2) (Val.Vint (Wrd.repr 32 x.2.2)) :=
      ev_frame hL.frame hget68 (by decide) (by rfl) (by rfl) (by rfl) hvs2
    csp_steps
    have hgeE : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
        (Expr.Ebinop BinaryOperation.Oge (.Evalof (.Evar 66 T2) T2)
          (.Evalof (.Evar 67 T2) T2) T2)
        (Val.ofBool (Wrd.cmp Comparison.Cge (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.1))) :=
      ev_binop harg66 harg67 (cmp_ge_32 m₂ (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.1))
    have hseq : Exec.findRedex .RV
        ((Expr.Ebinop BinaryOperation.Oge ((Expr.Evar 66 T2).Evalof T2)
              ((Expr.Evar 67 T2).Evalof T2) T2).Eseqand
          (Expr.Ebinop BinaryOperation.Ole ((Expr.Evar 66 T2).Evalof T2)
            ((Expr.Evar 68 T2).Evalof T2) T2) T2) =
        some ((fun x => x),
          ((Expr.Ebinop BinaryOperation.Oge ((Expr.Evar 66 T2).Evalof T2)
              ((Expr.Evar 67 T2).Evalof T2) T2).Eseqand
            (Expr.Ebinop BinaryOperation.Ole ((Expr.Evar 66 T2).Evalof T2)
              ((Expr.Evar 68 T2).Evalof T2) T2) T2)) := rfl
    apply wp_seqand_at (C := fun x => x)
      (r1 := Expr.Ebinop BinaryOperation.Oge (.Evalof (.Evar 66 T2) T2)
        (.Evalof (.Evar 67 T2) T2) T2)
      (r2 := Expr.Ebinop BinaryOperation.Ole (.Evalof (.Evar 66 T2) T2)
        (.Evalof (.Evar 68 T2) T2) T2)
      (ty := T2) (v := Val.ofBool (Wrd.cmp Comparison.Cge (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.1)))
      (b := Wrd.cmp Comparison.Cge (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.1))
    · exact hseq
    · exact hgeE
    · exact boolVal_ofBool _ Signedness.Signed noattr m₂
    · have hc : Wrd.cmp Comparison.Cge (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.1) =
          decide (x.2.1 ≤ x.1) := by
        rw [cmp_repr32 hx hlo]
      by_cases hge0 : x.2.1 ≤ x.1
      · simp only [hc, hge0, decide_true, ite_true]
        have hleE : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
            (Expr.Ebinop BinaryOperation.Ole (.Evalof (.Evar 66 T2) T2)
              (.Evalof (.Evar 68 T2) T2) T2)
            (Val.ofBool (Wrd.cmp Comparison.Cle (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.2))) :=
          ev_binop harg66 harg68 (cmp_le_32 m₂ (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.2))
        have hc2 : Wrd.cmp Comparison.Cle (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.2) =
            decide (x.1 ≤ x.2.2) := by
          rw [cmp_repr32 hx hhi]
        apply wp_paren_at (C := fun x => x)
          (r := Expr.Ebinop BinaryOperation.Ole (.Evalof (.Evar 66 T2) T2)
            (.Evalof (.Evar 68 T2) T2) T2)
          (tycast := typeBool) (ty := T2)
          (v1 := Val.ofBool (Wrd.cmp Comparison.Cle (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.2)))
          (v := Val.ofBool (Wrd.cmp Comparison.Cle (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.2)))
        · rfl
        · exact hleE
        · exact cast_bool m₂ _
        by_cases hle : x.1 ≤ x.2.2
        · simp only [hc2, hle, decide_true, ite_true, Val.ofBool, Val.Vtrue, Val.Vfalse]
          csp_ret
          intro m' h1 h2
          dsimp [rangeSpec]
          exact ⟨rfl, by simp [hge0, hle, Wrd.repr]⟩
        · simp only [hc2, hle, decide_false, ite_false, Val.ofBool, Val.Vtrue, Val.Vfalse]
          csp_ret
          intro m' h1 h2
          dsimp [rangeSpec]
          have hne : ¬ (x.2.1 ≤ x.1 ∧ x.1 ≤ x.2.2) := fun h => hle h.2
          exact ⟨rfl, by simp [hne, Wrd.repr]⟩
      · simp only [hc, hge0, decide_false, Val.ofBool]
        have hb0 : Wrd.cmp Comparison.Cge (Wrd.repr 32 x.1) (Wrd.repr 32 x.2.1) = false := by
          rw [hc]; simp [hge0]
        simp only [Val.ofBool, hb0, Bool.false_eq_true, ite_false]
        csp_ret
        intro m' h1 h2
        dsimp [rangeSpec]
        have hne : ¬ (x.2.1 ≤ x.1 ∧ x.1 ≤ x.2.2) := fun h => hge0 h.1
        exact ⟨rfl, by simp [hne, Wrd.repr]⟩


theorem range_specOK (S : ExtSpec) (hS : LocalStore.ExtHides S) :
    Transport.SpecOK S pMain (CFundef.Internal fn__in_range)
      (rangeSpec.full (globalenvC pMain) (CFundef.Internal fn__in_range)) :=
  specOK_of_wp (c := { S := S, p := pMain, hS := hS,
                       hge := LocalStore.genvOk_of_check check_p,
                       E := fun _ => True, E_mono := fun _ hn => hn })
    (fun _ => trivial) (range_body S hS (LocalStore.genvOk_of_check check_p))

end UbpfVerify.InsnValid
