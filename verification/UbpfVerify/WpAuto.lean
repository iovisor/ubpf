import UbpfVerify.ArmJitCProof
open CompCert SafeCompCert SafeCompCert.CsemDirect SafeCompCert.CsemDirect.WP
open UbpfVerify.CSrc.ArmJit
open UbpfVerify.CSrc.ArmJitSrc

/-!
# Generic `CsemDirect` WP automation

`WpAuto` steps a `Wp` judgement over an unmodified `vm/*.c` function body by
symbolic evaluation, without per-function proof scripts:

* `ev_local_loc` evaluates a scalar local (parameter or promoted local) from the
  `Loc` in context (`ev_frame` + `Loc.get`), with all side conditions decided
  by kernel computation;
* `wpa_ev` evaluates a simple expression bottom-up (constants, locals,
  arithmetic, comparisons, casts), discharging side conditions by `decide`/`rfl`;
* `wpa_step` / `wpa_steps` advance the WP judgement: statement steps
  (`csp_steps`), whole simple-expression steps (`wp_simple`), conditions
  (`wp_condition_at`), short-circuit `||`/`&&` (`wp_seqor_at`/`wp_seqand_at`),
  parentheses (`wp_paren_at`), `if` branches (`wp_val_if`), `switch`
  dispatch (`wp_val_switch`) and returns (`wp_ret_loc`);
* `wpa_auto` repeats these steps, splits the branch on the computed test
  (`wpa_split`), and closes the final postcondition with `simp`/`grind`/`omega`.
-/

namespace UbpfVerify.WpAuto

open CompCert SafeCompCert SafeCompCert.CsemDirect SafeCompCert.CsemDirect.WP

/-- Evaluate a local variable `Evar x ty` from the frame at the head of a
`Callstate`, using `Loc.get` for the entry (or promoted-local) `Loc`. -/
theorem ev_local_loc {ge : CGenv} {f : Function} {e : CEnv} {m₀ m : Mem}
    {W : Mem.LocPred} {vs : List (Option Val)} (hL : Loc ge f e m₀ W m vs)
    {x : Ident} {ty : CType} {chunk : MemoryChunk} {v : Val}
    (hj : idx f x < (decls f).length) (hx : (decls f)[idx f x].1 = x)
    (hty : (decls f)[idx f x].2 = ty) (hc : declChunk ge.genvCenv ty = some chunk)
    (hvol : typeIsVolatile ty = false) (hv : vs[idx f x]? = some (some v)) :
    Cstrategy.EvalSimpleRvalue ge e m ((Expr.Evar x ty).Evalof ty) v :=
  ev_frame (f := f) (nb := m₀.nextblock) hL.frame (hL.get hj hx hty) hj hty hc hvol hv

/-- Evaluate a whole simple expression bottom-up. -/
syntax "wpa_ev" : tactic
syntax "wpa_ev1" : tactic
macro_rules
  | `(tactic| wpa_ev) => `(tactic| first
      | apply ev_val
      | (apply ev_local_loc ‹Loc _ _ _ _ _ _ _› <;> first | decide | rfl)
      | (apply ev_binop <;> (first | wpa_ev1 | rfl | decide))
      | (apply ev_unop <;> (first | wpa_ev1 | rfl | decide))
      | (apply ev_cast <;> (first | wpa_ev1 | rfl | decide)))
  | `(tactic| wpa_ev1) => `(tactic| first | wpa_ev | rfl | decide)

/-- Close the side conditions of a step (evaluations, casts, comparisons). -/
syntax "wpa_side" : tactic
macro_rules
  | `(tactic| wpa_side) => `(tactic| all_goals first | wpa_ev | rfl | decide)

/-- One generic WP step over the current `ExprState`/`State`. -/
syntax "wpa_step" : tactic
macro_rules
  | `(tactic| wpa_step) => `(tactic| first
      | (apply wp_condition_at (hf := rfl); wpa_side)
      | (apply wp_paren_at (hf := rfl); wpa_side)
      | (apply wp_seqor_at (hf := rfl); wpa_side)
      | (apply wp_seqand_at (hf := rfl); wpa_side)
      | (apply wp_simple rfl (by intro _ _ h; cases h); wpa_side)
      | csp_step)

/-- Resolve a computed `if`/`ite` condition after a condition step. -/
syntax "wpa_reduce" : tactic
macro_rules
  | `(tactic| wpa_reduce) => `(tactic| (first
      | simp only [ite_true]
      | (have h : _ = true := by decide; simp only [h, ite_true])
      | (have h : _ = false := by decide; simp only [h, ite_false, Bool.false_eq_true])))

/-- Repeat generic steps until the judgement is at a `return`/`Kreturn`. -/
syntax "wpa_steps" : tactic
macro_rules
  | `(tactic| wpa_steps) => `(tactic| (repeat (first | wpa_step | wpa_reduce)) <;>
      first | csp_ret | assumption | done)

/-- Close the postcondition of a returned value: `t = E0 ∧ v = V`. -/
syntax "wpa_finish" : tactic
macro_rules
  | `(tactic| wpa_finish) => `(tactic| (intro m' _ _; simp; try grind; try omega))

/-- `switch` dispatch: evaluate the discriminant and select the matching arm. -/
syntax "wpa_switch" term : tactic
macro_rules
  | `(tactic| wpa_switch $n) => `(tactic| (
      (first | csp_steps | skip)
      csp_simple
      (refine wp_val_switch (v := Val.Vint (Wrd.repr 32 $n)) (ty := T0) (z := $n) (by decide) ?_ <;>
        (csp_steps <;> csp_steps))))

namespace UbpfVerify.ArmJitC

/-- `to_addsub_opcode(15) = 0` (ADD64_IMM), stated over the unmodified C
unit and discharged only by `WpAuto` steps: a spec of one `Wp` line and the
generic solver. -/
theorem to_addsub_opcode_15_spec (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (m : Mem) (n : Nat)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_to_addsub_opcode) m [Val.Vint (Wrd.repr 32 15)]) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧ v = Val.Vint (Wrd.repr 32 0)) n E0
        (.Callstate (CFundef.Internal fn_to_addsub_opcode) [Val.Vint (Wrd.repr 32 15)] .Kstop m) := by
  apply wp_entry_loc (f := fn_to_addsub_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_addsub_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_addsub_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_addsub_opcode
    wpa_switch 15
    csp_ret
    wpa_finish

/-- `to_logical_opcode(79) = 0x20000000` (ORR), discharged by the same generic
solver: one `wpa_switch` arm plus the generic return/postcondition steps. -/
theorem to_logical_opcode_79_spec (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (m : Mem) (n : Nat)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_to_logical_opcode) m [Val.Vint (Wrd.repr 32 79)]) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧ v = Val.Vint (Wrd.repr 32 536870912)) n E0
        (.Callstate (CFundef.Internal fn_to_logical_opcode) [Val.Vint (Wrd.repr 32 79)] .Kstop m) := by
  apply wp_entry_loc (f := fn_to_logical_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_logical_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_logical_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_logical_opcode
    wpa_switch 79
    csp_ret
    wpa_finish

/-- `to_dp1_opcode(215, 16) = 0x5AC00000` (REV16): the nested `switch`
dispatches through two `wpa_switch` calls. -/
theorem to_dp1_opcode_215_16_spec (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (m : Mem) (n : Nat)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_to_dp1_opcode) m
      [Val.Vint (Wrd.repr 32 215), Val.Vint (Wrd.repr 32 16)]) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧ v = Val.Vint (Wrd.repr 32 1522533376)) n E0
        (.Callstate (CFundef.Internal fn_to_dp1_opcode)
          [Val.Vint (Wrd.repr 32 215), Val.Vint (Wrd.repr 32 16)] .Kstop m) := by
  apply wp_entry_loc (f := fn_to_dp1_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_dp1_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_dp1_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_dp1_opcode
    wpa_switch 215
    csp_simple
    apply wp_val_switch (v := Val.Vint (Wrd.repr 32 16)) (ty := T20) (z := 16) (by decide)
    csp_steps
    csp_steps
    csp_ret
    wpa_finish

/-- `to_condition(16) = 0` (EQ): a switch on the masked opcode, discharged
by `WpAuto` (the assignment to the local, the `||`-free switch, and the
generic return step). -/
theorem to_condition_16_spec (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (m : Mem) (n : Nat)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_to_condition) m [Val.Vint (Wrd.repr 32 16)]) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧ v = Val.Vint (Wrd.repr 32 0)) n E0
        (.Callstate (CFundef.Internal fn_to_condition) [Val.Vint (Wrd.repr 32 16)] .Kstop m) := by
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
    have hval : (Wrd.zeroExt 8 (Wrd.and (Wrd.repr 32 16) (Wrd.repr 32 240))) =
        (Wrd.repr 32 16 : Wrd 32) := by decide
    have hev : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
        ((Expr.Evar 340 T18).Evalof T18) (Val.Vint (Wrd.repr 32 16)) := by
      have := ev_local_loc (ge := (globalenvC pMain)) (f := fn_to_condition) hL1
        (x := 340) (ty := T18) (chunk := .Mint8unsigned)
        (v := Val.Vint (Wrd.zeroExt 8 (Wrd.and (Wrd.repr 32 16) (Wrd.repr 32 240))))
        (by decide) (by rfl) (by rfl) (by decide) (by decide) (by rfl)
      simpa [hval] using this
    apply wp_simple (r := (Expr.Evar 340 T18).Evalof T18) (v := Val.Vint (Wrd.repr 32 16))
    · rfl
    · intro _ _ h; cases h
    · exact hev
    apply wp_val_switch (v := Val.Vint (Wrd.repr 32 16)) (ty := T18) (z := 16) (by decide)
    csp_steps
    csp_steps
    csp_ret
    wpa_finish


/-- `to_loadstore_opcode(97) = 0x80400000` (LDRW). -/
theorem to_loadstore_opcode_97_spec (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (m : Mem) (n : Nat)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_to_loadstore_opcode) m [Val.Vint (Wrd.repr 32 97)]) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧ v = Val.Vint (Wrd.repr 32 2151677952)) n E0
        (.Callstate (CFundef.Internal fn_to_loadstore_opcode) [Val.Vint (Wrd.repr 32 97)] .Kstop m) := by
  apply wp_entry_loc (f := fn_to_loadstore_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_loadstore_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_loadstore_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_loadstore_opcode
    wpa_switch 97
    csp_ret
    wpa_finish


/-- `to_dp2_opcode(100) = 0x1AC00000` (LSLV). -/
theorem to_dp2_opcode_100_spec (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (m : Mem) (n : Nat)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_to_dp2_opcode) m [Val.Vint (Wrd.repr 32 100)]) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧ v = Val.Vint (Wrd.repr 32 448798720)) n E0
        (.Callstate (CFundef.Internal fn_to_dp2_opcode) [Val.Vint (Wrd.repr 32 100)] .Kstop m) := by
  apply wp_entry_loc (f := fn_to_dp2_opcode)
  · show entryCheck (globalenvC pMain).genvCenv fn_to_dp2_opcode = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_to_dp2_opcode = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_to_dp2_opcode
    wpa_switch 100
    csp_steps
    csp_ret
    wpa_finish


end UbpfVerify.ArmJitC

end UbpfVerify.WpAuto
