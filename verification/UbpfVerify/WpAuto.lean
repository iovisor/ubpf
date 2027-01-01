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


/-- Generic evaluation of the `ebpf_inst.opcode` field through a pointer argument
(`struct ebpf_inst const*` at `Evar 174`): used by the opcode predicates. -/
theorem opcode_eval_gen (f : Function) (e : CEnv) (m : Mem) (m₂ : Mem) (vs : List (Option Val))
    (b : Block) (ofs : Ptrofs) (v : Val)
    (hL : Loc (globalenvC pMain) f e m (fun _ _ => False) m₂ vs)
    (hj : idx f 174 < (decls f).length)
    (hx : (decls f)[idx f 174].1 = 174)
    (ht : (decls f)[idx f 174].2 = T24)
    (hvs : vs[idx f 174]? = some (some (Val.Vptr b ofs)))
    (hv : Mem.load .Mint8unsigned m₂ b (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.repr 0))) = some v) :
    Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
      (Expr.Evalof (Expr.Efield (Expr.Evalof (Expr.Ederef (Expr.Evalof (Expr.Evar 174 T24) T24) T23) T23) 36 T18) T18) v := by
  have hget : e.get 174 = some (m.nextblock + idx f 174, T24) := hL.get (x := 174) (ty := T24) hj hx ht
  have h1 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂ (.Evalof (.Evar 174 T24) T24) (Val.Vptr b ofs) :=
    ev_frame (e := e) (f := f) (m := m₂) (nb := m.nextblock) (vs := vs)
      (x := 174) (ty := T24) (j := idx f 174) (chunk := MemoryChunk.Mptr) (v := Val.Vptr b ofs)
      hL.frame hget hj ht (by decide) (by decide) hvs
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
    · exact UbpfVerify.ArmJitC.co35_ok
    · rfl
  exact ev_load hl1 rfl rfl rfl (by simpa [Mem.loadv] using hv)

/-- The loaded opcode byte of a `struct ebpf_inst const*` argument, unchanged by
the callee's frame. -/
theorem opcode_byte_gen (f : Function) (e : CEnv) (m : Mem) (m₂ : Mem) (vs : List (Option Val))
    (b : Block) (ofs : Ptrofs) (v : Val)
    (hL : Loc (globalenvC pMain) f e m (fun _ _ => False) m₂ vs)
    (hwf : Mem.Wf m)
    (hv : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) = some v) :
    Mem.load .Mint8unsigned m₂ b (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.repr 0))) = some v := by
  have hu := UbpfVerify.ArmJitC.frame_mem_ e m m₂ _ hL
  have hbval : Mem.validBlock m b = true := valid_of_load hwf hv
  have hbn : b < m.nextblock := by simpa [Mem.validBlock] using hbval
  rw [UbpfVerify.ArmJitC.ptrofs_add_zero_ ofs]
  exact Mem.load_unchangedOn hu hbval (fun o _ _ => by omega) hv

/-- `is_simple_imm(inst)` with opcode byte `183`: returns `1`. -/
theorem is_simple_imm_183_spec (S : ExtSpec) (hS : LocalStore.ExtHides S)
    (hge : LocalStore.GenvOk (globalenvC pMain)) (m : Mem) (n : Nat) (b : Block) (ofs : Ptrofs)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_is_simple_imm) m [Val.Vptr b ofs])
    (hbyte : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) = some (Val.Vint (Wrd.repr 32 183))) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧ v = Val.Vint (Wrd.repr 32 1)) n E0
        (.Callstate (CFundef.Internal fn_is_simple_imm) [Val.Vptr b ofs] .Kstop m) := by
  apply wp_entry_loc (f := fn_is_simple_imm)
  · show entryCheck (globalenvC pMain).genvCenv fn_is_simple_imm = true; decide
  · show frameCheck (globalenvC pMain).genvCenv fn_is_simple_imm = true; decide
  · rfl
  · exact hflat.1
  · intro e m₂ hL
    unfold fn_is_simple_imm
    csp_steps
    have hv : Mem.load .Mint8unsigned m₂ b (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.repr 0))) =
        some (Val.Vint (Wrd.repr 32 183)) :=
      opcode_byte_gen fn_is_simple_imm e m m₂ _ b ofs _ hL hflat.1 hbyte
    have hev := opcode_eval_gen fn_is_simple_imm e m m₂ _ b ofs (Val.Vint (Wrd.repr 32 183)) hL
      (by decide) (by rfl) (by rfl) (by rfl) hv
    apply wp_simple (r := Expr.Evalof (Expr.Efield (Expr.Evalof (Expr.Ederef (Expr.Evalof (Expr.Evar 174 T24) T24) T23) T23) 36 T18) T18)
      (v := Val.Vint (Wrd.repr 32 183))
    · rfl
    · intro _ _ h; cases h
    · exact hev
    apply wp_val_switch (v := Val.Vint (Wrd.repr 32 183)) (ty := T18) (z := 183) (by decide)
    csp_steps
    csp_steps
    csp_ret
    intro m' _ _
    refine ⟨trivial, ?_⟩
    have h1 : (if (Wrd.repr 32 1 == (0 : Wrd 32)) = true then (0 : Wrd 32) else 1) = Wrd.repr 32 1 := by decide
    rw [h1]


theorem is_alu64_op_gen_spec (S : ExtSpec) (hS : LocalStore.ExtHides S) (hge : LocalStore.GenvOk (globalenvC pMain))
    (m : Mem) (n : Nat) (b : Block) (ofs : Ptrofs) (x : Wrd 32)
    (hflat : Flat (globalenvC pMain) (CFundef.Internal fn_is_alu64_op) m [Val.Vptr b ofs])
    (hbyte : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) = some (Val.Vint x)) :
    Wp (c := { S := S, p := pMain, hS := hS, hge := hge, E := fun _ => True, E_mono := fun _ hn => hn })
        (fun t v _ => t = E0 ∧
          v = Val.Vint (Wrd.repr 32 (if decide (x.toNat % 8 = 7 ∨ x.toNat % 8 = 5) then 1 else 0)))
        n E0
        (.Callstate (CFundef.Internal fn_is_alu64_op) [Val.Vptr b ofs] .Kstop m) := by
  have hand7 := UbpfVerify.ArmJitC.and7_eq7 x
  have hand5 := UbpfVerify.ArmJitC.and7_eq5 x
  have hf5 : Exec.findRedex .RV (((Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
      (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0).Eparen) typeBool T0) =
      some ((fun x => x), (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
        (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0).Eparen typeBool T0) := rfl
  by_cases h7 : x.toNat % 8 = 7
  · -- first disjunct true
    apply wp_entry_loc (f := fn_is_alu64_op)
    · show entryCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
    · show frameCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
    · rfl
    · exact hflat.1
    · intro e m₂ hL
      unfold fn_is_alu64_op
      csp_steps
      have hv := opcode_byte_gen fn_is_alu64_op e m m₂ _ b ofs (Val.Vint x) hL hflat.1 hbyte
      have hev := opcode_eval_gen fn_is_alu64_op e m m₂ _ b ofs (Val.Vint x) hL
        (by decide) (by rfl) (by rfl) (by rfl) hv
      have hand : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
          (Expr.Ebinop BinaryOperation.Oand
            (Expr.Evalof (Expr.Efield (Expr.Evalof (Expr.Ederef (Expr.Evalof (Expr.Evar 174 T24) T24) T23) T23) 36 T18) T18)
            (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
          (Val.Vint (Wrd.and x (Wrd.repr 32 7))) :=
        ev_binop hev (ev_val (Val.Vint (Wrd.repr 32 7)) T0)
          (UbpfVerify.ArmJitC.semAnd_32_ m₂ x (Wrd.repr 32 7))
      csp_set
      intro m1 hL1
      csp_steps
      have hregs : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
          ((Expr.Evar 311 T0).Evalof T0) (Val.Vint (Wrd.and x (Wrd.repr 32 7))) := by
        have hv311 : ((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set (idx fn_is_alu64_op 311)
            (some (Val.loadResult MemoryChunk.Mint32 (Val.Vint (Wrd.and x (Wrd.repr 32 7))))))[idx fn_is_alu64_op 311]? =
            some (some (Val.Vint (Wrd.and x (Wrd.repr 32 7)))) := by
          rw [show idx fn_is_alu64_op 311 = 1 from rfl]
          show ((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set 1 _)[1]? = _
          rfl
        exact ev_local_loc (ge := (globalenvC pMain)) (f := fn_is_alu64_op) hL1
          (x := 311) (ty := T0) (chunk := .Mint32) (v := Val.Vint (Wrd.and x (Wrd.repr 32 7)))
          (by decide) (by rfl) (by rfl) (by decide) (by decide) hv311
      have heq7 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
          (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
          (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7))) :=
        ev_binop hregs (ev_val _ _) (UbpfVerify.ArmJitC.cmp_eq_32 m1 _ _)
      have hb7 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)))
          T0 m1 = some true := by
        have h : (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)) = true := by
          rw [UbpfVerify.ArmJitC.cmp_ceq_eq, decide_eq_true_eq]; exact hand7.2 h7
        rw [h]; exact boolVal_ofBool true Signedness.Signed noattr m1
      apply wp_seqor_at (C := fun x => x)
        (r1 := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
          (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
        (r2 := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
          (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0) (ty := T0)
      · rfl
      · exact heq7
      · exact hb7
      simp only [ite_true]
      csp_steps
      csp_ret
      intro m' _ _
      refine ⟨trivial, ?_⟩
      have h : ((1 : Wrd 32) == (0 : Wrd 32)) = false := by decide
      rw [h]; simp only [Bool.false_eq_true, ite_false, h7, decide_true]
      exact congrArg Val.Vint (by decide)
  · by_cases h5 : x.toNat % 8 = 5
    · have hneq : ¬ (x.toNat % 8 = 7) := h7
      apply wp_entry_loc (f := fn_is_alu64_op)
      · show entryCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
      · show frameCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
      · rfl
      · exact hflat.1
      · intro e m₂ hL
        unfold fn_is_alu64_op
        csp_steps
        have hv := opcode_byte_gen fn_is_alu64_op e m m₂ _ b ofs (Val.Vint x) hL hflat.1 hbyte
        have hev := opcode_eval_gen fn_is_alu64_op e m m₂ _ b ofs (Val.Vint x) hL
          (by decide) (by rfl) (by rfl) (by rfl) hv
        have hand : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
            (Expr.Ebinop BinaryOperation.Oand
              (Expr.Evalof (Expr.Efield (Expr.Evalof (Expr.Ederef (Expr.Evalof (Expr.Evar 174 T24) T24) T23) T23) 36 T18) T18)
              (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
            (Val.Vint (Wrd.and x (Wrd.repr 32 7))) :=
          ev_binop hev (ev_val (Val.Vint (Wrd.repr 32 7)) T0)
            (UbpfVerify.ArmJitC.semAnd_32_ m₂ x (Wrd.repr 32 7))
        csp_set
        intro m1 hL1
        csp_steps
        have hregs : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
            ((Expr.Evar 311 T0).Evalof T0) (Val.Vint (Wrd.and x (Wrd.repr 32 7))) := by
          have hv311 : ((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set (idx fn_is_alu64_op 311)
              (some (Val.loadResult MemoryChunk.Mint32 (Val.Vint (Wrd.and x (Wrd.repr 32 7))))))[idx fn_is_alu64_op 311]? =
              some (some (Val.Vint (Wrd.and x (Wrd.repr 32 7)))) := by
            rw [show idx fn_is_alu64_op 311 = 1 from rfl]
            show ((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set 1 _)[1]? = _
            rfl
          exact ev_local_loc (ge := (globalenvC pMain)) (f := fn_is_alu64_op) hL1
            (x := 311) (ty := T0) (chunk := .Mint32) (v := Val.Vint (Wrd.and x (Wrd.repr 32 7)))
            (by decide) (by rfl) (by rfl) (by decide) (by decide) hv311
        have heq7 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
            (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
              (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
            (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7))) :=
          ev_binop hregs (ev_val _ _) (UbpfVerify.ArmJitC.cmp_eq_32 m1 _ _)
        have hb7 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)))
            T0 m1 = some false := by
          have h : (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)) = false := by
            rw [UbpfVerify.ArmJitC.cmp_ceq_eq, decide_eq_false_iff_not]
            intro h
            exact h7 (hand7.1 h)
          rw [h]; exact boolVal_ofBool false Signedness.Signed noattr m1
        apply wp_seqor_at (C := fun x => x)
          (r1 := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
          (r2 := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0) (ty := T0)
        · rfl
        · exact heq7
        · exact hb7
        simp only [Bool.false_eq_true, ite_false]
        csp_steps
        have heq5 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
            (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
              (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
            (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5))) :=
          ev_binop hregs (ev_val _ _) (UbpfVerify.ArmJitC.cmp_eq_32 m1 _ _)
        have hb5 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
            T0 m1 = some true := by
          have h : (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)) = true := by
            rw [UbpfVerify.ArmJitC.cmp_ceq_eq, decide_eq_true_eq]; exact hand5.2 h5
          rw [h]; exact boolVal_ofBool true Signedness.Signed noattr m1
        have hf5 : Exec.findRedex .RV (((Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0).Eparen) typeBool T0) =
            some ((fun x => x), (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
              (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0).Eparen typeBool T0) := rfl
        apply wp_paren_at (hf := hf5)
          (C := fun x => x)
          (r := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
          (tycast := typeBool) (ty := T0)
          (v1 := Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
          (v := Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
        · exact heq5
        · exact UbpfVerify.ArmJitC.cast_bool_ibool m1 _
        · apply wp_ret_loc ‹_› (by rfl) (by
            have h : (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)) = true := by
              have h2 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
                  T0 m1 = some (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)) :=
                boolVal_ofBool _ Signedness.Signed noattr m1
              rw [h2] at hb5
              exact Option.some.inj hb5
            rw [h]; exact UbpfVerify.ArmJitC.cast_bool_out_1 m1)
          intro m' _ _
          refine ⟨rfl, ?_⟩
          have hd : decide (x.toNat % 8 = 7 ∨ x.toNat % 8 = 5) = true := by simp [h5]
          rw [hd]
          rfl
    · -- both false
      apply wp_entry_loc (f := fn_is_alu64_op)
      · show entryCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
      · show frameCheck (globalenvC pMain).genvCenv fn_is_alu64_op = true; decide
      · rfl
      · exact hflat.1
      · intro e m₂ hL
        unfold fn_is_alu64_op
        csp_steps
        have hv := opcode_byte_gen fn_is_alu64_op e m m₂ _ b ofs (Val.Vint x) hL hflat.1 hbyte
        have hev := opcode_eval_gen fn_is_alu64_op e m m₂ _ b ofs (Val.Vint x) hL
          (by decide) (by rfl) (by rfl) (by rfl) hv
        have hand : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m₂
            (Expr.Ebinop BinaryOperation.Oand
              (Expr.Evalof (Expr.Efield (Expr.Evalof (Expr.Ederef (Expr.Evalof (Expr.Evar 174 T24) T24) T23) T23) 36 T18) T18)
              (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
            (Val.Vint (Wrd.and x (Wrd.repr 32 7))) :=
          ev_binop hev (ev_val (Val.Vint (Wrd.repr 32 7)) T0)
            (UbpfVerify.ArmJitC.semAnd_32_ m₂ x (Wrd.repr 32 7))
        csp_set
        intro m1 hL1
        csp_steps
        have hregs : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
            ((Expr.Evar 311 T0).Evalof T0) (Val.Vint (Wrd.and x (Wrd.repr 32 7))) := by
          have hv311 : ((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set (idx fn_is_alu64_op 311)
              (some (Val.loadResult MemoryChunk.Mint32 (Val.Vint (Wrd.and x (Wrd.repr 32 7))))))[idx fn_is_alu64_op 311]? =
              some (some (Val.Vint (Wrd.and x (Wrd.repr 32 7)))) := by
            rw [show idx fn_is_alu64_op 311 = 1 from rfl]
            show ((entryVals fn_is_alu64_op [Val.Vptr b ofs]).set 1 _)[1]? = _
            rfl
          exact ev_local_loc (ge := (globalenvC pMain)) (f := fn_is_alu64_op) hL1
            (x := 311) (ty := T0) (chunk := .Mint32) (v := Val.Vint (Wrd.and x (Wrd.repr 32 7)))
            (by decide) (by rfl) (by rfl) (by decide) (by decide) hv311
        have heq7 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
            (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
              (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
            (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7))) :=
          ev_binop hregs (ev_val _ _) (UbpfVerify.ArmJitC.cmp_eq_32 m1 _ _)
        have hb7 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)))
            T0 m1 = some false := by
          have h : (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 7)) = false := by
            rw [UbpfVerify.ArmJitC.cmp_ceq_eq, decide_eq_false_iff_not]
            intro h; exact h7 (hand7.1 h)
          rw [h]; exact boolVal_ofBool false Signedness.Signed noattr m1
        apply wp_seqor_at (C := fun x => x)
          (r1 := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 7)) T0) T0)
          (r2 := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0) (ty := T0)
        · rfl
        · exact heq7
        · exact hb7
        simp only [Bool.false_eq_true, ite_false]
        csp_steps
        have heq5 : Cstrategy.EvalSimpleRvalue (globalenvC pMain) e m1
            (Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
              (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
            (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5))) :=
          ev_binop hregs (ev_val _ _) (UbpfVerify.ArmJitC.cmp_eq_32 m1 _ _)
        have hb5 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
            T0 m1 = some false := by
          have h : (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)) = false := by
            rw [UbpfVerify.ArmJitC.cmp_ceq_eq, decide_eq_false_iff_not]
            intro h; exact h5 (hand5.1 h)
          rw [h]; exact boolVal_ofBool false Signedness.Signed noattr m1
        apply wp_paren_at (hf := hf5)
          (C := fun x => x)
          (r := Expr.Ebinop BinaryOperation.Oeq ((Expr.Evar 311 T0).Evalof T0)
            (Expr.Eval (Val.Vint (Wrd.repr 32 5)) T0) T0)
          (tycast := typeBool) (ty := T0)
          (v1 := Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
          (v := Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
        · exact heq5
        · exact UbpfVerify.ArmJitC.cast_bool_ibool m1 _
        · apply wp_ret_loc ‹_› (by rfl) (by
            have h : (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)) = false := by
              have h2 : boolVal (Val.ofBool (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)))
                  T0 m1 = some (Wrd.cmp Comparison.Ceq (Wrd.and x (Wrd.repr 32 7)) (Wrd.repr 32 5)) :=
                boolVal_ofBool _ Signedness.Signed noattr m1
              rw [h2] at hb5
              exact Option.some.inj hb5
            rw [h]; exact UbpfVerify.ArmJitC.cast_bool_out_0 m1)
          intro m' _ _
          refine ⟨rfl, ?_⟩
          have h7' : decide (x.toNat % 8 = 7 ∨ x.toNat % 8 = 5) = false := by
            simp [h7, h5]
          rw [h7']
          rfl

end UbpfVerify.ArmJitC

end UbpfVerify.WpAuto
