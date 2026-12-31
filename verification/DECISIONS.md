# Verification decisions

Formal-methods rules for the `verification/` tree:

1. **No hand-unfolded per-function WP walls.** A function over the unmodified
   `vm/*.c` AST is specified by a small `Spec` and discharged by generic
   automation (`UbpfVerify/WpAuto.lean`: symbolic stepping, local/frame
   evaluation, condition/`||`/switch handling, `grind`/`omega` for the
   arithmetic). A proof body must not enlarge to dozens of manually spelled
   `wp_*_at`/`det_*` steps per function; add or fix the tactic instead.
2. **No trivial `rfl` placeholder theorems.** Coverage theorems for extracted
   functions must state a fact about the function (its parameter arity, return
   type, or a behaviour), never `f = f` / `x = x ∧ y = y`.
3. **`grind` and `omega` are the default arithmetic solvers.** Both use only
   `[propext, Classical.choice, Quot.sound]`, so the axiom gate stays clean.
4. **Fresh extraction always.** `UbpfVerify/CSrc/*.lean` is regenerated from
   `vm/*.c` on every check; the unmodified sources are never edited.
5. **Non-vacuity.** Every `Spec` has a witness `main` run (`NonVacuous.lean`)
   proving the precondition is reached and the callee returns.
