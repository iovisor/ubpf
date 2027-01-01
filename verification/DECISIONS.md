# Verification decisions

Rules for the `verification/` directory:

1. **Zero manual hand-written proofs.** Do not add per-function WP unfolding,
   per-value constant lemmas, copy-pasted per-opcode ISA proofs, or trivial
   return-type `rfl` stubs inside `verification/`.
2. **Generic capabilities belong in `Leancc`.** All reusable extraction,
   symbolic LLVM IR evaluation, CFG/flow solving, and parametric ISA
   refinement live upstream in `eunomia-bpf/leancc`. This repository keeps
   only declarative target bindings (`ubpf.toml`, `UbpfSpec.lean`),
   `AxiomGate`, and CI replay scripts.
3. **Code-change resilience.** CI re-extracts unmodified `vm/*.c` on every
   push/PR via Clang LLVM IR and re-runs `Leancc`'s generic solver and Lean 4
   kernel replay automatically, without checked-in generated AST files or
   brittle AST-hash locks.
4. **Standard axioms only.** `AxiomGate` restricts all declarations to
   `[propext, Classical.choice, Quot.sound]`, with `AxiomSelftest` verifying
   that `sorry`, `native_decide`, and custom axioms are rejected.
5. **Zero intrusion on `vm/*.c`.** Upstream C sources are never modified for
   verification.
