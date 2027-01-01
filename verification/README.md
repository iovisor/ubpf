# uBPF Formal Verification (`Leancc`)

Automated, zero-intrusion formal verification of unmodified `vm/*.c` powered by
[`eunomia-bpf/leancc`](https://github.com/eunomia-bpf/leancc) (Lean `v4.35.0`,
standard axioms `[propext, Classical.choice, Quot.sound]` only).

## Architecture (Zero Manual Proofs, Code-Change Resilient)

All hand-written per-function and per-opcode proofs have been removed so normal
upstream edits to `vm/*.c` re-verify automatically in CI without rewriting
proofs:

- **`verification/ubpf.toml`**: declarative target/property pack consumed by
  `Leancc`.
- **`verification/UbpfVerify/UbpfSpec.lean`**: minimal declarative register
  maps (`x86RegMap`, `arm64RegMap`) and generic `Leancc` imports.
- **`verification/UbpfVerify/AxiomGate.lean` & `AxiomSelftest.lean`**:
  metaprogramming gate enforcing standard axioms only and negative self-tests.
- **`verification/scripts/verify-leancc.sh`**: compiles unmodified `vm/*.c`
  with Clang (`compile_commands.json`), runs `Leancc`'s generic LLVM IR /
  DWARF / inline-asm extractor and Flow solver, and replays every generated
  certificate shard inside the Lean 4 kernel.
- **`verification/scripts/diff-jit.sh`**: compiles unmodified `libubpf.a` and
  cross-checks emitted x86-64 JIT bytes against `objdump`.

## Run locally

```bash
./verification/check.sh
```
