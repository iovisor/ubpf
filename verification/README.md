# ubpf Lean 4 formal verification

Zero-intrusion formal verification suite for `iovisor/ubpf`. Everything lives
under `verification/`; the upstream C sources (`vm/*.c`, `vm/*.h`) are not
modified.

Toolchain: `leanprover/lean4:v4.35.0`, no Mathlib.

## What is proved

1. **ARM64 JIT refinement against LNSym and bpflean** (`UbpfVerify/ArmRefinement.lean`).
   The words produced by `emit_addsub_immediate`, `emit_addsub_register`,
   `emit_logical_register` (ORR) and `emit_movewide_immediate` in
   `vm/ubpf_jit_arm64.c` are decoded by LNSym's `Arm.Decode.decode_raw_inst`
   and stepped by `Arm.Exec.exec_inst`; the register file of the result is
   shown equal to `Bpf.Semantics.alu` on the `register_map`-mapped registers
   for ALU64 `add`/`sub`/`or` (immediate and register forms), ALU32 `add`/`sub`
   immediate (`sf = 0`: 64-bit zero-extension of the 32-bit sum), MOVZ / MOVN /
   MOVK wide immediates, and PC/RIP and error state are shown preserved/advanced
   as expected.
2. **x86-64 JIT byte refinement against x86lean and bpflean**
   (`UbpfVerify/X86Refinement.lean`). `emit_alu64` emits `REX.W opcode ModRM`
   for `add`/`sub`/`and`/`or`/`xor`, and `emit_mov` emits `0x89`; the
   restricted byte decoder `decodeAlu64` is shown to return the exact
   `X86.Instr` for every register pair, `X86.step` writes
   `Bpf.Semantics.alu` into the System V `register_map` destination register,
   advances RIP by 3, and frames all other registers. For the immediate
   ALU64 forms emitted by `emit_alu64_imm32` (`REX.W 0x81 /ext imm32`, 7 bytes)
   and `emit_mov`'s `REX.W 0xC7 /0 imm32`, `X86.step` is shown to write the
   sign-extended `Bpf.Semantics.alu` result into the destination for
   `add`/`sub`/`and`/`or`/`xor`/`mov` and to advance RIP by 7.
3. **Unmodified C via ProofCert `CsemDirect` WP**
   (`UbpfVerify/InsnValidProof.lean`). The CompCert C AST of
   `_in_range` is extracted from unmodified `vm/ubpf_instruction_valid.c` by
   `scripts/extract-c.sh` (`csyntax2sexp-rs` + `csyntax2lean`), and the WP
   proof `range_body` shows that for every in-range `int` triple
   `(value, lower, upper)` the function returns `1` iff
   `lower ≤ value ≤ upper` and otherwise `0`, with no undefined behaviour.
4. **Unmodified ARM64 JIT C helpers via ProofCert `CsemDirect`**
   (`UbpfVerify/ArmJitCProof.lean`). The CompCert C AST of the ARM64 JIT
   translation unit (`vm/ubpf_jit_arm64.c`) is extracted by
   `scripts/extract-c.sh`; the WP proofs `sz_body` (`sz(true) = 0x80000000`,
   `sz(false) = 0`, the bit-31 size word used by the LNSym refinement) and
   `align_body` (`align_to(amount, boundary) = (amount + boundary - 1) &
   ~(boundary - 1)` for all in-range pairs, the JIT stack-alignment helper).
5. **Unmodified ARM64 JIT opcode selectors via ProofCert**
   (`UbpfVerify/ArmJitCProof.lean`). `to_logical_opcode` maps each of the
   twelve ALU/ALU64 `and`/`or`/`xor` eBPF opcodes to its ARM64 logical opcode
   word (`LOG_ORR = 0x20000000`, `LOG_AND = 0`, `LOG_EOR = 0x40000000`), and
   `to_addsub_opcode` maps the eight `add`/`sub` opcodes to `AS_ADD`/`AS_SUB`
   (`0`/`2`), `to_dp1_opcode` maps `BE`/`LE`/`BSWAP` (opcode 215) by the
   `imm` width (16/32/64) to the `REV16`/`REV32`/`REV64` words,
   `to_dp2_opcode` maps the shift/divide opcodes to `LSLV`-family words, and
   `to_loadstore_opcode` maps the load/store opcodes to `LS_*` words, and
   `to_condition` maps the 11 conditional-jump opcodes to the ARM64 `Condition`
   codes (`EQ=0` … `LE=13`); all are WP-proved over the extracted C AST.
   `is_alu64_op(inst)` reads `inst->opcode` through the pointer and returns
   `true` iff its low 3 bits are `7` (ALU64) or `5` (JMP).
   `to_reg_op` (a 4-condition `||` chain) is WP-proved: for an opcode of
   class 7 it returns `opcode | 8`; the witness `main` in `pReg` calls it
   with 79 and is shown reached and returning.  Further `vm/ubpf_jit_arm64.c`
   functions (`to_addsub_opcode`, `to_logical_opcode`, nested
   `to_dp1_opcode`, `to_dp2_opcode`, `to_condition`, `to_loadstore_opcode`)
   are proved via the generic `WpAuto` tactic with a one-line `Wp` spec and
   no per-function stepping; `is_simple_imm` (pointer-loaded opcode field,
   `opcode_eval_gen`/`opcode_byte_gen`) and `is_alu64_op` (generic: any opcode byte `x`, returning `1` iff `x % 8 ∈ {7, 5}`)
   are proved the same way.  `regOpSpecG` generalises
   this to classes 4/5/6/7 (the whole `to_reg_op` fast path), also proved over
   the unmodified C with its own non-vacuity witness.
6. **Non-vacuity** (`UbpfVerify/NonVacuous.lean`). Each function with a WP
   proof above is shown to be reachable and to return at a witness call
   with a concrete argument, by a kernel-checked `checkPreReachedId` run of a
   witness `main` calling the unmodified extracted C function (`sz(1)`,
   `align_to(3, 8)`, `_in_range(5, 0, 10)`, and the opcode selectors
   `to_logical_opcode(79)`, `to_addsub_opcode(12)`, `to_dp1_opcode(215, 16)`,
   `to_dp2_opcode(100)`, `to_loadstore_opcode(97)`, `to_condition(16)`,
   `is_alu64_op(&inst)` on a global `ebpf_inst` with opcode byte 7; each spec
   precondition is reached by its own `checkPreReachedId` run),
   and each witness `main` is shown
   to return `0` from the initial state by `checkMainReturns`. This uses
   the same witness-`main` pattern as the library's `NonVacuity` checks.
7. **Axiom discipline** (`UbpfVerify/AxiomGate.lean`,
   `AxiomSelftest.lean`). Every theorem may depend only on `propext`,
   `Classical.choice`, `Quot.sound`; the negative test shows that `axiom`,
   `sorry` and `native_decide` are rejected. A coverage check in the gate
   asserts each main theorem references its C/ISA definition.

## Fresh-extract verification with the Klean engine

`klean` is consumed directly as the engine (`verification/lakefile.toml`, pinned
to `eunomia-bpf/klean` `main`), which also supplies the ProofCert C frontend,
the ISA libraries and `Klean.AxiomGate`; no separate dependency pins remain.

`.klean.toml` at the repository root lists the unmodified C units
(`vm/ubpf_jit_arm64.c`, `vm/ubpf_jit_x86_64.c`, `vm/ubpf_vm.c`,
`vm/ubpf_instruction_valid.c`). `./verification/scripts/klean-verify.sh`
re-extracts them on every run into the gitignored `.klean/work`, checks every
extracted function's AST hash against the recorded proof store
(`verification/klean/ast-hashes.json`, 191 functions), builds the proof bundle
`verification/klean/` and runs the engine's meta-audit (allowed axioms only,
no `sorry`/`native_decide`/`bv_decide`, 100% function coverage).

## Reproduce

```
verification/check.sh
```

This builds `compile_commands.json` in `/tmp/ubpf-cc`, re-extracts
`verification/UbpfVerify/CSrc/*.lean` from the current unmodified
`vm/ubpf_instruction_valid.c` (so stale proofs cannot pass when `vm/*.c`
changes), runs `lake build`, the axiom gate, and its negative selftest.
Generated `CSrc/*.lean` files are not committed (see `.gitignore`).

## Compiled libubpf byte differential

`verification/scripts/diff-jit.sh` builds the unmodified `libubpf` via the
existing CMake build, compiles small eBPF programs (`mov/add/sub/or/and/xor`
ALU64 register forms, `mov`/`add` immediates), and checks that the emitted
x86-64 bytes contain exactly the `REX.W opcode ModRM` triple proved in
`X86Refinement.lean` under the System V `register_map`, cross-checked with
`objdump`.  `verification/harness/jit_diff.c` is the driver.

## Encoding vectors

`verification/docs/encoding-vectors.txt` records `objdump` disassembly of the
x86-64 bytes generated by the same REX/ModRM helpers for representative
register pairs.
