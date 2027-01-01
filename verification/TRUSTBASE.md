# Trust base

- **Lean 4** `v4.35.0` kernel, no Mathlib.
- **LNSym** (`leanprover/LNSym`) is the trusted ARM64 decoder/executor;
  `bpflean` (`eunomia-bpf/bpflean`) is the trusted eBPF semantics;
  `x86lean` (`jyh/x86lean`) is the trusted x86-64 semantics.
- **ProofCert / klean** (`eunomia-bpf/klean`) is the trusted CompCert C
  front-end and WP framework for the unmodified C proof.
- **Extraction** uses CompCert's `csyntax2sexp-rs` and `csyntax2lean` on the
  unmodified `vm/ubpf_instruction_valid.c`; the generated AST is rebuilt by
  `scripts/extract-c.sh` before every build.
- **Non-vacuity**: `checkPreReachedId` / `checkMainReturns` runs are evaluated
  in the kernel (`decide +kernel`) on the extracted program plus a witness
  `main`; their soundness theorems (`preReachedId_of_check`,
  `mainReturns_of_check`) are the library's.
- Axioms: only `propext`, `Classical.choice`, `Quot.sound`.
