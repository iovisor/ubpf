#!/usr/bin/env bash
# Full replay: re-extract unmodified C, build, axiom gate, negative selftest.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
lake update --keep-toolchain >/dev/null
bash scripts/extract-c.sh
lake build
lake build ubpf-verify-axioms
lake env .lake/build/bin/ubpf-verify-axioms \
  UbpfVerify UbpfVerify.ArmRefinement UbpfVerify.ArmLogicalRefinement UbpfVerify.X86Refinement UbpfVerify.InsnValidProof UbpfVerify.ArmJitCProof UbpfVerify.WpAuto UbpfVerify.NonVacuous
lake env .lake/build/bin/ubpf-verify-axioms --expect-violation UbpfVerify.AxiomSelftest
