#!/usr/bin/env bash
# End-to-end automated Leancc verification replay for unmodified uBPF.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
lake update --keep-toolchain >/dev/null
lake build UbpfVerify EnvSpec.FlowScan ubpf-verify-axioms
lake env .lake/build/bin/ubpf-verify-axioms UbpfVerify UbpfVerify.UbpfSpec
lake env .lake/build/bin/ubpf-verify-axioms --expect-violation UbpfVerify.AxiomSelftest
bash scripts/verify-leancc.sh
bash scripts/diff-jit.sh
