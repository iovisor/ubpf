#!/usr/bin/env bash
# Fresh-extract verification of the unmodified vm/*.c units with Klean.
# Re-extracts each target on every run, checks per-function AST hashes against
# verification/klean/ast-hashes.json, rebuilds the proof bundle, and runs the
# meta-audit (axioms, forbidden constructs, 100% function coverage).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
ver=$root/verification
cd "$root"

# build the klean CLI from the pinned dependency
(cd "$ver" && lake build klean:exe >/dev/null)

# ephemeral Klean root: the verify workspace requires the engine's own lakefile
# and build output; point them at the workspace checkouts.
kroot=${UBPF_KLEAN_ROOT:-/tmp/ubpf-klean-root}
rm -rf "$kroot"
mkdir -p "$kroot/.lake/build"
ln -s "$ver/.lake/packages" "$kroot/.lake/packages"
ln -s "$ver/.lake/packages/klean/.lake/build/lib" "$kroot/.lake/build/lib"
ln -s "$ver/.lake/packages/klean/lakefile.toml" "$kroot/lakefile.toml"
cp "$ver/lean-toolchain" "$kroot/lean-toolchain"

KLEAN_ROOT=$kroot "$ver/.lake/packages/klean/.lake/build/bin/klean" \
  verify --config .klean.toml "$@"
