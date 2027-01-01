#!/usr/bin/env bash
# Fresh, zero-rewrite verification of unmodified vm/*.c using Leancc.
# Re-extracts LLVM IR, DWARF layouts, and inline assembly on every run,
# solves generic CFG/flow certificates, and replays every generated
# certificate shard inside the Lean 4 kernel.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
ver="$root/verification"
leancc="$ver/.lake/packages/klean"
build=/tmp/ubpf-leancc-build
work=/tmp/ubpf-leancc-work

rm -rf "$build" "$work"
mkdir -p "$work/shards"

# 1. Configure unmodified vm/*.c with Clang to produce compile_commands.json
cmake -S "$root" -B "$build" \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DUBPF_SKIP_EXTERNAL=ON >/dev/null

# 2. Fresh LLVM IR + DWARF layout + inline-asm extraction (100% of vm/*.c)
python3 "$leancc/extractor/llvm/extract.py" \
  --build-dir "$build" \
  --work-dir "$work" \
  --pack "$ver/ubpf.toml" \
  --json "$work/extract.json" \
  --layout-jsonl "$work/layouts.jsonl" \
  --asm-jsonl "$work/asm.jsonl"

python3 - "$work/extract.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["functions_total"] > 0, "no functions extracted"
assert d["functions_extracted"] == d["functions_total"], (
    f"incomplete extraction: {d['functions_extracted']}/{d['functions_total']}"
)
assert d["ops_unknown"] == 0, f"unknown LLVM ops: {d['ops_unknown']}"
print(
    f"leancc-extract OK: {d['tus_parsed']} TUs, "
    f"{d['functions_extracted']}/{d['functions_total']} functions (100.0%), "
    f"{d['ops_total']} LLVM ops (0 unknown), {d['inline_asm_calls']} inline asm sites"
)
PY

# 3. Generic Flow/CFG certificate synthesis + Lean 4 kernel replay
python3 "$leancc/solver/flow/solve.py" \
  --build-dir "$build" \
  --work-dir "$work" \
  --pack "$ver/ubpf.toml" \
  --json "$work/flow.json" \
  --emit-lean "$work/shards"

python3 - "$work/flow.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
total = d.get("total", 0)
certified = d.get("certified", 0)
suspects = d.get("suspects", [])
print(f"leancc-flow OK: {certified}/{total} resource CFGs certified, {len(suspects)} suspects")
assert total > 0, "expected at least one active resource CFG"
assert certified == total and not suspects, f"uncertified CFGs: {certified}/{total}, suspects={suspects}"
PY

# Replay every generated Lean 4 certificate shard through the Lean 4 kernel
shopt -s nullglob
shards=("$work"/shards/*.lean)
echo "Replaying ${#shards[@]} Lean 4 certificate shard(s) in kernel..."
for shard in "${shards[@]}"; do
  (cd "$ver" && lake env lean "$shard")
done
echo "leancc-verify OK: all generated certificates kernel-checked with zero manual proofs"
