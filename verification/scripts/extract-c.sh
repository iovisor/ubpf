#!/usr/bin/env bash
# Regenerate UbpfVerify/CSrc/*.lean from the current unmodified vm/*.c.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
ver=$root/verification
build=/tmp/ubpf-cc
out=$ver/UbpfVerify/CSrc

cmake -S "$root" -B "$build" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DUBPF_SKIP_EXTERNAL=ON >/dev/null
cc=$ver/.lake/packages/compcertlean-verifier
if [ ! -d "$cc" ]; then
  cc=$ver/.lake/packages/compcertlean
fi
port=$cc/compcert-port
exporter=$port/tools/csyntax2sexp-rs/target/release/csyntax2sexp-rs
if [ ! -x "$exporter" ]; then
  (cd "$port/tools/csyntax2sexp-rs" && cargo build --release >/dev/null 2>&1)
fi

mkdir -p "$out"

# extract <cfile> <ModSrcName> <MainModule>
extract() {
  local cfile=$1 mod=$2 sub=$3
  local sexp=/tmp/ubpf-extract-$mod.sexp
  "$exporter" -fall -Wp,-fmacro-prefix-map="$root/=" \
    -I "$root/vm" -I "$build/vm" -I "$root/vm/inc" \
    -o "$sexp" "$cfile" >/dev/null
  (cd "$cc/verifier" && lake env lean --run tests/csyntax2lean.lean --scm-extract \
      "$sexp" "UbpfVerify.CSrc.${mod}Src") > "$out/${mod}Src.lean"
  cat > "$out/${mod}Prog.lean" <<PROG
import UbpfVerify.CSrc.${mod}Src
import SafeCompCert.Testing.ResOK

/-!
Generated from \`$(basename "$cfile")\`. Do not edit by hand.
-/

namespace UbpfVerify.CSrc.${sub}

open CompCert SafeCompCert
open SafeCompCert.Testing.FinalNonVacuity (isOK getOK)
open UbpfVerify.CSrc.${mod}Src (types defs pub mainId)

set_option maxRecDepth 200000

theorem mk_ok : isOK (makeProgram types defs pub mainId) = true := by decide +kernel
def p : CsyntaxProgram := getOK _ mk_ok

end UbpfVerify.CSrc.${sub}
PROG
}

extract "$root/vm/ubpf_instruction_valid.c" UbpfInsnValid UbpfInsnValid
extract "$root/vm/ubpf_jit_arm64.c" ArmJit ArmJit

# the ARM64 unit has no `main`; provide the same stub used in the proofs
python3 - "$out/ArmJitProg.lean" <<'PY'
import sys
f=sys.argv[1]
s=open(f).read()
block="""
def fn_main0 : CompCert.Function :=
  { fnReturn := UbpfVerify.CSrc.ArmJitSrc.T0, fnCallconv := ccDefault, fnParams := [], fnVars := [],
    fnBody := Statement.Sreturn (some (Expr.Eval (Val.Vint (Wrd.repr 32 0)) UbpfVerify.CSrc.ArmJitSrc.T0)) }

def pMain : CsyntaxProgram :=
  { progDefs := (429, Globdef.Gfun (CFundef.Internal fn_main0)) ::
      (defs.filter (fun d => d.1 != 429)),
    progPublic := pub, progMain := 429, progTypes := types, progCompEnv := p.progCompEnv }

"""
s=s.replace("end UbpfVerify.CSrc.ArmJit", block+"end UbpfVerify.CSrc.ArmJit")
open(f,'w').write(s)
PY
