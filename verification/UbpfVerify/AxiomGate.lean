import Lean
import Klean.AxiomGate

open Lean

namespace UbpfVerify.AxiomGate

def allowed : List Name := Klean.allowedAxioms

def offenders (env : Environment) (scan : List Name) :
    CoreM (Array (Name × Array Name) × Nat) := do
  let modNames := env.header.moduleNames
  let mut out : Array (Name × Array Name) := #[]
  let mut seen := 0
  for (n, _) in env.constants.toList do
    let some idx := env.getModuleIdxFor? n | continue
    let some m := modNames[idx.toNat]? | continue
    unless scan.contains m do continue
    seen := seen + 1
    let (ok, _, bad) := Klean.checkConstant env n
    unless ok do
      out := out.push (n, bad)
  return (out, seen)

end UbpfVerify.AxiomGate

def main (args : List String) : IO UInt32 := do
  let expectViolation := args.contains "--expect-violation"
  let mods := (args.filter (fun a => !a.startsWith "--")).map String.toName
  if mods.isEmpty then
    IO.eprintln "usage: ubpf-verify-axioms [--expect-violation] <Module> [<Module> ...]"
    return 2
  initSearchPath (← findSysroot) [".lake/build/lib/lean"]
  let env ← importModules (mods.map (fun m => { module := m })).toArray {}
  let ctx : Core.Context := { fileName := "<axiom-gate>", fileMap := default }
  let st : Core.State := { env }
  let ((bad, seen), _) ← (UbpfVerify.AxiomGate.offenders env mods).toIO ctx st
  let scanned := mods.map toString
  if seen == 0 then
    IO.eprintln s!"axiom-gate: REFUSED — no declaration read from {scanned}"
    return 2
  if bad.isEmpty then
    if !expectViolation then
      let required : List String := [
        "UbpfVerify.x86RegMap_injective",
        "UbpfVerify.arm64RegMap_injective",
        "UbpfVerify.jit_step_progress"
      ]
      for s in required do
        if (env.find? s.toName).isNone then
          IO.eprintln s!"axiom-gate: MISSING required theorem {s}"
          return 1
      IO.println s!"axiom-gate: CLEAN — {seen} declarations in {scanned} depend only on {UbpfVerify.AxiomGate.allowed.map toString}"
      return 0
    else
      IO.eprintln "axiom-gate: SELFTEST FAILED — expected a violation"
      return 1
  else
    IO.println s!"axiom-gate: {bad.size} of {seen} declaration(s) outside the allowlist:"
    for (n, ax) in bad do
      IO.println s!"  {n}  <-  {ax.toList.map toString}"
    if expectViolation then
      IO.println "axiom-gate: SELFTEST PASSED — gate fires on a real violation"
      return 0
    return 1
