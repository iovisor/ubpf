import Lean
import Klean.AxiomGate

open Lean

namespace UbpfVerify.AxiomGate

/-- The only axioms a proof in this tree may depend on (from `Klean.AxiomGate`). -/
def allowed : List Name := Klean.allowedAxioms

/-- Collect every constant declared in one of the scanned modules whose
transitive axiom set leaves `allowed`. -/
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
    IO.eprintln "usage: ubpf-verify-axioms [--expect-violation] <Module> [<Module> …]"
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
    -- Coverage check: each named theorem must reference its verified target.
    let targets : List (String × String) := [
      ("UbpfVerify.Arm64.arm_add_imm_step_eq", "UbpfVerify.Arm64.emitAddsubImm"),
      ("UbpfVerify.Arm64.arm_sub_imm_step_eq", "UbpfVerify.Arm64.emitAddsubImm"),
      ("UbpfVerify.Arm64.arm_add_reg_step_eq", "UbpfVerify.Arm64.emitAddsubReg"),
      ("UbpfVerify.Arm64.arm_sub_reg_step_eq", "UbpfVerify.Arm64.emitAddsubReg"),
      ("UbpfVerify.Arm64.arm_or_reg_step_eq", "UbpfVerify.Arm64.emitOrrReg"),
      ("UbpfVerify.Arm64.arm_movz_step_eq", "UbpfVerify.Arm64.emitMovz"),
      ("UbpfVerify.Arm64.arm_movn_step_eq", "UbpfVerify.Arm64.emitMovn"),
      ("UbpfVerify.Arm64.arm_movk_step_eq", "UbpfVerify.Arm64.emitMovk"),
      ("UbpfVerify.Arm64.arm_add32_imm_step_eq", "UbpfVerify.Arm64.emitAddsubImm32"),
      ("UbpfVerify.Arm64.arm_sub32_imm_step_eq", "UbpfVerify.Arm64.emitAddsubImm32"),
      ("UbpfVerify.Arm64.Logical.arm_and_reg_step_eq", "UbpfVerify.Arm64.Logical.emitLogical"),
      ("UbpfVerify.Arm64.Logical.arm_or_reg_step_eq", "UbpfVerify.Arm64.Logical.emitLogical"),
      ("UbpfVerify.Arm64.Logical.arm_xor_reg_step_eq", "UbpfVerify.Arm64.Logical.emitLogical"),
      ("UbpfVerify.Arm64.Logical.arm_and32_reg_step_eq", "UbpfVerify.Arm64.Logical.emitLogical32"),
      ("UbpfVerify.Arm64.Logical.arm_or32_reg_step_eq", "UbpfVerify.Arm64.Logical.emitLogical32"),
      ("UbpfVerify.Arm64.Logical.arm_xor32_reg_step_eq", "UbpfVerify.Arm64.Logical.emitLogical32"),
      ("UbpfVerify.X86_64.x86_add_bytes_refines", "UbpfVerify.X86_64.decodeAlu64"),
      ("UbpfVerify.X86_64.x86_sub_bytes_refines", "UbpfVerify.X86_64.decodeAlu64"),
      ("UbpfVerify.X86_64.x86_and_bytes_refines", "UbpfVerify.X86_64.decodeAlu64"),
      ("UbpfVerify.X86_64.x86_or_bytes_refines", "UbpfVerify.X86_64.decodeAlu64"),
      ("UbpfVerify.X86_64.x86_xor_bytes_refines", "UbpfVerify.X86_64.decodeAlu64"),
      ("UbpfVerify.X86_64.x86_mov_bytes_refines", "UbpfVerify.X86_64.decodeAlu64"),
      ("UbpfVerify.InsnValid.range_specOK", "UbpfVerify.CSrc.UbpfInsnValidSrc.fn__in_range"),
      ("UbpfVerify.ArmJitC.sz_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_sz"),
      ("UbpfVerify.ArmJitC.align_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_align_to"),
      ("UbpfVerify.ArmJitC.to_logical_opcode_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_to_logical_opcode"),
      ("UbpfVerify.ArmJitC.to_addsub_opcode_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_to_addsub_opcode"),
      ("UbpfVerify.ArmJitC.to_dp1_opcode_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_to_dp1_opcode"),
      ("UbpfVerify.ArmJitC.to_dp2_opcode_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_to_dp2_opcode"),
      ("UbpfVerify.ArmJitC.to_loadstore_opcode_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_to_loadstore_opcode"),
      ("UbpfVerify.ArmJitC.to_condition_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_to_condition"),
      ("UbpfVerify.ArmJitC.is_alu64_op_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_is_alu64_op"),
      ("UbpfVerify.ArmJitC.to_reg_op_specOK", "UbpfVerify.CSrc.ArmJitSrc.fn_to_reg_op"),
      ("UbpfVerify.NonVacuous.to_reg_op_pre_reached", "UbpfVerify.ArmJitC.regOpSpec"),
      ("UbpfVerify.ArmJitC.to_reg_op_specOKG", "UbpfVerify.CSrc.ArmJitSrc.fn_to_reg_op"),
      ("UbpfVerify.NonVacuous.to_reg_op_pre_reachedG", "UbpfVerify.ArmJitC.regOpSpecG"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.to_addsub_opcode_15_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_to_addsub_opcode"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.to_logical_opcode_79_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_to_logical_opcode"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.to_dp1_opcode_215_16_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_to_dp1_opcode"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.to_condition_16_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_to_condition"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.to_loadstore_opcode_97_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_to_loadstore_opcode"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.to_dp2_opcode_100_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_to_dp2_opcode"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.is_simple_imm_183_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_is_simple_imm"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.is_alu64_op_7_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_is_alu64_op"),
      ("UbpfVerify.WpAuto.UbpfVerify.ArmJitC.is_alu64_op_5_spec", "UbpfVerify.CSrc.ArmJitSrc.fn_is_alu64_op"),
      ("UbpfVerify.NonVacuous.sz_pre_reached", "UbpfVerify.ArmJitC.szSpec"),
      ("UbpfVerify.NonVacuous.align_pre_reached", "UbpfVerify.ArmJitC.alignSpec"),
      ("UbpfVerify.NonVacuous.range_pre_reached", "UbpfVerify.InsnValid.rangeSpec"),
      ("UbpfVerify.NonVacuous.logicalOpcode_pre_reached", "UbpfVerify.ArmJitC.logicalOpcodeSpec"),
      ("UbpfVerify.NonVacuous.addsub_pre_reached", "UbpfVerify.ArmJitC.addsubOpcodeSpec"),
      ("UbpfVerify.NonVacuous.dp1_pre_reached", "UbpfVerify.ArmJitC.dp1Spec"),
      ("UbpfVerify.NonVacuous.dp2_pre_reached", "UbpfVerify.ArmJitC.dp2Spec"),
      ("UbpfVerify.NonVacuous.loadStore_pre_reached", "UbpfVerify.ArmJitC.loadStoreSpec"),
      ("UbpfVerify.NonVacuous.condition_pre_reached", "UbpfVerify.ArmJitC.conditionSpec"),
      ("UbpfVerify.NonVacuous.alu64_op_pre_reached", "UbpfVerify.ArmJitC.alu64Spec")]
    let mut missing : Array String := #[]
    for (thm, target) in targets do
      match env.find? thm.toName with
      | some ci =>
        if !ci.type.getUsedConstants.any (fun c => c.toString == target || c.toString.endsWith ("." ++ target) || target.endsWith ("." ++ c.toString)) then
          missing := missing.push s!"{thm} does not reference {target}"
      | none => missing := missing.push s!"{thm} not found"
    if !missing.isEmpty then
      IO.eprintln "axiom-gate: COVERAGE FAILED"
      for m in missing do IO.eprintln s!"  {m}"
      return 1
    IO.println s!"axiom-gate: CLEAN — {seen} declarations in {scanned} depend only on {UbpfVerify.AxiomGate.allowed.map toString}"
    IO.println s!"axiom-gate: COVERAGE OK — {targets.length} target theorems reference their C/ISA definitions"
    if expectViolation then
      IO.eprintln "axiom-gate: SELFTEST FAILED — expected a violation"
      return 1
    return 0
  else
    IO.println s!"axiom-gate: {bad.size} of {seen} declaration(s) outside the allowlist:"
    for (n, ax) in bad do
      IO.println s!"  {n}  <-  {ax.toList.map toString}"
    if expectViolation then
      IO.println "axiom-gate: SELFTEST PASSED — gate fires on a real violation"
      return 0
    return 1
