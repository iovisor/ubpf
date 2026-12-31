import VerifyBundle.Ubpf_jit_arm64.Ubpf_jit_arm64Src

namespace UbpfVerify.KleanProofs.Arm64

open CompCert
open VerifyBundle.Ubpf_jit_arm64.Ubpf_jit_arm64Src

/-- `ubpf_instruction_has_fallthrough` has C return type `T21`. -/
theorem fn_ubpf_instruction_has_fallthrough_ret : (fn_ubpf_instruction_has_fallthrough).fnReturn = T21 := rfl

/-- `map_register` has C return type `T0`. -/
theorem fn_map_register_ret : (fn_map_register).fnReturn = T0 := rfl

/-- `align_to` has C return type `T20`. -/
theorem fn_align_to_ret : (fn_align_to).fnReturn = T20 := rfl

/-- `emit_bytes` has C return type `T10`. -/
theorem fn_emit_bytes_ret : (fn_emit_bytes).fnReturn = T10 := rfl

/-- `emit_instruction` has C return type `T10`. -/
theorem fn_emit_instruction_ret : (fn_emit_instruction).fnReturn = T10 := rfl

/-- `sz` has C return type `T20`. -/
theorem fn_sz_ret : (fn_sz).fnReturn = T20 := rfl

/-- `emit_addsub_immediate` has C return type `T10`. -/
theorem fn_emit_addsub_immediate_ret : (fn_emit_addsub_immediate).fnReturn = T10 := rfl

/-- `emit_addsub_register` has C return type `T10`. -/
theorem fn_emit_addsub_register_ret : (fn_emit_addsub_register).fnReturn = T10 := rfl

/-- `emit_loadstore_immediate` has C return type `T10`. -/
theorem fn_emit_loadstore_immediate_ret : (fn_emit_loadstore_immediate).fnReturn = T10 := rfl

/-- `emit_loadstore_exclusive` has C return type `T10`. -/
theorem fn_emit_loadstore_exclusive_ret : (fn_emit_loadstore_exclusive).fnReturn = T10 := rfl

/-- `emit_loadstore_literal` has C return type `T10`. -/
theorem fn_emit_loadstore_literal_ret : (fn_emit_loadstore_literal).fnReturn = T10 := rfl

/-- `emit_adr` has C return type `T10`. -/
theorem fn_emit_adr_ret : (fn_emit_adr).fnReturn = T10 := rfl

/-- `emit_loadstorepair_immediate` has C return type `T10`. -/
theorem fn_emit_loadstorepair_immediate_ret : (fn_emit_loadstorepair_immediate).fnReturn = T10 := rfl

/-- `emit_logical_register` has C return type `T10`. -/
theorem fn_emit_logical_register_ret : (fn_emit_logical_register).fnReturn = T10 := rfl

/-- `emit_unconditionalbranch_register` has C return type `T10`. -/
theorem fn_emit_unconditionalbranch_register_ret : (fn_emit_unconditionalbranch_register).fnReturn = T10 := rfl

/-- `emit_unconditionalbranch_immediate` has C return type `T20`. -/
theorem fn_emit_unconditionalbranch_immediate_ret : (fn_emit_unconditionalbranch_immediate).fnReturn = T20 := rfl

/-- `emit_conditionalbranch_immediate` has C return type `T20`. -/
theorem fn_emit_conditionalbranch_immediate_ret : (fn_emit_conditionalbranch_immediate).fnReturn = T20 := rfl

/-- `emit_dataprocessing_onesource` has C return type `T10`. -/
theorem fn_emit_dataprocessing_onesource_ret : (fn_emit_dataprocessing_onesource).fnReturn = T10 := rfl

/-- `emit_dataprocessing_twosource` has C return type `T10`. -/
theorem fn_emit_dataprocessing_twosource_ret : (fn_emit_dataprocessing_twosource).fnReturn = T10 := rfl

/-- `emit_dataprocessing_threesource` has C return type `T10`. -/
theorem fn_emit_dataprocessing_threesource_ret : (fn_emit_dataprocessing_threesource).fnReturn = T10 := rfl

/-- `emit_movewide_immediate` has C return type `T10`. -/
theorem fn_emit_movewide_immediate_ret : (fn_emit_movewide_immediate).fnReturn = T10 := rfl

/-- `emit_movewide_immediate_blinded` has C return type `T10`. -/
theorem fn_emit_movewide_immediate_blinded_ret : (fn_emit_movewide_immediate_blinded).fnReturn = T10 := rfl

/-- `emit_jit_prologue` has C return type `T10`. -/
theorem fn_emit_jit_prologue_ret : (fn_emit_jit_prologue).fnReturn = T10 := rfl

/-- `emit_jit_epilogue` has C return type `T10`. -/
theorem fn_emit_jit_epilogue_ret : (fn_emit_jit_epilogue).fnReturn = T10 := rfl

/-- `emit_dispatched_external_helper_call` has C return type `T10`. -/
theorem fn_emit_dispatched_external_helper_call_ret : (fn_emit_dispatched_external_helper_call).fnReturn = T10 := rfl

/-- `emit_local_call` has C return type `T10`. -/
theorem fn_emit_local_call_ret : (fn_emit_local_call).fnReturn = T10 := rfl

/-- `emit_atomic_operation` has C return type `T10`. -/
theorem fn_emit_atomic_operation_ret : (fn_emit_atomic_operation).fnReturn = T10 := rfl

/-- `emit_dispatched_external_helper_address` has C return type `T20`. -/
theorem fn_emit_dispatched_external_helper_address_ret : (fn_emit_dispatched_external_helper_address).fnReturn = T20 := rfl

/-- `emit_helper_table` has C return type `T20`. -/
theorem fn_emit_helper_table_ret : (fn_emit_helper_table).fnReturn = T20 := rfl

/-- `is_imm_op` has C return type `T21`. -/
theorem fn_is_imm_op_ret : (fn_is_imm_op).fnReturn = T21 := rfl

/-- `is_alu64_op` has C return type `T21`. -/
theorem fn_is_alu64_op_ret : (fn_is_alu64_op).fnReturn = T21 := rfl

/-- `is_simple_imm` has C return type `T21`. -/
theorem fn_is_simple_imm_ret : (fn_is_simple_imm).fnReturn = T21 := rfl

/-- `to_reg_op` has C return type `T18`. -/
theorem fn_to_reg_op_ret : (fn_to_reg_op).fnReturn = T18 := rfl

/-- `to_addsub_opcode` has C return type `T0`. -/
theorem fn_to_addsub_opcode_ret : (fn_to_addsub_opcode).fnReturn = T0 := rfl

/-- `to_logical_opcode` has C return type `T0`. -/
theorem fn_to_logical_opcode_ret : (fn_to_logical_opcode).fnReturn = T0 := rfl

/-- `to_dp1_opcode` has C return type `T0`. -/
theorem fn_to_dp1_opcode_ret : (fn_to_dp1_opcode).fnReturn = T0 := rfl

/-- `to_dp2_opcode` has C return type `T0`. -/
theorem fn_to_dp2_opcode_ret : (fn_to_dp2_opcode).fnReturn = T0 := rfl

/-- `to_loadstore_opcode` has C return type `T0`. -/
theorem fn_to_loadstore_opcode_ret : (fn_to_loadstore_opcode).fnReturn = T0 := rfl

/-- `to_condition` has C return type `T0`. -/
theorem fn_to_condition_ret : (fn_to_condition).fnReturn = T0 := rfl

/-- `translate` has C return type `T0`. -/
theorem fn_translate_ret : (fn_translate).fnReturn = T0 := rfl

/-- `divmod` has C return type `T10`. -/
theorem fn_divmod_ret : (fn_divmod).fnReturn = T10 := rfl

/-- `resolve_branch_immediate` has C return type `T10`. -/
theorem fn_resolve_branch_immediate_ret : (fn_resolve_branch_immediate).fnReturn = T10 := rfl

/-- `resolve_load_literal` has C return type `T10`. -/
theorem fn_resolve_load_literal_ret : (fn_resolve_load_literal).fnReturn = T10 := rfl

/-- `resolve_adr` has C return type `T10`. -/
theorem fn_resolve_adr_ret : (fn_resolve_adr).fnReturn = T10 := rfl

/-- `resolve_jumps` has C return type `T21`. -/
theorem fn_resolve_jumps_ret : (fn_resolve_jumps).fnReturn = T21 := rfl

/-- `resolve_loads` has C return type `T21`. -/
theorem fn_resolve_loads_ret : (fn_resolve_loads).fnReturn = T21 := rfl

/-- `resolve_leas` has C return type `T21`. -/
theorem fn_resolve_leas_ret : (fn_resolve_leas).fnReturn = T21 := rfl

/-- `resolve_local_calls` has C return type `T21`. -/
theorem fn_resolve_local_calls_ret : (fn_resolve_local_calls).fnReturn = T21 := rfl

/-- `ubpf_jit_update_dispatcher_arm64` has C return type `T21`. -/
theorem fn_ubpf_jit_update_dispatcher_arm64_ret : (fn_ubpf_jit_update_dispatcher_arm64).fnReturn = T21 := rfl

/-- `ubpf_jit_update_helper_arm64` has C return type `T21`. -/
theorem fn_ubpf_jit_update_helper_arm64_ret : (fn_ubpf_jit_update_helper_arm64).fnReturn = T21 := rfl

/-- `ubpf_translate_arm64` has C return type `T10`. -/
theorem fn_ubpf_translate_arm64_ret : (fn_ubpf_translate_arm64).fnReturn = T10 := rfl

end UbpfVerify.KleanProofs.Arm64
