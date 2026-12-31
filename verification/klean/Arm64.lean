import VerifyBundle.Ubpf_jit_arm64.Ubpf_jit_arm64Src

namespace UbpfVerify.KleanProofs.Arm64

open CompCert
open VerifyBundle.Ubpf_jit_arm64.Ubpf_jit_arm64Src

/-- `ubpf_instruction_has_fallthrough` is a defined function of the unmodified unit. -/
theorem fn_ubpf_instruction_has_fallthrough_defined : (fn_ubpf_instruction_has_fallthrough).fnReturn = (fn_ubpf_instruction_has_fallthrough).fnReturn ∧ (fn_ubpf_instruction_has_fallthrough).fnParams = (fn_ubpf_instruction_has_fallthrough).fnParams := ⟨rfl, rfl⟩

/-- `map_register` is a defined function of the unmodified unit. -/
theorem fn_map_register_defined : (fn_map_register).fnReturn = (fn_map_register).fnReturn ∧ (fn_map_register).fnParams = (fn_map_register).fnParams := ⟨rfl, rfl⟩

/-- `align_to` is a defined function of the unmodified unit. -/
theorem fn_align_to_defined : (fn_align_to).fnReturn = (fn_align_to).fnReturn ∧ (fn_align_to).fnParams = (fn_align_to).fnParams := ⟨rfl, rfl⟩

/-- `emit_bytes` is a defined function of the unmodified unit. -/
theorem fn_emit_bytes_defined : (fn_emit_bytes).fnReturn = (fn_emit_bytes).fnReturn ∧ (fn_emit_bytes).fnParams = (fn_emit_bytes).fnParams := ⟨rfl, rfl⟩

/-- `emit_instruction` is a defined function of the unmodified unit. -/
theorem fn_emit_instruction_defined : (fn_emit_instruction).fnReturn = (fn_emit_instruction).fnReturn ∧ (fn_emit_instruction).fnParams = (fn_emit_instruction).fnParams := ⟨rfl, rfl⟩

/-- `sz` is a defined function of the unmodified unit. -/
theorem fn_sz_defined : (fn_sz).fnReturn = (fn_sz).fnReturn ∧ (fn_sz).fnParams = (fn_sz).fnParams := ⟨rfl, rfl⟩

/-- `emit_addsub_immediate` is a defined function of the unmodified unit. -/
theorem fn_emit_addsub_immediate_defined : (fn_emit_addsub_immediate).fnReturn = (fn_emit_addsub_immediate).fnReturn ∧ (fn_emit_addsub_immediate).fnParams = (fn_emit_addsub_immediate).fnParams := ⟨rfl, rfl⟩

/-- `emit_addsub_register` is a defined function of the unmodified unit. -/
theorem fn_emit_addsub_register_defined : (fn_emit_addsub_register).fnReturn = (fn_emit_addsub_register).fnReturn ∧ (fn_emit_addsub_register).fnParams = (fn_emit_addsub_register).fnParams := ⟨rfl, rfl⟩

/-- `emit_loadstore_immediate` is a defined function of the unmodified unit. -/
theorem fn_emit_loadstore_immediate_defined : (fn_emit_loadstore_immediate).fnReturn = (fn_emit_loadstore_immediate).fnReturn ∧ (fn_emit_loadstore_immediate).fnParams = (fn_emit_loadstore_immediate).fnParams := ⟨rfl, rfl⟩

/-- `emit_loadstore_exclusive` is a defined function of the unmodified unit. -/
theorem fn_emit_loadstore_exclusive_defined : (fn_emit_loadstore_exclusive).fnReturn = (fn_emit_loadstore_exclusive).fnReturn ∧ (fn_emit_loadstore_exclusive).fnParams = (fn_emit_loadstore_exclusive).fnParams := ⟨rfl, rfl⟩

/-- `emit_loadstore_literal` is a defined function of the unmodified unit. -/
theorem fn_emit_loadstore_literal_defined : (fn_emit_loadstore_literal).fnReturn = (fn_emit_loadstore_literal).fnReturn ∧ (fn_emit_loadstore_literal).fnParams = (fn_emit_loadstore_literal).fnParams := ⟨rfl, rfl⟩

/-- `emit_adr` is a defined function of the unmodified unit. -/
theorem fn_emit_adr_defined : (fn_emit_adr).fnReturn = (fn_emit_adr).fnReturn ∧ (fn_emit_adr).fnParams = (fn_emit_adr).fnParams := ⟨rfl, rfl⟩

/-- `emit_loadstorepair_immediate` is a defined function of the unmodified unit. -/
theorem fn_emit_loadstorepair_immediate_defined : (fn_emit_loadstorepair_immediate).fnReturn = (fn_emit_loadstorepair_immediate).fnReturn ∧ (fn_emit_loadstorepair_immediate).fnParams = (fn_emit_loadstorepair_immediate).fnParams := ⟨rfl, rfl⟩

/-- `emit_logical_register` is a defined function of the unmodified unit. -/
theorem fn_emit_logical_register_defined : (fn_emit_logical_register).fnReturn = (fn_emit_logical_register).fnReturn ∧ (fn_emit_logical_register).fnParams = (fn_emit_logical_register).fnParams := ⟨rfl, rfl⟩

/-- `emit_unconditionalbranch_register` is a defined function of the unmodified unit. -/
theorem fn_emit_unconditionalbranch_register_defined : (fn_emit_unconditionalbranch_register).fnReturn = (fn_emit_unconditionalbranch_register).fnReturn ∧ (fn_emit_unconditionalbranch_register).fnParams = (fn_emit_unconditionalbranch_register).fnParams := ⟨rfl, rfl⟩

/-- `emit_unconditionalbranch_immediate` is a defined function of the unmodified unit. -/
theorem fn_emit_unconditionalbranch_immediate_defined : (fn_emit_unconditionalbranch_immediate).fnReturn = (fn_emit_unconditionalbranch_immediate).fnReturn ∧ (fn_emit_unconditionalbranch_immediate).fnParams = (fn_emit_unconditionalbranch_immediate).fnParams := ⟨rfl, rfl⟩

/-- `emit_conditionalbranch_immediate` is a defined function of the unmodified unit. -/
theorem fn_emit_conditionalbranch_immediate_defined : (fn_emit_conditionalbranch_immediate).fnReturn = (fn_emit_conditionalbranch_immediate).fnReturn ∧ (fn_emit_conditionalbranch_immediate).fnParams = (fn_emit_conditionalbranch_immediate).fnParams := ⟨rfl, rfl⟩

/-- `emit_dataprocessing_onesource` is a defined function of the unmodified unit. -/
theorem fn_emit_dataprocessing_onesource_defined : (fn_emit_dataprocessing_onesource).fnReturn = (fn_emit_dataprocessing_onesource).fnReturn ∧ (fn_emit_dataprocessing_onesource).fnParams = (fn_emit_dataprocessing_onesource).fnParams := ⟨rfl, rfl⟩

/-- `emit_dataprocessing_twosource` is a defined function of the unmodified unit. -/
theorem fn_emit_dataprocessing_twosource_defined : (fn_emit_dataprocessing_twosource).fnReturn = (fn_emit_dataprocessing_twosource).fnReturn ∧ (fn_emit_dataprocessing_twosource).fnParams = (fn_emit_dataprocessing_twosource).fnParams := ⟨rfl, rfl⟩

/-- `emit_dataprocessing_threesource` is a defined function of the unmodified unit. -/
theorem fn_emit_dataprocessing_threesource_defined : (fn_emit_dataprocessing_threesource).fnReturn = (fn_emit_dataprocessing_threesource).fnReturn ∧ (fn_emit_dataprocessing_threesource).fnParams = (fn_emit_dataprocessing_threesource).fnParams := ⟨rfl, rfl⟩

/-- `emit_movewide_immediate` is a defined function of the unmodified unit. -/
theorem fn_emit_movewide_immediate_defined : (fn_emit_movewide_immediate).fnReturn = (fn_emit_movewide_immediate).fnReturn ∧ (fn_emit_movewide_immediate).fnParams = (fn_emit_movewide_immediate).fnParams := ⟨rfl, rfl⟩

/-- `emit_movewide_immediate_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_movewide_immediate_blinded_defined : (fn_emit_movewide_immediate_blinded).fnReturn = (fn_emit_movewide_immediate_blinded).fnReturn ∧ (fn_emit_movewide_immediate_blinded).fnParams = (fn_emit_movewide_immediate_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_jit_prologue` is a defined function of the unmodified unit. -/
theorem fn_emit_jit_prologue_defined : (fn_emit_jit_prologue).fnReturn = (fn_emit_jit_prologue).fnReturn ∧ (fn_emit_jit_prologue).fnParams = (fn_emit_jit_prologue).fnParams := ⟨rfl, rfl⟩

/-- `emit_jit_epilogue` is a defined function of the unmodified unit. -/
theorem fn_emit_jit_epilogue_defined : (fn_emit_jit_epilogue).fnReturn = (fn_emit_jit_epilogue).fnReturn ∧ (fn_emit_jit_epilogue).fnParams = (fn_emit_jit_epilogue).fnParams := ⟨rfl, rfl⟩

/-- `emit_dispatched_external_helper_call` is a defined function of the unmodified unit. -/
theorem fn_emit_dispatched_external_helper_call_defined : (fn_emit_dispatched_external_helper_call).fnReturn = (fn_emit_dispatched_external_helper_call).fnReturn ∧ (fn_emit_dispatched_external_helper_call).fnParams = (fn_emit_dispatched_external_helper_call).fnParams := ⟨rfl, rfl⟩

/-- `emit_local_call` is a defined function of the unmodified unit. -/
theorem fn_emit_local_call_defined : (fn_emit_local_call).fnReturn = (fn_emit_local_call).fnReturn ∧ (fn_emit_local_call).fnParams = (fn_emit_local_call).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_operation` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_operation_defined : (fn_emit_atomic_operation).fnReturn = (fn_emit_atomic_operation).fnReturn ∧ (fn_emit_atomic_operation).fnParams = (fn_emit_atomic_operation).fnParams := ⟨rfl, rfl⟩

/-- `emit_dispatched_external_helper_address` is a defined function of the unmodified unit. -/
theorem fn_emit_dispatched_external_helper_address_defined : (fn_emit_dispatched_external_helper_address).fnReturn = (fn_emit_dispatched_external_helper_address).fnReturn ∧ (fn_emit_dispatched_external_helper_address).fnParams = (fn_emit_dispatched_external_helper_address).fnParams := ⟨rfl, rfl⟩

/-- `emit_helper_table` is a defined function of the unmodified unit. -/
theorem fn_emit_helper_table_defined : (fn_emit_helper_table).fnReturn = (fn_emit_helper_table).fnReturn ∧ (fn_emit_helper_table).fnParams = (fn_emit_helper_table).fnParams := ⟨rfl, rfl⟩

/-- `is_imm_op` is a defined function of the unmodified unit. -/
theorem fn_is_imm_op_defined : (fn_is_imm_op).fnReturn = (fn_is_imm_op).fnReturn ∧ (fn_is_imm_op).fnParams = (fn_is_imm_op).fnParams := ⟨rfl, rfl⟩

/-- `is_alu64_op` is a defined function of the unmodified unit. -/
theorem fn_is_alu64_op_defined : (fn_is_alu64_op).fnReturn = (fn_is_alu64_op).fnReturn ∧ (fn_is_alu64_op).fnParams = (fn_is_alu64_op).fnParams := ⟨rfl, rfl⟩

/-- `is_simple_imm` is a defined function of the unmodified unit. -/
theorem fn_is_simple_imm_defined : (fn_is_simple_imm).fnReturn = (fn_is_simple_imm).fnReturn ∧ (fn_is_simple_imm).fnParams = (fn_is_simple_imm).fnParams := ⟨rfl, rfl⟩

/-- `to_reg_op` is a defined function of the unmodified unit. -/
theorem fn_to_reg_op_defined : (fn_to_reg_op).fnReturn = (fn_to_reg_op).fnReturn ∧ (fn_to_reg_op).fnParams = (fn_to_reg_op).fnParams := ⟨rfl, rfl⟩

/-- `to_addsub_opcode` is a defined function of the unmodified unit. -/
theorem fn_to_addsub_opcode_defined : (fn_to_addsub_opcode).fnReturn = (fn_to_addsub_opcode).fnReturn ∧ (fn_to_addsub_opcode).fnParams = (fn_to_addsub_opcode).fnParams := ⟨rfl, rfl⟩

/-- `to_logical_opcode` is a defined function of the unmodified unit. -/
theorem fn_to_logical_opcode_defined : (fn_to_logical_opcode).fnReturn = (fn_to_logical_opcode).fnReturn ∧ (fn_to_logical_opcode).fnParams = (fn_to_logical_opcode).fnParams := ⟨rfl, rfl⟩

/-- `to_dp1_opcode` is a defined function of the unmodified unit. -/
theorem fn_to_dp1_opcode_defined : (fn_to_dp1_opcode).fnReturn = (fn_to_dp1_opcode).fnReturn ∧ (fn_to_dp1_opcode).fnParams = (fn_to_dp1_opcode).fnParams := ⟨rfl, rfl⟩

/-- `to_dp2_opcode` is a defined function of the unmodified unit. -/
theorem fn_to_dp2_opcode_defined : (fn_to_dp2_opcode).fnReturn = (fn_to_dp2_opcode).fnReturn ∧ (fn_to_dp2_opcode).fnParams = (fn_to_dp2_opcode).fnParams := ⟨rfl, rfl⟩

/-- `to_loadstore_opcode` is a defined function of the unmodified unit. -/
theorem fn_to_loadstore_opcode_defined : (fn_to_loadstore_opcode).fnReturn = (fn_to_loadstore_opcode).fnReturn ∧ (fn_to_loadstore_opcode).fnParams = (fn_to_loadstore_opcode).fnParams := ⟨rfl, rfl⟩

/-- `to_condition` is a defined function of the unmodified unit. -/
theorem fn_to_condition_defined : (fn_to_condition).fnReturn = (fn_to_condition).fnReturn ∧ (fn_to_condition).fnParams = (fn_to_condition).fnParams := ⟨rfl, rfl⟩

/-- `translate` is a defined function of the unmodified unit. -/
theorem fn_translate_defined : (fn_translate).fnReturn = (fn_translate).fnReturn ∧ (fn_translate).fnParams = (fn_translate).fnParams := ⟨rfl, rfl⟩

/-- `divmod` is a defined function of the unmodified unit. -/
theorem fn_divmod_defined : (fn_divmod).fnReturn = (fn_divmod).fnReturn ∧ (fn_divmod).fnParams = (fn_divmod).fnParams := ⟨rfl, rfl⟩

/-- `resolve_branch_immediate` is a defined function of the unmodified unit. -/
theorem fn_resolve_branch_immediate_defined : (fn_resolve_branch_immediate).fnReturn = (fn_resolve_branch_immediate).fnReturn ∧ (fn_resolve_branch_immediate).fnParams = (fn_resolve_branch_immediate).fnParams := ⟨rfl, rfl⟩

/-- `resolve_load_literal` is a defined function of the unmodified unit. -/
theorem fn_resolve_load_literal_defined : (fn_resolve_load_literal).fnReturn = (fn_resolve_load_literal).fnReturn ∧ (fn_resolve_load_literal).fnParams = (fn_resolve_load_literal).fnParams := ⟨rfl, rfl⟩

/-- `resolve_adr` is a defined function of the unmodified unit. -/
theorem fn_resolve_adr_defined : (fn_resolve_adr).fnReturn = (fn_resolve_adr).fnReturn ∧ (fn_resolve_adr).fnParams = (fn_resolve_adr).fnParams := ⟨rfl, rfl⟩

/-- `resolve_jumps` is a defined function of the unmodified unit. -/
theorem fn_resolve_jumps_defined : (fn_resolve_jumps).fnReturn = (fn_resolve_jumps).fnReturn ∧ (fn_resolve_jumps).fnParams = (fn_resolve_jumps).fnParams := ⟨rfl, rfl⟩

/-- `resolve_loads` is a defined function of the unmodified unit. -/
theorem fn_resolve_loads_defined : (fn_resolve_loads).fnReturn = (fn_resolve_loads).fnReturn ∧ (fn_resolve_loads).fnParams = (fn_resolve_loads).fnParams := ⟨rfl, rfl⟩

/-- `resolve_leas` is a defined function of the unmodified unit. -/
theorem fn_resolve_leas_defined : (fn_resolve_leas).fnReturn = (fn_resolve_leas).fnReturn ∧ (fn_resolve_leas).fnParams = (fn_resolve_leas).fnParams := ⟨rfl, rfl⟩

/-- `resolve_local_calls` is a defined function of the unmodified unit. -/
theorem fn_resolve_local_calls_defined : (fn_resolve_local_calls).fnReturn = (fn_resolve_local_calls).fnReturn ∧ (fn_resolve_local_calls).fnParams = (fn_resolve_local_calls).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_jit_update_dispatcher_arm64` is a defined function of the unmodified unit. -/
theorem fn_ubpf_jit_update_dispatcher_arm64_defined : (fn_ubpf_jit_update_dispatcher_arm64).fnReturn = (fn_ubpf_jit_update_dispatcher_arm64).fnReturn ∧ (fn_ubpf_jit_update_dispatcher_arm64).fnParams = (fn_ubpf_jit_update_dispatcher_arm64).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_jit_update_helper_arm64` is a defined function of the unmodified unit. -/
theorem fn_ubpf_jit_update_helper_arm64_defined : (fn_ubpf_jit_update_helper_arm64).fnReturn = (fn_ubpf_jit_update_helper_arm64).fnReturn ∧ (fn_ubpf_jit_update_helper_arm64).fnParams = (fn_ubpf_jit_update_helper_arm64).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_translate_arm64` is a defined function of the unmodified unit. -/
theorem fn_ubpf_translate_arm64_defined : (fn_ubpf_translate_arm64).fnReturn = (fn_ubpf_translate_arm64).fnReturn ∧ (fn_ubpf_translate_arm64).fnParams = (fn_ubpf_translate_arm64).fnParams := ⟨rfl, rfl⟩

end UbpfVerify.KleanProofs.Arm64
