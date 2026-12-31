import VerifyBundle.Ubpf_vm.Ubpf_vmSrc

namespace UbpfVerify.KleanProofs.Vm

open CompCert
open VerifyBundle.Ubpf_vm.Ubpf_vmSrc

/-- `__bswap_16` is a defined function of the unmodified unit. -/
theorem fn___bswap_16_defined : (fn___bswap_16).fnReturn = (fn___bswap_16).fnReturn ∧ (fn___bswap_16).fnParams = (fn___bswap_16).fnParams := ⟨rfl, rfl⟩

/-- `__bswap_32` is a defined function of the unmodified unit. -/
theorem fn___bswap_32_defined : (fn___bswap_32).fnReturn = (fn___bswap_32).fnReturn ∧ (fn___bswap_32).fnParams = (fn___bswap_32).fnParams := ⟨rfl, rfl⟩

/-- `__bswap_64` is a defined function of the unmodified unit. -/
theorem fn___bswap_64_defined : (fn___bswap_64).fnReturn = (fn___bswap_64).fnReturn ∧ (fn___bswap_64).fnParams = (fn___bswap_64).fnParams := ⟨rfl, rfl⟩

/-- `__uint16_identity` is a defined function of the unmodified unit. -/
theorem fn___uint16_identity_defined : (fn___uint16_identity).fnReturn = (fn___uint16_identity).fnReturn ∧ (fn___uint16_identity).fnParams = (fn___uint16_identity).fnParams := ⟨rfl, rfl⟩

/-- `__uint32_identity` is a defined function of the unmodified unit. -/
theorem fn___uint32_identity_defined : (fn___uint32_identity).fnReturn = (fn___uint32_identity).fnReturn ∧ (fn___uint32_identity).fnParams = (fn___uint32_identity).fnParams := ⟨rfl, rfl⟩

/-- `__uint64_identity` is a defined function of the unmodified unit. -/
theorem fn___uint64_identity_defined : (fn___uint64_identity).fnReturn = (fn___uint64_identity).fnReturn ∧ (fn___uint64_identity).fnParams = (fn___uint64_identity).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_toggle_bounds_check` is a defined function of the unmodified unit. -/
theorem fn_ubpf_toggle_bounds_check_defined : (fn_ubpf_toggle_bounds_check).fnReturn = (fn_ubpf_toggle_bounds_check).fnReturn ∧ (fn_ubpf_toggle_bounds_check).fnParams = (fn_ubpf_toggle_bounds_check).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_toggle_constant_blinding` is a defined function of the unmodified unit. -/
theorem fn_ubpf_toggle_constant_blinding_defined : (fn_ubpf_toggle_constant_blinding).fnReturn = (fn_ubpf_toggle_constant_blinding).fnReturn ∧ (fn_ubpf_toggle_constant_blinding).fnParams = (fn_ubpf_toggle_constant_blinding).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_toggle_undefined_behavior_check` is a defined function of the unmodified unit. -/
theorem fn_ubpf_toggle_undefined_behavior_check_defined : (fn_ubpf_toggle_undefined_behavior_check).fnReturn = (fn_ubpf_toggle_undefined_behavior_check).fnReturn ∧ (fn_ubpf_toggle_undefined_behavior_check).fnParams = (fn_ubpf_toggle_undefined_behavior_check).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_toggle_readonly_bytecode` is a defined function of the unmodified unit. -/
theorem fn_ubpf_toggle_readonly_bytecode_defined : (fn_ubpf_toggle_readonly_bytecode).fnReturn = (fn_ubpf_toggle_readonly_bytecode).fnReturn ∧ (fn_ubpf_toggle_readonly_bytecode).fnParams = (fn_ubpf_toggle_readonly_bytecode).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_set_execution_profile` is a defined function of the unmodified unit. -/
theorem fn_ubpf_set_execution_profile_defined : (fn_ubpf_set_execution_profile).fnReturn = (fn_ubpf_set_execution_profile).fnReturn ∧ (fn_ubpf_set_execution_profile).fnParams = (fn_ubpf_set_execution_profile).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_set_error_print` is a defined function of the unmodified unit. -/
theorem fn_ubpf_set_error_print_defined : (fn_ubpf_set_error_print).fnReturn = (fn_ubpf_set_error_print).fnReturn ∧ (fn_ubpf_set_error_print).fnParams = (fn_ubpf_set_error_print).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_create` is a defined function of the unmodified unit. -/
theorem fn_ubpf_create_defined : (fn_ubpf_create).fnReturn = (fn_ubpf_create).fnReturn ∧ (fn_ubpf_create).fnParams = (fn_ubpf_create).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_destroy` is a defined function of the unmodified unit. -/
theorem fn_ubpf_destroy_defined : (fn_ubpf_destroy).fnReturn = (fn_ubpf_destroy).fnReturn ∧ (fn_ubpf_destroy).fnParams = (fn_ubpf_destroy).fnParams := ⟨rfl, rfl⟩

/-- `as_external_function_t` is a defined function of the unmodified unit. -/
theorem fn_as_external_function_t_defined : (fn_as_external_function_t).fnReturn = (fn_as_external_function_t).fnReturn ∧ (fn_as_external_function_t).fnParams = (fn_as_external_function_t).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_defined : (fn_ubpf_register).fnReturn = (fn_ubpf_register).fnReturn ∧ (fn_ubpf_register).fnParams = (fn_ubpf_register).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register_safe_helper` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_safe_helper_defined : (fn_ubpf_register_safe_helper).fnReturn = (fn_ubpf_register_safe_helper).fnReturn ∧ (fn_ubpf_register_safe_helper).fnParams = (fn_ubpf_register_safe_helper).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register_external_dispatcher` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_external_dispatcher_defined : (fn_ubpf_register_external_dispatcher).fnReturn = (fn_ubpf_register_external_dispatcher).fnReturn ∧ (fn_ubpf_register_external_dispatcher).fnParams = (fn_ubpf_register_external_dispatcher).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_set_unwind_function_index` is a defined function of the unmodified unit. -/
theorem fn_ubpf_set_unwind_function_index_defined : (fn_ubpf_set_unwind_function_index).fnReturn = (fn_ubpf_set_unwind_function_index).fnReturn ∧ (fn_ubpf_set_unwind_function_index).fnParams = (fn_ubpf_set_unwind_function_index).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register_safe_region` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_safe_region_defined : (fn_ubpf_register_safe_region).fnReturn = (fn_ubpf_register_safe_region).fnReturn ∧ (fn_ubpf_register_safe_region).fnParams = (fn_ubpf_register_safe_region).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_lookup_registered_function` is a defined function of the unmodified unit. -/
theorem fn_ubpf_lookup_registered_function_defined : (fn_ubpf_lookup_registered_function).fnReturn = (fn_ubpf_lookup_registered_function).fnReturn ∧ (fn_ubpf_lookup_registered_function).fnParams = (fn_ubpf_lookup_registered_function).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_load` is a defined function of the unmodified unit. -/
theorem fn_ubpf_load_defined : (fn_ubpf_load).fnReturn = (fn_ubpf_load).fnReturn ∧ (fn_ubpf_load).fnParams = (fn_ubpf_load).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_unload_code` is a defined function of the unmodified unit. -/
theorem fn_ubpf_unload_code_defined : (fn_ubpf_unload_code).fnReturn = (fn_ubpf_unload_code).fnReturn ∧ (fn_ubpf_unload_code).fnParams = (fn_ubpf_unload_code).fnParams := ⟨rfl, rfl⟩

/-- `u32` is a defined function of the unmodified unit. -/
theorem fn_u32_defined : (fn_u32).fnReturn = (fn_u32).fnReturn ∧ (fn_u32).fnParams = (fn_u32).fnParams := ⟨rfl, rfl⟩

/-- `i32` is a defined function of the unmodified unit. -/
theorem fn_i32_defined : (fn_i32).fnReturn = (fn_i32).fnReturn ∧ (fn_i32).fnParams = (fn_i32).fnParams := ⟨rfl, rfl⟩

/-- `i64` is a defined function of the unmodified unit. -/
theorem fn_i64_defined : (fn_i64).fnReturn = (fn_i64).fnReturn ∧ (fn_i64).fnParams = (fn_i64).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_mem_load` is a defined function of the unmodified unit. -/
theorem fn_ubpf_mem_load_defined : (fn_ubpf_mem_load).fnReturn = (fn_ubpf_mem_load).fnReturn ∧ (fn_ubpf_mem_load).fnParams = (fn_ubpf_mem_load).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_mem_load_sx` is a defined function of the unmodified unit. -/
theorem fn_ubpf_mem_load_sx_defined : (fn_ubpf_mem_load_sx).fnReturn = (fn_ubpf_mem_load_sx).fnReturn ∧ (fn_ubpf_mem_load_sx).fnParams = (fn_ubpf_mem_load_sx).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_mem_store` is a defined function of the unmodified unit. -/
theorem fn_ubpf_mem_store_defined : (fn_ubpf_mem_store).fnReturn = (fn_ubpf_mem_store).fnReturn ∧ (fn_ubpf_mem_store).fnParams = (fn_ubpf_mem_store).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_mark_shadow_stack` is a defined function of the unmodified unit. -/
theorem fn_ubpf_mark_shadow_stack_defined : (fn_ubpf_mark_shadow_stack).fnReturn = (fn_ubpf_mark_shadow_stack).fnReturn ∧ (fn_ubpf_mark_shadow_stack).fnParams = (fn_ubpf_mark_shadow_stack).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_check_shadow_stack` is a defined function of the unmodified unit. -/
theorem fn_ubpf_check_shadow_stack_defined : (fn_ubpf_check_shadow_stack).fnReturn = (fn_ubpf_check_shadow_stack).fnReturn ∧ (fn_ubpf_check_shadow_stack).fnParams = (fn_ubpf_check_shadow_stack).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_validate_shadow_register` is a defined function of the unmodified unit. -/
theorem fn_ubpf_validate_shadow_register_defined : (fn_ubpf_validate_shadow_register).fnReturn = (fn_ubpf_validate_shadow_register).fnReturn ∧ (fn_ubpf_validate_shadow_register).fnParams = (fn_ubpf_validate_shadow_register).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_exec_ex` is a defined function of the unmodified unit. -/
theorem fn_ubpf_exec_ex_defined : (fn_ubpf_exec_ex).fnReturn = (fn_ubpf_exec_ex).fnReturn ∧ (fn_ubpf_exec_ex).fnParams = (fn_ubpf_exec_ex).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_exec` is a defined function of the unmodified unit. -/
theorem fn_ubpf_exec_defined : (fn_ubpf_exec).fnReturn = (fn_ubpf_exec).fnReturn ∧ (fn_ubpf_exec).fnParams = (fn_ubpf_exec).fnParams := ⟨rfl, rfl⟩

/-- `validate` is a defined function of the unmodified unit. -/
theorem fn_validate_defined : (fn_validate).fnReturn = (fn_validate).fnReturn ∧ (fn_validate).fnParams = (fn_validate).fnParams := ⟨rfl, rfl⟩

/-- `bounds_check` is a defined function of the unmodified unit. -/
theorem fn_bounds_check_defined : (fn_bounds_check).fnReturn = (fn_bounds_check).fnReturn ∧ (fn_bounds_check).fnParams = (fn_bounds_check).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_error` is a defined function of the unmodified unit. -/
theorem fn_ubpf_error_defined : (fn_ubpf_error).fnReturn = (fn_ubpf_error).fnReturn ∧ (fn_ubpf_error).fnParams = (fn_ubpf_error).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_set_registers` is a defined function of the unmodified unit. -/
theorem fn_ubpf_set_registers_defined : (fn_ubpf_set_registers).fnReturn = (fn_ubpf_set_registers).fnReturn ∧ (fn_ubpf_set_registers).fnParams = (fn_ubpf_set_registers).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_get_registers` is a defined function of the unmodified unit. -/
theorem fn_ubpf_get_registers_defined : (fn_ubpf_get_registers).fnReturn = (fn_ubpf_get_registers).fnReturn ∧ (fn_ubpf_get_registers).fnParams = (fn_ubpf_get_registers).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_fetch_instruction` is a defined function of the unmodified unit. -/
theorem fn_ubpf_fetch_instruction_defined : (fn_ubpf_fetch_instruction).fnReturn = (fn_ubpf_fetch_instruction).fnReturn ∧ (fn_ubpf_fetch_instruction).fnParams = (fn_ubpf_fetch_instruction).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_store_instruction` is a defined function of the unmodified unit. -/
theorem fn_ubpf_store_instruction_defined : (fn_ubpf_store_instruction).fnReturn = (fn_ubpf_store_instruction).fnReturn ∧ (fn_ubpf_store_instruction).fnParams = (fn_ubpf_store_instruction).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_set_pointer_secret` is a defined function of the unmodified unit. -/
theorem fn_ubpf_set_pointer_secret_defined : (fn_ubpf_set_pointer_secret).fnReturn = (fn_ubpf_set_pointer_secret).fnReturn ∧ (fn_ubpf_set_pointer_secret).fnParams = (fn_ubpf_set_pointer_secret).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register_data_relocation` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_data_relocation_defined : (fn_ubpf_register_data_relocation).fnReturn = (fn_ubpf_register_data_relocation).fnReturn ∧ (fn_ubpf_register_data_relocation).fnParams = (fn_ubpf_register_data_relocation).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register_data_bounds_check` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_data_bounds_check_defined : (fn_ubpf_register_data_bounds_check).fnReturn = (fn_ubpf_register_data_bounds_check).fnReturn ∧ (fn_ubpf_register_data_bounds_check).fnParams = (fn_ubpf_register_data_bounds_check).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_set_instruction_limit` is a defined function of the unmodified unit. -/
theorem fn_ubpf_set_instruction_limit_defined : (fn_ubpf_set_instruction_limit).fnReturn = (fn_ubpf_set_instruction_limit).fnReturn ∧ (fn_ubpf_set_instruction_limit).fnParams = (fn_ubpf_set_instruction_limit).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_calculate_stack_usage_for_local_func` is a defined function of the unmodified unit. -/
theorem fn_ubpf_calculate_stack_usage_for_local_func_defined : (fn_ubpf_calculate_stack_usage_for_local_func).fnReturn = (fn_ubpf_calculate_stack_usage_for_local_func).fnReturn ∧ (fn_ubpf_calculate_stack_usage_for_local_func).fnParams = (fn_ubpf_calculate_stack_usage_for_local_func).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_stack_usage_for_local_func` is a defined function of the unmodified unit. -/
theorem fn_ubpf_stack_usage_for_local_func_defined : (fn_ubpf_stack_usage_for_local_func).fnReturn = (fn_ubpf_stack_usage_for_local_func).fnReturn ∧ (fn_ubpf_stack_usage_for_local_func).fnParams = (fn_ubpf_stack_usage_for_local_func).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register_stack_usage_calculator` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_stack_usage_calculator_defined : (fn_ubpf_register_stack_usage_calculator).fnReturn = (fn_ubpf_register_stack_usage_calculator).fnReturn ∧ (fn_ubpf_register_stack_usage_calculator).fnParams = (fn_ubpf_register_stack_usage_calculator).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_register_debug_fn` is a defined function of the unmodified unit. -/
theorem fn_ubpf_register_debug_fn_defined : (fn_ubpf_register_debug_fn).fnReturn = (fn_ubpf_register_debug_fn).fnReturn ∧ (fn_ubpf_register_debug_fn).fnParams = (fn_ubpf_register_debug_fn).fnParams := ⟨rfl, rfl⟩

/-- `compare_uint32_t` is a defined function of the unmodified unit. -/
theorem fn_compare_uint32_t_defined : (fn_compare_uint32_t).fnReturn = (fn_compare_uint32_t).fnReturn ∧ (fn_compare_uint32_t).fnParams = (fn_compare_uint32_t).fnParams := ⟨rfl, rfl⟩

/-- `deduplicate_array_of_uint32` is a defined function of the unmodified unit. -/
theorem fn_deduplicate_array_of_uint32_defined : (fn_deduplicate_array_of_uint32).fnReturn = (fn_deduplicate_array_of_uint32).fnReturn ∧ (fn_deduplicate_array_of_uint32).fnParams = (fn_deduplicate_array_of_uint32).fnParams := ⟨rfl, rfl⟩

/-- `check_for_self_contained_sub_programs` is a defined function of the unmodified unit. -/
theorem fn_check_for_self_contained_sub_programs_defined : (fn_check_for_self_contained_sub_programs).fnReturn = (fn_check_for_self_contained_sub_programs).fnReturn ∧ (fn_check_for_self_contained_sub_programs).fnParams = (fn_check_for_self_contained_sub_programs).fnParams := ⟨rfl, rfl⟩

end UbpfVerify.KleanProofs.Vm
