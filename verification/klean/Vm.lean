import VerifyBundle.Ubpf_vm.Ubpf_vmSrc

namespace UbpfVerify.KleanProofs.Vm

open CompCert
open VerifyBundle.Ubpf_vm.Ubpf_vmSrc

/-- `__bswap_16` has C return type `T9`. -/
theorem fn___bswap_16_ret : (fn___bswap_16).fnReturn = T9 := rfl

/-- `__bswap_32` has C return type `T18`. -/
theorem fn___bswap_32_ret : (fn___bswap_32).fnReturn = T18 := rfl

/-- `__bswap_64` has C return type `T19`. -/
theorem fn___bswap_64_ret : (fn___bswap_64).fnReturn = T19 := rfl

/-- `__uint16_identity` has C return type `T9`. -/
theorem fn___uint16_identity_ret : (fn___uint16_identity).fnReturn = T9 := rfl

/-- `__uint32_identity` has C return type `T18`. -/
theorem fn___uint32_identity_ret : (fn___uint32_identity).fnReturn = T18 := rfl

/-- `__uint64_identity` has C return type `T19`. -/
theorem fn___uint64_identity_ret : (fn___uint64_identity).fnReturn = T19 := rfl

/-- `ubpf_toggle_bounds_check` has C return type `T24`. -/
theorem fn_ubpf_toggle_bounds_check_ret : (fn_ubpf_toggle_bounds_check).fnReturn = T24 := rfl

/-- `ubpf_toggle_constant_blinding` has C return type `T24`. -/
theorem fn_ubpf_toggle_constant_blinding_ret : (fn_ubpf_toggle_constant_blinding).fnReturn = T24 := rfl

/-- `ubpf_toggle_undefined_behavior_check` has C return type `T24`. -/
theorem fn_ubpf_toggle_undefined_behavior_check_ret : (fn_ubpf_toggle_undefined_behavior_check).fnReturn = T24 := rfl

/-- `ubpf_toggle_readonly_bytecode` has C return type `T24`. -/
theorem fn_ubpf_toggle_readonly_bytecode_ret : (fn_ubpf_toggle_readonly_bytecode).fnReturn = T24 := rfl

/-- `ubpf_set_execution_profile` has C return type `T0`. -/
theorem fn_ubpf_set_execution_profile_ret : (fn_ubpf_set_execution_profile).fnReturn = T0 := rfl

/-- `ubpf_set_error_print` has C return type `T10`. -/
theorem fn_ubpf_set_error_print_ret : (fn_ubpf_set_error_print).fnReturn = T10 := rfl

/-- `ubpf_create` has C return type `T39`. -/
theorem fn_ubpf_create_ret : (fn_ubpf_create).fnReturn = T39 := rfl

/-- `ubpf_destroy` has C return type `T10`. -/
theorem fn_ubpf_destroy_ret : (fn_ubpf_destroy).fnReturn = T10 := rfl

/-- `as_external_function_t` has C return type `T21`. -/
theorem fn_as_external_function_t_ret : (fn_as_external_function_t).fnReturn = T21 := rfl

/-- `ubpf_register` has C return type `T0`. -/
theorem fn_ubpf_register_ret : (fn_ubpf_register).fnReturn = T0 := rfl

/-- `ubpf_register_safe_helper` has C return type `T0`. -/
theorem fn_ubpf_register_safe_helper_ret : (fn_ubpf_register_safe_helper).fnReturn = T0 := rfl

/-- `ubpf_register_external_dispatcher` has C return type `T0`. -/
theorem fn_ubpf_register_external_dispatcher_ret : (fn_ubpf_register_external_dispatcher).fnReturn = T0 := rfl

/-- `ubpf_set_unwind_function_index` has C return type `T0`. -/
theorem fn_ubpf_set_unwind_function_index_ret : (fn_ubpf_set_unwind_function_index).fnReturn = T0 := rfl

/-- `ubpf_register_safe_region` has C return type `T0`. -/
theorem fn_ubpf_register_safe_region_ret : (fn_ubpf_register_safe_region).fnReturn = T0 := rfl

/-- `ubpf_lookup_registered_function` has C return type `T18`. -/
theorem fn_ubpf_lookup_registered_function_ret : (fn_ubpf_lookup_registered_function).fnReturn = T18 := rfl

/-- `ubpf_load` has C return type `T0`. -/
theorem fn_ubpf_load_ret : (fn_ubpf_load).fnReturn = T0 := rfl

/-- `ubpf_unload_code` has C return type `T10`. -/
theorem fn_ubpf_unload_code_ret : (fn_ubpf_unload_code).fnReturn = T10 := rfl

/-- `u32` has C return type `T18`. -/
theorem fn_u32_ret : (fn_u32).fnReturn = T18 := rfl

/-- `i32` has C return type `T0`. -/
theorem fn_i32_ret : (fn_i32).fnReturn = T0 := rfl

/-- `i64` has C return type `T8`. -/
theorem fn_i64_ret : (fn_i64).fnReturn = T8 := rfl

/-- `ubpf_mem_load` has C return type `T19`. -/
theorem fn_ubpf_mem_load_ret : (fn_ubpf_mem_load).fnReturn = T19 := rfl

/-- `ubpf_mem_load_sx` has C return type `T19`. -/
theorem fn_ubpf_mem_load_sx_ret : (fn_ubpf_mem_load_sx).fnReturn = T19 := rfl

/-- `ubpf_mem_store` has C return type `T10`. -/
theorem fn_ubpf_mem_store_ret : (fn_ubpf_mem_store).fnReturn = T10 := rfl

/-- `ubpf_mark_shadow_stack` has C return type `T10`. -/
theorem fn_ubpf_mark_shadow_stack_ret : (fn_ubpf_mark_shadow_stack).fnReturn = T10 := rfl

/-- `ubpf_check_shadow_stack` has C return type `T24`. -/
theorem fn_ubpf_check_shadow_stack_ret : (fn_ubpf_check_shadow_stack).fnReturn = T24 := rfl

/-- `ubpf_validate_shadow_register` has C return type `T24`. -/
theorem fn_ubpf_validate_shadow_register_ret : (fn_ubpf_validate_shadow_register).fnReturn = T24 := rfl

/-- `ubpf_exec_ex` has C return type `T0`. -/
theorem fn_ubpf_exec_ex_ret : (fn_ubpf_exec_ex).fnReturn = T0 := rfl

/-- `ubpf_exec` has C return type `T0`. -/
theorem fn_ubpf_exec_ret : (fn_ubpf_exec).fnReturn = T0 := rfl

/-- `validate` has C return type `T24`. -/
theorem fn_validate_ret : (fn_validate).fnReturn = T24 := rfl

/-- `bounds_check` has C return type `T24`. -/
theorem fn_bounds_check_ret : (fn_bounds_check).fnReturn = T24 := rfl

/-- `ubpf_error` has C return type `T2`. -/
theorem fn_ubpf_error_ret : (fn_ubpf_error).fnReturn = T2 := rfl

/-- `ubpf_set_registers` has C return type `T10`. -/
theorem fn_ubpf_set_registers_ret : (fn_ubpf_set_registers).fnReturn = T10 := rfl

/-- `ubpf_get_registers` has C return type `T49`. -/
theorem fn_ubpf_get_registers_ret : (fn_ubpf_get_registers).fnReturn = T49 := rfl

/-- `ubpf_fetch_instruction` has C return type `T10`. -/
theorem fn_ubpf_fetch_instruction_ret : (fn_ubpf_fetch_instruction).fnReturn = T10 := rfl

/-- `ubpf_store_instruction` has C return type `T10`. -/
theorem fn_ubpf_store_instruction_ret : (fn_ubpf_store_instruction).fnReturn = T10 := rfl

/-- `ubpf_set_pointer_secret` has C return type `T0`. -/
theorem fn_ubpf_set_pointer_secret_ret : (fn_ubpf_set_pointer_secret).fnReturn = T0 := rfl

/-- `ubpf_register_data_relocation` has C return type `T0`. -/
theorem fn_ubpf_register_data_relocation_ret : (fn_ubpf_register_data_relocation).fnReturn = T0 := rfl

/-- `ubpf_register_data_bounds_check` has C return type `T0`. -/
theorem fn_ubpf_register_data_bounds_check_ret : (fn_ubpf_register_data_bounds_check).fnReturn = T0 := rfl

/-- `ubpf_set_instruction_limit` has C return type `T0`. -/
theorem fn_ubpf_set_instruction_limit_ret : (fn_ubpf_set_instruction_limit).fnReturn = T0 := rfl

/-- `ubpf_calculate_stack_usage_for_local_func` has C return type `T24`. -/
theorem fn_ubpf_calculate_stack_usage_for_local_func_ret : (fn_ubpf_calculate_stack_usage_for_local_func).fnReturn = T24 := rfl

/-- `ubpf_stack_usage_for_local_func` has C return type `T9`. -/
theorem fn_ubpf_stack_usage_for_local_func_ret : (fn_ubpf_stack_usage_for_local_func).fnReturn = T9 := rfl

/-- `ubpf_register_stack_usage_calculator` has C return type `T0`. -/
theorem fn_ubpf_register_stack_usage_calculator_ret : (fn_ubpf_register_stack_usage_calculator).fnReturn = T0 := rfl

/-- `ubpf_register_debug_fn` has C return type `T0`. -/
theorem fn_ubpf_register_debug_fn_ret : (fn_ubpf_register_debug_fn).fnReturn = T0 := rfl

/-- `compare_uint32_t` has C return type `T0`. -/
theorem fn_compare_uint32_t_ret : (fn_compare_uint32_t).fnReturn = T0 := rfl

/-- `deduplicate_array_of_uint32` has C return type `T10`. -/
theorem fn_deduplicate_array_of_uint32_ret : (fn_deduplicate_array_of_uint32).fnReturn = T10 := rfl

/-- `check_for_self_contained_sub_programs` has C return type `T24`. -/
theorem fn_check_for_self_contained_sub_programs_ret : (fn_check_for_self_contained_sub_programs).fnReturn = T24 := rfl

end UbpfVerify.KleanProofs.Vm
