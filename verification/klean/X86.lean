import VerifyBundle.Ubpf_jit_x86_64.Ubpf_jit_x86_64Src

namespace UbpfVerify.KleanProofs.X86

open CompCert
open VerifyBundle.Ubpf_jit_x86_64.Ubpf_jit_x86_64Src

/-- `ubpf_instruction_has_fallthrough` has C return type `T21`. -/
theorem fn_ubpf_instruction_has_fallthrough_ret : (fn_ubpf_instruction_has_fallthrough).fnReturn = T21 := rfl

/-- `map_register` has C return type `T0`. -/
theorem fn_map_register_ret : (fn_map_register).fnReturn = T0 := rfl

/-- `emit_bytes` has C return type `T10`. -/
theorem fn_emit_bytes_ret : (fn_emit_bytes).fnReturn = T10 := rfl

/-- `emit1` has C return type `T10`. -/
theorem fn_emit1_ret : (fn_emit1).fnReturn = T10 := rfl

/-- `emit2` has C return type `T10`. -/
theorem fn_emit2_ret : (fn_emit2).fnReturn = T10 := rfl

/-- `emit4` has C return type `T10`. -/
theorem fn_emit4_ret : (fn_emit4).fnReturn = T10 := rfl

/-- `emit8` has C return type `T10`. -/
theorem fn_emit8_ret : (fn_emit8).fnReturn = T10 := rfl

/-- `emit_4byte_offset_placeholder` has C return type `T10`. -/
theorem fn_emit_4byte_offset_placeholder_ret : (fn_emit_4byte_offset_placeholder).fnReturn = T10 := rfl

/-- `emit_jump_address_reloc` has C return type `T20`. -/
theorem fn_emit_jump_address_reloc_ret : (fn_emit_jump_address_reloc).fnReturn = T20 := rfl

/-- `emit_local_call_address_reloc` has C return type `T20`. -/
theorem fn_emit_local_call_address_reloc_ret : (fn_emit_local_call_address_reloc).fnReturn = T20 := rfl

/-- `emit_modrm` has C return type `T10`. -/
theorem fn_emit_modrm_ret : (fn_emit_modrm).fnReturn = T10 := rfl

/-- `emit_modrm_reg2reg` has C return type `T10`. -/
theorem fn_emit_modrm_reg2reg_ret : (fn_emit_modrm_reg2reg).fnReturn = T10 := rfl

/-- `emit_modrm_and_displacement` has C return type `T10`. -/
theorem fn_emit_modrm_and_displacement_ret : (fn_emit_modrm_and_displacement).fnReturn = T10 := rfl

/-- `emit_rex` has C return type `T10`. -/
theorem fn_emit_rex_ret : (fn_emit_rex).fnReturn = T10 := rfl

/-- `emit_basic_rex` has C return type `T10`. -/
theorem fn_emit_basic_rex_ret : (fn_emit_basic_rex).fnReturn = T10 := rfl

/-- `emit_push` has C return type `T10`. -/
theorem fn_emit_push_ret : (fn_emit_push).fnReturn = T10 := rfl

/-- `emit_pop` has C return type `T10`. -/
theorem fn_emit_pop_ret : (fn_emit_pop).fnReturn = T10 := rfl

/-- `emit_alu32` has C return type `T10`. -/
theorem fn_emit_alu32_ret : (fn_emit_alu32).fnReturn = T10 := rfl

/-- `emit_alu32_imm32` has C return type `T10`. -/
theorem fn_emit_alu32_imm32_ret : (fn_emit_alu32_imm32).fnReturn = T10 := rfl

/-- `emit_alu32_imm8` has C return type `T10`. -/
theorem fn_emit_alu32_imm8_ret : (fn_emit_alu32_imm8).fnReturn = T10 := rfl

/-- `emit_truncate_u32` has C return type `T10`. -/
theorem fn_emit_truncate_u32_ret : (fn_emit_truncate_u32).fnReturn = T10 := rfl

/-- `emit_alu64` has C return type `T10`. -/
theorem fn_emit_alu64_ret : (fn_emit_alu64).fnReturn = T10 := rfl

/-- `emit_alu64_imm32` has C return type `T10`. -/
theorem fn_emit_alu64_imm32_ret : (fn_emit_alu64_imm32).fnReturn = T10 := rfl

/-- `emit_alu64_imm8` has C return type `T10`. -/
theorem fn_emit_alu64_imm8_ret : (fn_emit_alu64_imm8).fnReturn = T10 := rfl

/-- `emit_mov` has C return type `T10`. -/
theorem fn_emit_mov_ret : (fn_emit_mov).fnReturn = T10 := rfl

/-- `emit_cmp_imm32` has C return type `T10`. -/
theorem fn_emit_cmp_imm32_ret : (fn_emit_cmp_imm32).fnReturn = T10 := rfl

/-- `emit_cmp32_imm32` has C return type `T10`. -/
theorem fn_emit_cmp32_imm32_ret : (fn_emit_cmp32_imm32).fnReturn = T10 := rfl

/-- `emit_cmp` has C return type `T10`. -/
theorem fn_emit_cmp_ret : (fn_emit_cmp).fnReturn = T10 := rfl

/-- `emit_cmp32` has C return type `T10`. -/
theorem fn_emit_cmp32_ret : (fn_emit_cmp32).fnReturn = T10 := rfl

/-- `emit_jcc` has C return type `T20`. -/
theorem fn_emit_jcc_ret : (fn_emit_jcc).fnReturn = T20 := rfl

/-- `emit_load` has C return type `T10`. -/
theorem fn_emit_load_ret : (fn_emit_load).fnReturn = T10 := rfl

/-- `emit_load_sx` has C return type `T10`. -/
theorem fn_emit_load_sx_ret : (fn_emit_load_sx).fnReturn = T10 := rfl

/-- `emit_load_imm` has C return type `T10`. -/
theorem fn_emit_load_imm_ret : (fn_emit_load_imm).fnReturn = T10 := rfl

/-- `emit_load_imm_blinded` has C return type `T10`. -/
theorem fn_emit_load_imm_blinded_ret : (fn_emit_load_imm_blinded).fnReturn = T10 := rfl

/-- `emit_alu64_imm32_blinded` has C return type `T10`. -/
theorem fn_emit_alu64_imm32_blinded_ret : (fn_emit_alu64_imm32_blinded).fnReturn = T10 := rfl

/-- `emit_alu32_imm32_blinded` has C return type `T10`. -/
theorem fn_emit_alu32_imm32_blinded_ret : (fn_emit_alu32_imm32_blinded).fnReturn = T10 := rfl

/-- `emit_cmp_imm32_blinded` has C return type `T10`. -/
theorem fn_emit_cmp_imm32_blinded_ret : (fn_emit_cmp_imm32_blinded).fnReturn = T10 := rfl

/-- `emit_cmp32_imm32_blinded` has C return type `T10`. -/
theorem fn_emit_cmp32_imm32_blinded_ret : (fn_emit_cmp32_imm32_blinded).fnReturn = T10 := rfl

/-- `emit_test_imm32_blinded` has C return type `T10`. -/
theorem fn_emit_test_imm32_blinded_ret : (fn_emit_test_imm32_blinded).fnReturn = T10 := rfl

/-- `emit_test32_imm32_blinded` has C return type `T10`. -/
theorem fn_emit_test32_imm32_blinded_ret : (fn_emit_test32_imm32_blinded).fnReturn = T10 := rfl

/-- `emit_store_imm32_blinded` has C return type `T10`. -/
theorem fn_emit_store_imm32_blinded_ret : (fn_emit_store_imm32_blinded).fnReturn = T10 := rfl

/-- `emit_rip_relative_load` has C return type `T20`. -/
theorem fn_emit_rip_relative_load_ret : (fn_emit_rip_relative_load).fnReturn = T20 := rfl

/-- `emit_rip_relative_lea` has C return type `T10`. -/
theorem fn_emit_rip_relative_lea_ret : (fn_emit_rip_relative_lea).fnReturn = T10 := rfl

/-- `emit_store` has C return type `T10`. -/
theorem fn_emit_store_ret : (fn_emit_store).fnReturn = T10 := rfl

/-- `emit_store_imm32` has C return type `T10`. -/
theorem fn_emit_store_imm32_ret : (fn_emit_store_imm32).fnReturn = T10 := rfl

/-- `emit_ret` has C return type `T10`. -/
theorem fn_emit_ret_ret : (fn_emit_ret).fnReturn = T10 := rfl

/-- `emit_jmp` has C return type `T20`. -/
theorem fn_emit_jmp_ret : (fn_emit_jmp).fnReturn = T20 := rfl

/-- `emit_call` has C return type `T20`. -/
theorem fn_emit_call_ret : (fn_emit_call).fnReturn = T20 := rfl

/-- `emit_pause` has C return type `T10`. -/
theorem fn_emit_pause_ret : (fn_emit_pause).fnReturn = T10 := rfl

/-- `emit_dispatched_external_helper_call` has C return type `T10`. -/
theorem fn_emit_dispatched_external_helper_call_ret : (fn_emit_dispatched_external_helper_call).fnReturn = T10 := rfl

/-- `emit_atomic_alu` has C return type `T10`. -/
theorem fn_emit_atomic_alu_ret : (fn_emit_atomic_alu).fnReturn = T10 := rfl

/-- `emit_atomic_cmp_exch_with_rax` has C return type `T10`. -/
theorem fn_emit_atomic_cmp_exch_with_rax_ret : (fn_emit_atomic_cmp_exch_with_rax).fnReturn = T10 := rfl

/-- `emit_atomic_exchange` has C return type `T10`. -/
theorem fn_emit_atomic_exchange_ret : (fn_emit_atomic_exchange).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_alu` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_alu_ret : (fn_emit_atomic_fetch_alu).fnReturn = T10 := rfl

/-- `emit_atomic_add64` has C return type `T10`. -/
theorem fn_emit_atomic_add64_ret : (fn_emit_atomic_add64).fnReturn = T10 := rfl

/-- `emit_atomic_add32` has C return type `T10`. -/
theorem fn_emit_atomic_add32_ret : (fn_emit_atomic_add32).fnReturn = T10 := rfl

/-- `emit_atomic_and64` has C return type `T10`. -/
theorem fn_emit_atomic_and64_ret : (fn_emit_atomic_and64).fnReturn = T10 := rfl

/-- `emit_atomic_and32` has C return type `T10`. -/
theorem fn_emit_atomic_and32_ret : (fn_emit_atomic_and32).fnReturn = T10 := rfl

/-- `emit_atomic_or64` has C return type `T10`. -/
theorem fn_emit_atomic_or64_ret : (fn_emit_atomic_or64).fnReturn = T10 := rfl

/-- `emit_atomic_or32` has C return type `T10`. -/
theorem fn_emit_atomic_or32_ret : (fn_emit_atomic_or32).fnReturn = T10 := rfl

/-- `emit_atomic_xor64` has C return type `T10`. -/
theorem fn_emit_atomic_xor64_ret : (fn_emit_atomic_xor64).fnReturn = T10 := rfl

/-- `emit_atomic_xor32` has C return type `T10`. -/
theorem fn_emit_atomic_xor32_ret : (fn_emit_atomic_xor32).fnReturn = T10 := rfl

/-- `emit_atomic_compare_exchange64` has C return type `T10`. -/
theorem fn_emit_atomic_compare_exchange64_ret : (fn_emit_atomic_compare_exchange64).fnReturn = T10 := rfl

/-- `emit_atomic_compare_exchange32` has C return type `T10`. -/
theorem fn_emit_atomic_compare_exchange32_ret : (fn_emit_atomic_compare_exchange32).fnReturn = T10 := rfl

/-- `emit_atomic_exchange64` has C return type `T10`. -/
theorem fn_emit_atomic_exchange64_ret : (fn_emit_atomic_exchange64).fnReturn = T10 := rfl

/-- `emit_atomic_exchange32` has C return type `T10`. -/
theorem fn_emit_atomic_exchange32_ret : (fn_emit_atomic_exchange32).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_add64` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_add64_ret : (fn_emit_atomic_fetch_add64).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_add32` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_add32_ret : (fn_emit_atomic_fetch_add32).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_and64` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_and64_ret : (fn_emit_atomic_fetch_and64).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_and32` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_and32_ret : (fn_emit_atomic_fetch_and32).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_or64` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_or64_ret : (fn_emit_atomic_fetch_or64).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_or32` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_or32_ret : (fn_emit_atomic_fetch_or32).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_xor64` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_xor64_ret : (fn_emit_atomic_fetch_xor64).fnReturn = T10 := rfl

/-- `emit_atomic_fetch_xor32` has C return type `T10`. -/
theorem fn_emit_atomic_fetch_xor32_ret : (fn_emit_atomic_fetch_xor32).fnReturn = T10 := rfl

/-- `emit_muldivmod` has C return type `T10`. -/
theorem fn_emit_muldivmod_ret : (fn_emit_muldivmod).fnReturn = T10 := rfl

/-- `emit_local_call` has C return type `T10`. -/
theorem fn_emit_local_call_ret : (fn_emit_local_call).fnReturn = T10 := rfl

/-- `emit_dispatched_external_helper_address` has C return type `T20`. -/
theorem fn_emit_dispatched_external_helper_address_ret : (fn_emit_dispatched_external_helper_address).fnReturn = T20 := rfl

/-- `emit_helper_table` has C return type `T20`. -/
theorem fn_emit_helper_table_ret : (fn_emit_helper_table).fnReturn = T20 := rfl

/-- `emit_retpoline` has C return type `T20`. -/
theorem fn_emit_retpoline_ret : (fn_emit_retpoline).fnReturn = T20 := rfl

/-- `ubpf_set_register_offset` has C return type `T10`. -/
theorem fn_ubpf_set_register_offset_ret : (fn_ubpf_set_register_offset).fnReturn = T10 := rfl

/-- `translate` has C return type `T0`. -/
theorem fn_translate_ret : (fn_translate).fnReturn = T0 := rfl

/-- `resolve_patchable_relatives` has C return type `T21`. -/
theorem fn_resolve_patchable_relatives_ret : (fn_resolve_patchable_relatives).fnReturn = T21 := rfl

/-- `ubpf_translate_x86_64` has C return type `T10`. -/
theorem fn_ubpf_translate_x86_64_ret : (fn_ubpf_translate_x86_64).fnReturn = T10 := rfl

/-- `ubpf_jit_update_dispatcher_x86_64` has C return type `T21`. -/
theorem fn_ubpf_jit_update_dispatcher_x86_64_ret : (fn_ubpf_jit_update_dispatcher_x86_64).fnReturn = T21 := rfl

/-- `ubpf_jit_update_helper_x86_64` has C return type `T21`. -/
theorem fn_ubpf_jit_update_helper_x86_64_ret : (fn_ubpf_jit_update_helper_x86_64).fnReturn = T21 := rfl

end UbpfVerify.KleanProofs.X86
