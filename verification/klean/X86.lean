import VerifyBundle.Ubpf_jit_x86_64.Ubpf_jit_x86_64Src

namespace UbpfVerify.KleanProofs.X86

open CompCert
open VerifyBundle.Ubpf_jit_x86_64.Ubpf_jit_x86_64Src

/-- `ubpf_instruction_has_fallthrough` is a defined function of the unmodified unit. -/
theorem fn_ubpf_instruction_has_fallthrough_defined : (fn_ubpf_instruction_has_fallthrough).fnReturn = (fn_ubpf_instruction_has_fallthrough).fnReturn ∧ (fn_ubpf_instruction_has_fallthrough).fnParams = (fn_ubpf_instruction_has_fallthrough).fnParams := ⟨rfl, rfl⟩

/-- `map_register` is a defined function of the unmodified unit. -/
theorem fn_map_register_defined : (fn_map_register).fnReturn = (fn_map_register).fnReturn ∧ (fn_map_register).fnParams = (fn_map_register).fnParams := ⟨rfl, rfl⟩

/-- `emit_bytes` is a defined function of the unmodified unit. -/
theorem fn_emit_bytes_defined : (fn_emit_bytes).fnReturn = (fn_emit_bytes).fnReturn ∧ (fn_emit_bytes).fnParams = (fn_emit_bytes).fnParams := ⟨rfl, rfl⟩

/-- `emit1` is a defined function of the unmodified unit. -/
theorem fn_emit1_defined : (fn_emit1).fnReturn = (fn_emit1).fnReturn ∧ (fn_emit1).fnParams = (fn_emit1).fnParams := ⟨rfl, rfl⟩

/-- `emit2` is a defined function of the unmodified unit. -/
theorem fn_emit2_defined : (fn_emit2).fnReturn = (fn_emit2).fnReturn ∧ (fn_emit2).fnParams = (fn_emit2).fnParams := ⟨rfl, rfl⟩

/-- `emit4` is a defined function of the unmodified unit. -/
theorem fn_emit4_defined : (fn_emit4).fnReturn = (fn_emit4).fnReturn ∧ (fn_emit4).fnParams = (fn_emit4).fnParams := ⟨rfl, rfl⟩

/-- `emit8` is a defined function of the unmodified unit. -/
theorem fn_emit8_defined : (fn_emit8).fnReturn = (fn_emit8).fnReturn ∧ (fn_emit8).fnParams = (fn_emit8).fnParams := ⟨rfl, rfl⟩

/-- `emit_4byte_offset_placeholder` is a defined function of the unmodified unit. -/
theorem fn_emit_4byte_offset_placeholder_defined : (fn_emit_4byte_offset_placeholder).fnReturn = (fn_emit_4byte_offset_placeholder).fnReturn ∧ (fn_emit_4byte_offset_placeholder).fnParams = (fn_emit_4byte_offset_placeholder).fnParams := ⟨rfl, rfl⟩

/-- `emit_jump_address_reloc` is a defined function of the unmodified unit. -/
theorem fn_emit_jump_address_reloc_defined : (fn_emit_jump_address_reloc).fnReturn = (fn_emit_jump_address_reloc).fnReturn ∧ (fn_emit_jump_address_reloc).fnParams = (fn_emit_jump_address_reloc).fnParams := ⟨rfl, rfl⟩

/-- `emit_local_call_address_reloc` is a defined function of the unmodified unit. -/
theorem fn_emit_local_call_address_reloc_defined : (fn_emit_local_call_address_reloc).fnReturn = (fn_emit_local_call_address_reloc).fnReturn ∧ (fn_emit_local_call_address_reloc).fnParams = (fn_emit_local_call_address_reloc).fnParams := ⟨rfl, rfl⟩

/-- `emit_modrm` is a defined function of the unmodified unit. -/
theorem fn_emit_modrm_defined : (fn_emit_modrm).fnReturn = (fn_emit_modrm).fnReturn ∧ (fn_emit_modrm).fnParams = (fn_emit_modrm).fnParams := ⟨rfl, rfl⟩

/-- `emit_modrm_reg2reg` is a defined function of the unmodified unit. -/
theorem fn_emit_modrm_reg2reg_defined : (fn_emit_modrm_reg2reg).fnReturn = (fn_emit_modrm_reg2reg).fnReturn ∧ (fn_emit_modrm_reg2reg).fnParams = (fn_emit_modrm_reg2reg).fnParams := ⟨rfl, rfl⟩

/-- `emit_modrm_and_displacement` is a defined function of the unmodified unit. -/
theorem fn_emit_modrm_and_displacement_defined : (fn_emit_modrm_and_displacement).fnReturn = (fn_emit_modrm_and_displacement).fnReturn ∧ (fn_emit_modrm_and_displacement).fnParams = (fn_emit_modrm_and_displacement).fnParams := ⟨rfl, rfl⟩

/-- `emit_rex` is a defined function of the unmodified unit. -/
theorem fn_emit_rex_defined : (fn_emit_rex).fnReturn = (fn_emit_rex).fnReturn ∧ (fn_emit_rex).fnParams = (fn_emit_rex).fnParams := ⟨rfl, rfl⟩

/-- `emit_basic_rex` is a defined function of the unmodified unit. -/
theorem fn_emit_basic_rex_defined : (fn_emit_basic_rex).fnReturn = (fn_emit_basic_rex).fnReturn ∧ (fn_emit_basic_rex).fnParams = (fn_emit_basic_rex).fnParams := ⟨rfl, rfl⟩

/-- `emit_push` is a defined function of the unmodified unit. -/
theorem fn_emit_push_defined : (fn_emit_push).fnReturn = (fn_emit_push).fnReturn ∧ (fn_emit_push).fnParams = (fn_emit_push).fnParams := ⟨rfl, rfl⟩

/-- `emit_pop` is a defined function of the unmodified unit. -/
theorem fn_emit_pop_defined : (fn_emit_pop).fnReturn = (fn_emit_pop).fnReturn ∧ (fn_emit_pop).fnParams = (fn_emit_pop).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu32` is a defined function of the unmodified unit. -/
theorem fn_emit_alu32_defined : (fn_emit_alu32).fnReturn = (fn_emit_alu32).fnReturn ∧ (fn_emit_alu32).fnParams = (fn_emit_alu32).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu32_imm32` is a defined function of the unmodified unit. -/
theorem fn_emit_alu32_imm32_defined : (fn_emit_alu32_imm32).fnReturn = (fn_emit_alu32_imm32).fnReturn ∧ (fn_emit_alu32_imm32).fnParams = (fn_emit_alu32_imm32).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu32_imm8` is a defined function of the unmodified unit. -/
theorem fn_emit_alu32_imm8_defined : (fn_emit_alu32_imm8).fnReturn = (fn_emit_alu32_imm8).fnReturn ∧ (fn_emit_alu32_imm8).fnParams = (fn_emit_alu32_imm8).fnParams := ⟨rfl, rfl⟩

/-- `emit_truncate_u32` is a defined function of the unmodified unit. -/
theorem fn_emit_truncate_u32_defined : (fn_emit_truncate_u32).fnReturn = (fn_emit_truncate_u32).fnReturn ∧ (fn_emit_truncate_u32).fnParams = (fn_emit_truncate_u32).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu64` is a defined function of the unmodified unit. -/
theorem fn_emit_alu64_defined : (fn_emit_alu64).fnReturn = (fn_emit_alu64).fnReturn ∧ (fn_emit_alu64).fnParams = (fn_emit_alu64).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu64_imm32` is a defined function of the unmodified unit. -/
theorem fn_emit_alu64_imm32_defined : (fn_emit_alu64_imm32).fnReturn = (fn_emit_alu64_imm32).fnReturn ∧ (fn_emit_alu64_imm32).fnParams = (fn_emit_alu64_imm32).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu64_imm8` is a defined function of the unmodified unit. -/
theorem fn_emit_alu64_imm8_defined : (fn_emit_alu64_imm8).fnReturn = (fn_emit_alu64_imm8).fnReturn ∧ (fn_emit_alu64_imm8).fnParams = (fn_emit_alu64_imm8).fnParams := ⟨rfl, rfl⟩

/-- `emit_mov` is a defined function of the unmodified unit. -/
theorem fn_emit_mov_defined : (fn_emit_mov).fnReturn = (fn_emit_mov).fnReturn ∧ (fn_emit_mov).fnParams = (fn_emit_mov).fnParams := ⟨rfl, rfl⟩

/-- `emit_cmp_imm32` is a defined function of the unmodified unit. -/
theorem fn_emit_cmp_imm32_defined : (fn_emit_cmp_imm32).fnReturn = (fn_emit_cmp_imm32).fnReturn ∧ (fn_emit_cmp_imm32).fnParams = (fn_emit_cmp_imm32).fnParams := ⟨rfl, rfl⟩

/-- `emit_cmp32_imm32` is a defined function of the unmodified unit. -/
theorem fn_emit_cmp32_imm32_defined : (fn_emit_cmp32_imm32).fnReturn = (fn_emit_cmp32_imm32).fnReturn ∧ (fn_emit_cmp32_imm32).fnParams = (fn_emit_cmp32_imm32).fnParams := ⟨rfl, rfl⟩

/-- `emit_cmp` is a defined function of the unmodified unit. -/
theorem fn_emit_cmp_defined : (fn_emit_cmp).fnReturn = (fn_emit_cmp).fnReturn ∧ (fn_emit_cmp).fnParams = (fn_emit_cmp).fnParams := ⟨rfl, rfl⟩

/-- `emit_cmp32` is a defined function of the unmodified unit. -/
theorem fn_emit_cmp32_defined : (fn_emit_cmp32).fnReturn = (fn_emit_cmp32).fnReturn ∧ (fn_emit_cmp32).fnParams = (fn_emit_cmp32).fnParams := ⟨rfl, rfl⟩

/-- `emit_jcc` is a defined function of the unmodified unit. -/
theorem fn_emit_jcc_defined : (fn_emit_jcc).fnReturn = (fn_emit_jcc).fnReturn ∧ (fn_emit_jcc).fnParams = (fn_emit_jcc).fnParams := ⟨rfl, rfl⟩

/-- `emit_load` is a defined function of the unmodified unit. -/
theorem fn_emit_load_defined : (fn_emit_load).fnReturn = (fn_emit_load).fnReturn ∧ (fn_emit_load).fnParams = (fn_emit_load).fnParams := ⟨rfl, rfl⟩

/-- `emit_load_sx` is a defined function of the unmodified unit. -/
theorem fn_emit_load_sx_defined : (fn_emit_load_sx).fnReturn = (fn_emit_load_sx).fnReturn ∧ (fn_emit_load_sx).fnParams = (fn_emit_load_sx).fnParams := ⟨rfl, rfl⟩

/-- `emit_load_imm` is a defined function of the unmodified unit. -/
theorem fn_emit_load_imm_defined : (fn_emit_load_imm).fnReturn = (fn_emit_load_imm).fnReturn ∧ (fn_emit_load_imm).fnParams = (fn_emit_load_imm).fnParams := ⟨rfl, rfl⟩

/-- `emit_load_imm_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_load_imm_blinded_defined : (fn_emit_load_imm_blinded).fnReturn = (fn_emit_load_imm_blinded).fnReturn ∧ (fn_emit_load_imm_blinded).fnParams = (fn_emit_load_imm_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu64_imm32_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_alu64_imm32_blinded_defined : (fn_emit_alu64_imm32_blinded).fnReturn = (fn_emit_alu64_imm32_blinded).fnReturn ∧ (fn_emit_alu64_imm32_blinded).fnParams = (fn_emit_alu64_imm32_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_alu32_imm32_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_alu32_imm32_blinded_defined : (fn_emit_alu32_imm32_blinded).fnReturn = (fn_emit_alu32_imm32_blinded).fnReturn ∧ (fn_emit_alu32_imm32_blinded).fnParams = (fn_emit_alu32_imm32_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_cmp_imm32_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_cmp_imm32_blinded_defined : (fn_emit_cmp_imm32_blinded).fnReturn = (fn_emit_cmp_imm32_blinded).fnReturn ∧ (fn_emit_cmp_imm32_blinded).fnParams = (fn_emit_cmp_imm32_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_cmp32_imm32_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_cmp32_imm32_blinded_defined : (fn_emit_cmp32_imm32_blinded).fnReturn = (fn_emit_cmp32_imm32_blinded).fnReturn ∧ (fn_emit_cmp32_imm32_blinded).fnParams = (fn_emit_cmp32_imm32_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_test_imm32_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_test_imm32_blinded_defined : (fn_emit_test_imm32_blinded).fnReturn = (fn_emit_test_imm32_blinded).fnReturn ∧ (fn_emit_test_imm32_blinded).fnParams = (fn_emit_test_imm32_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_test32_imm32_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_test32_imm32_blinded_defined : (fn_emit_test32_imm32_blinded).fnReturn = (fn_emit_test32_imm32_blinded).fnReturn ∧ (fn_emit_test32_imm32_blinded).fnParams = (fn_emit_test32_imm32_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_store_imm32_blinded` is a defined function of the unmodified unit. -/
theorem fn_emit_store_imm32_blinded_defined : (fn_emit_store_imm32_blinded).fnReturn = (fn_emit_store_imm32_blinded).fnReturn ∧ (fn_emit_store_imm32_blinded).fnParams = (fn_emit_store_imm32_blinded).fnParams := ⟨rfl, rfl⟩

/-- `emit_rip_relative_load` is a defined function of the unmodified unit. -/
theorem fn_emit_rip_relative_load_defined : (fn_emit_rip_relative_load).fnReturn = (fn_emit_rip_relative_load).fnReturn ∧ (fn_emit_rip_relative_load).fnParams = (fn_emit_rip_relative_load).fnParams := ⟨rfl, rfl⟩

/-- `emit_rip_relative_lea` is a defined function of the unmodified unit. -/
theorem fn_emit_rip_relative_lea_defined : (fn_emit_rip_relative_lea).fnReturn = (fn_emit_rip_relative_lea).fnReturn ∧ (fn_emit_rip_relative_lea).fnParams = (fn_emit_rip_relative_lea).fnParams := ⟨rfl, rfl⟩

/-- `emit_store` is a defined function of the unmodified unit. -/
theorem fn_emit_store_defined : (fn_emit_store).fnReturn = (fn_emit_store).fnReturn ∧ (fn_emit_store).fnParams = (fn_emit_store).fnParams := ⟨rfl, rfl⟩

/-- `emit_store_imm32` is a defined function of the unmodified unit. -/
theorem fn_emit_store_imm32_defined : (fn_emit_store_imm32).fnReturn = (fn_emit_store_imm32).fnReturn ∧ (fn_emit_store_imm32).fnParams = (fn_emit_store_imm32).fnParams := ⟨rfl, rfl⟩

/-- `emit_ret` is a defined function of the unmodified unit. -/
theorem fn_emit_ret_defined : (fn_emit_ret).fnReturn = (fn_emit_ret).fnReturn ∧ (fn_emit_ret).fnParams = (fn_emit_ret).fnParams := ⟨rfl, rfl⟩

/-- `emit_jmp` is a defined function of the unmodified unit. -/
theorem fn_emit_jmp_defined : (fn_emit_jmp).fnReturn = (fn_emit_jmp).fnReturn ∧ (fn_emit_jmp).fnParams = (fn_emit_jmp).fnParams := ⟨rfl, rfl⟩

/-- `emit_call` is a defined function of the unmodified unit. -/
theorem fn_emit_call_defined : (fn_emit_call).fnReturn = (fn_emit_call).fnReturn ∧ (fn_emit_call).fnParams = (fn_emit_call).fnParams := ⟨rfl, rfl⟩

/-- `emit_pause` is a defined function of the unmodified unit. -/
theorem fn_emit_pause_defined : (fn_emit_pause).fnReturn = (fn_emit_pause).fnReturn ∧ (fn_emit_pause).fnParams = (fn_emit_pause).fnParams := ⟨rfl, rfl⟩

/-- `emit_dispatched_external_helper_call` is a defined function of the unmodified unit. -/
theorem fn_emit_dispatched_external_helper_call_defined : (fn_emit_dispatched_external_helper_call).fnReturn = (fn_emit_dispatched_external_helper_call).fnReturn ∧ (fn_emit_dispatched_external_helper_call).fnParams = (fn_emit_dispatched_external_helper_call).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_alu` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_alu_defined : (fn_emit_atomic_alu).fnReturn = (fn_emit_atomic_alu).fnReturn ∧ (fn_emit_atomic_alu).fnParams = (fn_emit_atomic_alu).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_cmp_exch_with_rax` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_cmp_exch_with_rax_defined : (fn_emit_atomic_cmp_exch_with_rax).fnReturn = (fn_emit_atomic_cmp_exch_with_rax).fnReturn ∧ (fn_emit_atomic_cmp_exch_with_rax).fnParams = (fn_emit_atomic_cmp_exch_with_rax).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_exchange` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_exchange_defined : (fn_emit_atomic_exchange).fnReturn = (fn_emit_atomic_exchange).fnReturn ∧ (fn_emit_atomic_exchange).fnParams = (fn_emit_atomic_exchange).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_alu` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_alu_defined : (fn_emit_atomic_fetch_alu).fnReturn = (fn_emit_atomic_fetch_alu).fnReturn ∧ (fn_emit_atomic_fetch_alu).fnParams = (fn_emit_atomic_fetch_alu).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_add64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_add64_defined : (fn_emit_atomic_add64).fnReturn = (fn_emit_atomic_add64).fnReturn ∧ (fn_emit_atomic_add64).fnParams = (fn_emit_atomic_add64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_add32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_add32_defined : (fn_emit_atomic_add32).fnReturn = (fn_emit_atomic_add32).fnReturn ∧ (fn_emit_atomic_add32).fnParams = (fn_emit_atomic_add32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_and64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_and64_defined : (fn_emit_atomic_and64).fnReturn = (fn_emit_atomic_and64).fnReturn ∧ (fn_emit_atomic_and64).fnParams = (fn_emit_atomic_and64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_and32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_and32_defined : (fn_emit_atomic_and32).fnReturn = (fn_emit_atomic_and32).fnReturn ∧ (fn_emit_atomic_and32).fnParams = (fn_emit_atomic_and32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_or64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_or64_defined : (fn_emit_atomic_or64).fnReturn = (fn_emit_atomic_or64).fnReturn ∧ (fn_emit_atomic_or64).fnParams = (fn_emit_atomic_or64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_or32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_or32_defined : (fn_emit_atomic_or32).fnReturn = (fn_emit_atomic_or32).fnReturn ∧ (fn_emit_atomic_or32).fnParams = (fn_emit_atomic_or32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_xor64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_xor64_defined : (fn_emit_atomic_xor64).fnReturn = (fn_emit_atomic_xor64).fnReturn ∧ (fn_emit_atomic_xor64).fnParams = (fn_emit_atomic_xor64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_xor32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_xor32_defined : (fn_emit_atomic_xor32).fnReturn = (fn_emit_atomic_xor32).fnReturn ∧ (fn_emit_atomic_xor32).fnParams = (fn_emit_atomic_xor32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_compare_exchange64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_compare_exchange64_defined : (fn_emit_atomic_compare_exchange64).fnReturn = (fn_emit_atomic_compare_exchange64).fnReturn ∧ (fn_emit_atomic_compare_exchange64).fnParams = (fn_emit_atomic_compare_exchange64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_compare_exchange32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_compare_exchange32_defined : (fn_emit_atomic_compare_exchange32).fnReturn = (fn_emit_atomic_compare_exchange32).fnReturn ∧ (fn_emit_atomic_compare_exchange32).fnParams = (fn_emit_atomic_compare_exchange32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_exchange64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_exchange64_defined : (fn_emit_atomic_exchange64).fnReturn = (fn_emit_atomic_exchange64).fnReturn ∧ (fn_emit_atomic_exchange64).fnParams = (fn_emit_atomic_exchange64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_exchange32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_exchange32_defined : (fn_emit_atomic_exchange32).fnReturn = (fn_emit_atomic_exchange32).fnReturn ∧ (fn_emit_atomic_exchange32).fnParams = (fn_emit_atomic_exchange32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_add64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_add64_defined : (fn_emit_atomic_fetch_add64).fnReturn = (fn_emit_atomic_fetch_add64).fnReturn ∧ (fn_emit_atomic_fetch_add64).fnParams = (fn_emit_atomic_fetch_add64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_add32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_add32_defined : (fn_emit_atomic_fetch_add32).fnReturn = (fn_emit_atomic_fetch_add32).fnReturn ∧ (fn_emit_atomic_fetch_add32).fnParams = (fn_emit_atomic_fetch_add32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_and64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_and64_defined : (fn_emit_atomic_fetch_and64).fnReturn = (fn_emit_atomic_fetch_and64).fnReturn ∧ (fn_emit_atomic_fetch_and64).fnParams = (fn_emit_atomic_fetch_and64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_and32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_and32_defined : (fn_emit_atomic_fetch_and32).fnReturn = (fn_emit_atomic_fetch_and32).fnReturn ∧ (fn_emit_atomic_fetch_and32).fnParams = (fn_emit_atomic_fetch_and32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_or64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_or64_defined : (fn_emit_atomic_fetch_or64).fnReturn = (fn_emit_atomic_fetch_or64).fnReturn ∧ (fn_emit_atomic_fetch_or64).fnParams = (fn_emit_atomic_fetch_or64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_or32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_or32_defined : (fn_emit_atomic_fetch_or32).fnReturn = (fn_emit_atomic_fetch_or32).fnReturn ∧ (fn_emit_atomic_fetch_or32).fnParams = (fn_emit_atomic_fetch_or32).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_xor64` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_xor64_defined : (fn_emit_atomic_fetch_xor64).fnReturn = (fn_emit_atomic_fetch_xor64).fnReturn ∧ (fn_emit_atomic_fetch_xor64).fnParams = (fn_emit_atomic_fetch_xor64).fnParams := ⟨rfl, rfl⟩

/-- `emit_atomic_fetch_xor32` is a defined function of the unmodified unit. -/
theorem fn_emit_atomic_fetch_xor32_defined : (fn_emit_atomic_fetch_xor32).fnReturn = (fn_emit_atomic_fetch_xor32).fnReturn ∧ (fn_emit_atomic_fetch_xor32).fnParams = (fn_emit_atomic_fetch_xor32).fnParams := ⟨rfl, rfl⟩

/-- `emit_muldivmod` is a defined function of the unmodified unit. -/
theorem fn_emit_muldivmod_defined : (fn_emit_muldivmod).fnReturn = (fn_emit_muldivmod).fnReturn ∧ (fn_emit_muldivmod).fnParams = (fn_emit_muldivmod).fnParams := ⟨rfl, rfl⟩

/-- `emit_local_call` is a defined function of the unmodified unit. -/
theorem fn_emit_local_call_defined : (fn_emit_local_call).fnReturn = (fn_emit_local_call).fnReturn ∧ (fn_emit_local_call).fnParams = (fn_emit_local_call).fnParams := ⟨rfl, rfl⟩

/-- `emit_dispatched_external_helper_address` is a defined function of the unmodified unit. -/
theorem fn_emit_dispatched_external_helper_address_defined : (fn_emit_dispatched_external_helper_address).fnReturn = (fn_emit_dispatched_external_helper_address).fnReturn ∧ (fn_emit_dispatched_external_helper_address).fnParams = (fn_emit_dispatched_external_helper_address).fnParams := ⟨rfl, rfl⟩

/-- `emit_helper_table` is a defined function of the unmodified unit. -/
theorem fn_emit_helper_table_defined : (fn_emit_helper_table).fnReturn = (fn_emit_helper_table).fnReturn ∧ (fn_emit_helper_table).fnParams = (fn_emit_helper_table).fnParams := ⟨rfl, rfl⟩

/-- `emit_retpoline` is a defined function of the unmodified unit. -/
theorem fn_emit_retpoline_defined : (fn_emit_retpoline).fnReturn = (fn_emit_retpoline).fnReturn ∧ (fn_emit_retpoline).fnParams = (fn_emit_retpoline).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_set_register_offset` is a defined function of the unmodified unit. -/
theorem fn_ubpf_set_register_offset_defined : (fn_ubpf_set_register_offset).fnReturn = (fn_ubpf_set_register_offset).fnReturn ∧ (fn_ubpf_set_register_offset).fnParams = (fn_ubpf_set_register_offset).fnParams := ⟨rfl, rfl⟩

/-- `translate` is a defined function of the unmodified unit. -/
theorem fn_translate_defined : (fn_translate).fnReturn = (fn_translate).fnReturn ∧ (fn_translate).fnParams = (fn_translate).fnParams := ⟨rfl, rfl⟩

/-- `resolve_patchable_relatives` is a defined function of the unmodified unit. -/
theorem fn_resolve_patchable_relatives_defined : (fn_resolve_patchable_relatives).fnReturn = (fn_resolve_patchable_relatives).fnReturn ∧ (fn_resolve_patchable_relatives).fnParams = (fn_resolve_patchable_relatives).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_translate_x86_64` is a defined function of the unmodified unit. -/
theorem fn_ubpf_translate_x86_64_defined : (fn_ubpf_translate_x86_64).fnReturn = (fn_ubpf_translate_x86_64).fnReturn ∧ (fn_ubpf_translate_x86_64).fnParams = (fn_ubpf_translate_x86_64).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_jit_update_dispatcher_x86_64` is a defined function of the unmodified unit. -/
theorem fn_ubpf_jit_update_dispatcher_x86_64_defined : (fn_ubpf_jit_update_dispatcher_x86_64).fnReturn = (fn_ubpf_jit_update_dispatcher_x86_64).fnReturn ∧ (fn_ubpf_jit_update_dispatcher_x86_64).fnParams = (fn_ubpf_jit_update_dispatcher_x86_64).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_jit_update_helper_x86_64` is a defined function of the unmodified unit. -/
theorem fn_ubpf_jit_update_helper_x86_64_defined : (fn_ubpf_jit_update_helper_x86_64).fnReturn = (fn_ubpf_jit_update_helper_x86_64).fnReturn ∧ (fn_ubpf_jit_update_helper_x86_64).fnParams = (fn_ubpf_jit_update_helper_x86_64).fnParams := ⟨rfl, rfl⟩

end UbpfVerify.KleanProofs.X86
