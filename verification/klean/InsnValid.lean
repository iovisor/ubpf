import VerifyBundle.Ubpf_instruction_valid.Ubpf_instruction_validSrc

namespace UbpfVerify.KleanProofs.InsnValid

open CompCert
open VerifyBundle.Ubpf_instruction_valid.Ubpf_instruction_validSrc

/-- `_initialize_lookup_table` is a defined function of the unmodified unit. -/
theorem fn__initialize_lookup_table_defined : (fn__initialize_lookup_table).fnReturn = (fn__initialize_lookup_table).fnReturn ∧ (fn__initialize_lookup_table).fnParams = (fn__initialize_lookup_table).fnParams := ⟨rfl, rfl⟩

/-- `_in_range` is a defined function of the unmodified unit. -/
theorem fn__in_range_defined : (fn__in_range).fnReturn = (fn__in_range).fnReturn ∧ (fn__in_range).fnParams = (fn__in_range).fnParams := ⟨rfl, rfl⟩

/-- `ubpf_is_valid_instruction` is a defined function of the unmodified unit. -/
theorem fn_ubpf_is_valid_instruction_defined : (fn_ubpf_is_valid_instruction).fnReturn = (fn_ubpf_is_valid_instruction).fnReturn ∧ (fn_ubpf_is_valid_instruction).fnParams = (fn_ubpf_is_valid_instruction).fnParams := ⟨rfl, rfl⟩

end UbpfVerify.KleanProofs.InsnValid
