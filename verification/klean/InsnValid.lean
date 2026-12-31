import VerifyBundle.Ubpf_instruction_valid.Ubpf_instruction_validSrc

namespace UbpfVerify.KleanProofs.InsnValid

open CompCert
open VerifyBundle.Ubpf_instruction_valid.Ubpf_instruction_validSrc

/-- `_initialize_lookup_table` has C return type `T6`. -/
theorem fn__initialize_lookup_table_ret : (fn__initialize_lookup_table).fnReturn = T6 := rfl

/-- `_in_range` has C return type `T19`. -/
theorem fn__in_range_ret : (fn__in_range).fnReturn = T19 := rfl

/-- `ubpf_is_valid_instruction` has C return type `T19`. -/
theorem fn_ubpf_is_valid_instruction_ret : (fn_ubpf_is_valid_instruction).fnReturn = T19 := rfl

end UbpfVerify.KleanProofs.InsnValid
