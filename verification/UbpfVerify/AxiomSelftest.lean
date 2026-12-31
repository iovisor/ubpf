import UbpfVerify.AxiomGate

namespace UbpfVerify.Selftest

/-- Normal proof: should be accepted. -/
theorem ok_proof : 1 + 1 = 2 := rfl

/-- Violation 1: an extra axiom. -/
axiom bad_axiom : False

theorem bad_uses_axiom : False := bad_axiom

/-- Violation 2: `sorry`. -/
theorem bad_uses_sorry : 1 = 2 := by sorry

/-- Violation 3: `native_decide` (adds `Lean.ofReduceBool`). -/
theorem bad_uses_native : (2 ^ 10 == 1024) = true := by native_decide

end UbpfVerify.Selftest
