# Local call register initialization

Check that nested local returns restore the caller's R6–R9 initialization
bits in both interpreter profiles while preserving the return value in R0.
