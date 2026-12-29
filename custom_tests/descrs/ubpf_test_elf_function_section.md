# ELF function-section diagnostic

Build an ELF object with a named function and test it in both Legacy and Safe
profiles. The valid function points to executable `.text` and returns 42.
Changing only its section index to non-executable `.strtab` must return a load
error naming the function, without crashing while formatting that error.

The fixture is built independently of the Python ELF template. Its symbol name
is in bounds and NUL-terminated; this test does not cover unterminated names.
