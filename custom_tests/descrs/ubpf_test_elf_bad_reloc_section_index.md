## Test Description

This custom test verifies that the ELF loader rejects malformed relocation
section header indexes (`sh_info` and `sh_link`) and local-call relocation
symbol section indexes (`st_shndx`), including 32-bit unsigned values such as
`0xFFFFFFFF` that become negative if narrowed to signed `int`.

### Expected Behavior

`ubpf_load_elf_ex` returns an error for every malformed ELF object without
out-of-bounds reads under AddressSanitizer.
