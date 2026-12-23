# ELF relocation validation

Check both execution profiles using an independently generated ELF with a local
call relocation at offset zero. Cover valid modern and legacy call relocations,
invalid section indices for relocation targets, symbol tables and functions,
invalid string-table links, out-of-range and unaligned relocation offsets, and
unsupported executable relocation types. Relocations targeting a non-executable
section remain ignored. Successful controls must execute and return 42.
