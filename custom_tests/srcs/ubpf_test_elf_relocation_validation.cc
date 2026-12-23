// Copyright (c) uBPF contributors
// SPDX-License-Identifier: Apache-2.0

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <iterator>
#include <memory>
#include <vector>

extern "C"
{
#include "ubpf.h"
}

#if defined(UBPF_HAS_ELF_H)

// Little-endian ELF64 with null, .text, .strtab, and .symtab sections.
// Entry calls a second local function through a relocation at offset zero.
static std::vector<uint8_t>
build_elf(
    uint32_t string_table,
    uint64_t relocation_offset,
    uint32_t relocation_type,
    uint32_t relocation_section,
    uint16_t callee_section,
    uint32_t symbol_table)
{
    std::vector<uint8_t> elf;
    auto put = [&](uint64_t value, unsigned bytes) {
        for (unsigned i = 0; i < bytes; i++) {
            elf.push_back(static_cast<uint8_t>(value >> (8 * i)));
        }
    };
    const uint8_t ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const char strings[] = "\0.text\0.strtab\0.symtab\0.rel\0entry\0callee";
    const uint8_t text[] = {0x85, 0x10, 0, 0, 1,  0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0,
                            0xb7, 0,    0, 0, 42, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0};
    const uint64_t text_offset = 64 + 5 * 64;
    const uint64_t strings_offset = text_offset + sizeof(text);
    const uint64_t symbols_offset = (strings_offset + sizeof(strings) + 7) & ~uint64_t{7};

    elf.insert(elf.end(), std::begin(ident), std::end(ident));
    put(1, 2);   // ET_REL
    put(247, 2); // EM_BPF
    put(1, 4);   // EV_CURRENT
    put(0, 8);   // entry
    put(0, 8);   // program headers
    put(64, 8);  // section headers
    put(0, 4);   // flags
    put(64, 2);  // ELF header size
    put(0, 2);   // program header size
    put(0, 2);   // program header count
    put(64, 2);  // section header size
    put(5, 2);   // section count
    put(2, 2);   // section-name string table

    auto section = [&](uint32_t name,
                       uint32_t type,
                       uint64_t flags,
                       uint64_t offset,
                       uint64_t size,
                       uint32_t link,
                       uint32_t info,
                       uint64_t alignment,
                       uint64_t entry_size) {
        put(name, 4);
        put(type, 4);
        put(flags, 8);
        put(0, 8);
        put(offset, 8);
        put(size, 8);
        put(link, 4);
        put(info, 4);
        put(alignment, 8);
        put(entry_size, 8);
    };
    section(0, 0, 0, 0, 0, 0, 0, 0, 0);
    section(1, 1, 6, text_offset, sizeof(text), 0, 0, 8, 0);
    section(7, 3, 0, strings_offset, sizeof(strings), 0, 0, 1, 0);
    section(15, 2, 0, symbols_offset, 72, string_table, 1, 8, 24);
    section(23, 9, 0, symbols_offset + 72, 16, symbol_table, relocation_section, 8, 16);
    elf.insert(elf.end(), std::begin(text), std::end(text));
    elf.insert(elf.end(), std::begin(strings), std::end(strings));
    elf.resize(symbols_offset + 24, 0); // Alignment padding and null symbol.
    put(28, 4);                         // "entry" in the string table.
    put(0x12, 1);                       // STB_GLOBAL / STT_FUNC
    put(0, 1);
    put(1, 2);
    put(0, 8);
    put(16, 8);
    put(34, 4); // "callee"
    put(0x12, 1);
    put(0, 1);
    put(callee_section, 2);
    put(16, 8);
    put(16, 8);
    put(relocation_offset, 8);
    put((uint64_t{2} << 32) | relocation_type, 8);
    return elf;
}

int
main()
{
    struct test_case
    {
        const char* name;
        uint32_t string_table;
        uint64_t offset;
        uint32_t type;
        uint32_t target_section;
        const char* error;
        uint16_t callee_section = 1;
        uint32_t symbol_table = 3;
    };
    const test_case cases[] = {
        {"valid", 2, 0, 10, 1, nullptr},
        {"legacy relocation", 2, 0, 2, 1, nullptr},
        {"target section at end", 2, 0, 10, 5, "bad relocation target section index"},
        {"target section beyond end", 2, 0, 10, UINT32_MAX, "bad relocation target section index"},
        {"symbol table beyond end", 2, 0, 10, 1, "bad symbol table section index", 1, UINT32_MAX},
        {"callee section at end", 2, 0, 10, 1, "a function symbol contained a bad section index", 5},
        {"string table beyond end", 30, 0, 10, 1, "bad string table section index"},
        {"string table at end", 5, 0, 10, 1, "bad string table section index"},
        {"string table wrong type", 1, 0, 10, 1, "bad string table section index"},
        {"offset beyond end", 2, 500, 10, 1, "bad relocation offset"},
        {"offset at end", 2, 32, 10, 1, "bad relocation offset"},
        {"offset overflow", 2, UINT64_MAX, 10, 1, "bad relocation offset"},
        {"unaligned offset", 2, 1, 10, 1, "bad relocation offset"},
        {"unsupported type", 2, 0, 3, 1, "bad relocation type 3"},
        {"non-executable relocation ignored", 2, 0, 3, 2, nullptr},
    };
    int failures = 0;
    const auto profiles = {UBPF_EXECUTION_PROFILE_LEGACY, UBPF_EXECUTION_PROFILE_SAFE};
    for (auto profile : profiles) {
        for (const auto& test : cases) {
            std::unique_ptr<ubpf_vm, decltype(&ubpf_destroy)> vm(ubpf_create(), ubpf_destroy);
            if (!vm || ubpf_set_execution_profile(vm.get(), profile) != 0) {
                std::cerr << "Failed to create/configure VM\n";
                return 1;
            }
            auto elf = build_elf(
                test.string_table, test.offset, test.type, test.target_section, test.callee_section, test.symbol_table);
            char* errmsg = nullptr;
            int status = ubpf_load_elf(vm.get(), elf.data(), elf.size(), &errmsg);
            bool expected = test.error ? status < 0 && errmsg && std::strcmp(errmsg, test.error) == 0 : status == 0;
            if (!expected) {
                std::cerr << test.name << ": unexpected load result: " << status << ", " << (errmsg ? errmsg : "(null)")
                          << "\n";
                failures++;
            }
            std::free(errmsg);
            if (expected && !test.error) {
                uint64_t result = 0;
                if (ubpf_exec(vm.get(), nullptr, 0, &result) != 0 || result != 42) {
                    std::cerr << test.name << ": valid control did not return 42\n";
                    failures++;
                }
            }
        }
    }
    if (failures) {
        return 1;
    }
    std::cout << "PASS: " << std::size(cases) * profiles.size() << " relocation checks\n";
    return 0;
}

#else

int
main()
{
    std::cout << "SKIP: ELF loader not built\n";
    return 0;
}

#endif
