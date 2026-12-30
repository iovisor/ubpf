// Copyright (c) uBPF contributors
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

extern "C"
{
#include "ubpf.h"
}

#include "ubpf_custom_test_support.h"

#if defined(UBPF_HAS_ELF_H)

static std::vector<uint8_t>
build_reloc_elf(uint32_t rel_sh_link, uint32_t rel_sh_info, uint16_t target_sym_shndx)
{
    auto u16 = [](std::vector<uint8_t>& v, uint16_t x) {
        v.push_back(x & 0xff);
        v.push_back((x >> 8) & 0xff);
    };
    auto u32 = [](std::vector<uint8_t>& v, uint32_t x) {
        for (int i = 0; i < 4; i++) {
            v.push_back((x >> (8 * i)) & 0xff);
        }
    };
    auto u64 = [](std::vector<uint8_t>& v, uint64_t x) {
        for (int i = 0; i < 8; i++) {
            v.push_back((x >> (8 * i)) & 0xff);
        }
    };
    auto insn = [](std::vector<uint8_t>& v, uint8_t op, uint8_t dst, uint8_t src, int16_t off, int32_t imm) {
        v.push_back(op);
        v.push_back((uint8_t)((src << 4) | (dst & 0xf)));
        v.push_back(off & 0xff);
        v.push_back((off >> 8) & 0xff);
        for (int i = 0; i < 4; i++) {
            v.push_back(((uint32_t)imm >> (8 * i)) & 0xff);
        }
    };

    // Executable section "prog" (index 1): local call + exit
    std::vector<uint8_t> text;
    insn(text, 0x85, 0, 1, 0, 0);
    insn(text, 0x95, 0, 0, 0, 0);

    // String table (index 2)
    std::string strt;
    strt.push_back('\0');
    auto add_str = [&](const char* s) {
        size_t off = strt.size();
        strt += s;
        strt.push_back('\0');
        return (uint32_t)off;
    };
    uint32_t n_prog = add_str("prog");
    uint32_t n_strtab = add_str(".strtab");
    uint32_t n_symtab = add_str(".symtab");
    uint32_t n_rel = add_str(".relprog");
    uint32_t n_entry = add_str("entry");
    uint32_t n_target = add_str("target");
    while (strt.size() % 8 != 0) {
        strt.push_back('\0');
    }

    // Symbol table (index 3): null, entry (STT_FUNC in prog), target (STT_NOTYPE with target_sym_shndx)
    std::vector<uint8_t> sym;
    auto add_sym = [&](uint32_t name, uint8_t info, uint16_t shndx, uint64_t val, uint64_t size) {
        u32(sym, name);
        sym.push_back(info);
        sym.push_back(0);
        u16(sym, shndx);
        u64(sym, val);
        u64(sym, size);
    };
    add_sym(0, 0, 0, 0, 0);
    add_sym(n_entry, (1 << 4) | 2, 1, 0, text.size()); // STB_GLOBAL | STT_FUNC
    add_sym(n_target, (0 << 4) | 0, target_sym_shndx, 0, 0);

    // Relocation section (index 4): one R_BPF_64_32 (type 10) targeting sym index 2 at offset 0
    std::vector<uint8_t> rel;
    u64(rel, 0);
    u64(rel, (2ULL << 32) | 10ULL);

    const uint64_t ehsize = 64, shsize = 64, nsh = 5;
    uint64_t off = ehsize;
    uint64_t text_off = off;
    off += text.size();
    uint64_t strt_off = off;
    off += strt.size();
    uint64_t sym_off = off;
    off += sym.size();
    uint64_t rel_off = off;
    off += rel.size();
    uint64_t pad = (8 - (off % 8)) % 8;
    off += pad;
    uint64_t shoff = off;

    std::vector<uint8_t> elf;
    elf.push_back(0x7f);
    elf.push_back('E');
    elf.push_back('L');
    elf.push_back('F');
    elf.push_back(2);
    elf.push_back(1);
    elf.push_back(1);
    elf.push_back(0);
    for (int i = 0; i < 8; i++) {
        elf.push_back(0);
    }
    u16(elf, 1);      // ET_REL
    u16(elf, 247);    // EM_BPF
    u32(elf, 1);      // EV_CURRENT
    u64(elf, 0);      // e_entry
    u64(elf, 0);      // e_phoff
    u64(elf, shoff);  // e_shoff
    u32(elf, 0);      // e_flags
    u16(elf, ehsize); // e_ehsize
    u16(elf, 0);
    u16(elf, 0);
    u16(elf, shsize);
    u16(elf, nsh);
    u16(elf, 2); // e_shstrndx -> .strtab

    elf.insert(elf.end(), text.begin(), text.end());
    elf.insert(elf.end(), strt.begin(), strt.end());
    elf.insert(elf.end(), sym.begin(), sym.end());
    elf.insert(elf.end(), rel.begin(), rel.end());
    for (uint64_t i = 0; i < pad; i++) {
        elf.push_back(0);
    }

    auto add_shdr = [&](uint32_t name,
                        uint32_t type,
                        uint64_t flags,
                        uint64_t addr,
                        uint64_t offset,
                        uint64_t size,
                        uint32_t link,
                        uint32_t info,
                        uint64_t align,
                        uint64_t entsize) {
        u32(elf, name);
        u32(elf, type);
        u64(elf, flags);
        u64(elf, addr);
        u64(elf, offset);
        u64(elf, size);
        u32(elf, link);
        u32(elf, info);
        u64(elf, align);
        u64(elf, entsize);
    };

    add_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);                                         // 0: NULL
    add_shdr(n_prog, 1, 0x2 | 0x4, 0, text_off, text.size(), 0, 0, 8, 0);           // 1: prog
    add_shdr(n_strtab, 3, 0, 0, strt_off, strt.size(), 0, 0, 1, 0);                 // 2: .strtab
    add_shdr(n_symtab, 2, 0, 0, sym_off, sym.size(), 2, 1, 8, 24);                  // 3: .symtab
    add_shdr(n_rel, 9, 0, 0, rel_off, rel.size(), rel_sh_link, rel_sh_info, 8, 16); // 4: SHT_REL

    return elf;
}

static bool
expect_load_error(const char* label, const std::vector<uint8_t>& elf)
{
    std::unique_ptr<ubpf_vm, decltype(&ubpf_destroy)> vm(ubpf_create(), ubpf_destroy);
    if (!vm) {
        std::cerr << label << ": failed to create VM\n";
        return false;
    }

    char* errmsg = nullptr;
    int rv = ubpf_load_elf_ex(vm.get(), elf.data(), elf.size(), "entry", &errmsg);
    if (rv >= 0) {
        std::cerr << label << ": unexpectedly succeeded\n";
        free(errmsg);
        return false;
    }
    if (!errmsg) {
        std::cerr << label << ": failed without error message\n";
        return false;
    }
    free(errmsg);
    return true;
}

int
main(int, char**)
{
    // sh_info = 0xFFFFFFFF (negative when narrowed to int)
    if (!expect_load_error("sh_info=0xFFFFFFFF", build_reloc_elf(3, 0xFFFFFFFFu, 1))) {
        return 1;
    }
    // sh_link = 0xFFFFFFFF (negative when narrowed to int) with valid sh_info
    if (!expect_load_error("sh_link=0xFFFFFFFF", build_reloc_elf(0xFFFFFFFFu, 1, 1))) {
        return 1;
    }
    // sh_info == section_count
    if (!expect_load_error("sh_info==section_count", build_reloc_elf(3, 5, 1))) {
        return 1;
    }
    // sh_link == section_count
    if (!expect_load_error("sh_link==section_count", build_reloc_elf(5, 1, 1))) {
        return 1;
    }
    // local-call relocation symbol with st_shndx == section_count
    if (!expect_load_error("target st_shndx==section_count", build_reloc_elf(3, 1, 5))) {
        return 1;
    }

    std::cout << "PASS\n";
    return 0;
}

#else

int
main(int, char**)
{
    std::cout << "SKIP: ELF loader not built (no <elf.h> support)\n";
    return 0;
}

#endif
