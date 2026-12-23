// Copyright (c) 2015 Big Switch Networks, Inc
// SPDX-License-Identifier: Apache-2.0

/*
 * Copyright 2015 Big Switch Networks, Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "ebpf.h"
#include <sys/types.h>
#include <ubpf_config.h>

#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdarg.h>
#include <inttypes.h>
#include "ubpf_int.h"

#if defined(UBPF_HAS_ELF_H)
#if defined(UBPF_HAS_ELF_H_COMPAT)
#include <libelf.h>
#else
#include <elf.h>
#endif
#endif

#define MAX_SECTIONS 32

#ifndef EM_BPF
#define EM_BPF 247
#endif

#ifndef R_BPF_64_64
#define R_BPF_64_64 1
#endif

#ifndef R_BPF_64_32
#define R_BPF_64_32 10
#endif

#ifndef R_BPF_64_32_LEGACY
#define R_BPF_64_32_LEGACY 2
#endif

#if defined(UBPF_HAS_ELF_H)

typedef struct _bounds
{
    const void* base;
    uint64_t size;
} bounds;

typedef struct _section
{
    const Elf64_Shdr* shdr;
    const void* data;
    uint64_t size;
} section;

struct relocated_function
{
    const char* name;
    const Elf64_Shdr* shdr;
    const void* native_data;
    const void* linked_data;
    uint64_t native_section_start;
    Elf64_Xword size;
    uint64_t landed;
};

static const void*
bounds_check(bounds* bounds, uint64_t offset, uint64_t size)
{
    if (offset + size > bounds->size || offset + size < offset) {
        return NULL;
    }
    return bounds->base + offset;
}

const int MAIN_SECTION_INDEX = 0;
const int TEXT_SECTION_INDEX = 1;

int
ubpf_load_elf_ex(struct ubpf_vm* vm, const void* elf, size_t elf_size, const char* main_function_name, char** errmsg)
{
    bounds b = {.base = elf, .size = elf_size};
    void* linked_program = NULL;
    int section_count = -1;
    int i;
    uint total_functions = 0;
    int load_success = -1;
    struct relocated_function** relocated_functions = NULL;

    const Elf64_Ehdr* ehdr = bounds_check(&b, 0, sizeof(*ehdr));
    if (!ehdr) {
        *errmsg = ubpf_error("not enough data for ELF header");
        goto error;
    }

    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG)) {
        *errmsg = ubpf_error("wrong magic");
        goto error;
    }

    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        *errmsg = ubpf_error("wrong class");
        goto error;
    }

    if (ehdr->e_ident[EI_DATA] != ELFDATA2LSB) {
        *errmsg = ubpf_error("wrong byte order");
        goto error;
    }

    if (ehdr->e_ident[EI_VERSION] != 1) {
        *errmsg = ubpf_error("wrong version");
        goto error;
    }

    if (ehdr->e_ident[EI_OSABI] != ELFOSABI_NONE) {
        *errmsg = ubpf_error("wrong OS ABI");
        goto error;
    }

    if (ehdr->e_type != ET_REL) {
        *errmsg = ubpf_error("wrong type, expected relocatable");
        goto error;
    }

    if (ehdr->e_machine != EM_NONE && ehdr->e_machine != EM_BPF) {
        *errmsg = ubpf_error("wrong machine, expected none or BPF, got %d", ehdr->e_machine);
        goto error;
    }

    if (ehdr->e_shnum > MAX_SECTIONS) {
        *errmsg = ubpf_error("too many sections");
        goto error;
    }

    section_count = ehdr->e_shnum;

    /* Parse section headers into an array */
    section sections[MAX_SECTIONS];
    uint64_t current_section_header_offset = ehdr->e_shoff;
    for (i = 0; i < section_count; i++) {
        const Elf64_Shdr* shdr = bounds_check(&b, current_section_header_offset, sizeof(Elf64_Ehdr*));
        if (!shdr) {
            *errmsg = ubpf_error("bad section header offset or size");
            goto error;
        }
        current_section_header_offset += ehdr->e_shentsize;

        const void* data = bounds_check(&b, shdr->sh_offset, shdr->sh_size);
        if (!data) {
            *errmsg = ubpf_error("bad section offset or size");
            goto error;
        }

        sections[i].shdr = shdr;
        sections[i].data = data;
        sections[i].size = shdr->sh_size;
    }

    const char* strtab_data = NULL;
    int strtab_size = 0;
    for (i = 0; i < section_count; i++) {
        const Elf64_Shdr* shdr = sections[i].shdr;
        if (shdr->sh_type == SHT_STRTAB) {
            strtab_data = sections[i].data;
            strtab_size = sections[i].size;
            break;
        }
    }

    if (!strtab_data) {
        *errmsg = ubpf_error("could not find the string table in the elf file");
        goto error;
    }

    Elf64_Sym* symbols = NULL;
    int symtab_size = 0;
    for (i = 0; i < section_count; i++) {
        const Elf64_Shdr* shdr = sections[i].shdr;
        if (shdr->sh_type == SHT_SYMTAB) {
            if (shdr->sh_link >= (uint32_t)section_count || sections[shdr->sh_link].shdr->sh_type != SHT_STRTAB) {
                *errmsg = ubpf_error("bad string table section index");
                goto error;
            }
            symbols = (Elf64_Sym*)sections[i].data;
            symtab_size = sections[i].size;
            break;
        }
    }

    if (!symbols) {
        *errmsg = ubpf_error("could not find the symbol table in the elf file");
        goto error;
    }

    uint64_t total_symbols = symtab_size / sizeof(Elf64_Sym);
    uint linked_program_size = 0;

    /*
     * Be conservative and assume that each of the symbols represents a function.
     */
    relocated_functions = (struct relocated_function**)calloc(total_symbols, sizeof(struct relocated_function*));

    if (relocated_functions == NULL) {
        *errmsg = ubpf_error("could not allocate memory for storing information about relocated functions");
        goto error;
    }

    total_functions = 1;
    for (uint64_t i = 0; i < total_symbols; i++) {
        const Elf64_Sym* sym = symbols + i;

        if (ELF64_ST_TYPE(sym->st_info) != STT_FUNC) {
            continue;
        }

        /*
         * Until that we are sure the symbol is valid, we use a stack-allocated relocated_function.
         */
        struct relocated_function rf = {};

        if (sym->st_name >= strtab_size) {
            *errmsg = ubpf_error("a function symbol contained a bad name");
            goto error;
        }
        rf.name = strtab_data + sym->st_name;

        if (sym->st_shndx >= section_count) {
            *errmsg = ubpf_error("a function symbol contained a bad section index");
            goto error;
        }
        rf.shdr = sections[sym->st_shndx].shdr;

        if (rf.shdr->sh_type != SHT_PROGBITS || rf.shdr->sh_flags != (SHF_ALLOC | SHF_EXECINSTR)) {
            *errmsg = ubpf_error("function symbol %s points to a non-executable section", sym->st_name);
            goto error;
        }

        rf.native_data = sections[sym->st_shndx].data + sym->st_value;

        rf.size = sym->st_size;
        rf.native_section_start = sym->st_value;

        linked_program_size += rf.size;

        bool is_main_function = (main_function_name && !strcmp(rf.name, main_function_name));
        /*
         * When the user did not give us a main function, we assume that the function at the beginning
         * of the .text section is the main function.
         */
        bool is_default_main_function =
            (!main_function_name && !strcmp(strtab_data + rf.shdr->sh_name, ".text") && rf.native_section_start == 0);

        struct relocated_function* rfp = NULL;
        if (is_main_function || is_default_main_function) {
            rfp = relocated_functions[0] = (struct relocated_function*)calloc(1, sizeof(struct relocated_function));
        } else {
            rfp = relocated_functions[total_functions++] =
                (struct relocated_function*)calloc(1, sizeof(struct relocated_function));
        }
        if (rfp == NULL) {
            *errmsg = ubpf_error("could not allocate space to store metadata about a relocated function");
            goto error;
        }
        memcpy(rfp, &rf, sizeof(struct relocated_function));
    }

    if (!relocated_functions[0]) {
        *errmsg = ubpf_error("%s function not found.", main_function_name);
        goto error;
    }

    linked_program = (char*)calloc(linked_program_size, sizeof(char));
    if (!linked_program) {
        *errmsg = ubpf_error("failed to allocate memory for the linked program");
        goto error;
    }

    uint64_t current_landing_spot = 0;
    for (uint i = 0; i < total_functions; i++) {
        memcpy(
            linked_program + current_landing_spot, relocated_functions[i]->native_data, relocated_functions[i]->size);
        relocated_functions[i]->landed = current_landing_spot / 8;
        relocated_functions[i]->linked_data = linked_program + current_landing_spot;
        current_landing_spot += relocated_functions[i]->size;
    }

    /* Process each relocation section */
    for (i = 0; i < section_count; i++) {

        section* relo_section = &sections[i];
        if (relo_section->shdr->sh_type != SHT_REL) {
            continue;
        }

        /* the sh_info field is the index of the section to which these relocations apply. */
        uint32_t relo_applies_to_section = relo_section->shdr->sh_info;
        uint32_t relo_symtab_idx = relo_section->shdr->sh_link;

        if (relo_applies_to_section >= (uint32_t)section_count) {
            *errmsg = ubpf_error("bad relocation target section index");
            goto error;
        }

        /* Right now the loader only handles relocations that are applied to an executable section. */
        if (sections[relo_applies_to_section].shdr->sh_type != SHT_PROGBITS ||
            sections[relo_applies_to_section].shdr->sh_flags != (SHF_ALLOC | SHF_EXECINSTR)) {
            continue;
        }
        const Elf64_Rel* rs = relo_section->data;

        if (relo_symtab_idx >= (uint32_t)section_count) {
            *errmsg = ubpf_error("bad symbol table section index");
            goto error;
        }

        section* relo_symtab = &sections[relo_symtab_idx];
        if (relo_symtab->shdr->sh_link >= (uint32_t)section_count ||
            sections[relo_symtab->shdr->sh_link].shdr->sh_type != SHT_STRTAB) {
            *errmsg = ubpf_error("bad string table section index");
            goto error;
        }
        const Elf64_Sym* relo_syms = relo_symtab->data;
        uint32_t relo_symtab_num_syms = relo_symtab->size / sizeof(relo_syms[0]);

        int j;
        for (j = 0; j < relo_section->size / sizeof(Elf64_Rel); j++) {
            /* Copy rs[j] as it may not be appropriately aligned */
            Elf64_Rel relocation;
            memcpy(&relocation, rs + j, sizeof(Elf64_Rel));

            section* source_section = &sections[relo_applies_to_section];
            if (relocation.r_offset % sizeof(struct ebpf_inst) != 0 || relocation.r_offset > source_section->size ||
                source_section->size - relocation.r_offset < sizeof(struct ebpf_inst)) {
                *errmsg = ubpf_error("bad relocation offset");
                goto error;
            }

            if (ELF64_R_SYM(relocation.r_info) >= relo_symtab_num_syms) {
                *errmsg = ubpf_error("a relocation contained a bad symbol index");
                goto error;
            }

            /* No matter what the relocation type, the 4 MSBs are an index to a symbol
             * in the symbol table. So, we will set that up here for everyone's use.
             */
            Elf64_Sym relo_sym;
            memcpy(&relo_sym, relo_syms + ELF64_R_SYM(relocation.r_info), sizeof(Elf64_Sym));
            if (relo_sym.st_name >= strtab_size) {
                *errmsg = ubpf_error("a relocation's symbol contained a bad name");
                goto error;
            }
            const char* relo_sym_name = strtab_data + relo_sym.st_name;
            /*
             * Let each relocation type handle the semantics of that symbol
             * table entry on its own.
             */

            struct relocated_function* source_function = NULL;

            for (uint i = 0; i < total_functions; i++) {
                if (sections[relo_applies_to_section].shdr == relocated_functions[i]->shdr &&
                    relocation.r_offset >= relocated_functions[i]->native_section_start &&
                    relocation.r_offset - relocated_functions[i]->native_section_start < relocated_functions[i]->size &&
                    relocated_functions[i]->size -
                            (relocation.r_offset - relocated_functions[i]->native_section_start) >=
                        sizeof(struct ebpf_inst)) {
                    source_function = relocated_functions[i];
                    break;
                }
            }

            if (!source_function) {
                *errmsg = ubpf_error("bad relocation offset");
                goto error;
            }

            struct ebpf_inst* applies_to_inst =
                (struct
                 ebpf_inst*)(source_function->linked_data + (relocation.r_offset - source_function->native_section_start));
            uint64_t applies_to_inst_index =
                source_function->landed + ((relocation.r_offset - source_function->native_section_start) / 8);

            switch (ELF64_R_TYPE(relocation.r_info)) {
            case R_BPF_64_64: {
                if (relocation.r_offset + 8 > sections[relo_applies_to_section].size) {
                    *errmsg = ubpf_error("bad R_BPF_64_64 relocation offset");
                    goto error;
                }

                if (relo_sym.st_shndx >= section_count) {
                    *errmsg = ubpf_error("bad R_BPF_64_64 relocation section index");
                    goto error;
                }
                section* map = &sections[relo_sym.st_shndx];
                /* Accept any allocated, non-executable PROGBITS section (.data, .rodata, .rodata.str*);
                 * mask the flags so SHF_MERGE/SHF_STRINGS don't reject it, but exclude .text.
                 */
                if (map->shdr->sh_type != SHT_PROGBITS || !(map->shdr->sh_flags & SHF_ALLOC) ||
                    (map->shdr->sh_flags & SHF_EXECINSTR)) {
                    *errmsg = ubpf_error(
                        "R_BPF_64_64 target section is not an allocated, non-executable PROGBITS section "
                        "(sh_type=%" PRIu32 " sh_flags=0x%" PRIx64 ")",
                        (uint32_t)map->shdr->sh_type,
                        (uint64_t)map->shdr->sh_flags);
                    goto error;
                }

                // Wrap-safe form of st_value + st_size > map->size.
                if (relo_sym.st_value > map->size || relo_sym.st_size > map->size - relo_sym.st_value) {
                    *errmsg = ubpf_error("bad R_BPF_64_64 size");
                    goto error;
                }

                struct ebpf_inst* applies_to_inst2 = applies_to_inst + 1;
                if (applies_to_inst->opcode != EBPF_OP_LDDW) {
                    *errmsg = ubpf_error("bad R_BPF_64_64 relocation instruction");
                    goto error;
                }
                if (relocation.r_offset + sizeof(struct ebpf_inst) * 2 > sections[relo_applies_to_section].size) {
                    *errmsg = ubpf_error("bad R_BPF_64_64 relocation offset");
                    goto error;
                }

                if (!vm->data_relocation_function) {
                    *errmsg = ubpf_error("R_BPF_64_64 data relocation function not set");
                    goto error;
                }

                // BPF uses REL, so a section-symbol relocation (st_value == 0)
                // carries its addend in the LDDW imm. Fold it in as an unsigned
                // section offset so merged-string literals resolve distinctly.
                uint64_t symbol_offset = relo_sym.st_value;
                if (ELF64_ST_TYPE(relo_sym.st_info) == STT_SECTION) {
                    symbol_offset += (uint64_t)(uint32_t)applies_to_inst->imm;
                }

                // imm is attacker-controlled; bound symbol_offset + st_size against
                // the section (wrap-safe, st_size <= map->size already checked above).
                if (symbol_offset > map->size || symbol_offset > map->size - relo_sym.st_size) {
                    *errmsg = ubpf_error("bad R_BPF_64_64 symbol offset");
                    goto error;
                }

                uint64_t imm = vm->data_relocation_function(
                    vm->data_relocation_user_data,
                    map->data,
                    map->size,
                    relo_sym_name,
                    symbol_offset,
                    relo_sym.st_size);
                applies_to_inst->imm = (uint32_t)imm;
                applies_to_inst2->imm = (uint32_t)(imm >> 32);
                break;
            }
            // Support legacy type 2 from older clang versions (pre-17)
            case R_BPF_64_32_LEGACY:
            case R_BPF_64_32: {
                if (applies_to_inst->src == 1) {
                    // Perform local function call relocation.
                    int target_function_in_section_idx = relo_sym.st_shndx;

                    uint offset_in_target_section = (applies_to_inst->imm + 1) * 8;

                    struct relocated_function* target_function = NULL;
                    for (uint i = 0; i < total_functions; i++) {
                        if (sections[target_function_in_section_idx].shdr == relocated_functions[i]->shdr &&
                            offset_in_target_section == relocated_functions[i]->native_section_start) {
                            target_function = relocated_functions[i];
                            break;
                        }
                    }
                    if (!target_function) {
                        *errmsg = ubpf_error("relocated target of a function call does not point to a known function");
                        goto error;
                    }

                    applies_to_inst->imm = target_function->landed - (applies_to_inst_index + 1);
                } else {
                    // Perform helper function relocation.
                    // Note: This is a uBPF specific relocation type and is not part of the ELF specification.
                    // It is used to perform resolution from helper function name to helper function id.
                    const char* section_name = strtab_data + relo_sym.st_name;
                    unsigned int imm = ubpf_lookup_registered_function(vm, section_name);
                    if (imm == -1) {
                        *errmsg = ubpf_error("function '%s' not found", section_name);
                        goto error;
                    }

                    applies_to_inst->imm = imm;
                }
                break;
            }
            default:
                *errmsg = ubpf_error("bad relocation type %u", (unsigned)ELF64_R_TYPE(relocation.r_info));
                goto error;
            }
        }
    }

    /*
     * Recompute intra-section bpf-to-bpf calls that clang left without a
     * relocation entry. Their PC-relative imm is computed against the .o
     * instruction layout, but functions land in symbol-table order, so the
     * imm is stale once linked. Fix it from the landed positions, as the
     * relocation pass does for relocated calls. Call sites that already carry
     * a relocation are skipped; they were handled above.
     */
    for (uint fi = 0; fi < total_functions; fi++) {
        struct relocated_function* fn = relocated_functions[fi];
        /* st_size must be a whole number of instructions. */
        if (fn->size % sizeof(struct ebpf_inst) != 0) {
            *errmsg = ubpf_error("function size is not a multiple of the instruction size");
            goto error;
        }
        uint64_t fn_insn_count = fn->size / sizeof(struct ebpf_inst);

        for (uint64_t k = 0; k < fn_insn_count; k++) {
            struct ebpf_inst* inst = (struct ebpf_inst*)fn->linked_data + k;

            if (inst->opcode != EBPF_OP_CALL || inst->src != 1) {
                continue;
            }

            /* Offset of this call within its original .o section. */
            uint64_t call_off = fn->native_section_start + k * sizeof(struct ebpf_inst);

            /*
             * Skip call sites that already carry a relocation. SHT_RELA is
             * scanned too: the loader does not apply it, but a match means the
             * call is not un-relocated and must be left untouched here.
             */
            bool has_relocation = false;
            for (int si = 0; si < section_count && !has_relocation; si++) {
                if (sections[si].shdr->sh_type != SHT_REL && sections[si].shdr->sh_type != SHT_RELA) {
                    continue;
                }
                if (sections[si].shdr->sh_info >= (uint32_t)section_count ||
                    sections[si].shdr->sh_info >= MAX_SECTIONS) {
                    continue;
                }
                if (sections[sections[si].shdr->sh_info].shdr != fn->shdr) {
                    continue;
                }
                if (sections[si].shdr->sh_type == SHT_REL) {
                    uint64_t rel_count = sections[si].size / sizeof(Elf64_Rel);
                    const Elf64_Rel* rels = sections[si].data;
                    for (uint64_t ri = 0; ri < rel_count; ri++) {
                        Elf64_Rel r;
                        memcpy(&r, rels + ri, sizeof(Elf64_Rel));
                        if (r.r_offset == call_off) {
                            has_relocation = true;
                            break;
                        }
                    }
                } else {
                    uint64_t rela_count = sections[si].size / sizeof(Elf64_Rela);
                    const Elf64_Rela* relas = sections[si].data;
                    for (uint64_t ri = 0; ri < rela_count; ri++) {
                        Elf64_Rela r;
                        memcpy(&r, relas + ri, sizeof(Elf64_Rela));
                        if (r.r_offset == call_off) {
                            has_relocation = true;
                            break;
                        }
                    }
                }
            }
            if (has_relocation) {
                continue;
            }

            /* Decode the target's section offset from the PC-relative imm. */
            int64_t target_off =
                (int64_t)call_off + ((int64_t)inst->imm + 1) * (int64_t)sizeof(struct ebpf_inst);
            if (target_off < 0) {
                *errmsg = ubpf_error("un-relocated local call target is out of section bounds");
                goto error;
            }
            /* No upper bound needed: an out-of-range target_off matches no
             * function's native_section_start below and is rejected there. */

            struct relocated_function* target_function = NULL;
            for (uint ti = 0; ti < total_functions; ti++) {
                if (relocated_functions[ti]->shdr == fn->shdr &&
                    relocated_functions[ti]->native_section_start == (uint64_t)target_off) {
                    target_function = relocated_functions[ti];
                    break;
                }
            }
            if (!target_function) {
                *errmsg = ubpf_error("un-relocated local call does not target a known function");
                goto error;
            }

            uint64_t call_index = fn->landed + k;
            /* Narrowed to int32 to match the call imm width, as above. */
            inst->imm = (int32_t)((int64_t)target_function->landed - (int64_t)call_index - 1);
        }
    }

    /*
     * We got this far -- we'll set a provisional success value.
     */
    load_success = 1;

error:
    for (uint i = 0; i < total_functions; i++) {
        if (relocated_functions[i] != NULL) {
            free(relocated_functions[i]);
        }
    }
    free(relocated_functions);

    if (load_success > 0) {
        load_success = ubpf_load(vm, linked_program, linked_program_size, errmsg);
    }
    free(linked_program);
    return load_success;
}

int
ubpf_load_elf(struct ubpf_vm* vm, const void* elf, size_t elf_size, char** errmsg)
{
    return ubpf_load_elf_ex(vm, elf, elf_size, NULL, errmsg);
}

#endif
