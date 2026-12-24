// Copyright (c) 2026 uBPF contributors
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>

extern "C"
{
#include "ebpf.h"
#include "ubpf.h"
}

static void
record_mask(void* context, int pc, const uint64_t*, const uint8_t*, size_t, uint64_t mask, const uint8_t*)
{
    static_cast<uint64_t*>(context)[pc] = mask;
}

int
main()
{
    const ebpf_inst program[] = {
        {EBPF_OP_MOV64_IMM, 6, 0, 0, 1},
        {EBPF_OP_CALL, 0, 1, 0, 1},
        {EBPF_OP_EXIT, 0, 0, 0, 0},
        {EBPF_OP_MOV64_IMM, 7, 0, 0, 2},
        {EBPF_OP_CALL, 0, 1, 0, 1},
        {EBPF_OP_EXIT, 0, 0, 0, 0},
        {EBPF_OP_MOV64_IMM, 8, 0, 0, 3},
        {EBPF_OP_MOV64_IMM, 9, 0, 0, 4},
        {EBPF_OP_MOV64_IMM, 0, 0, 0, 42},
        {EBPF_OP_EXIT, 0, 0, 0, 0},
    };

    bool passed = true;
    for (auto profile : {UBPF_EXECUTION_PROFILE_LEGACY, UBPF_EXECUTION_PROFILE_SAFE}) {
        std::unique_ptr<ubpf_vm, decltype(&ubpf_destroy)> vm(ubpf_create(), ubpf_destroy);
        uint64_t masks[sizeof(program) / sizeof(program[0])] = {};
        if (!vm || ubpf_set_execution_profile(vm.get(), profile) != 0 ||
            ubpf_register_debug_fn(vm.get(), masks, record_mask) != 0) {
            return 1;
        }
        ubpf_toggle_undefined_behavior_check(vm.get(), true);
        char* error = nullptr;
        if (ubpf_load(vm.get(), program, sizeof(program), &error) != 0) {
            std::cerr << error << '\n';
            std::free(error);
            return 1;
        }

        uint64_t result = 0;
        if (ubpf_exec(vm.get(), nullptr, 0, &result) != 0 || result != 42) {
            return 1;
        }
        // Each caller must recover its own R6-R9 initialization bits.
        constexpr uint64_t saved = 0xf << 6;
        if ((masks[5] & saved) != ((1 << 6) | (1 << 7)) || (masks[2] & saved) != (1 << 6)) {
            std::cerr << "Unexpected register masks for profile " << profile << ": " << masks[5] << ", " << masks[2]
                      << '\n';
            passed = false;
        }
    }
    return passed ? 0 : 1;
}
