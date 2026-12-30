// SPDX-License-Identifier: Apache-2.0

#include UBPF_INTERPRETER

int
main(void)
{
    uint64_t value = UINT64_MAX;
    uint64_t address = (uintptr_t)&value;

    ubpf_mem_store(address, 0, 3);
    // For width 3, the alignment mask is 2. The offset exercises the unaligned sign-extension fallback.
    return value != UINT64_MAX || ubpf_mem_load(address, 3) != 0 || ubpf_mem_load_sx(address, 3) != 0 ||
           ubpf_mem_load_sx(address + 2, 3) != 0;
}
