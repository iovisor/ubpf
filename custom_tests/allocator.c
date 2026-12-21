// Copyright (c) uBPF contributors
// SPDX-License-Identifier: Apache-2.0

#include <stdlib.h>
#include <ubpf.h>

static size_t allocations, frees;

void*
ubpf_malloc(size_t size)
{
    void* ptr = malloc(size);
    allocations += ptr != NULL;
    return ptr;
}

void*
ubpf_calloc(size_t count, size_t size)
{
    void* ptr = calloc(count, size);
    allocations += ptr != NULL;
    return ptr;
}

void
ubpf_free(void* ptr)
{
    frees += ptr != NULL;
    free(ptr);
}

#ifdef UBPF_TEST_ALLOCATOR_MAIN
int
main(void)
{
    const uint64_t program[] = {0x0000002a000000b7, 0x95}; // r0 = 42, exit
    struct ubpf_vm* vm = ubpf_create();
    if (!vm) {
        return 1;
    }

    char* error = NULL;
    size_t before = allocations;
    bool ok = before > 0 && ubpf_load(vm, program, 1, &error) < 0 && error && allocations == before + 1;
    ubpf_free(error);
    error = NULL;

    uint64_t result = 0;
    ubpf_toggle_readonly_bytecode(vm, false);
    ok = ok && ubpf_load(vm, program, sizeof(program), &error) == 0 && ubpf_exec(vm, NULL, 0, &result) == 0 &&
         result == 42;
    ubpf_free(error);
    ubpf_destroy(vm);
    return ok && allocations == frees ? 0 : 1;
}
#endif
