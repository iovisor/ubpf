/* Differential byte-level check: compiles small eBPF programs with the
 * unmodified libubpf translator and prints the emitted machine-code bytes. */
#include <ubpf.h>
#include <ebpf.h>
#include <stdio.h>
#include <stdlib.h>

static void run(const char* name, struct ebpf_inst* prog, size_t n)
{
    struct ubpf_vm* vm = ubpf_create();
    if (!vm) { printf("%s CREATE_FAIL\n", name); return; }
    char* err = NULL;
    if (ubpf_load(vm, prog, n * sizeof(*prog), &err)) {
        printf("%s LOAD_FAIL %s\n", name, err ? err : "");
        ubpf_destroy(vm);
        return;
    }
    uint8_t buf[8192];
    size_t sz = sizeof(buf);
    if (ubpf_translate(vm, buf, &sz, &err)) {
        printf("%s TRANSLATE_FAIL %s\n", name, err ? err : "");
        ubpf_destroy(vm);
        return;
    }
    printf("%s ", name);
    for (size_t i = 0; i < sz; i++) printf("%02x", buf[i]);
    printf("\n");
    ubpf_destroy(vm);
}

int main(void)
{
    struct ebpf_inst mov_imm[] = {
        { .opcode = EBPF_OP_MOV64_IMM, .dst = 0, .imm = 42 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("mov64_imm_r0", mov_imm, 2);
    struct ebpf_inst add_imm[] = {
        { .opcode = EBPF_OP_ADD64_IMM, .dst = 0, .imm = 1 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("add64_imm_r0", add_imm, 2);
    struct ebpf_inst add_reg[] = {
        { .opcode = EBPF_OP_ADD64_REG, .dst = 0, .src = 1 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("add64_reg_r1_r0", add_reg, 2);
    struct ebpf_inst sub_reg[] = {
        { .opcode = EBPF_OP_SUB64_REG, .dst = 2, .src = 3 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("sub64_reg_r3_r2", sub_reg, 2);
    struct ebpf_inst or_reg[] = {
        { .opcode = EBPF_OP_OR64_REG, .dst = 4, .src = 5 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("or64_reg_r5_r4", or_reg, 2);
    struct ebpf_inst and_reg[] = {
        { .opcode = EBPF_OP_AND64_REG, .dst = 6, .src = 7 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("and64_reg_r7_r6", and_reg, 2);
    struct ebpf_inst xor_reg[] = {
        { .opcode = EBPF_OP_XOR64_REG, .dst = 8, .src = 9 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("xor64_reg_r9_r8", xor_reg, 2);
    struct ebpf_inst mov_reg[] = {
        { .opcode = EBPF_OP_MOV64_REG, .dst = 9, .src = 0 },
        { .opcode = EBPF_OP_EXIT },
    };
    run("mov64_reg_r0_r9", mov_reg, 2);
    return 0;
}
