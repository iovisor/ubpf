# Copyright (c) uBPF contributors
# SPDX-License-Identifier: MIT

"""Emit the existing dictionary tokens without optional mnemonic labels."""

import struct

Inst = struct.Struct("BBHI")


# Pack an instruction into a byte array
# The instruction is packed as follows:
# Byte: 0: opcode
# Byte: 1: source register and destination register
# Short: 2: offset
# Int: 4: immediate value
def gen_inst(source_register : int, dest_register : int, opcode : int, offset : int, immediate : int) -> bytes:
    return Inst.pack(opcode, source_register << 4 | dest_register, offset, immediate)

# Generate a load or store opcode
def gen_ld_st_opcode(op_class : int, size : int, mode : int) -> int:
    return op_class << 3 | size << 1 | mode

# Generate an ALU or JMPM opcode
def gen_alu_or_jump_opcode(op_class : int, source : int, opcode : int) -> int:
    return op_class << 3 | source << 2 | opcode

def encode_and_print_instruction(inst : bytes):
    # Preserve the old filter for unused register fields. The dictionary
    # contains zero offsets and immediates, so only the registers vary.
    opcode, regs, _, _ = Inst.unpack(inst)
    cls = opcode & 7
    if cls == 0:  # load
        if regs >> 4 or (opcode & 0x18 != 0x18 and regs):
            return
        inst += bytes(8)
    elif cls == 2 or (cls >= 4 and not opcode & 8):  # immediate operand
        if regs >> 4:
            return
    if cls == 5 and opcode >> 4 == 0 and regs:  # unconditional jump
        return
    print('"' + ''.join(f'\\x{byte:02x}' for byte in inst) + '"')

# Generate all possible instructions

# Load and store instructions
for op_class in range(4):
    for size in range(4):
        for mode in range(8):
            opcode = gen_ld_st_opcode(op_class, size, mode)
            for source_register in range(11):
                for dest_register in range(11):
                    inst = gen_inst(source_register, dest_register, opcode, 0, 0)
                    encode_and_print_instruction(inst)

# ALU and JMP instructions (range 4-7)
for op_class in range(4, 8):
    for source in range(2):
        for alu_op in range(14):
            opcode = gen_alu_or_jump_opcode(op_class, source, alu_op)
            for source_register in range(11):
                for dest_register in range(11):
                    inst = gen_inst(source_register, dest_register, opcode, 0, 0)
                    encode_and_print_instruction(inst)
