#!/usr/bin/env python
from __future__ import print_function
from parcon import *
from collections import namedtuple

hexchars = '0123456789abcdefABCDEF'

Reg = namedtuple("Reg", ["num"])
Imm = namedtuple("Imm", ["value"])
MemRef = namedtuple("MemRef", ["reg", "offset"])
Label = namedtuple("Label", ["name"])
LabelRef = namedtuple("LabelRef", ["name"])

def keywords(vs):
    return First(*[Keyword(SignificantLiteral(v)) for v in vs])

hexnum = SignificantLiteral('0x') + +CharIn(hexchars)
decnum = +Digit()
offset = (CharIn("+-") + Exact(hexnum | decnum))[flatten]["".join][lambda x: int(x, 0)]
imm = (-CharIn("+-") + Exact(hexnum | decnum))[flatten]["".join][lambda x: int(x, 0)][Imm]

# Label identifier: must start with letter or underscore, then alphanumeric or underscore
label_start_chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_'
label_cont_chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789'
label_name = Exact(CharIn(label_start_chars) + ZeroOrMore(CharIn(label_cont_chars)))[flatten]["".join]
label_def = (label_name + Literal(':'))[lambda x: Label(x[0] if isinstance(x, tuple) else x)]
label_ref = label_name[LabelRef]

reg = Literal('%') + Literal('r') + integer[int][Reg]
memref = (Literal('[') + reg + Optional(offset, 0) + Literal(']'))[lambda x: MemRef(*x)]

unary_alu_ops = ['neg', 'neg32', 'le16', 'le32', 'le64', 'be16', 'be32', 'be64',
                 'bswap16', 'bswap32', 'bswap64']
binary_alu_ops = ['add', 'sub', 'mul', 'div', 'or', 'and', 'lsh', 'rsh',
                  'mod', 'xor', 'mov', 'arsh', 'sdiv', 'smod']
binary_alu_ops.extend([x + '32' for x in binary_alu_ops])

alu_instruction = \
    (keywords(unary_alu_ops) + reg) | \
    (keywords(binary_alu_ops) + reg + "," + (reg | imm))

mem_sizes = ['w', 'h', 'b', 'dw']
mem_store_reg_ops = ['stx' + s for s in mem_sizes]
mem_store_imm_ops = ['st' + s for s in mem_sizes]
mem_load_ops = ['ldx' + s for s in mem_sizes]
mem_load_ops.extend(['ldxs' + s for s in mem_sizes if s != 'dw'])

mem_instruction = \
    (keywords(mem_store_reg_ops) + memref + "," + reg) | \
    (keywords(mem_store_imm_ops) + memref + "," + imm) | \
    (keywords(mem_load_ops) + reg + "," + memref) | \
    (keywords(["lddw"]) + reg + "," + imm)

jmp_cmp_ops = ['jeq', 'jgt', 'jge', 'jlt', 'jle', 'jset', 'jne', 'jsgt', 'jsge', 'jslt', 'jsle']
jmp_instruction = \
    (keywords(jmp_cmp_ops) + reg + "," + (reg | imm) + "," + (offset | label_ref)) | \
    (keywords(['ja']) + (offset | label_ref)) | \
    (keywords(['call']) + Keyword(SignificantLiteral('local')) + (imm | label_ref)) | \
    (keywords(['call']) + imm) | \
    (keywords(['exit'])[lambda x: (x, )])

instruction = alu_instruction | mem_instruction | jmp_instruction

# A line can be:
# 1. A label definition followed by optional instruction
# 2. Just an instruction
# The label_def includes the colon, so it's unambiguous
line_item = (label_def + Optional(instruction)) | instruction

start = ZeroOrMore(line_item + Optional(Literal(';'))) + End()

def parse(source):
    return start.parse_string(source)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Assembly parser", formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('file', type=argparse.FileType('r'), default='-')
    args = parser.parse_args()
    result = parse(args.file.read())
    for inst in result:
        print(repr(inst))
