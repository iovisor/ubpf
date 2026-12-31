#!/usr/bin/env bash
# Compile unmodified libubpf, translate test eBPF programs, and compare the
# emitted x86-64 bytes with the encoding rules proved in X86Refinement.lean and
# with objdump disassembly.  Strictly under verification/; no vm/ edits.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
build=/tmp/ubpf-cc
ver=$root/verification

cmake -S "$root" -B "$build" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DUBPF_SKIP_EXTERNAL=ON >/dev/null
cmake --build "$build" -j8 >/dev/null

cc -I "$root/vm/inc" -I "$build/vm" -I "$root/vm" \
   "$ver/harness/jit_diff.c" "$build/lib/libubpf.a" -o /tmp/ubpf-jit-diff
/tmp/ubpf-jit-diff > /tmp/ubpf-jit-bytes.txt

python3 - "$root/vm/ubpf_jit_x86_64.c" /tmp/ubpf-jit-bytes.txt <<'PY'
import sys, subprocess, re
src, dump = sys.argv[1], sys.argv[2]
# System V register map from vm/ubpf_jit_x86_64.c
sysv = {'r0':0,'r1':7,'r2':6,'r3':2,'r4':10,'r5':8,'r6':3,'r7':12,'r8':13,'r9':14,'r10':15}
# x86lean GPR index order: rax rcx rdx rbx rsp rbp rsi rdi r8..r15
names = ['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15']
def alu_bytes(op, s, d):
    si, di = sysv[s], sysv[d]
    rex = 0x48 | ((si // 8) << 2) | (di // 8)  # W=1, R=src, B=dst
    modrm = 0xC0 | ((si % 8) << 3) | (di % 8)
    return bytes([rex, op, modrm])
cases = [
    ('add64_reg_r1_r0', 'add', 0x01, 'r1', 'r0', f"add    {names[sysv['r0']]},{names[sysv['r1']]}"),
    ('sub64_reg_r3_r2', 'sub', 0x29, 'r3', 'r2', f"sub    {names[sysv['r2']]},{names[sysv['r3']]}"),
    ('or64_reg_r5_r4',  'or',  0x09, 'r5', 'r4', f"or     {names[sysv['r4']]},{names[sysv['r5']]}"),
    ('and64_reg_r7_r6', 'and', 0x21, 'r7', 'r6', f"and    {names[sysv['r6']]},{names[sysv['r7']]}"),
    ('xor64_reg_r9_r8', 'xor', 0x31, 'r9', 'r8', f"xor    {names[sysv['r8']]},{names[sysv['r9']]}"),
]
lines = {}
for l in open(dump):
    parts = l.split()
    if len(parts) == 2:
        lines[parts[0]] = parts[1]
errs = []
for label, op, code, s, d, dis in cases:
    exp = alu_bytes(code, s, d)
    if label not in lines:
        errs.append(f"{label}: missing output"); continue
    blob = bytes.fromhex(lines[label])
    if exp not in blob:
        errs.append(f"{label}: bytes {exp.hex()} not in emitted stream")
        continue
    open('/tmp/ubpf-case.bin','wb').write(exp)
    out = subprocess.run(['objdump','-D','-b','binary','-m','i386:x86-64','-M','intel','/tmp/ubpf-case.bin'],
                         capture_output=True, text=True).stdout
    ins = [x for x in out.splitlines() if '\t' in x and x.strip().startswith('0:')]
    if not ins or dis not in ins[0]:
        errs.append(f"{label}: objdump mismatch: {ins[0] if ins else 'no line'} != {dis}")
# mov64 reg r0->r9 uses emit_mov (0x89), dst=r9 src=r0 (System V r9=r14)
exp = alu_bytes(0x89, 'r0', 'r9')
blob = bytes.fromhex(lines['mov64_reg_r0_r9'])
if exp not in blob:
    errs.append(f"mov64_reg_r0_r9: bytes {exp.hex()} not in stream")
else:
    open('/tmp/ubpf-case.bin','wb').write(exp)
    out = subprocess.run(['objdump','-D','-b','binary','-m','i386:x86-64','-M','intel','/tmp/ubpf-case.bin'],
                         capture_output=True, text=True).stdout
    ins = [x for x in out.splitlines() if '\t' in x and x.strip().startswith('0:')]
    if not ins or f"mov    {names[sysv['r9']]},{names[sysv['r0']]}" not in ins[0]:
        errs.append(f"mov64_reg_r0_r9: objdump mismatch: {ins[0] if ins else 'no line'}")
if errs:
    print("JIT byte diff FAILED"); [print("  "+e) for e in errs]; sys.exit(1)
print(f"JIT byte diff OK: {len(cases)+1} cases match Lean encoding + objdump")
PY
