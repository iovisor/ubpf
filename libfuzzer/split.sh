#!/bin/bash

# Split the file name into path and base name
path=$(dirname $1)
base=$(basename $1)

# Get the first 4 bytes from the file (which is the length of the program)
input="$(xxd -p -l 4 $1)"
# Convert from little endian
input="${input:6:2}${input:4:2}${input:2:2}${input:0:2}"

# Convert input from hex string to value
length=$((16#$input))

# Extract the hash part from the file name
hash=$(echo $base | cut -d'-' -f2-)

# Copy the program to a file named program-$hash
echo "Extracting program-$hash..."
dd if=$1 of=$path/program-$hash bs=1 skip=4 count=$length 2> /dev/null

echo "Extracting memory-$hash..."
# Copy the rest to a file named memory-$hash
dd if=$1 of=$path/memory-$hash bs=1 skip=$((4 + $length)) 2> /dev/null

echo "Disassembling program-$hash..."
tool_dir=${BPF_CONFORMANCE_BIN:-"$(dirname "$0")/../build/external/bpf_conformance/bin"}
disasm="$tool_dir/bpf_disasm"
if [[ -z ${BPF_CONFORMANCE_BIN:-} && ! -x "$disasm" ]]; then
    disasm=bpf_disasm
fi
# Stream a .data file to avoid the argument-size limit of --program.
program="$path/program-$hash"
size=$(wc -c < "$program")
if (( size == 0 || size % 8 != 0 )); then
    echo "Expected a nonempty sequence of 8-byte BPF instructions" >&2
    exit 1
fi
set -o pipefail
"$disasm" --file <(
    echo "-- raw"
    od -An -v -tx8 "$program" | awk '{for (i=1; i<=NF; i++) print "0x" $i}'
    printf '%s\n' '-- result' 0
) | sed -E 's/^[[:space:]]*[0-9]+: //' > "$program.asm" || exit 1

echo "Program size: $size"
echo "Memory size: $(stat -c %s $path/memory-$hash)"

echo "Disassembled program:"
cat $path/program-$hash.asm

echo "Memory contents:"
xxd $path/memory-$hash
