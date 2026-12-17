import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

_test_data_dir = os.path.join(os.path.dirname(os.path.realpath(__file__)), "../tests")

def list_files():
    """
    Return a list of data files under tests/data

    These strings are suitable to be passed to read().
    """

    result = []
    for dirname, dirnames, filenames in os.walk(_test_data_dir):
        dirname = (os.path.relpath(dirname, _test_data_dir) + '/').replace('./', '')
        for filename in filenames:
            if filename.endswith('.data') and not filename.startswith('.'):
                result.append(dirname + filename)
    return sorted(result)

def read(name):
    """
    Read, parse, and return a test data file

    @param name Filename relative to the tests/data directory
    @returns A hash from section to the string contents
    """

    section_lines = {}
    cur_section = None

    with open(os.path.join(_test_data_dir, name)) as f:
        for line in f:
            line = line.rstrip().partition('#')[0].rstrip()
            if line == '':
                continue
            elif line.startswith('--'):
                cur_section = line[2:].strip()
                if cur_section in section_lines:
                    raise Exception("section %s already exists in the test data file")
                section_lines[cur_section] = []
            elif cur_section:
                section_lines[cur_section].append(line)
    data = { section: '\n'.join(lines) for (section, lines) in list(section_lines.items()) }


    # Resolve links
    for k in list(data):
        if '@' in k:
            del data[k]
            section, path = k.split('@')
            section = section.strip()
            path = path.strip()
            fullpath = os.path.join(_test_data_dir, os.path.dirname(name), path)
            with open(fullpath) as f:
                data[section] = f.read()

    # Special case: convert 'raw' section into binary
    # Each line is parsed as an integer representing an instruction.
    if 'raw' in data:
        insts = []
        for line in data['raw'].splitlines():
            num, _, _ = line.partition("#")
            insts.append(int(num, 0))
        data['raw'] = insts
    #
    # Special case: convert 'mem' section into binary
    # The string '00 11\n22 33' results in "\x00\x11\x22\x33"
    # Ignores hexdump prefix ending with a colon.
    if 'mem' in data:
        hex_strs = []
        for line in data['mem'].splitlines():
            if ':' in line:
                line = line[(line.rindex(':')+1):]
            hex_strs.extend(re.findall(r"[0-9A-Fa-f]{2}", line))
        data['mem'] = bytes(bytearray([(int(x, 16)) for x in hex_strs]))

    return data


def _run_tool(name, *args, source=None):
    default = Path(__file__).resolve().parents[1] / "build" / "external" / "bpf_conformance" / "bin"
    search = os.environ.get("BPF_CONFORMANCE_BIN", os.pathsep.join([str(default), *os.get_exec_path()]))
    tool = shutil.which(name, path=search)
    if not tool:
        raise FileNotFoundError(f"Cannot find {name}. Build Conformance-build or set BPF_CONFORMANCE_BIN.")
    result = subprocess.run([tool, *args], input=source, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"{name}: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def assemble(source):
    # The pinned bpf_asm silently drops instructions on label lines.
    if re.search(r"(?m)^[ \t]*[^#:\s]+:[ \t]*[^#\s]", source):
        raise ValueError("Put labels on separate lines from instructions")
    # Hex output avoids text-mode translation of binary stdout on Windows.
    return bytes.fromhex(_run_tool("bpf_asm", "--stdin", "--hex", source=source))


def bytecode(data):
    """Prefer raw instructions, including deliberately invalid encodings."""
    if 'raw' in data:
        return b''.join(struct.pack("=Q", word) for word in data['raw'])
    return assemble(data['asm'])


def disassemble(code):
    if not code or len(code) % 8:
        raise ValueError("Expected a nonempty sequence of 8-byte BPF instructions")
    # --program exceeds the command-line limit for large fixtures. The --file
    # parser requires a result section even when only disassembling raw bytes.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "program.data"
        with path.open("w") as stream:
            stream.write("-- raw\n")
            for (word,) in struct.iter_unpack("=Q", code):
                stream.write(f"0x{word:016x}\n")
            stream.write("-- result\n0\n")
        listing = _run_tool("bpf_disasm", "--file", str(path))
    return re.sub(r"(?m)^ *\d+: ", "", listing)  # Strip slot numbers before reassembly.
