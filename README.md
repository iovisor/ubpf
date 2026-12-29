# uBPF

Userspace eBPF VM

[![Main](https://github.com/iovisor/ubpf/actions/workflows/main.yml/badge.svg)](https://github.com/iovisor/ubpf/actions/workflows/main.yml)
[![Coverage Status](https://coveralls.io/repos/iovisor/ubpf/badge.svg?branch=main&service=github)](https://coveralls.io/github/iovisor/ubpf?branch=main)

## About

This project aims to create an Apache-licensed library for executing eBPF programs. The primary implementation of eBPF lives in the Linux kernel, but due to its GPL license it can't be used in many projects.

[BPF Instruction Set Architecture (ISA) - RFC 9669](https://www.rfc-editor.org/rfc/rfc9669.html)

[Linux documentation for the eBPF instruction set](https://www.kernel.org/doc/Documentation/networking/filter.txt)

[Instruction set reference](https://github.com/iovisor/bpf-docs/blob/master/eBPF.md)

[API Documentation](https://iovisor.github.io/ubpf)

uBPF includes an interpreter for all platforms and a JIT compiler for x86-64 and Arm64.
The [bpf_conformance](https://github.com/microsoft/bpf-conformance) submodule
provides the [assembler and disassembler](#assembler-and-disassembler).

## Safe Execution Profile

uBPF now supports two execution profiles:

- **Legacy** — the default profile. This preserves the existing interpreter/JIT behavior and compatibility surface.
- **Safe** — an explicit, interpreter-only profile that adds register provenance tracking, centralized checked dereferences, typed helper metadata, and descriptor-backed external regions.

The safe profile is meant for embedders that want stronger runtime safety guarantees without relying solely on an external verifier. In safe mode:

- only pointer-classified registers may be dereferenced
- each pointer carries one specific region identity, bounds, and permissions
- ambiguous pointer arithmetic is rejected instead of being recovered later by range scanning
- helper calls that return pointers or handles must be registered with safe metadata
- JIT compilation is intentionally unavailable in the first revision

Select the profile before loading code:

```c
struct ubpf_vm* vm = ubpf_create();
ubpf_set_execution_profile(vm, UBPF_EXECUTION_PROFILE_SAFE);
```

If the program uses helpers that return pointers or opaque handles, register them with
`ubpf_register_safe_helper()`. If the program needs additional dereferenceable regions
beyond the input buffer and stack, register them with `ubpf_register_safe_region()`.

## Using Verified Programs

If you're using external eBPF verifiers like [PREVAIL](https://github.com/vbpf/ebpf-verifier) with uBPF, please read [Using Verified eBPF Programs with uBPF](docs/VerifiedPrograms.md) for important information about context pointer requirements and how to avoid runtime crashes.

## Checking Out

Before following any of the instructions below for [building](#building-with-cmake),
[testing](#running-the-tests), [contributing](#contributing), etc, please be
sure to properly check out the source code which requires properly initializing submodules:

```
git submodule update --init --recursive
```

## Preparing system for build

In order to prepare your system to successfully generate the build system using CMake, follow the platform-specific instructions below.

### Windows

Building, compiling and testing on Windows requires an installation of Visual Studio (*not* VS Code -- the MSVC compiler is necessary!).

> Note: There are free-to-use versions of Visual Studio for individual developers. These versions are known as the [community version](https://visualstudio.microsoft.com/vs/community/).

You *can* build, compile and test uBPF using [VS Code but Visual Studio is still required](https://code.visualstudio.com/docs/cpp/config-msvc).

The other requirement is that you have [`nuget.exe`](https://learn.microsoft.com/en-us/nuget/install-nuget-client-tools) in your `PATH`. You can determine if your host meets this criteria by testing whether

```console
> nuget.exe
```

produces output about how to execute the program. With `nuget.exe` installed, the `cmake` configuration system will download all the required developer libraries as it configures the build system.

### macOS
First, make sure that you have the XCode Command Line Tools installed:

```console
$ xcode-select --install
```

Installing the XCode Command Line Tools will install Apple's version of the Clang compiler and other developer-support tools.

uBpf requires that your host have several support libraries installed. The easiest way to configure your host to meet these requirements,

1. Install [homebrew](https://brew.sh/)
2. Install [boost](https://www.boost.org/):
```console
$ brew install boost
```
3. Install [LLVM](https://llvm.org/) (and related tools):
```console
$ brew install llvm cmake
$ brew install clang-format
```

Installing LLVM from Homebrew is optional for developing and using uBPF on macOS. It is required if you plan on compiling/creating eBPF programs by compiling LLVM and storing them in ELF files. If you *do* install LLVM from Homebrew, add `-DUBPF_ALTERNATE_LLVM_PATH=/opt/homebrew/opt/llvm/bin` to the `cmake` configuration command:

```console
cmake -S . -B build -DUBPF_ENABLE_TESTS=true -DUBPF_ALTERNATE_LLVM_PATH=/opt/homebrew/opt/llvm/bin
```

### Linux

```bash
./scripts/build-libbpf.sh
```

## Building with CMake

A build system for compiling and testing ubpf is generated for Windows, Linux and macOS platforms using [`cmake`](https://cmake.org/):

```
cmake -S . -B build -DUBPF_ENABLE_TESTS=true
cmake --build build --config Debug
```

### Assembler and disassembler

With `UBPF_SKIP_EXTERNAL` off, the test build includes `bpf_asm` and `bpf_disasm`.
When CMake finds Python 3.7 or later, CTest also runs `ubpf_assembler` to check
the uBPF fixtures against their raw bytes and verify assembly round trips.
The check uses only the Python standard library.

To build the tools and run this check separately after configuring CMake, run

```bash
cmake --build build --target Conformance-build
export BPF_CONFORMANCE_BIN="$PWD/build/external/bpf_conformance/bin"
printf 'mov %%r0, 42\nexit\n' | "$BPF_CONFORMANCE_BIN/bpf_asm" --stdin --raw > program.bin
"$BPF_CONFORMANCE_BIN/bpf_disasm" --file tests/ldxsb-positive.data
(cd build && ctest -R '^ubpf_assembler$' --output-on-failure)
```

Use one instruction per line and separate operands with a comma and a space.
Put labels on separate lines. The bundled `bpf_asm` ignores instructions on
label lines, so the Python test framework rejects that syntax.
Avoid naming a label `exit` because the first `exit` instruction defines it
implicitly. The assembler can also accept numeric operands with trailing text.
Use a signed offset such as `call local +1` or a label for local calls.

`bpf_asm` emits hexadecimal text by default. Use `--raw` for binary output.
`bpf_disasm` takes a test case with `--file` or space-separated hex bytes with
`--program`.

CTest selects the tools from the active build. When running
`python3 -m unittest test_assembler` from `test_framework/` directly, the tests
search `build/external/bpf_conformance/bin` and then `PATH`. Set
`BPF_CONFORMANCE_BIN` to override both locations, for example to select a
configuration-specific directory on Windows.

### Using CMake Presets

uBPF provides CMake presets for common build configurations. These presets simplify the configuration process and ensure consistent builds:

#### Available Presets

- **tests**: Build configuration for unit and custom tests
  ```bash
  cmake --preset tests
  cmake --build build
  ctest --test-dir build
  ```

- **fuzzing**: Build configuration for libFuzzer-based fuzzing (Linux/macOS only, requires Clang)
  ```bash
  cmake --preset fuzzing
  cmake --build build
  ./build/bin/ubpf_fuzzer corpus/
  ```

- **fuzzing-windows**: Build configuration for libFuzzer-based fuzzing on Windows
  ```bash
  cmake --preset fuzzing-windows
  cmake --build build --config RelWithDebInfo
  ```

- **all-testing**: Build configuration for both tests and fuzzing (Linux/macOS only)
  ```bash
  cmake --preset all-testing
  cmake --build build
  ```

To list all available presets:
```bash
cmake --list-presets
```

## Running the tests

### Linux and MacOS
```
cmake --build build --target test --
```

### Windows
```
ctest --test-dir build
```

## Contributing

We *love* contributions!

### Preparing Code Contributions

We aim to maintain code coverage with every code change. The CI/CD pipeline will verify this invariant as part of the contribution process. However, you can calculate code coverage locally by

```console
coveralls --gcov-options '\-lp' -i $PWD/vm/ubpf_vm.c -i $PWD/vm/ubpf_jit_x86_64.c -i $PWD/vm/ubpf_loader.c
```

We also aim to maintain a consistent code format. The pre-commit git hooks configured for the uBPF repository will guarantee that code changes match the format we expect. In order for those hooks to work effectively, you must have `clang-format` installed and available on your system.

## Compiling C to eBPF

You'll need [Clang 3.7](http://llvm.org/releases/download.html#3.7.0).

    clang-3.7 -O2 -target bpf -c prog.c -o prog.o

You can then pass the contents of `prog.o` to `ubpf_load_elf`, or to the stdin of
the `vm/test` binary.

## License

Copyright 2015, Big Switch Networks, Inc. Licensed under the Apache License, Version 2.0
<LICENSE.txt or http://www.apache.org/licenses/LICENSE-2.0>.
