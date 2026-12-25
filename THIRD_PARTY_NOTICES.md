# Third-party notices

Hexcavator is licensed under the Apache License 2.0 (see [`LICENSE`](LICENSE)
and [`NOTICE`](NOTICE)). This repository also contains, or is derived in
part from, the material below, under its own licenses.

The `hexcavator` program's own notices (for everything compiled into it: these
parts and the third-party crates it links) are in
[`apps/hexcavator/THIRD_PARTY_NOTICES.txt`](apps/hexcavator/THIRD_PARTY_NOTICES.txt),
which `hexcavator licenses` prints; a test keeps it current.

## LLVM Project

- Source: <https://github.com/llvm/llvm-project>
- License: Apache License 2.0 with LLVM Exceptions
  ([`crates/symbols/demangle/LICENSE-LLVM`](crates/symbols/demangle/LICENSE-LLVM), and the
  same text in each other crate with LLVM-derived parts:
  [`crates/isa/arm64`](crates/isa/arm64/LICENSE-LLVM),
  [`crates/isa/x86`](crates/isa/x86/LICENSE-LLVM),
  [`crates/isa/riscv`](crates/isa/riscv/LICENSE-LLVM),
  [`crates/isa/loongarch`](crates/isa/loongarch/LICENSE-LLVM),
  [`crates/isa/powerpc`](crates/isa/powerpc/LICENSE-LLVM),
  [`crates/isa/mips`](crates/isa/mips/LICENSE-LLVM),
  [`crates/debug/unwind`](crates/debug/unwind/LICENSE-LLVM),
  [`crates/symbols/dwarf`](crates/symbols/dwarf/LICENSE-LLVM),
  [`crates/formats/coff`](crates/formats/coff/LICENSE-LLVM),
  [`crates/formats/elf`](crates/formats/elf/LICENSE-LLVM),
  [`crates/formats/elf-object`](crates/formats/elf-object/LICENSE-LLVM),
  [`crates/formats/coff-object`](crates/formats/coff-object/LICENSE-LLVM),
  [`crates/formats/macho`](crates/formats/macho/LICENSE-LLVM),
  [`crates/formats/macho-image`](crates/formats/macho-image/LICENSE-LLVM),
  [`crates/formats/macho-object`](crates/formats/macho-object/LICENSE-LLVM),
  [`crates/formats/llvm-bitcode`](crates/formats/llvm-bitcode/LICENSE-LLVM),
  [`crates/isa/llvm-ir`](crates/isa/llvm-ir/LICENSE-LLVM),
  [`crates/link/moduledef`](crates/link/moduledef/LICENSE-LLVM),
  [`crates/formats/archive`](crates/formats/archive/LICENSE-LLVM),
  [`apps/turbonop-lib`](apps/turbonop-lib/LICENSE-LLVM), and
  [`apps/hexcavator`](apps/hexcavator/LICENSE-LLVM))
- Product code: the Itanium C++ demangler (`crates/symbols/demangle/src/itanium`)
  and the Rust demangler (`crates/symbols/demangle/src/rust/`) follow the grammar
  and printing rules of LLVM's `ItaniumDemangle.h` and `RustDemangle.cpp`;
  those files carry `SPDX-License-Identifier: Apache-2.0 WITH
  LLVM-exception`. The ARM64 instruction tables
  (`crates/isa/arm64/tables/a64.txt`) take operand meanings from LLVM's AArch64
  target (its TableGen records, dumped with `llvm-tblgen --dump-json`) and
  decoding rules from its disassembler, printer, and assembler checks
  (`AArch64Disassembler.cpp`, `AArch64InstPrinter.cpp`,
  `AArch64AsmParser.cpp`, `AArch64BaseInfo.h`). What each ARM64
  encoding reads and writes (`crates/isa/arm64/tables/a64-access.txt`) is
  generated from the same records, MCInstrDesc's flags
  (`AArch64GenInstrInfo.inc`), and the register classes' decoders
  (`AArch64Disassembler.cpp`) by `tools/arm64/access.py`. The compact unwind
  encodings' meaning (`crates/debug/unwind/src/apple_compact.rs`) follows libunwind's
  `CompactUnwinder.hpp` and `compact_unwind_encoding.h`. The DWARF constants
  names (`crates/symbols/dwarf/src/spelling.rs`) are generated from LLVM's
  `Dwarf.def` and `Dwarf.h` (by `tools/dwarf/names.py`), and `hexcavator dump dwarf`'s
  type names (`apps/hexcavator/src/dwarfdump/types.rs`) port the rules of
  LLVM's `DWARFTypePrinter.h`. The ELF constants' names
  (`crates/formats/elf/src/spelling.rs`) and each machine's relocation
  types (`crates/formats/elf/src/relocation/types.rs`) are generated from
  LLVM's `BinaryFormat/ELF.h`, `ELF.def`, `DynamicTags.def`, and
  `ELFRelocs/*.def` (by `tools/elf/names.py`); each CPU's Mach-O
  relocation types (`crates/formats/macho/src/relocation/types.rs`) are
  generated from LLVM's `BinaryFormat/MachO.h` (by `tools/macho/names.py`,
  which checks the crate's other definitions against `MachO.h` and
  `MachO.def`), with their names as `MachOObjectFile.cpp`'s
  `getRelocationTypeName` gives them, and the Mach-O definitions' names
  are `MachODumper.cpp`'s (`crates/formats/macho`); and `hexcavator dump`'s ELF, Mach-O, and WebAssembly
  output (`apps/hexcavator/src/dump/readobj`) follows llvm-readobj's
  (`ELFDumper.cpp`, `MachODumper.cpp`, `WasmDumper.cpp`). The x86 tables'
  AMD AVX512_BMM lines (`crates/isa/x86/tables/05-evex.txt`) come from
  LLVM's `X86InstrAVX512.td`. The RISC-V, LoongArch, PowerPC, and MIPS
  decoders' tables (`crates/isa/{riscv,loongarch,powerpc,mips}/src/generated`)
  are generated from those targets' TableGen records (`llvm-tblgen
  --dump-json`, and `-gen-instr-info`'s MCInstrDesc flags and implicit
  registers) by `tools/tablegen/tablegen.py` and each target's
  `tools/<target>/extract.py`; each file's header names the LLVM version it
  was made from. Their decoders and formatters follow those targets'
  disassemblers and instruction printers (`*Disassembler.cpp`,
  `*InstPrinter.cpp`). The object formats follow LLVM where they write
  or decode as LLVM does: COFF's and Mach-O's fresh string tables are
  `StringTableBuilder`'s order (`crates/formats/coff-object`,
  `crates/formats/macho-object`), and Mach-O's fresh layout and x86-64
  relocations `MachObjectWriter.cpp`'s and `X86MachObjectWriter.cpp`'s;
  ELF's CREL codec follows `decodeCrel` and `encodeCrel`
  (`crates/formats/elf-object`), and which ELF symbols are format-specific
  `ELFObjectFile.h`'s `getSymbolFlags` (`crates/formats/elf`); Mach-O's library short names follow
  `guessLibraryShortName` (`crates/formats/macho-image`); the bitcode
  container's reader and writer follow `BitstreamReader.cpp` and
  `BitstreamWriter.h`, its symbol table `IRSymtab.cpp`, and its record
  tables are generated from LLVM's headers by `tools/llvm-bitcode/tables.py`
  (`crates/formats/llvm-bitcode`), and the IR's reader follows
  `BitcodeReader.cpp`, `MetadataLoader.cpp`, and `AsmWriter.cpp`'s names
  (`crates/formats/llvm-module`), and IR's text `AsmWriter.cpp` and
  `Attributes.cpp`, with names that `tools/llvm-bitcode/names.py` takes from
  LLVM's headers (`crates/isa/llvm-ir`); `.def` files and
  import libraries port `COFFModuleDefinition.cpp` and `COFFImportFile.cpp`
  (`crates/link/moduledef`), and ARM64EC's names `Mangler.cpp`'s
  manglings (`crates/formats/coff`);
  `llvm-ar`'s archives follow `ArchiveWriter.cpp`
  (`crates/formats/archive`), and turbonop-lib's `llvm-ar` and `llvm-ranlib`
  personalities follow `llvm-ar.cpp`, `CommandLine.cpp`'s response files,
  and `Archive.cpp`, and its `ar` and `ranlib` personalities word their
  messages as `llvm-ar.cpp` does (`apps/turbonop-lib/src/unix`). Each crate's
  `Provenance` section names the files and the LLVM version (LLVM 24,
  llvm-project `c74b358f44c3`). Under the LLVM Exceptions, binaries need not
  reproduce the notice; `hexcavator licenses` prints it anyway.
- Test data: `crates/symbols/demangle/tests/data/itanium-cases.inc` is libc++abi's
  `DemangleTestCases.inc`, unmodified. `crates/symbols/demangle/tests/data/rust-v0.txt`
  pairs Rust symbol names with `llvm-cxxfilt`'s demanglings of them.
  `crates/isa/arm64/tests/data/access.txt` is `llvm-mc`'s disassembly of
  sample words, with each one's registers read and written
  (`tools/arm64/access_golden.py`). The RISC-V, LoongArch, PowerPC, and MIPS
  decoders' golden files (`crates/isa/*/tests/data/golden*.txt`) are
  `llvm-objdump`'s text for encodings of each instruction (each target's
  `tools/<target>/oracle.py`).
- LLVM tools (`llvm-readobj`, `llvm-objdump`, `llvm-dwarfdump`, `llvm-nm`,
  `llvm-cxxfilt`, `dsymutil`, `llvm-lipo`, `clang`, `lld`) build test inputs
  and produce the expected outputs in `testdata`; none of their code is
  included.

## Swift Project

- Source: <https://github.com/swiftlang/swift>
- License: Apache License 2.0 with Runtime Library Exception
  ([`crates/symbols/demangle/LICENSE-SWIFT`](crates/symbols/demangle/LICENSE-SWIFT))
- Product code: the Swift demangler (`crates/symbols/demangle/src/swift`) is a
  translation of the Swift project's `lib/Demangling` (`Demangler.cpp`,
  `OldDemangler.cpp`, `NodePrinter.cpp`, `Punycode.cpp`) and its node kinds
  (`DemangleNodes.def`); those files carry `SPDX-License-Identifier:
  Apache-2.0 WITH Swift-exception`.
- Test data: `crates/symbols/demangle/tests/data/swift-*.txt` are the Swift
  project's demangling test inputs (`test/Demangle/Inputs`) with
  `swift-demangle`'s output for each.

## Arm architecture specifications

- Source: <https://developer.arm.com/Architectures/A64%20Instruction%20Set%20Architecture>
  and Arm's Machine Readable Specification (AARCHMRS)
- `crates/isa/arm64/tables/sysregs.txt` is generated from AARCHMRS
  `Registers.json`, under the BSD 3-Clause License
  ([`crates/isa/arm64/LICENSE-ARM`](crates/isa/arm64/LICENSE-ARM)); binaries must
  reproduce that notice, which `hexcavator licenses` does.
- `crates/isa/arm32/tables/aarch32.txt` is generated by `tools/arm32/extract.py`
  from AARCHMRS's `Instructions.json` (A32 and T32), with the same license
  ([`crates/isa/arm32/LICENSE-ARM`](crates/isa/arm32/LICENSE-ARM)).
- `crates/isa/arm64/tables/a64.txt` is generated by `tools/arm64/extract.py`
  from AARCHMRS `Instructions.json` (encodings, feature conditions,
  assembler syntax, and aliases; BSD 3-Clause) and LLVM's AArch64 target
  (see above). Each operand line says which of the two it came from. Arm's
  proprietary A64 ISA XML is not used.
- The downloaded specifications themselves are not redistributed: they
  are kept apart from the repository, with the extended tests.

## Intel XED

- Source: <https://github.com/intelxed/xed>
- License: Apache License 2.0, Copyright (c) 2023-2026 Intel Corporation
  ([`crates/isa/x86/NOTICE-XED`](crates/isa/x86/NOTICE-XED))
- Product code: `tools/x86/xed2dsl.py` generates
  `crates/isa/x86/tables/07-avx512fp16.txt`, `08-avx10.txt`, and
  `09-xop.txt` from XED's data files, and the AMX-AVX512 lines of
  `05-evex.txt` come from its `amx-dmr` data. Each table's header names
  the data files it came from and keeps Intel's copyright line. None of
  XED's code is included.

## Root certificates

- `crates/formats/signature/roots/*.cer` are the public root certificates
  of Microsoft, Apple, and the public code-signing and timestamping
  authorities. `tools/signature/roots.py` downloads them from Microsoft's
  root program and from Apple, unmodified, and checks each one's
  thumbprint. `hexcavator signature` bundles them to check signatures.

## abseil

- Source: <https://github.com/abseil/abseil-cpp>
- License: Apache License 2.0
- Test data: `crates/symbols/demangle/src/itanium/tests.rs` checks the short form
  of demangled names against input/output pairs from abseil's
  `demangle_test.cc`. The short form reproduces the output of abseil's
  demangler (which bloaty uses); none of its code is included.

## bloaty

- Source: <https://github.com/google/bloaty>
- License: Apache License 2.0
- Not included. `crates/analysis/size` reproduces bloaty's reports (its data
  sources, labels, and rules), and `tools/bloaty` builds bloaty from a
  separate clone and compares the two reports; where bloaty is wrong, hexcavator
  differs, as each size module documents.

## rustc-demangle

- Source: <https://github.com/rust-lang/rustc-demangle>
- License: MIT or Apache License 2.0
- Legacy Rust demangling follows its output; the legacy test cases in
  `crates/symbols/demangle/tests/rust.rs` follow its rules. None of its code is
  included.

## SizeBench

- Source: <https://github.com/microsoft/SizeBench>
- License: MIT, Copyright (c) Microsoft Corporation
  ([`testdata/sizebench/LICENSE`](testdata/sizebench/LICENSE))
- What is used: test binaries in `testdata/sizebench/bin`, copied unmodified;
  analysis results produced by SizeBench's engine in `testdata/sizebench/oracle`.
  `tools/sizebench-oracle` builds against a separate SizeBench checkout and
  contains none of SizeBench's code. The descriptions of COFF groups in
  `crates/analysis/size/src/describe.rs` began from SizeBench's (corrected
  and extended): `crates/analysis/size/LICENSE-SIZEBENCH`.

## windows-rs

- Source: <https://github.com/microsoft/windows-rs>
- License: MIT, Copyright (c) Microsoft Corporation
  ([`testdata/turbonop-lib/winrt/LICENSE-windows-rs`](testdata/turbonop-lib/winrt/LICENSE-windows-rs))
- Test data: `testdata/turbonop-lib/winrt/winrt.lib` holds objects compiled
  from its C++/WinRT interop tests (`crates/tests/interop`: two fixtures'
  `client.cpp`, the harness's `main.cpp` and `check.h`) and the headers
  its `cppwinrt` generated for them. `tools/turbonop-lib/winrt/run.py` builds
  them from a separate checkout; none of windows-rs's sources are in this
  repository.
