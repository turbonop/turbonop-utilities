# Programs, and the archives they were linked with

`tools/archives/build.py` builds one program for ELF (x64, ARM64, RISC-V),
Mach-O, and WebAssembly from `main.c` and two archives, with clang and lld
21, and keeps the linker's map (`program.map.txt`), which says what is from
which member of which archive. `libwords-later.a` is another version of
`libwords.a`, which nothing was linked with. `elf-x64-stripped` has no symbols;
`elf-x64-debug` has debug information, of `main.c` alone.

`crates/analysis/program/tests/it/archives.rs` finds the libraries by comparing
each program with its archives, and compares what it finds with the maps;
`apps/hexcavator/tests/it/archives.rs` asks the commands.
