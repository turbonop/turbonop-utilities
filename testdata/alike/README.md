# One program, every instruction set

`tools/alike/build.py` builds `tools/alike/alike.c` with clang and ld.lld
for x64, x86, ARM64, 32-bit ARM (A32 and T32; ARMv5, whose constants are in
literal pools; big-endian data with little-endian code), MIPS, PowerPC (32-
and 64-bit, both byte orders, and POWER10's prefixed instructions), RISC-V,
and LoongArch: position-independent, and linked at one address (`-fixed`).
`-v2`: the same with a function, a constant, and a datum added, after which
everything else has moved.

`objects`: its object for each, not linked, and for Windows (`coff-`),
macOS (`macho-`), and WebAssembly (`wasm`), with unwind tables, as compilers make them unless told not
to. `objects/placed`: each ELF one linked by ld.lld with every section where
Hexcavator lays it out in the object, and what it doesn't define after them.

The same is to be found in all of them:

- `crates/analysis/program/tests/it/alike.rs`: what each function refers
  to, in the programs and in the objects, and where the programs'
  functions are when no symbol says;
- `crates/formats/image/tests/it/placed.rs`: that the objects' relocations
  are applied as ld.lld applies them;
- `apps/hexcavator/tests/it/alike.rs`: that a comparison finds what was
  added, and nothing that only moved.
