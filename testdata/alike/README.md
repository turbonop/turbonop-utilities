# One program, every instruction set

`tools/alike/build.py` builds `tools/alike/alike.c` with clang and ld.lld
for x64, x86, ARM64, 32-bit ARM (A32 and T32; ARMv5, whose constants are in
literal pools; big-endian data with little-endian code), MIPS, PowerPC (32-
and 64-bit, both byte orders, and POWER10's prefixed instructions), RISC-V,
and LoongArch: position-independent, and linked at one address (`-fixed`).
`-v2`: the same with a function, a constant, and a datum added, after which
everything else has moved.

The same is to be found in all of them:

- `crates/analysis/program/tests/it/alike.rs`: what each function refers
  to, and where the functions are when no symbol says;
- `apps/hexcavator/tests/it/alike.rs`: that a comparison finds what was
  added, and nothing that only moved.
