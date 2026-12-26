# vtables test program

`tools/vtables/build.cmd` builds `tools/vtables/main.cpp` with MSVC for
x64 and ARM64, with RTTI (`/GR`): `vtables-<arch>.exe`, its full PDB
(`vtables-<arch>.pdb`), and its stripped PDB (`vtables-<arch>-stripped.pdb`:
public symbols only, as Microsoft's symbol server serves its own). And,
for x64, ARM64, and x86, without RTTI (`/GR-`): `vtables-nortti-<arch>.exe`
alone, for where its tables start, by what takes their addresses.

`tools/vtables/build-itanium.cmd` builds `tools/vtables/itanium.cpp` with
clang and lld for the C++ ABI every other platform has, with type
information (`-frtti`), its symbols, and no debug information:
`itanium.elf` (position-independent), `itanium-fixed.elf` (linked at its
address, with no relocations), `itanium.macho`, and `itanium.wasm`.
And without type information (`-fno-rtti`): `itanium-nortti-x64.elf`,
`itanium-nortti-arm64.elf`, `itanium-nortti-arm.elf` (32-bit, Thumb), and
`itanium-nortti.macho`. `apps/hexcavator/tests/it/stripped.rs` strips them,
and finds the same tables.

What the MSVC one holds, for `hexcavator vtables` (`apps/hexcavator/tests/it/vtables.rs`):

- `Square` (one base) and `Badge` (two: a second table, `{for `Named'}`).
- Three lambdas held by `std::function`, each in a
  `std::_Func_impl_no_alloc` of its own, with its own table. Their tables
  and RTTI are internal: the stripped PDB has no symbol for them, so only
  their Complete Object Locators find and name them.
