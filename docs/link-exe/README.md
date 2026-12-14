# What link.exe does

link.exe's rules, as turbonop-link follows them. Each was found by experiment
with link.exe 14.52 (its images, its PDBs, and its answers to objects made to
measure one rule at a time), and each has a test: every document names the test
files that hold its rules.

turbonop-link's image is to be link.exe's byte for byte, given the same inputs
and options (with `/Brepro`, or with time stamps and GUIDs set aside). Its PDB
is to be logically the same: the same types, symbols and lines, not the same
bytes. A deliberate difference is said where its rule is. What isn't done yet is
in [TODO.md](../../TODO.md), "turbonop-link".

| Document | What it covers |
|---|---|
| [symbols.md](symbols.md) | reading objects and libraries; which definition a name gets |
| [sections.md](sections.md) | which sections there are, their order, merges, padding, folding |
| [image.md](image.md) | headers, base address, subsystem, resources, relocations, debug directory |
| [imports.md](imports.md) | import tables, delay loading |
| [exports.md](exports.md) | exports, the export object, the import library |
| [guard.md](guard.md) | `/GUARD`'s tables |
| [pdb.md](pdb.md) | the PDB |
| [map.md](map.md) | `/MAP` |
| [messages.md](messages.md) | options' values, messages, exit codes |
| [repro.md](repro.md) | `/LINKREPRO` |
| [arm64.md](arm64.md), [x86.md](x86.md) | what differs from x64 |
| [rust.md](rust.md) | what rustc's links need, and how they compare |

A rule added to the linker gets its sentence here and its test there.
