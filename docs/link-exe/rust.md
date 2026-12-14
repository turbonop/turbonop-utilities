# Rust programs

rustc's `x86_64-pc-windows-msvc` target links with link.exe, so `-C
linker=<turbonop-link.exe>` links Rust programs with turbonop-link. Measured
2026-12-09 on this repository's own crates: rustc 1.100.1, link.exe
14.52.37025; each link line recorded by a stand-in linker (which kept its
response file and environment) during `cargo build` and `cargo test --no-run`
with `-C save-temps`, then replayed with `/Brepro` into separate directories,
one link at a time, on the ThreadRipper (32 threads, the filler paused), best
of three wall times, without `/MAP`.

What rustc passes: its objects and rlibs (archives of objects, `lib.rmeta`, and
the import members rustc makes for raw-dylib, with a null import descriptor per
DLL, `__NULL_IMPORT_DESCRIPTOR_<dll>`), the SDK's import libraries
(kernel32.lib twice), `/defaultlib:msvcrt`, `/NXCOMPAT`, `/OPT:REF,NOICF` at
opt-level 0 and `/OPT:REF,ICF` otherwise, `/DEBUG`, `/PDBALTPATH:%_PDB%`, four
`/NATVIS` files; a DLL (proc-macro, cdylib) adds `/DLL`, `/DEF` and `/IMPLIB`,
and a cdylib using raw-dylib itself a `<dll>_imports.lib` rustc writes.

| Image (profile) | link.exe bytes | turbonop-link bytes | Identical | link.exe | turbonop-link |
|---|---:|---:|---|---:|---:|
| hexcavator.exe (opt-level 0, full debug info) | 37,173,248 | 37,173,248 | yes | 4.58 s | 1.82 s |
| turbonop_link.exe (opt-level 0) | 11,747,328 | 11,747,328 | yes | 2.07 s | 0.88 s |
| rules test (opt-level 0) | 12,837,888 | 12,837,888 | yes | 2.13 s | 0.90 s |
| it test (opt-level 0) | 2,593,280 | 2,593,280 | yes | 1.83 s | 0.74 s |
| turbonop_linker unit tests (opt-level 0) | 3,849,728 | 3,849,728 | yes | 1.39 s | 0.61 s |
| procupine.exe (opt-level 0) | 1,346,560 | 1,346,560 | yes | 0.37 s | 0.25 s |
| c2.dll, a cdylib (opt-level 0) | 884,736 | 884,736 | yes | 0.30 s | 0.22 s |
| serde_derive, a proc-macro DLL | 2,202,112 | 2,202,112 | yes | 0.28 s | 0.18 s |
| hexcavator.exe (release: opt-level 3, debug info) | 18,560,512 | 18,560,512 | yes | 2.39 s | 1.00 s |
| turbonop_link.exe (release) | 5,505,536 | 5,505,536 | yes | 1.06 s | 0.51 s |
| rules test (release) | 6,255,616 | 6,255,616 | yes | 1.10 s | 0.52 s |
| procupine.exe (release) | 674,304 | 674,304 | yes | 0.28 s | 0.22 s |
| c2.dll (release) | 445,952 | 445,952 | yes | 0.24 s | 0.20 s |
| hexcavator.exe (dev: opt-level 3, line tables) | 21,356,544 | 21,356,544 | yes | 2.03 s | 0.75 s |

- **Every link at opt-level 0** (programs, tests, the cdylib, the proc-macro,
  their import libraries) is byte-identical to link.exe's.
- **Every optimized link** (dev and release, `/OPT:ICF` included) is
  byte-identical to link.exe's.
- **The PDBs** differ from link.exe's in a few records: see TODO.md.
- **Speed**: about 2.5 times link.exe's on the large links; the small ones (0.2
  s) are mostly fixed cost. In hexcavator's opt-level 0 link (1.8 s), the PDB
  takes 0.95 s (type numbering 0.39 s, merge 0.18 s, GSI 0.13 s), the library
  search 0.25 s (5,367 rlib members parsed), layout 0.16 s. `/MAP`, which rustc
  doesn't pass, costs turbonop-link 0.94 s in hexcavator's release link.

## 32-bit x86

This repository's hexcavator (18 MB in the development profile, 15 MB
released), turbonop-link, the ltcg-probe's `ltcg-drive.exe` and its `c2.dll` (a
`cdylib` of no exports, with its import library; its export object but for the
linker's path), each link replayed through both linkers as rustc gave it
(`/DEBUG`, `/SAFESEH`, `/LARGEADDRESSAWARE`, `/OPT:REF,ICF`, natvis files):
byte for byte, in both profiles (the release links' ICF too, as x64's).
