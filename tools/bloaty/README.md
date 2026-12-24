# bloaty as an oracle

`build.cmd` builds [bloaty](https://github.com/google/bloaty) (Apache-2.0) from
a local clone; it is a test oracle only, never a dependency. `compare.py`
then runs bloaty and `hexcavator size` on every ELF, Mach-O, and WebAssembly
fixture in `testdata`, report by report (`-d <source> -n 0`, CSV), and
lists the reports whose rows differ (`--show` prints the rows).

    python compare.py %BLOATY_BUILD%\bloaty.exe target\release\hexcavator.exe

Given files (and `--sources`, several reports of comma-separated sources,
and `--debug-file`), it compares those instead, and says how much of each
report agrees, the largest differences, and both times:

    python compare.py bloaty.exe hexcavator.exe --sources "sections;symbols;segments,compileunits" program

`bytes.py` compares them byte by byte, from bloaty's `--raw-map` and
`crates/analysis/program/examples/ranges.rs`, and puts every byte the two
label differently down to one of the kinds below; what fits none is listed,
and fails:

    cargo build --release -p turbonop-program --example ranges
    python bytes.py %BLOATY_BUILD%\bloaty.exe target\release\examples\ranges.exe

## What differs, and which is right

The oracle is not the spec: a number that differs from bloaty's must be the
more accurate one, and shown to be. On 2026-12-23, over all 452 ELF, Mach-O,
and WebAssembly fixtures and nine sources, 1,748 reports label every byte
alike, 1,445 don't, and bloaty refuses 875; no byte's difference is
unexplained. (Almost half of the 1,445 have a few bytes of the kind `start`.) Entries
of ELF's tables are checked one by one; the other kinds are told by where the
bytes are and what the labels say, and rest on the evidence given here. The kinds, by the names `bytes.py` has
for them, and what shows hexcavator's answer is right, apart from both tools:

| Kind | Bloaty | Hexcavator | Evidence |
|---|---|---|---|
| `tables`, `string table` | skips each relocation table's first entry, and every `SHT_REL` table; gives symbols' entries only what it has labeled | an entry, and its name, go with the address it describes | `bytes.py` reads the tables itself and checks each entry's owner; `symbols_take_their_table_entries` |
| `start` | the first bytes of a section, up to 16, are padding of the last thing in the section before (`.eh_frame_hdr`'s header, 12 bytes, is the last string's; a function's size and locals in WebAssembly, the last function's) | they are the section's; other short gaps are padding, as in bloaty | the section headers; `a_sections_first_bytes_are_no_padding`, `functions_are_whole` |
| `dropped` | a function the linker dropped, which DWARF 5's range lists put at address 0, has the first bytes of the ELF header, if the image is based at 0 | nothing of the program is before its first section | the program headers; `every_byte_is_charged_once` |
| `thread-local` | a thread-local symbol's offset is taken for an address, so `.tdata` is no one's, and symbols of value 0 (files') are the first variable's | its initial value is its, and its unit's | `PT_TLS` and the symbol's type; `thread_local_variables_have_their_initial_values` |
| `references` | data runs from a reference to whatever range is added next; ELF x86-64 only | to the next reference, symbol, or section end; ARM64 and Mach-O too | llvm-objdump's references, `referenced_data_goes_to_the_first_referrer` |
| `dwarf` | misses variables at indexed addresses (`DW_OP_addrx`), and DWARF 5's per-unit tables; reads other strings as units' names on some 32-bit files | has them; a split unit goes by its `.dwo` file's name | the linker's map: of 7,964 bytes of two objects (AArch64, DWARF 5), bloaty gives 1,304 to their unit, hexcavator 7,956 |
| `vtables` | a vtable is given to a unit that uses it (clang describes it in each) | to the unit of the class's own out-of-line virtual functions, as the C++ ABI has it, or to none | the linkers' maps, `compile_units_are_the_linkers_objects`: no byte is given to a wrong unit |
| `Mach-O symbols` | a zero-fill symbol runs on into the file; `__mh_execute_header` has the headers | a symbol ends where its section does; that one is in no section | the section headers; `symbols_run_to_the_next` |
| `Mach-O headers` | in the file, the header and load commands up to the first segment loaded are `[Mach-O Headers]`; in memory, the segment's | the segment that loads them has them in both, as ELF's does; the `sections` source still says `[Mach-O Headers]` | the segment's own file offset, 0; `headers_are_the_same_in_memory` |
| `dSYM` | a dSYM's `__TEXT` and `__DATA` sections have the bytes at their file offsets, which are the program's, not its | they have none: their segments have no bytes in the file | the segment commands' file sizes, 0; `a_dsyms_sections_have_no_bytes` |
| `one file` | an ELF segment's zero-filled memory that no section has is the segment's in `armembers` | the whole file is the one member, in memory too | `a_file_alone_is_its_own_member` |
| `Mach-O objects` | sections are `,__text`; symbols at address 0 are dropped; `ltmp0` is a symbol | named by their own segments; kept; it is the assembler's label for a section | the section and symbol tables; `objects_segments_and_labels`, `symbols_at_zero_in_objects` |
| `Mach-O archives` | every member is `[AR Non-ELF Member File]` | read | `llvm-ar tv`; `static_libraries` |
| `universal` | one image's memory hides another's at the same addresses, and has its symbols; 8 bytes of the header are labeled | each image is as it is alone | each image by itself; `universal_files_are_their_images` |
| `wasm` | data by segment; an object's functions by number; a name section's entry goes by the mangled name | variables and functions by name, with their entries | the symbol and name sections, DWARF; `variables_by_name`, `functions_by_name` |
| `debug file`, `stripped` | needs `--debug-file`; else sections | finds the debug file, or reads MiniDebugInfo; a stripped file's functions are from its unwind tables and exports, and said to be inferred | `symbols_from_a_debug_file_or_mini_debug_info` |
| `names` | a thunk goes by its target and a vtable by its class; Rust's names mangled, or with hashes | each by its own name | llvm-nm; `symbol_names_by_source`, `rust_symbols` |
| `padding` | | short gaps after the above | |

Where hexcavator was the less accurate, or neither was right, it was changed
(2026-12-23): `inlines` leaves symbol tables, unwind entries, and the global
offset table to their sections, as bloaty does, since each describes a
function and not a line; an archive's own structures are its input file's;
and the vtables, dropped functions, thread-local variables, universal files, and sections' first
bytes above. Later that day the sources were written once for every format,
which changed three numbers: Mach-O's headers, a dSYM's sections, and the
memory of a file that is no library, all above; and all of a Mach-O image's
memory is now its architecture's in `archs`, zero-filled or not.

**Where bloaty refuses** (not counted as differences): `armembers` on
Mach-O and WebAssembly, DWARF sources on objects and on ten ELF files ("short
DWARF compilation unit"), `archs` on ELF, and source maps without
`--source-map`.

What both do that isn't shown to be right: a gap of at most 16 bytes within a
table (an undefined symbol's entry) counts as the entry's before it.

On 2026-12-22 it was run on real programs: system ELF programs and shared
libraries, C and C++ libraries by gcc and Clang (DWARF 4 and 5, compressed,
split, and in a separate file; lld, mold), Rust programs for Linux, macOS, and
WebAssembly up to 230 MB, static libraries, and PE files. Segments, sections,
and ELF archives' members were identical but for the PE headers; raw symbols
agreed on 97.6% of the bytes or more; and what else differed is above.
