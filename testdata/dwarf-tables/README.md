# Macros and indexes, in each form

`tools/dwarf-tables/build.py` builds one small program of two units with
clang 21 and GCC 15, whose DWARF has macros (`.debug_macro` by index, by
offset, imported, and GNU's before DWARF 5; `.debug_macinfo`), its source
files' MD5 sums (clang, DWARF 5), and indexes (`.debug_names`,
`.debug_aranges`, `.debug_pubnames`, `.debug_pubtypes`, and GNU's of those);
and `-later`, another version of it: a macro changed, one gone, one new, and a
new function. The text beside each is llvm-dwarfdump's (LLVM 24) of its macros
and indexes; `apple.txt`, that of Apple's tables in
`testdata/four-formats/shop.macho.dwarf`.

`crates/symbols/debuginfo/tests/it/dwarf_tables.rs` compares what is read with
the texts; `crates/analysis/binary-diff/src/dwarf/tests.rs` compares the
programs.
