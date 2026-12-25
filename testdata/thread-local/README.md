# Thread-local variables in objects

`tools/thread-local/build.py` builds `tools/thread-local/thread_local.c`,
which defines thread-local variables and refers to them, and to one it
doesn't define, with clang 21, as an object of each format and of several of
ELF's instruction sets. `-debug` has debug information (DWARF; CodeView for
COFF).

`apps/hexcavator/tests/it/objects.rs` finds each variable where its object
has it, and what refers to it.
