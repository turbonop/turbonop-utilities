# link.exe: control-flow guard

`/GUARD`'s tables, and the load configuration that names them.

Tests: `guard.rs` (in `crates/link/linker/tests/it` unless said otherwise).

## `/GUARD`'s tables

`/GUARD`'s tables, groups of `.rdata` after `.CRT`'s: `.gfids` (the function
table: what the kept `.gfids$y` sections name, the entry point,
`__delayLoadHelper2` with delay loading, and each exported function not
otherwise there with metadata flag 2, export suppressed), `.giats`
(address-taken imports' slots, from `.giats$y`), `.gljmp` (long-jump targets,
from `.gljmp$y`), and with `/GUARD:EHCONT` `.gehcont`. An object not compiled
with `/guard:cf` (`@feat.00` without 0x800) lists nothing, so every function
one of its `REL32` or `ADDR64` relocations refers to is in the function table,
calls included, an import's thunk too; the function as its definition is typed
(0x20, in a code section: a reference's type doesn't count), and not for
`ADDR32NB` (unwind data's), `REL32_1` to `_5`, `SECREL`, `SECTION` or `SREL32`
(link.exe rejects `ADDR32` with `/GUARD`, and crashes on `TOKEN`); of one in a
COMDAT, the COMDAT's start, wherever the function is in it. Each is its
targets' RVAs, ascending, each once; the function table's entries take a
metadata byte (5 bytes, stride 1 in `__guard_flags`' top nibble) once any
function has metadata, in the table or not. The CRT's riscchandler.obj, which
every CRT link pulls in, has the directive `/GUARDSYM:__C_specific_handler,S`.
It marks that function "suppressed" (flag 1), and that marking alone gives the
table its metadata byte, though no table lists `__C_specific_handler`.
`/GUARDSYM` takes only the letter `S` (link.exe: LNK1117), and a name nothing
defines does nothing. A section with functions in the table is put where they
all start on 16 bytes, if one place does that and its own alignment allows it
(an import thunk, packed otherwise, too); if not, where its alignment has it.
- The kinds are each their own, alone or together: `CF`, `EHCONT` and `LONGJMP`
  each give the function table, put the delay-load address tables in a `.didat`
  section of their own (read-write), and mark the image `GUARD_CF`. With
  `LONGJMP` alone only what the objects list (and the entry point) is in the
  function table; exported functions are only with `CF`. `CF` gives `LONGJMP`
  too, until `NOLONGJMP`; `NO` takes back them all.
- `__guard_flags`: 0x100 instrumented; 0x3400 for the function table and the
  delay-load IAT, protected and in its own section; 0x4000 export suppression
  information (`CF`); 0x10000 the long-jump table; 0x400000 the EH continuation
  table; 0x02000000 guarded memcpy.
- `MEMCPY` alone gives no tables: the flag and the mark only, and the objects'
  `.gfids$y` and the like stay in `.rdata`, unread (even those of functions
  nothing refers to). On x86 it is LNK1246, as `EHCONT` is. `DELAYLOADSIGNRET`
  changes nothing link.exe 14.52 writes.
- `EHCONT` and an object not compiled for it (`@feat.00` without 0x4000), by
  its unwind information in the image: a function's of its own section (`/Gy`)
  with `__except` blocks has every address its scope table gives in the
  object's code listed (LNK4291, once for the object), with `__finally` alone
  none; so are the bounds of a function's chained parts (shrink-wrapped code:
  no exception continues there); C++ tables that give such addresses, and
  several functions' unwind information in one section (unless their handlers
  are only `__C_specific_handler` and `__GSHandlerCheck`, without tables), are
  LNK2047, and there is no image (LNK1386). `/FORCE:GUARDEHCONT` (not `/FORCE`)
  makes one without those (LNK4088).
