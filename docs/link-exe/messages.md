# link.exe: options and messages

What the options take, and what link.exe says. turbonop-link's messages have
its numbers and its form, in our own words
([turbonop-link.md](../turbonop-link.md#messages)).

Tests: `messages.rs`, `crates/link/linker/src/config/tests.rs`,
`apps/turbonop-link/tests/command_line.rs` (in `crates/link/linker/tests/it`
unless said otherwise).

## Options' values

Options' values (each of link.exe's 220 options probed with no value, an empty
one, words, numbers, and a comma list). An option that needs a value given
none, or any but `/LINKREPRO`, `/LINKREPROTARGET` and `/LINKREPROFULLPATHRSP`
given `/X:`, is LNK1146, and nothing after it is read. A value to one of the 51 options that take none is
LNK4056, the option taken; a `:NO`-only option given another word, LNK1117.
`/FAILIFMISMATCH` and `/THROWINGNEW` are directives only (LNK4044 on the
command line); `/ALTSOURCEFILES`, `/ARM64XSAMEADDRESS` and `/CLRHEADER`, for an
x64 image, are neither's (LNK4044, and LNK4229 as directives).
- Numbers are C's `strtoul`: blanks, a sign, `0x` hexadecimal, a leading `0`
  octal (`08` is LNK1147), the whole value read, wrapping to 64 bits (`/ALIGN`,
  `/FILEALIGN`, `/VERSION`'s parts and `/EXPORTPADMIN` to 32). After a `,`
  where none is taken, LNK4056.
- `/STACK` and `/HEAP`: `[reserve][,commit]`, each rounded up to 4; an empty
  commit is LNK1147. `/VERSION` and `/OSVERSION`: decimal parts, at most 65535
  (LNK1147), two at most (LNK1117). `/BASE`: a third part is LNK1111.
- `/IGNORE` and `/WX`: each number from 4000 to 4999 (LNK1147), the first not
  empty (LNK1146). Both hold for the whole command line, what comes before them
  too, and `/WX` makes no error of a warning `/IGNORE` leaves out. `/IGNORE`
  doesn't work on LNK4017, 4044, 4086, 4088, 4224, 4229 and 4275: they are said
  whatever it names (`/IGNORE` was tried on 42 others, and works). `/TLBID` outside 1–65535 is LNK4220, `/CGTHREADS` outside
  1–64 LNK4271, `/PDBPAGESIZE` not a power of 2 from 4096 to 32768 LNK1399; one
  that is, the PDB's block size (an incremental link's last PDB of another
  written anew).
- `/ALIGN` not a power of 2: LNK4043, the default; one that is, LNK4108
  (without `/DRIVER`; with it, LNK4226 for one above a page), and LNK1164 for
  the first input section aligned more. Below a page, the file is laid out as
  memory is: the file alignment is the section alignment, and a section's
  uninitialized data is in the file, if anything else is in the section.
- `/SECTION`'s letters are `DEKNPRSW` and `!`, either case; another is LNK1137
  if the image has the section (LNK4039 if not). `S` with no `W` in the result
  is LNK4223. `ALIGN=` after them takes a power of 2 from 4096 to 65536
  (LNK4226 above a page); another is LNK1137.
- `/VERBOSE` takes `CLR`, `ICF`, `INCR`, `LIB`, `REF`, `SAFESEH`, `TELEMETRY`,
  `UNUSEDDELAYLOAD` and `UNUSEDLIBS` (a list); `/TIME` only `:NO`. A
  `/WHOLEARCHIVE` library not found is LNK1356.
- `/DEPENDENTLOADFLAG`: written to the load configuration's DependentLoadFlags,
  whatever its `Size`; with none, LNK4266.
- Checked against each other, after the options are read: a DLL ignores
  `/TSAWARE` and `/LARGEADDRESSAWARE:NO` (LNK4075 each, after `/ALIGN`'s
  LNK4108; an x64 DLL stays large-address aware), and `/ALLOWISOLATION` in any
  form ends the link (LNK1295); `/DELAYSIGN` without `/KEYFILE` or
  `/KEYCONTAINER` is LNK1220; `/SAFESEH` on x64, LNK1246. Of `/ENTRY` and
  `/NOENTRY` the last given counts. `/DEBUG:FASTLINK` is `/DEBUG:FULL`, with
  LNK4315. Messages show an option's name as it was written, after a `/`.
- `/LINKREPRO`, `/LINKREPROTARGET` and `/LINKREPROFULLPATHRSP` without a value
  are unknown (LNK4044); empty, `/LINKREPRO` is LNK4046 and ignored,
  `/LINKREPROFULLPATHRSP` LNK1104 (the current directory).

## Messages and exit codes

Messages and exit codes as link.exe's: on the output (stdout), each line ending
with CR LF, as `source : kind LNKnnnn: message`. The source is the file it is
about by its file name (`a.obj`, a library's member as `x.lib(member.obj)`,
directories dropped from both), the output for the link's summaries (`a.exe :
fatal error LNK1120: 2 undefined symbols`, LNK1169 after LNK2005, LNK1319,
LNK4088), else `LINK`. The kind goes by the number: 1xxx a fatal error, 4xxx a
warning, the others errors (`/FORCE`'s unresolved symbols are still errors,
though the image is written). An unresolved symbol a function refers to is
LNK2019 (`... referenced in function f`), else LNK2001, about the object that
first refers to it, then LNK2001 about each other object that refers to it, in
the objects' order; what the command line wants comes first (the `/INCLUDE`s in
order, then the entry point), a line for each object that refers to it, or
about the link if none does; LNK1120 counts symbols, not lines. A missing input
is LNK1181 (`cannot open input file 'x.obj'`). A failed link's exit code is its
fatal error's number (1120, 1169, 1181).

## Hints

After the last line about an unresolved symbol (with `/FORCE` too), "  Defined
symbols with similar names:" and a line for each external symbol the loaded
files' objects define with the same undecorated name (`f`, `f@4`, `?f@@YAHH@Z`,
`?f@N@@YAHXZ`), by decorated name. None for a constructor, operator or template
(`??`), for `__imp_` names, or for a name that doesn't start as the machine's
do (x64's `@f@4`, x86's `f@@4`); nor for an option's or a `.def`'s export said
early.

## Damaged objects

Damaged objects (`object::damage`), each kind with its error:
- LNK1107 "cannot read at 0xN" for headers past the file's end (N the file's
  size), or a section's contents or relocations (N where they end; not the
  relocations of what isn't in the image).
- LNK1235 for a symbol table past the end, a symbol in a section past the last,
  a name whose offset isn't in the string table, and a relocation to a symbol
  past the last. LNK1106 for a string table past the end, or none after a
  symbol table.
- An empty file is LNK1136.

## `/FORCE`

Unresolved symbols are reported and linked to the image base (LNK4088); a
discardable section's reference to a discarded symbol (DWARF's) is left as it
is. An import library past 65,535 objects (three and one per export) is
LNK1189, even with `/NOIMPLIB`.
