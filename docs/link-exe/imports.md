# link.exe: imports and delay loading

The import tables, and delay loading's.

Tests: `imports.rs` (in `crates/link/linker/tests/it` unless said otherwise).

## Imports

Built from the import libraries' own pieces (each short import's slots, the
import descriptors, the null thunks), which sort by member name (the DLL's:
byte order, upper case first): the IAT, the lookup tables, and the names (each
DLL's hint/names, then its name) are in that order. The import directory is in
the order each DLL's first import was loaded.

## The imports within one DLL

The imports within one DLL are in `qsort`'s order: link.exe's `SortPGRPByPMOD`
sorts each `.idata` group's contributions with the C runtime's `qsort` and
`CompareIdataPCON`, which compares the DLLs' file names (case-sensitive), then
section and module flags, and otherwise returns 0 (so `qsort`, not stable,
decides). turbonop-link sorts the same array with a port of the UCRT's `qsort`.
The array holds every import that loaded and every null thunk, of every DLL, in
load order. That includes a DLL none of whose imports `/OPT:REF` keeps
(llvm-nm's USER32, OLEAUT32 and api-ms-win-crt-time): its pieces are sorted and
then dropped with it, and their places change where the other DLLs' imports
land. (Seen under cdb: link.exe's llvm-nm sort has 318 pieces; leaving out
those 13 changed MSVCP140's, VCRUNTIME140's and seven api-ms-win-crt DLLs'
orders.)

## Delay loading

Delay loading (`/DELAYLOAD`, x64), as link.exe lays it out (but the DLLs a
program is always loaded with, `kernel32.dll` and 16 others, which it refuses:
LNK4194): a delay-loaded DLL's import wants no import descriptor but
`__delayLoadHelper2` (asked for as the first one loads). Where the DLL's first
import loads: its `__tailMerge_dll` (0x79 bytes of code: the argument registers
saved, the helper called with the DLL's descriptor, `jmp rax`; its `.pdata`
entry covers all but the `jmp rax`, its unwind data is a 0x18-byte prologue
allocating 0x68), the DLL's name (in `.rdata`, on 16 bytes), its module handle
(`__hmod__`, 8 bytes of `.bss`); where each import loads, its `__imp_load_x`
(`lea rax, [slot]; jmp tail merge`, 12 bytes). The tables are groups that sort
with `.idata`'s: `.didat$2` (32-byte descriptors: attributes 1, the name,
handle, address table, name table, bound table and unload table RVAs), `$3`
(the null descriptor), `$4` (each DLL's name table), `$6` (hint/names, in load
order), `$7` (each DLL's bound table, zeros, then room: 0x100 bytes and a tenth
of the bound tables' size as it was before `/OPT:REF`, 8 bytes for each
delay-loaded import that loaded and each DLL's end; the room goes with the last
delay-loaded import to load, so there is none if `/OPT:REF` drops that import;
no `$7` with `/DELAY:NOBIND`), `$8` (each DLL's unload table with
`/DELAY:UNLOAD`: a copy of the address table), and `$5` (each DLL's address
table, in `.data`: each slot its thunk's address, with a base relocation). The
descriptors, bound tables and hint/names are in the order the DLLs' first
imports (and the imports) loaded. The name, address and unload tables are in
link.exe's sort of them. link.exe sorts each of those sections' pieces with the
CRT's `qsort`. The pieces are every delay-loaded import that loaded (dead ones
too, dropped after the sort) in load order, plus each DLL's table end, made
right after the DLL's first import. The key is the file name, without directory
or extension (`_wsplitpath`'s), of the archive member each piece came from (an
import library's members are named for their DLL: `KERNEL32`), compared
case-sensitively (`wcscmp`: `SHELL32` before `ole32`), and a DLL's end sorts
after its imports. So the DLLs' tables are in their names' order, and since
`qsort` isn't stable, equal names stay where it leaves them. At 8 pieces or
fewer it selection-sorts, so one DLL's loads A,B,C give C,B,A and A..G give
G,B,C,D,E,F,A. Above 8 it partitions, so A..H give A,G,B,C,D,E,F,H, and
C,Q,F,A,X,E,B,I,M,G give C,M,Q,F,A,X,E,B,I,G. Each DLL's order also depends on
the other DLLs' pieces: x's 9 imports alone give A,H,B..G,I, but followed by
y's 3 they give A,I,B..H. (Found with link.exe under a debugger: its comparison
function, at link+0xf1304 in 14.52.37029, compares the modules' file names,
then piece flags that set the table end apart. Checked against link.exe on
about 150 links of 1 to 7 DLLs, 0 to 20 imports each, dead imports, `/OPT:ICF`,
`/DELAY:UNLOAD`, `/DELAY:NOBIND`.) `/DELAYLOAD` names an import's archive
member (case aside), not the DLL in the import object: with x.dll's imports in
members named `z.dll`, `/DELAYLOAD:z.dll` delay-loads them (the descriptor
still names x.dll) and `/DELAYLOAD:x.dll` leaves them ordinary imports. The two
names are the same in every import library lib.exe or link.exe makes; an import
object given on the command line goes by its DLL. A `/DELAYLOAD` name no import
goes by is LNK4199.
