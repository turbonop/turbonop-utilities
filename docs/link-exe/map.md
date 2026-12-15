# link.exe: the map

Tests: `map.rs` (in `crates/link/linker/tests/it` unless said otherwise).

The map (`/MAP`, `crates/link/linker/src/write/map.rs`) is link.exe's, line for line,
but the time stamp's (link.exe prints its date in local time, as the CRT's
`localtime` gives it: `TZ`, else the Windows time zone; turbonop-link always in
UTC, on every platform, by decision of 2026-12-15). CRLF lines: the output's stem, `Timestamp is`, `Preferred load address
is`, then every section's groups but `.reloc`'s (`SSSS:OOOOOOOO LLLLLLLLH name
CODE|DATA`), empty ones too: a group with contents runs to the next group with
any, an empty one starts where what's before it ends and has no length
(link.exe's room after the delay bound tables is 0x103 bytes, so an empty group
after it starts a byte before turbonop-link's room ends). Then the publics by
VA, then name: 29 x64 absolutes link.exe always defines (`<absolute>`, a
`/GUARD` table that's in the image `<linker-defined>` where it is instead),
each object's externals with `f` for a function (type 0x20) and `i` for one in
an "any" COMDAT with an external leader, from `lib:member` (the library as the
link named it, without extension; the member without directories) or the
object's file name; commons `<common>`; `__ImageBase` (if referenced) and
`__volatile_metadata` `<linker-defined>`; aliases at what they name (an
import's thunk too); import slots and thunks, and the import libraries'
descriptors, null descriptor, and null thunks where turbonop-link's tables put
them; the delay-load tables' names link.exe makes (`__tailMerge_dll` lower
case, `__imp_load_x` `f`, `__sz_DLL_dll`, `__hmod__DLL_dll`,
`__DELAY_IMPORT_DESCRIPTOR_dll`, `__NULL_DELAY_IMPORT_DESCRIPTOR`,
`\177DLL_NULL_THUNK_DATA_DLN`/`DLB`/`DLA`/`DLU`, from the DLL's first import's
library). Control bytes print as `\ooo`. Then `entry point at`, and the
statics: class 3 symbols without aux records, not in `.pdata` or an empty
section (MASM's `$xdatasym`); at one address by the command line's objects
first, then libraries' members, each by its whole name as the link has it (a
library's path and the member's, byte order: libucrt's `internal\...` before
`misc\...` before `startup\...`), then by name. With `/GUARD:CF` the
`.gfids$y`, `.giats$y`, `.gljmp$y`, `.gehcont$y` statics are listed at their
values as RVAs, against the section their group is in (offsets wrap:
`0002:ffffe000`). The export object's statics (`.edata`, `rgpv`, `rgszName`,
`rgwOrd`, `szName`, `$N` and the ordinal) come from `<out>.exp`; resources'
`$R` and where cvtres put the data (six hex digits) from their `.res`; each
tail merge's unwind data `xdata`. With `/MAPINFO:EXPORTS`, the exports by
ordinal, each its symbol (x86's with its underscore) or `Forwarded to x.f`, and
`exported name:` when it has one and it is another. With `/MAPINFO:PDATA`, the
function table's statics too (`$pdata$...`), those whose function was dropped
at the image's base, against `.pdata`'s section; each where the sorted table
has its entry. Under `/OPT:NOREF` (`/DEBUG`'s default), every static whose
section was left out (a COMDAT dropped as a copy, `.volmd`'s `_volmd`) is
listed at its value as an RVA, against the section its group is in (or section
0); and each import member loaded, kept or not, has a `.debug$S` static in
section 0 at minus the image's size (with `/DEBUG`; else 0), as link.exe lists
them. link.exe's "size" there is where it would put the debug sections: after
the room it kept for the base relocations while laying out, which counts the
addresses of absolute symbols as base relocations too (as the static debug
CRT's load configuration has them), so a page or more past the image's end
when those blocks would be. Formatted on every
core. hexcavator reads it (`turbonop-linkmap`).

Section 0's entries are listed by value, the linker's own image-base entries
after the absolutes.
