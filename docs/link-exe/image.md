# link.exe: the image

The headers, the options that set them, what can't be linked at all, and the
pieces link.exe adds itself.

Tests: `image.rs`, `relocations.rs`, `outputs.rs` (in
`crates/link/linker/tests/it` unless said otherwise).

## `/FIXED`, `/DYNAMICBASE`, `/HIGHENTROPYVA`

An x64 image's `HIGH_ENTROPY_VA` is on unless `/HIGHENTROPYVA:NO`, even with
`/DYNAMICBASE:NO` or `/FIXED`. An EXE's `/DYNAMICBASE:NO` is `/FIXED` (no
relocations) unless `/FIXED:NO`; a DLL's isn't. `/FIXED` and `/DYNAMICBASE`
both given, as they last are, is LNK1295, even with `/PROFILE`. Otherwise
`/PROFILE` keeps the relocations, with LNK4075 if `/FIXED` was given. An image
without base relocations, but whose only addresses are absolute symbols' or
with an EH continuation table (`/GUARD:EHCONT`, x64 and ARM64; not an empty
one), has a `.reloc` of one block without entries, at page 0.

## What can't be the image

What can't be the image (`base_address`):
- LNK1246 as soon as the first object gives the machine, before an input after
  it that can't be opened: `/SAFESEH` but on x86; `/FIXED` or `/DYNAMICBASE:NO`
  on ARM64. x86's `/HIGHENTROPYVA` is LNK1246 too, once the symbols are
  resolved. ARM64's `/LARGEADDRESSAWARE:NO` is LNK4075 and not taken.
- The base: LNK1224 if it isn't on 64 KB, is 2 GB or more with x64's
  `/LARGEADDRESSAWARE:NO`, or 4 GB or more on x86; LNK1355 below 4 GB on ARM64,
  where x64 is only warned (LNK4281).
- LNK1249 if the image, laid out, ends past 2 GB when it isn't large address
  aware, 3 GB on x86 when it is, or 64 bits.
- LNK1248 if the image is larger than 2 GB (0x80000000, its size rounded to its
  sections' alignment; that size itself is allowed), on every machine.
- LNK4072, about the image, if it has more than 96 sections, on every machine
  and for drivers too: after LNK4281. Past 65,535 link.exe counts them from 0
  again, and writes an image that says it has those few; ours is refused from
  65,535 on (the number after the last section's is an absolute symbol's).
- LNK1201 if the PDB can't be written or the file there isn't a PDB: after the
  unresolved symbols, before anything is written.

## The subsystem

The subsystem without `/SUBSYSTEM`: the console's if the objects name `main` or
`wmain` (defined or not), Windows' if they name `WinMain` or `wWinMain`, else a
DLL's is Windows' (entry point or not). An EXE's is then told by the same names
once the libraries were searched (their members'), or is LNK1221 (LNK1561
without `/ENTRY`). The entry point is chosen when the subsystem is.

## `/SUBSYSTEM`'s version

`/SUBSYSTEM`'s version (x64): a console, GUI or native image's at least 5.02,
the others' a major version of at least 1; one below is LNK4010 "X isn't a
possible subsystem version, so the default one is used" (X as given, but a
native image's of major 1 or more, and any 5.x, as `%d.%02d`), the default
used. A console, GUI or native image's OS version is the subsystem's unless
`/OSVERSION` (default 6.0); EFI's, a boot application's and POSIX's 0.0, their
subsystem's default 1.0 (POSIX's 19.90).

## `/STUB:file`

The file (at least 64 bytes, "MZ" first, else LNK1132; LNK1104 if it can't be
read) is the image's DOS header and stub, padded to 8 bytes, its `e_lfanew`
set; the Rich header follows it, its checksum starting from the padded length
and taking the stub's bytes as given (its own `e_lfanew` too). Relocations
starting before 0x40 are LNK4060 (the header is cut short). Each message is
about the file as given. An incremental relink of an image with another stub is
a full one.

## The headers

The headers have room for exactly the section headers written: no `.reloc`'s
when there are no base relocations (a minimal image's headers are 0x200 bytes,
the Rich header unpadded).

## The Rich header

The Rich header (link.exe's `CbBuildProdidBlock`): link.exe's own entry (0x102,
build 37029) first in a list to whose front each new `@comp.id` goes, walking
the command line's objects from the last to the first, then each library's
members from the last in the archive to the first (link.exe makes the command
line's modules in order and a library's in the order of their offsets, each put
at the front of its list: its `/VERBOSE` pass 2 lists them so). An import
object is 0x00010000, an object without a `@comp.id` 0. The checksum is the
stub's length, its bytes rotated left by their offsets (`e_lfanew` zero), and
each entry's ID rotated left by its count; then `(checksum >> 5) % 3 + 1` empty
entries, as many as fit in the headers without enlarging them.
`/EMITTOOLVERSIONINFO:NO` leaves the header out: the PE header is right after
the stub.

## The debug directory's entries

The debug directory's entries, in order: CodeView and VC feature with `/DEBUG`
(the second not with `/NOVCFEATURE` or `/PROFILE`), the COFF groups (POGO; not
with `/NOCOFFGRPINFO` or `/EMITPOGOPHASEINFO`), `/Brepro`'s, the extended DLL
characteristics. With none, there is no directory.

## What link.exe adds to `.rdata`

The volatile metadata (`.rdata$voltmd`, 24 bytes, `__volatile_metadata`, for
x64's load configuration but in every x64 image, with no load configuration
too); the debug directory, at the end of the `.rdata` group; its data in
`.rdata$zzzdbg`: the `coffgrp` list (each non-empty group's address, size, and
name, after a zero signature), in room for every group something is in, empty
ones too (an assembler's empty `.gssep$x` and `.gsspr$y`: the debug entry's
size is the list's, the rest zeros), and, with `/Brepro`, the `repro` entry
(32, then a 32-byte hash whose last 4 bytes are the time stamp); with the CET
options, last, an `EX_DLLCHARACTERISTICS` entry (type 20) of 4 bytes:
`/CETCOMPAT` 1, `/CETCOMPATSTRICT` 2, `/CETIPVALIDATIONRELAXED` 4,
`/CETDYNAMICAPISINPROC` 8 (each `:NO` clears its bit; no entry if none is set).
The hash, as link.exe's `IMAGE::Normalize` computes it: SHA-256 of the whole
image with every time stamp (the file header's, each debug directory entry's,
the export directory's) and, with a PDB, the CodeView record's GUID and age set
to all ones, and the repro entry's length and hash to zeros; then its last 4
bytes are every time stamp and its first 16 the PDB's GUID (the age as it was).
`/GUARD`'s tables (`.gfids$y` and the rest) are empty groups of `.rdata`.

## The checksum

The checksum (CheckSumMappedFile's: 16-bit words summed with their carries,
then the file's length) is written for `/RELEASE` and for a native, EFI or boot
application's image, not otherwise (`/DRIVER /SUBSYSTEM:CONSOLE`: 0). A native
image's `.rsrc` is discardable.

## Base relocations

Base relocations cover every section, discardable ones too (a driver's
initialization data). A shared, writable section with some is LNK4092; a
shared, writable `.idata` LNK4238.

## Relocations that can't be applied

Relocations that can't be applied (`bad_fixup`): LNK1430 past the section's end
and LNK1190 for a type that isn't one are fatal, the first said alone. LNK2013
(out of reach), LNK2014, LNK2040 (not the instruction it is for) and LNK2048
are errors, then LNK1165.

## x64's rarer relocations

`SECREL7`: the byte, signed, plus the target's offset in its section, which
must come to 0..127 (otherwise LNK2014, and the link fails, LNK1165). `SREL32`
(span-dependent): link.exe leaves the field as it is.

## `/DRIVER[:WDM][,UPONLY]`

`/DRIVER[:WDM][,UPONLY]` (values in any case; others LNK1117), as link.exe
14.52 makes an x64 driver:
- Every section is `NOT_PAGED` but those whose names start `PAGE` (in
  capitals), discardable ones and `.reloc`; `INIT` is discardable, even with
  `/SECTION:INIT,!D`. Its exports are always in an `.edata` of their own; its
  import directory, lookup tables and names in `INIT` (made if no input has
  it), the address tables in `.rdata`. `/DELAYLOAD` is ignored (LNK4075; a
  native image's too). `/SECTION:x,!P` pins a section (even a discardable one);
  `P` changes nothing. The sections go non-paged, then paged, then `.rsrc`,
  then discardable ones, then `.reloc`, each class in input order (code, data,
  `.bss` within it).
- No `TSAWARE` (nor for a native image). `UPONLY` sets `UP_SYSTEM_ONLY`; `WDM`
  sets `WDM_DRIVER` and makes the OS and subsystem versions 1.10 unless given
  (the OS version then the subsystem's).
- The default output is `.sys`; with no `/SUBSYSTEM`, LNK1221.
  `/DYNAMICBASE:NO` and `/MANIFEST` are LNK1295 (about the image); `/ALIGN`
  gives no LNK4108. A driver isn't linked incrementally (LNK4075, as
  `/RELEASE`).
- `/NOENTRY` without `/DLL` is LNK1325, driver or not.

## `/KERNEL`

`/KERNEL` (a value is LNK4056): LNK4257 for each object, as it loads, whose
`@feat.00` has 0x80000000 without 0x40000000 (a compiler that knows `/kernel`,
not given it; a `/GL` object's too); no volatile metadata in an x64 image
unless `/EMITVOLATILEMETADATA` is given; never linked incrementally
(`/INCREMENTAL` is LNK1295, before any other option's conflict with it but
`/FIXED`'s).

## A native image without `/DRIVER`

A native image without `/DRIVER` that imports from a DLL of the Windows
subsystems (KERNEL32, USER32, MSVCRT...) is LNK4237, once for each, by name,
about the first library member of it.

## The manifest

None by default (an EXE's or a DLL's, `/DEBUG` or not); but a
`/MANIFESTDEPENDENCY` (an object's directive too) without `/MANIFEST` writes
one beside the image, unless `/MANIFEST:NO`. `/MANIFEST` writes
`out.exe.manifest` (or `/MANIFESTFILE`'s path), `/MANIFEST:EMBED[,ID=n]` makes
it RT_MANIFEST (24), ID 1 for an EXE, 2 for a DLL, or `n`, language 1033, among
the `.res` files' resources (a `.res` with an RT_MANIFEST of that ID is CVT1100
then LNK1123). The XML: `<?xml version='1.0' encoding='UTF-8'
standalone='yes'?>`, the `assembly` element, the UAC section
(`requestedExecutionLevel level='asInvoker' uiAccess='false'`, `/MANIFESTUAC`'s
fragment in its place, none with `/MANIFESTUAC:NO`), then a `dependency` per
`/MANIFESTDEPENDENCY` (each text once, the command line's first), two spaces of
indent, CRLF. `/MANIFESTINPUT` needs `/MANIFEST:EMBED` (LNK1220); link.exe then
runs `mt.exe /out:merged /manifest inputs... its own` and embeds what mt.exe
writes (its own serialization: a BOM, no whitespace), as turbonop-link does
(LNK1327 if mt.exe fails). `/ALLOWISOLATION:NO` changes only the DLL
characteristics (0x200). In the Rich header an embedded manifest counts as
resources (cvtres's entry, before the export object's); of several `.res`
files, an embedded manifest one of them, each but one counts as 0x00970000
first.

## Resources

Resources (`.res` files, cvtres's work): the directory (with its strings) is
the `.rsrc$01` group, the data `.rsrc$02` from the next 16 bytes, in the order
of the `.res` files (not the directory's), each resource's on 8 and the whole
to 8, and the strings in theirs too (type before name, each once). A resource
without data is left out; with no other, the section is an empty directory. The
Rich header has cvtres's entry (0xFF, build 37029, once) before the inputs'.

## An address never crosses a page

In an image that moves (`/DYNAMICBASE`, not `/FIXED`), link.exe places each
piece of a section so that no place a base relocation patches (x86's `DIR32`,
x64's and ARM64's `ADDR64` and `ADDR32`) crosses a 4 KB page, moving the piece
on by its alignment until none does (data too; not for a `REL32` or an
`ADDR32NB`; and not without `/DYNAMICBASE`, though a DLL's base relocations
then cross).

## An executable without `/DYNAMICBASE` is `/FIXED`

An executable without `/DYNAMICBASE` is `/FIXED` (no base relocations,
`RELOCS_STRIPPED`) unless `/FIXED:NO`; a DLL keeps its relocations. x64's
`HIGH_ENTROPY_VA` doesn't depend on `/DYNAMICBASE` or `/FIXED`, only on
`/HIGHENTROPYVA` and large addresses; an x64 EXE with `/LARGEADDRESSAWARE:NO`
is based at 0x400000.

## The load configuration

The load configuration (`_load_config_used`) is looked for only if
`__security_cookie` is defined or with `/GUARD:CF`; `/GUARD:CF` without one is
LNK4266. One whose `Size` is below 4 or past its data's end (the section's) is
LNK1329, as is one whose data ends before a field an option is about:
`DependentLoadFlags`, `GuardFlags`, and the counts of the address-taken imports
(`CF`), `longjmp` targets and continuations. On x86 the `Size` doesn't matter
before Windows 8.
