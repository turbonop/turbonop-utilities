# link.exe: ARM64

Tests: `arm64.rs` (in `crates/link/linker/tests/it` unless said otherwise).

Plain ARM64 (`/MACHINE:ARM64`, `aarch64-pc-windows-msvc`), not ARM64EC or
ARM64X; measured against link.exe 14.52's cross linker
(`vcvarsamd64_arm64.bat`) by linking objects of cl's and objects made to
measure one rule at a time, then comparing bytes (nothing ARM64 runs on these
machines). What differs from x64, and how turbonop-link does it:

## The machine

The machine is `/MACHINE`'s, else the first file's. With neither it's the one
link.exe itself runs on, with LNK4068: X64 for the x64 programs (`Hostx64`,
whatever their target), ARM64 for the ARM64 ones. The image's operating system and subsystem versions default to 6.2 (Windows 8's,
ARM64's first), not 6.0.

## Hybrid libraries

The toolset's ARM64 libraries are ARM64X ones, their first members ARM64EC's.
An ARM64 image's link says no LNK4272 about a library led by ARM64EC members
(or of them only), as link.exe's.

## No volatile metadata

No volatile metadata (`.rdata$voltmd` is x64's): the load configuration's
pointer to it is 0 with no base relocation, and the map lists
`__volatile_metadata` as an absolute 0 (whether anything refers to it or not),
the PDB as a public in the absolute section (when the load configuration refers
to it).

## Relocations

Relocations (`IMAGE_REL_ARM64_*`). A branch's displacement is ORed into the
instruction, whatever its field held (a field's bits are never an addend: `bl`
holding 1 with a target 0x17 words on gives 0x17, holding 2 gives 0x82 for
0x80); everything else adds:

| Type | Field | Value |
|---|---|---|
| `ADDR64`, `ADDR32`, `ADDR32NB` | 8, 4, 4 bytes | + the address (`ADDR32` its low 32 bits, no error), the RVA |
| `REL32` | 4 bytes | + S - (P + 4) |
| `SECREL`, `SECTION` | 4, 2 bytes | + the offset in its section; the section's number |
| `BRANCH26`, `BRANCH19`, `BRANCH14` | `b`/`bl`; `b.cond`/`cbz`; `tbz` | ORs (S - P) / 4 |
| `PAGEBASE_REL21` | `adrp`'s 21 bits | page(S + A) - page(P), A the field signed, in bytes |
| `REL21` | `adr`'s 21 bits | S + A - P |
| `PAGEOFFSET_12A`, `SECREL_LOW12A` | `add`'s 12 bits (its shift 0, else LNK2040) | (S + A) & 0xFFF, A the field |
| `SECREL_HIGH12A` | `add`'s 12 bits (its shift 12, else LNK2040) | ((S + A) >> 12) & 0xFFF, A the field signed |
| `PAGEOFFSET_12L`, `SECREL_LOW12L` | a load's or store's 12 bits | ((S + A) & 0xFFF) / size, A the field times the access's size (16 for `q` registers); not a multiple of the size is LNK2048 |

`ADDR64` is a `DIR64` base relocation, `ADDR32` a `HIGHLOW` one. `TOKEN`
(CLR's) isn't supported. A branch past its reach goes through a range-extension
thunk (below).

## An import's thunk

An import's thunk is `adrp x16, slot; ldr x16, [x16, slot]; br x16` (12 bytes,
on 4 bytes, packed among the code as x64's).

## Code's padding

Code's padding is zeros, not `int3`.

## The function table

The function table (`.pdata`) has 8-byte entries (the function's RVA, then its
unwind data's RVA or the packed form), sorted by function as x64's. An object
whose `.pdata` section's entries aren't in strictly increasing order of
function (one given twice too) is LNK1223, `the object's function table
(.pdata) is damaged or out of order`, on x64 as on ARM64; each `.pdata` section
is checked alone. The error is fatal once the map is written, as link.exe's: no
image, and under `/Brepro` the map's time stamp is `ffffffff`.

## Room for thunks under `/OPT:NOLBR`

Room for thunks under `/OPT:NOLBR` (the default with `/OPT:NOREF`, so with
`/DEBUG`; an `/OPT:LBR` or `/OPT:NOLBR` given wins whatever the order): once
the image's code (laid out as usual) is 0x8000 bytes or more (0x7FF0 isn't),
link.exe leaves, after each section of code, 12 bytes of zeros (on 4 bytes) for
each symbol outside the section that its branches (`BRANCH26`, `BRANCH19`,
`BRANCH14`) name (`memcpy` and `memmove` are two, though at one address, and so
are two functions ICF folded), and lays the image out again; with `/OPT:LBR`,
none. `/INCREMENTAL` with `/OPT:LBR` is LNK1295, on every machine, but where
`/LTCG`, `/PROFILE`, `/FORCE` or `/OPT:ICF` rules it out first. The PDB lists
the room as `* Linker *`'s contributions (turbonop-link's doesn't yet).

## Delay loading

The DLL's `__tailMerge_` is 0x6C bytes of code on 4 bytes (`stp fp, lr, [sp,
#-0xE0]!`, x0-x8 and q0-q7 saved, `mov x1, x17`, `adrp x0; add x0` to the DLL's
descriptor, `bl __delayLoadHelper2`, `mov x16, x0`, the registers restored, `br
x16`); its `.pdata` entry's unwind data is packed (0x0760006D) and it has none
in `.xdata`, though link.exe still makes the (empty) `.xdata` group there,
which moves `.rdata$zzzdbg` before it (and the map has no `xdata` static). Each
import's `__imp_load_` is `adrp x17; add x17` to its slot, then `b` to the tail
merge (12 bytes, on 4). The bound table's room is x64's, rounded up to 4 bytes
with `/OPT:REF` (0x104 where x64's is 0x101 or 0x102; without `/OPT:REF`, as
with `/DEBUG` alone, x64's; the map's empty `.edata` group after it shows it).

## Range-extension thunks

A branch (`BRANCH26`, 128 MB; `BRANCH19`, 1 MB; `BRANCH14`, 32 KB) that can't
reach its target goes to a thunk, `adrp x16; add x16, x16, #lo12; br x16` (12
bytes). Without `/OPT:NOLBR`'s room, link.exe walks each code section's pieces
in order; the branches out of reach wait for an island, which goes after the
last piece it can follow with its end still in reach of the earliest-waiting
branch (islands are only ever forward of their branches, and only between
pieces); it has a thunk for each waiting target once, the latest piece's
targets first, each piece's in its relocations' order. A later piece never uses
an earlier island's thunk. As an island moves what follows, a branch in reach
before may not be after: link.exe takes it into the same island (turbonop-link
lays the image out again until the islands stay the same). With `/OPT:NOLBR`'s
room (above) each piece's thunks go in its own room, packed first, the rest
zeros. A piece of code too large for any island to be in reach crashes link.exe
(LNK1000); turbonop-link says the relocation is out of range.

## `/GUARD:CF`

An object not compiled with `/guard:cf` makes a function a target when it makes
its address (`PAGEBASE_REL21`, `REL21`, `PAGEOFFSET_12A`) or stores it
(`ADDR64`), not when it branches to it (so calls make none, unlike x64's
`REL32`), loads from it (`PAGEOFFSET_12L`) or takes `ADDR32` of it. The
delay-load helper is no target (ARM64's tail merge reaches it with `bl`). The
rest is x64's, with three rules that turbonop-link now follows on both (the
first two measured on both machines, the metadata bytes and the other tables'
counts on x64): `__guard_flags` is "instrumented" (0x100) only if an object was
compiled with `/guard:cf`; the long-jump table counts its targets as often as
the objects list them and has room for that many, the targets in it once each
and zeros after them (the EH continuation and address-taken import tables count
each once); and when a function has metadata (`/GUARDSYM`, which the static
CRT's riscchandler.obj gives), every table's entries have a byte of it (0 but
the functions'), 5 bytes each. Without a load configuration (LNK4266) the map
lists `_load_config_used` at the image's base.

## The PDB

CodeView's machine is 0xF6. (The section map's absolute entry has frame 0, as
every machine's.)
