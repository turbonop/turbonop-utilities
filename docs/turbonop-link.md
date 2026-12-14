# turbonop-link

turbonop-link is a linker for Windows that takes `link.exe`'s command line and
writes what `link.exe` writes, several times faster. Put it where `link.exe` is
run, and nothing else changes: the image is the same, byte for byte.

## Using it

```text
turbonop-link /OUT:app.exe main.obj util.lib kernel32.lib /SUBSYSTEM:CONSOLE
turbonop-link @app.rsp
```

| Build | Use |
|---|---|
| CMake | `-DCMAKE_LINKER=<path to turbonop-link.exe>` |
| Rust | `-C linker=<path to turbonop-link.exe>` (in `RUSTFLAGS`, or `linker` in `.cargo/config.toml`) |
| By hand, scripts | `turbonop-link` in place of `link` |

It reads the environment variables `link.exe` reads (`LINK`, `_LINK_`, `LIB`,
`PATH`, `LINK_REPRO`) and no others. `/LIB` as the first word runs turbonop-lib,
if it is beside turbonop-link.

## What it links

- **Machines:** x64, x86 and ARM64. Not ARM64EC or ARM64X.
- **Images:** programs, DLLs, drivers and EFI images, from C, C++, Rust and
  assembler; with the static and the dynamic CRT, release and debug.
- **Options:** every option `link.exe` 14.52 knows is read as `link.exe` reads
  it. Delay loading, `/GUARD`, `/MERGE`, `/SECTION`, `/ORDER`, `.def` files,
  resources and manifests, maps, `/LINKREPRO` and the rest are done. One that
  isn't is an error or a warning. (Those that only mean something for managed
  code, or to `link.exe` itself, are ignored.)
- **PDBs:** with `/DEBUG`, read by the debuggers and tools that read
  `link.exe`'s. `/DEBUG:FASTLINK` links as `/DEBUG:FULL`, with a warning.
- **LTCG:** `/GL` objects for x64, with Microsoft's own back end (`c2.dll`, from
  an installed Visual C++). This is new, and each LTCG option that isn't done
  yet is a warning. `/GL` objects for x86 and ARM64 are refused.
- **Libraries:** `lib.exe`'s, `llvm-lib`'s, and thin libraries, which `link.exe`
  can't read.
- **Not:** `/CLR` and WinMD, and profile-guided optimization.

`/INCREMENTAL` is accepted, and the link is a full one. An incremental link of
its own is being tested, behind an option
([turbonop-link-incremental.md](turbonop-link-incremental.md)).

## The same output

| Output | Compared with `link.exe` 14.52's |
|---|---|
| Image | the same bytes, with `/Brepro`; without it, all but time stamps and GUIDs |
| Import library, export object, map | the same bytes |
| PDB | the same types, symbols and lines, in other bytes |

A few odd links differ, each listed in [TODO.md](../TODO.md). Two links of the
same inputs always give the same image and the same PDB, whatever the number of
threads (with `/Brepro`).

A link that fails leaves no output files: not a partial image, nor the last
link's.

## Messages

A message has `link.exe`'s number (`LNK2019`), is said when `link.exe` says it,
and names what it is about in the same form (`a.obj : error LNK2019: ...`), so
that build tools and `/IGNORE` work as they do with `link.exe`. The exit code is
`link.exe`'s too. **The text is our own:** Microsoft's wording isn't ours to
copy, in the code, the tests, the documents, or recorded test data. Only what
nobody could word otherwise (a syntax error, a file that can't be opened) may
read alike.

## Speed

A full link of clang with `/DEBUG /OPT:REF /OPT:ICF` (a 1 GB PDB), on a
16-core Threadripper 1950X in December 2026:

| Linker | Time |
|---|---|
| turbonop-link | 6.6 s |
| link.exe 14.52 | 20.1 s |
| lld-link | 28.0 s |

[turbonop-link-speed.md](turbonop-link-speed.md) says how it was measured, and
what made the difference. A link uses the whole machine; `/TIME` prints the phases.

## Its own options

`/TURBONOP:<setting>`, in any case:

| Setting | Means |
|---|---|
| `threads=<n>` | how many threads (1 links on one) |
| `c2=<path>` | the LTCG back end (`c2.dll`), in place of the one beside the `link.exe` or `cl.exe` found on `PATH` |
| `in-process` | link in this process, with no worker process (for debugging; on the command line, or in `LINK` or `_LINK_`) |
| `ltcg-keep=<path>` | write the LTCG back end's object there, as linked (for study) |
| `ltcg-keep-raw=<path>` | the same, as the back end gave it, before its sections are put in `link.exe`'s order |

`/TIME+` prints the phases in more detail, the PDB's too.

## How it is tested

- **Beside `link.exe`:** 139 small links, x64, x86 and ARM64, each compared byte
  for byte with what `link.exe` 14.52 made of it
  (`testdata/turbonop-link/like`), on every platform. CI on Windows runs its own
  `link.exe` beside turbonop-link too. An option that changes an image belongs
  in that list (`tools/turbonop-link/like`).
- **By rule:** objects made in the tests, one rule of `link.exe`'s each
  (`crates/link/linker/tests/it`).
- **With large programs:** clang, chrome.dll and this repository's own programs,
  before and after each change, for the same bytes and no loss of speed
  (`tools/turbonop-link`).
- **With damaged input:** a fuzzer links broken objects, libraries and resources
  (`apps/fuzz`).
- **With lld's tests**
  ([turbonop-link-lldtests.md](turbonop-link-lldtests.md)). Where lld and
  `link.exe` disagree, `link.exe` is right.

## The other documents

| Document | For |
|---|---|
| [link-exe/](link-exe/README.md) | `link.exe`'s rules, by subject |
| [turbonop-link-design.md](turbonop-link-design.md) | how the linker works |
| [turbonop-link-architecture.md](turbonop-link-architecture.md) | the plan for its code, and [what its audit found](turbonop-link-architecture-findings.md) |
| [turbonop-link-speed.md](turbonop-link-speed.md) | how speed is measured, and what was tried |
| [turbonop-link-incremental.md](turbonop-link-incremental.md) | incremental links |
| [turbonop-link-c2.md](turbonop-link-c2.md) | the LTCG back end's interface |
| [turbonop-link-tie-order.md](turbonop-link-tie-order.md) | how `link.exe` orders what compares equal |
| [turbonop-link-odr.md](turbonop-link-odr.md) | a design, not built: finding One Definition Rule violations |
| [turbonop-link-lldtests.md](turbonop-link-lldtests.md) | lld's tests, and which pass |
| [TODO.md](../TODO.md) | what is left to do |
