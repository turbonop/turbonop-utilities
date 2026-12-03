# turbolib: user guide

turbolib is a drop-in replacement for `lib.exe` (and `llvm-lib`) that can
keep one copy of what C++ objects duplicate: inline functions, template
instantiations and other COMDATs, and `/Z7` type records. This page says
how to use it; [turbolib.md](turbolib.md) is the design and its results.

## In one paragraph

**With no options, turbolib writes exactly what `lib.exe` or `ar` would.**
That is permanent: its defaults are the tool it replaces (`lib.exe` and
`llvm-lib` with `/Brepro`, `ar`, `llvm-ar`, `ranlib`, and
`llvm-libtool-darwin` in deterministic mode, byte for byte; without
`/Brepro`, only the members' dates can differ), and compaction is always
opt-in.
Put `turbolib.exe` where the build looks for `lib.exe`, named `lib.exe`,
and add one flag, `/TURBOLIB:compact`, to the archiver's flags to compact
the libraries: identical copies folded and shared types, the complete,
recommended mode. If folding ever fails, turbolib still writes the
library, unfolded, exactly as `lib.exe` would have, and prints one line
saying why: a build never breaks because of folding.

**Formats.** COFF (`lib.exe`, `llvm-lib`) is the supported, recommended
format. ELF and Mach-O (the `ar`, `llvm-ar`, `ranlib`, and `libtool`
personalities; see [below](#elf-and-mach-o-ar-and-libtool)) are
**experimental: a proof of concept, not profitable**. ELF folding saves
1.0% (a gcc build of LLVM) to 2.4% (a clang build); Mach-O folding makes
archives 5.0% larger by default (0.95% smaller with
`--debug-types=shared`); in both, DWARF isn't per function the way
CodeView is, so moved functions' debug information has to be rebuilt in
the synthesized members.

## Installing it

turbolib picks its personality by its file name:

| Named | Behaves as |
|---|---|
| `lib.exe` (any case) | `lib.exe` 14.52: options, messages (on standard output), LNK numbers and exit codes |
| `llvm-lib.exe` | `llvm-lib` (messages on standard error, exit code 1) |
| anything else | `turbolib lib ...` or `turbolib llvm-lib ...` selects one |

**Get it** from the repository's
[releases](https://github.com/turbonop/turbonop-utilities/releases): each
`turbolib-v<version>` release has a zip for Windows x64
(`turbolib-<version>-x86_64-pc-windows-msvc.zip`) and one for ARM64
(`aarch64-pc-windows-msvc`), each holding a signed `turbolib.exe`, its
license and notices, and this guide; its symbols (`turbolib.pdb`) are in
the `-symbols.zip` beside it, and `SHA256SUMS` has every file's SHA-256
(`certutil -hashfile <zip> SHA256`, or `Get-FileHash`, to check one).
`turbolib.exe` needs nothing beside it (the C runtime is linked in).
Or build it with `cargo build --release -p turbonop-turbolib`; the binary
is `target\release\turbolib.exe`.

- **Buck2.** Point the `cxx_toolchain`'s archiver at a copy of turbolib
  named `lib.exe` (the toolchain's `archiver` attribute, or the tool the
  toolchain rule wraps), and add the flag to its archiver flags:
  `archiver_flags = ["/TURBOLIB:compact"]`.
  Prefer flags over the environment variable: remote execution doesn't
  pass the local environment, and flags are part of the action's key, so
  turning compaction on or off changes the cache key as it should.
- **CMake.** `-DCMAKE_AR=C:/path/to/lib.exe` (the copy), and
  `-DCMAKE_STATIC_LINKER_FLAGS=/TURBOLIB:compact`.
- **MSBuild.** `/p:LibToolPath=C:\path\to\dir` (the directory holding the
  copy named `lib.exe`), and in the project or a `Directory.Build.props`:
  `<Lib><AdditionalOptions>/TURBOLIB:compact %(AdditionalOptions)</AdditionalOptions></Lib>`.
- **Anything else.** Set `TURBOLIB_OPTIONS=--compact` in the environment
  the archiver runs in.

The real `lib.exe` warns about `/TURBOLIB:` options it doesn't know
(LNK4044) and ignores them, so flags left in place while the real tool
is swapped back in cost a warning, not a failure (unless the build uses
`/WX`).

## Options

On the `lib.exe` command line, `/TURBOLIB:<option>` (one option each);
in `TURBOLIB_OPTIONS`, `--<option>` words. Names and values are in any case.

`compact` is the one to use; the others tune it, or are for testing and
for the less conservative modes.

| Option | Default | What it does |
|---|---|---|
| `compact` | off | compaction on, in its complete, recommended mode: `fold=identical precomp=library max-members=auto`, with the safe defaults of the rest (`pull=preserve`, `locals=keep`, `moved-names=commons`, `min-saving=4096`, `precomp-min-size=2000000`, `size-guard=on`, `verify=full`) |
| `fold=none\|identical\|select-any` | `none` | `identical` keeps one copy of each COMDAT whose copies are identical; the library links as the original does. `select-any` is less conservative (see turbolib.md) |
| `precomp=none\|library\|clustered[=n]` | `none` | `library` moves the type records two or more members share into one precompiled-types member, which the others refer to as `/Yu` objects refer to a PCH |
| `precomp-min-size=<bytes>` | `2000000` | shared types only in a library whose precompiled-types member would hold at least this many bytes of records (`k` or `m` after the number for KiB or MiB); the others' members keep their own types. Each precompiled-types member a program loads costs every incremental relink of it time, whatever was edited: link.exe reads every one again and hashes its records, about 2 ms a member and 1 ms a megabyte (see [Incremental linking](#incremental-linking)). `0` shares types in every library, for the most saving; a larger value, fewer members and faster relinks. A library under it still holds its precompiled-types member, empty (a few hundred bytes, which no link loads), so that a program linked when it had shared types relinks incrementally rather than failing |
| `min-saving=<bytes>` | `4096` | a synthesized member is made only if it saves at least this many bytes of the library, net: what it removes from the members that gave up copies, less everything it adds (its own bytes and headers, the records each giver gains, its index entries), counted so the saving is never overstated. The copies of one that would save less stay where they are. Each synthesized member a link loads is a module of the program's PDB, a stream of at least one 4 KiB block, so a smaller one costs every PDB more than it saves in the library. `0` makes every one, even one that makes the library larger |
| `max-members=auto[,min=<bytes>][,cap=<p>%]`, `none` | `none` (`auto` under `compact`) | fewer synthesized members, each worth making: `auto` makes only those that save at least 256 KiB each, and no more than half as many as the library has members. `min=` changes the minimum (`64k`, `1m`), `cap=` the cap (`100%`, `none`). A group of copies whose own set of members gets no member folds into the member of a subset of that set (the others keep their copies) or doesn't fold; no link loads, defines, or keeps anything it didn't. On LLVM's Debug build `auto` keeps about two thirds of folding's saving with a thirtieth of the members (the plan's 2.9). `none`: one member for each set of members that share copies |
| `partial-folds=on\|off` | `on` | whether a group of copies may fold for some of its members only: into the member of a subset of its set under `max-members`, or for the copies that can move while one that can't stays. `off` folds a group for every member holding it or not at all. With commons (`moved-names`), partial folds relink incrementally too |
| `moved-names=commons\|aliases\|copies` | `commons` | how a member that gave up a copy keeps the copy's names: as common symbols (`commons`), which link.exe relinks incrementally (see [Incremental linking](#incremental-linking)); as alias weak externals (`aliases`, the form before commons), whose members' relinks are full links unless the first definer of each name keeps its copy, so less folds; or as one-byte `LARGEST` copies (`copies`, for measurement: with copies that differ, link.exe can keep another copy than with lib.exe's library) |
| `max-commons=<n>\|none` | `none` | at most `n` copies of a group move (the rest stay where they are): each copy that moves leaves commons in its member, and link.exe's incremental relink of a member takes time in proportion to how many members of the program hold each of its commons. Gives up much of the saving for little time (see turbolib.md); `previous` is the better answer |
| `previous`, `previous=<path>` | off | fold from the library folded before, so that link.exe relinks against the new one incrementally: the members whose inputs didn't change keep their bytes, the ones that changed are written unfolded (see [Incremental linking](#incremental-linking)). Alone, the previous library is the output itself (`/OUT`, read before it is replaced), so one option in the flags every library gets does it for all of them; a path is quoted as `pch=`'s is. Without it, turbolib never reads the output |
| `previous-changes=<percent>` | `100` (never) | with `previous`, fold afresh when more than this share of the library's members changed (or came, or went) since the previous library. A library sees only its own members: a share of one library doesn't tell whether link.exe would relink the program in full anyway, and a fresh fold where it wouldn't makes it (measured on LLVM at 30%) |
| `refold` | off | with `previous`, fold afresh whatever the previous library: the saving that members written unfolded gave up comes back, and the programs' next links are full ones. For a build that expects them anyway (after a sync, a clean build of most of a program) |
| `previous-waste=<percent>` | `100` (never) | with `previous`, fold afresh once the members written unfolded have given back more than this share of the library's saving (what they saved when it was last folded afresh, against what every member did). A fresh fold makes the next link of every program a full one, so the default never does it for size alone |
| `pch=<path>` | none | an object, or a library of objects, holding PCH objects (`/Yc`) the library's `/Yu` members use but the library doesn't hold; repeatable. See [PCH objects in another library](#pch-objects-in-another-library) |
| `size-guard=on\|off` | `on` | after folding, if the folded library wouldn't be smaller than the unfolded one, write the unfolded one (`lib.exe`'s library) instead. Nothing is printed (`stats` says so), and it isn't a failure, under `strict` too. `off` writes the folded library whatever its size. COFF and ELF; off by default for Mach-O, and on there under `compact`. The `ar`, `llvm-ar`, and `libtool` personalities take `--size-guard=` too, on the command line or in `TURBOLIB_OPTIONS` |
| `verify=full\|links\|off` | `full` | after folding, check the written library against the unfolded one (`turbolib verify`'s checks, in the same process); if the check fails, write the unfolded library instead. `full` (also spelled `on`, or `verify` alone) is every check; `links` is lighter and proves less (see [Checking a library](#checking-a-library)); `off` checks nothing |
| `strict` | off | a fold that fails is an error (`LNK1000`) and nothing is written, instead of the unfolded library: for testing turbolib, not for builds |
| `stats` | off | print what was folded and shared, and how long each stage took |
| `diagnose` | off | say what was passed through, and why |
| `threads=N` | one per core, at most 16, shared with the other turbolib processes running | `N` threads; `1` creates none. The output is the same for every `N` |
| `sections=<pattern>:<kind>[,...]` | none | what sections of your own hold, so that the members holding them fold (see [Sections of your own](#sections-of-your-own)): `data` or `initializers`, for each name or `start*` pattern (`.myinit$*:initializers,.mytable:data`). Section names keep their case. Given again, adds to the list; `sections=none` empties it. Every personality takes it (`--sections=` for `ar`, `llvm-ar`, `libtool`, and in `TURBOLIB_OPTIONS`), and `turbolib verify --sections=` checks with it |
| `pull`, `locals`, `pick`, `report=odr`, `extract-whole` | | less conservative modes and reports: see turbolib.md. `pull=relaxed` lets a link stop loading a member it loaded only for a folded name, for little more saving than the default `pull=preserve` now (on LLVM's Debug build, 0.2% more of `compact`'s saving) |

**Tuning `compact`.** An option that is named wins over what `compact`
implies, before or after it, and whether each is on the command line or
in `TURBOLIB_OPTIONS`: `compact` only fills in what no option names. So
`/TURBOLIB:compact /TURBOLIB:precomp=none` folds without shared types,
and `/TURBOLIB:compact /TURBOLIB:fold=none` turns compaction off (nothing
folds, and `compact` implies no shared types either; a named `precomp`
still shares them); `/TURBOLIB:compact /TURBOLIB:max-members=none`
makes a synthesized member for each set of members that saves at least
`min-saving`, as before the budget, and
`/TURBOLIB:max-members=auto,min=64k` keeps more of the saving with more
members. The budget and shared types are independent of each other. That lets a build set `TURBOLIB_OPTIONS=--compact`
everywhere and turn it off for one library with `/TURBOLIB:fold=none`,
or set `TURBOLIB_OPTIONS=--fold=none` to turn every library's
`/TURBOLIB:compact` off for a build. Between options that are named, the command
line's win over `TURBOLIB_OPTIONS`'s (which is read first), and the last
one given wins.

**Compaction is deterministic.** With `/Brepro`, `compact`'s library
depends only on the input bytes, the member names the command line gives
them, and the options: not on the run, the thread count, the working
directory, or where the inputs are (checked on eleven LLVM libraries up to
858 MB: turbolib.md's requirements). That is what a remote cache such as
Buck2's needs. Without `/Brepro` the members carry the time, as
`lib.exe`'s do.

Without `compact`, `fold`, or `precomp`, nothing is folded and the
library is `lib.exe`'s, byte for byte apart from member dates: with
`/Brepro`, byte for byte. This is tested on every change
(`apps/turbolib/src/defaults.rs`, against archives the real tools made,
and in CI against the runner's own `lib.exe` and GNU `ar`).

## PCH objects in another library

A build that precompiles headers often archives its PCH objects (the
`/Yc` objects, which hold the PCH's types) apart from the libraries
whose `/Yu` objects use them: all of them in one library of their own,
say. turbolib can't share a `/Yu` member's types (`precomp`) without its
PCH object's records, and can't fold the units of a member built with
`/Yl-` (which doesn't name its PCH's symbol) at all, so by default those
members keep everything. `pch=<path>` gives turbolib those PCH objects:

    lib /OUT:x.lib <objects> /TURBOLIB:compact /TURBOLIB:pch=C:\build\pch\all-pchs.lib

- **What it takes.** An object, or a library (archive) of objects, whose
  members are searched. Repeat it for several; their order doesn't
  matter, and a file given twice, or one holding nothing a member uses,
  changes nothing. Only the PCH objects a member names are read past
  their section headers.
- **How a PCH object is matched.** As the linkers match a `/Yu` object
  with its PCH: the signature in the member's `LF_PRECOMP` is the PCH
  object's, and the member's type count ends where the PCH object's
  records do (and the machine is the same). Two different PCH objects
  with one signature are no one's. A PCH object the library holds
  itself is used from there.
- **What it does with one.** Under `precomp` (and so `compact`), its
  users' types are shared with the rest of the library's, as if the PCH
  object were in the library: the PCH's records they use go into the
  library's precompiled-types member once. Without `precomp`, the units
  of its `/Yl-` users fold, their synthesized members holding copies of
  the PCH's records they use. **The PCH object itself is never added to
  the library**, and members that name its symbol still do (a link still
  loads it, as before).
- **Only if it pays.** Before anything is written, each PCH object found
  is weighed: what it costs (the bytes of its records the library's
  precompiled-types member gains; without `precomp`, the bytes of the
  records its users' units would copy) against what it saves (the bytes
  its users' and the other members' types lose; and an estimate of what
  folding gains, which is an upper bound). It is used only if it saves at
  least `min-saving` bytes, net (4096 by default; at least 1 byte with
  `min-saving=0`); otherwise its users are left as they are without
  `pch=`. The size guard still applies to the whole library. `stats`
  prints a line for each PCH object a member names:

      turbolib: pch: signature 0x05ac5575, C:\build\pch\all-pchs.lib(xpch-a.obj): 3 user(s) (3 naming it, 0 /Yl-); its records 54684 bytes; cost 9780 bytes, saving 25212 bytes (0 of it folding's, estimated), net 15432; used: its users' types shared with the library's

- **The path** is the rest of the option, as given: colons, commas, and
  `=` are part of it. Quote it if it has spaces, as the command line or
  the response file quotes any argument: `"/TURBOLIB:pch=C:\My PCHs\all.lib"`,
  or in `TURBOLIB_OPTIONS`, `--pch="C:\My PCHs\all.lib"`. A relative path
  is from the archiver's current directory. A file that can't be read is
  a warning, and folding goes on without it (under `strict`, an error).
- **The self-check** reads every member whose types changed through the
  PCH objects, those given included (see
  [Checking a library](#checking-a-library)).
- **ELF and Mach-O** (`ar`, `llvm-ar`, `ranlib`, `libtool`): `--pch=<path>`
  is accepted, on the command line, in a response file, and in
  `TURBOLIB_OPTIONS`, and does nothing: it is CodeView's, as `precomp` is.

**Buck2 must see the PCH library as an input of the archive action.**
Buck2 tracks the artifacts that appear in an action's command line, and
only those: it makes them available to the action (locally and on remote
execution) and part of the action's cache key. So the PCH library (or
object) has to be an artifact in the archiver's own arguments, on the
command line or in the response file Buck2 writes from them, as the
`/TURBOLIB:pch=` argument: not found through a directory the action
searches, and not in `TURBOLIB_OPTIONS`, which Buck2 neither tracks nor
passes to remote execution. Otherwise the action may run without the
file (turbolib then warns and leaves those users as they are) or be
served from the cache after the PCH library changed. How the archiver's
arguments are added depends on the toolchain rules a build uses. As an
illustration only (a sketch, not checked against any particular
prelude): a rule that makes the archive action itself would put the PCH
library's artifact into that argument, something like
`cmd_args(pch_lib, format = "/TURBOLIB:pch={}")`, so that the command
line holds the artifact, not a string of its path.

## Sections of your own

turbolib folds a member only if it knows what each of its sections is.
It knows the compilers' (`.text`, `.data`, `.rdata`, `.pdata`, `.xdata`,
`.debug$*`, `.CRT$*`, the `/guard` tables, and the rest: turbolib.md's
"How it works"); a member with a section of any other name, such as one
`#pragma section`, `__declspec(allocate)`, `#pragma init_seg`, or
`__declspec(code_seg)` made, passes through whole, and none of its copies
fold. `sections=` says what such sections hold:

| Kind | For | Outside a COMDAT | In a COMDAT (or associative to one) |
|---|---|---|---|
| `data` | contents the linker only concatenates: tables whose order doesn't matter, code of a `code_seg` of your own | stays in its member, as all such data does | part of its COMDAT's unit, and moves with it into a synthesized member, as `.pdata` does |
| `initializers` | entries of a table your code runs in order, as the C runtime runs `.CRT$XC*`: `#pragma init_seg(".mine$m")`, or `.mine$a` to `.mine$z` that a loop walks | an initializer: loading the member runs it, so it has side effects (which `pull=preserve` keeps: a link loads the member exactly when it did) | the COMDAT stays where it is, in its object's place in the table's order |

A pattern is a section's exact name, or the start of names followed by
`*`: `.myinit$*` is `.myinit$a`, `.myinit$m`, and `.myinit$z`. Names are
compared byte for byte, as the linkers compare them (`.MyData` isn't
`.mydata`), long ones too. turbolib's own rules win over a declaration
(`.CRT$*:data` changes nothing), and when two declarations match a name,
the later one decides. Declaring a table `data` that your code runs in
order would let its COMDAT entries run in another order: when in doubt,
`initializers`.

**Finding which to declare.** Fold a few large libraries with `stats`
(add `diagnose` too, for the per-member lines): for each section name
that kept members from folding, turbolib says how many members it kept,
how many of them have no other such section (declaring this one alone
lets those fold), and how many bytes of their COMDAT copies have a
foldable copy elsewhere (at most what declaring it would save, before
`pull`, `min-saving`, and `max-members`):

    turbolib: unknown sections: 2 names kept 4 members from folding (declare them with sections=<pattern>:data or :initializers)
    turbolib: unknown section .myinit$m: 2 members (2 with no other unknown section), 5013 bytes of copies left unfolded
    turbolib: unknown section .myreg$m: 2 members (2 with no other unknown section), 2750 bytes of copies left unfolded

Then decide each one's kind from what your code does with it, and add
`/TURBOLIB:sections=...` to the archiver's flags; the self-check checks
the folded library with the same declarations (and `turbolib verify
--sections=...` by hand). `turbolib analyze --sections=...` takes them
too.

## What it prints

- Without `/NOLOGO`, a banner where `lib.exe` prints Microsoft's:
  `turbolib 0.0.1 (TurboNOP), a library manager compatible with lib.exe`.
- `lib.exe`'s own warnings and errors, numbered and worded as `lib.exe`
  words them (LNK4006, LNK1104, LNK1181, ...), with its exit codes.
- If folding fails, one line, and the library is written unfolded:

      turbolib: warning: folding x.lib failed, so it was written unfolded: <why>

  (A library too large for `lib.exe`'s format unfolded, past 4 GiB, has no
  unfolded library to fall back on: if its folded library passes the
  self-check, that is written; otherwise turbolib says why and fails with
  `LNK1248`, as `lib.exe` would.)
  `<why>` is a panic's message and place (`panic: ... at crates\link\fold\src\...:123`),
  a library that couldn't be laid out, or the self-check's first failure
  (`the self-check failed: <what> (<count>, e.g. <member and symbol>)`).
  This line isn't a `lib.exe` warning: `/WX` doesn't turn it into an
  error, and `/IGNORE` doesn't silence it. MSBuild may show it as a
  warning. Please report it, with the library's inputs if they can be
  shared.
- With `stats`, lines starting `turbolib:` with counts, sizes, and times;
  among them the folded and unfolded libraries' sizes
  (`turbolib: size: <n> bytes folded, <m> bytes unfolded (<saved> saved)`),
  or, when the size guard wrote the unfolded library, why
  (`turbolib: size guard: the folded library (<n> bytes) wouldn't be
  smaller than the unfolded one (<m> bytes), so it was written unfolded`);
  and what `min-saving` left unmade (`turbolib: min-saving: ...`).
- When the size guard writes the unfolded library, nothing else: it is
  `lib.exe`'s library, as with folding off, and not a failure.
- With `stats` and `pull=relaxed`, the members whose loading can change:
  each member with side effects (or passed through, its side effects
  unread) that a synthesized member took index entries from, with the
  first names (`diagnose` lists them all). A link that loaded one of them
  only for those names no longer does, and its initializers don't run
  (see turbolib.md's "`--pull=relaxed` on LLVM"); `tools/turbolib/loads`
  compares two links' loads to find out.

## Checking a library

The self-check (`verify=full`, the default) already runs on every folded
library before it replaces the output. To check one by hand:

    lib /OUT:plain.lib <the same inputs>                       (real lib.exe, or turbolib without options)
    turbolib verify plain.lib folded.lib                       (--check=links for the lighter check)
    turbolib verify --pch=<path> plain.lib folded.lib          (with pch=: the same files, for the types check)

It prints what it checked and any failure by category, and exits with 1
if anything failed.

What each mode proves, of the folded library against the unfolded one
(the self-check runs in the `lib` and `llvm-lib` personalities; the
others accept the option in `TURBOLIB_OPTIONS` and have no self-check):

| | `full` (default) | `links` | `off` |
|---|---|---|---|
| every original member there, in order; added members all synthesized; passed-through members (import, `/GL`) byte for byte | yes | yes | no |
| every name the original defines still defined, with its kind (code, data, ...; COMDAT selection); no new names but turbolib's own | yes | yes | no |
| each member's directives, environment, references, weak externals, and side-table entries as folding changes them, and no more | yes | yes | no |
| each moved COMDAT foldable (not `NODUPLICATES`), held by a synthesized member the member refers to, in the same environment; its symbols aliases or references the engine's way | yes | yes | no |
| both archive indexes right; under `pull=preserve`, every name loads the member it loaded before | yes | yes | no |
| each `/Z7` user of a precompiled-types member pairs with it as link.exe pairs them (path, signature, type count) | yes | yes | no |
| the moved COMDAT is **identical** to the copy that stands for it (bytes, relocations, symbols) | yes | no: the same shape only (each section's name, characteristics, size, and the checksum its object records, which `links` doesn't compute) | no |
| each member whose types changed (shared types) **reads the same through them**: every `.debug$S` it keeps names the same records, by structure, through its PCH objects (those of `pch=` too) | yes | no | no |
| what each member keeps (its COMDATs, its sections outside them) is **unchanged byte for byte** | yes | no: the same shape only | no |

So `links` still catches a missing or misplaced definition, a wrong
index, a changed load order, and a broken precompiled-types reference,
but not a copy (or a kept section) with other bytes of the same size and
recorded checksum. Beyond the precompiled-types pairing and, in `full`,
the members whose types changed, neither checks debug information
(`compare-images` compares PDBs). `links` reads no debug information, so
it needs no PCH objects: sharing types leaves every member's references,
the PCH objects' symbols included, as they were. A member whose types
changed but whose original PCH object wasn't given (`turbolib verify`
without `--pch`) is reported unchecked, not failed. With
`locals=copy` or `merge`, `links` is `full` (those modes' units are keyed
by content). `turbolib compare-images a.exe a.pdb b.exe b.pdb`
compares two programs linked against the two libraries (functions, data,
unwind, and the PDBs' contents).

## Turning it off

- Drop `compact` (and any `fold` and `precomp` options), or add
  `/TURBOLIB:fold=none`: turbolib then writes `lib.exe`'s library.
- Or put the real `lib.exe` back. The libraries are ordinary libraries
  either way: nothing downstream needs turbolib.

## ELF and Mach-O: `ar` and `libtool`

Experimental (see [Formats](#in-one-paragraph)). Named `ar`, `llvm-ar`,
`ranlib`, `llvm-ranlib`, `libtool`, or `llvm-libtool-darwin` (or run as
`turbolib ar ...`, `turbolib libtool ...`), turbolib takes that tool's
command line. turbolib's options are `--<option>` words there (and
`-j N`), or `TURBOLIB_OPTIONS`; their names and meanings are COFF's (the
gaps are listed in TODO.md's turbolib section).

**Without options nothing is folded**, in every personality and for every
member format: the archive is the one the tool it stands in for writes,
byte for byte (`llvm-ar` and `llvm-ranlib`, GNU `ar` and `ranlib` with
`D`, and `llvm-libtool-darwin`, universal files included; Apple's own
`libtool` isn't emulated). That is permanent, as for COFF.

`--compact` means the recommended set for the archive's format, tuned by
named options as for COFF (these personalities have no self-check yet,
so `verify` doesn't apply):

| Format | `--compact` means |
|---|---|
| ELF | `--fold=identical` (`precomp` is CodeView's), with the size guard on |
| Mach-O | `--fold=identical`, with the size guard on (it is off by default for Mach-O). **Experimental, and not profitable**: on the Mach-O corpus folding made the archives 5.0% larger (turbolib.md's 7.7); wherever the folded archive wouldn't be smaller, the size guard writes the plain one |
| COFF | nothing: COFF objects (a Rust `.rlib`, an `llvm-ar --format=coff` archive) are folded by the `lib` personality, which writes these archives as `lib.exe` and `llvm-ar` do (`turbolib lib /Brepro /TURBOLIB:compact /OUT:x.rlib x.rlib`). The archive is written unfolded, with one line saying so (`strict`: an error) |

Plain archiving is faster than the tools it replaces: see turbolib.md's
7.7 for the measurements against `llvm-ar` and `llvm-libtool-darwin`.

`--sections=` (see [Sections of your own](#sections-of-your-own)) applies
where these formats have sections whose meaning is a program's own. ELF:
a section outside groups whose name is a C identifier (which a program
finds by `__start_` and `__stop_`) gives its member side effects unless
declared `data`; one declared `initializers` does whatever its name, and
in a group keeps the group from moving. Mach-O (by the section's name,
without its segment): a section the linkers give no meaning gives its
member side effects unless declared `data`; one declared `initializers`
does, and its atoms stay. The linkers' own (`.init_array`, `.ctors`,
`__mod_init_func`, ...) keep their rules.

## Incremental linking

Debug builds that link with `/INCREMENTAL` (link.exe's default with
`/DEBUG`) relink against compact libraries incrementally when the
libraries are made with **`/TURBOLIB:previous`**:

    set TURBOLIB_OPTIONS=--previous
    (or /TURBOLIB:compact /TURBOLIB:previous in the archiver's flags)

- **CMake**: `CMAKE_STATIC_LINKER_FLAGS` (`/TURBOLIB:compact
  /TURBOLIB:previous`), or `TURBOLIB_OPTIONS=--previous` in the
  environment of the build.
- **MSBuild**: the library's `Lib` `AdditionalOptions`.
- **Buck2**: the toolchain's archiver flags. A remote cache keys an
  action by its inputs, and the previous library isn't one: use
  `previous` for local, incremental builds only.

How it works: turbolib reads the library it is about to replace. Members
whose objects didn't change are copied from it as they were, byte for
byte, and the members turbolib made stay as they were. A member whose
object changed is written unfolded, with its own copies of the functions
and data it shares with others. link.exe then reads again only the
members that changed, and reads them without a full link. Each member
written unfolded costs a little size until the library is folded afresh:
when the previous library is missing (a clean build) or was made with
other options, or when you ask (`refold`, after a sync, when the programs
will link in full anyway). `previous-changes` and `previous-waste` fold
afresh by themselves, but each fresh fold makes the next link of every
program a full one, so both are off by default. That relink is then a full
one, as after a fresh build.

Without `previous`, compact libraries still link incrementally when
nothing they fold changes, but any edit can change what folds where, and
link.exe then links in full (`was previously initialized and is now
common`, or `multiple definitions found`).

Measured on LLVM's opt (Debug, `/Z7`, its 62 LLVM libraries), relinked
after each edit of three members of three libraries, against lib.exe's
libraries (3.20 s each):

| Libraries made with `compact previous` and | Saving | Relink |
|---|---|---|
| `precomp-min-size=0` (shared types in all 48 libraries that share any) | 23.0% | 3.47 s |
| the default, `precomp-min-size=2000000` (in 18) | 21.3% | 3.33 s |
| `precomp-min-size=5000000` (in 8) | 17.6% | 3.27 s |
| `precomp=none` (no shared types) | 10.5% | 3.17 s |

Most of a relink's time over lib.exe's libraries is the precompiled-types
members: link.exe reads every one the program loads again at each
incremental relink, whichever member changed. `precomp-min-size` keeps
them to the libraries where they save the most. The size cost of an edit
is the edited members' own copies and types until the library is folded
afresh.

## Known limitations

- **Combine folded libraries with `compact` on.** Archiving a folded
  library together with other inputs without folding (`lib.exe`, or
  turbolib without `compact`) lets the synthesized members take the index
  entries of the names they hold, so a link may stop loading a member it
  loaded only for such a name (and its initializers stop running):
  `pull=preserve`'s promise is for the library turbolib folds. Copying a
  folded library alone is fine, and so is folding it again with others.
- **`min-saving=0` breaks very large `/INCREMENTAL` links (`LNK1140`).**
  Each synthesized member a link loads is a module in the PDB. Before
  `min-saving` (every synthesized member made, as `min-saving=0` does
  now), a Debug LLVM build's `clang.exe` loaded 50,119 modules (2,752 with
  `lib.exe`'s libraries), and link.exe 14.52's incremental link failed
  with `LNK1140: limit exceeded for program database` (`clang.exe`,
  `libclang.dll`, `clang-repl.exe`, and four more; `lld.exe`, 24,640
  modules, linked). The same links with `/INCREMENTAL:NO` succeeded
  (47,571 streams), most likely because an incremental PDB takes about two
  streams a module and stream numbers are 16 bits. With the default
  `min-saving=4096` the same build links every program incrementally.
  Keep the default for programs of that size.
- **`LNK1235: corrupt or invalid COFF symbol table` on an incremental
  relink** happens with lib.exe's own libraries too: link.exe reads a
  changed member's PCH object again at its new offset but within the old
  library's size, so when the PCH object is stored after the changed
  member in a library that grew, the read fails (LLVM's LLVMAnalysis.lib,
  whose `cmake_pch.cxx.obj` CMake leaves last;
  `tools/turbolib/incremental/pchlast.py`). turbolib's precompiled-types
  member comes first, which avoids it, but with `previous` a `/Yu` member
  written unfolded (recompiled, or new) still names the library's own PCH
  object and can hit it. link.exe deletes its state and the next link is a
  full one. On the LLVM replays turbolib's libraries failed no more often
  than lib.exe's (one LNK1235 each in the latest).
- **An ODR violation in the edited file alone** (its copy of an inline
  function or a template differs from the other members' copies): with
  `previous`, an incremental relink keeps the copy the program had, and
  a full link the edited member's; with lib.exe's library both keep the
  first copy loaded. A header edit recompiles every member that includes
  it, so copies change together and this doesn't arise.
- **Switching an incremental build to turbolib, or to another version of
  it, or between `compact` and other options**: delete the programs'
  `.ilk` files (or the programs), so that their next link is a full one.
  The first incremental relink against libraries made another way can
  fail: `LNK1236` (seen on 5 of 58 LLVM programs, switching from
  `lib.exe`), and once, switching a Debug LLVM build's `llvm-tblgen.exe`
  from the turbolib before 0.0.1's incremental-linking fixes to the
  fixed one, link.exe crashed (`LNK1000: Internal error during
  IncrBuildImage.Pass1`). link.exe has then deleted the `.ilk`, and the
  next link is a full one and succeeds.
- **COFF only for folding in this personality**; `/GL` (LTCG) objects,
  import objects, resources, and anything turbolib doesn't recognize pass
  through untouched (the library still links).
- **`/EXTRACT`** of a member of a folded library gives the object without
  the COMDATs that moved to a synthesized member.
- **Thin libraries** (`/llvmlibthin`) aren't written.
- **`/DEBUG:FASTLINK`** was checked on small programs only
  (`tools/turbolib/incremental/run.py`: x64, x86, ARM64), not on large
  ones. Incremental linking: see [Incremental linking](#incremental-linking).
- **Libraries of folded libraries** fold again (a library folded before,
  alone or with more objects, and two folded libraries together):
  copies in the inputs' synthesized members fold with other copies, and
  the result passes the self-check. It saves only what the inputs still
  duplicate (`LLVMSupport.lib` and `LLVMCore.lib`, each folded, folded
  together: 1.0% smaller than `lib.exe`'s combination of them, 0.3%
  larger than one fold of both), and each fold adds synthesized members
  of its own: two small folded libraries combined could come out larger
  than `lib.exe`'s combination of them. The size guard now writes
  `lib.exe`'s combination then (see [Options](#options)).
- **Libraries folded before 2026-11-28** (each synthesized member defines
  `__turbolib$alias`, the old default of the aliases): `lib.exe` combining
  one with anything else warns LNK4006 for it, once per extra definition,
  and so fails under `/WX`. Libraries folded since don't define it (the
  default is `__ImageBase`, which the linkers define; [the alias
  technique](turbolib.md#the-alias-technique)), so `lib.exe` and `llvm-lib`
  combine them without a warning. Fold an old library again (turbolib
  turns it into the new form), or make it again; don't link old and new
  folded libraries of the same code together: lld-link refuses such a
  link (duplicate symbols; measured with `tools/turbolib/refold`'s
  objects, where link.exe linked it).
- **The self-check's cost**: on a loaded machine `full` adds about 0.65×
  the CPU folding takes on `clangSema.lib` (3.6 s against 5.5 s) and
  0.5× on `LLVMCore.lib` (0.94 s against 1.8 s); `links` about 0.5×
  (2.6 s) and 0.4× (0.74 s); each adds about 45 MB (`clangSema.lib`) and
  90 MB (`LLVMCore.lib`) of peak commit, and a fifth to a third more peak
  working set (mostly the written library, mapped to be read back).
  `verify=off` saves it all. (Measured beside other work at 100% load:
  noisy; see turbolib.md's "The self-check".)
- **ARM64 libraries archived again** (with objects added, or `/REMOVE`):
  of the SDK's and MSVC 14.52's 477 ARM64 libraries (Windows SDK
  10.0.26100.0, Visual Studio 2026 Professional), archived again with
  `/REMOVE` of a member that isn't there, turbolib writes `lib.exe`'s
  bytes for 430 without `/MACHINE` and 414 with `/MACHINE:ARM64X`; the
  rest differ in bytes (47 and 63), mostly where ARM64EC objects define
  what ARM64 ones do (and 4 and 44 of the identical ones in LNK4006
  messages only). Whether
  those differences change a link wasn't tested. x64 and x86 libraries,
  and a library given alone (which both copy), aren't affected.
- **Two folded libraries with identical shared types** in one link share
  one precompiled-types member, which is fine; two whose 32-bit PCH
  signatures collide by chance (about n²/2³³ for n libraries) make
  lld-link fail the link loudly (link.exe links correctly).
- **Memory**: folding holds the members' parsed form; peak memory is
  several times what `lib.exe` uses, and many turbolib processes at once
  share the machine's cores and memory.
- **Output in use**: if another process holds the output open, turbolib
  tries the rename again for up to 5 seconds, then fails with LNK1104 as
  `lib.exe` would. A read-only output fails at once (LNK1104), as with
  `lib.exe`.
