# turbonop-lib: user guide

turbonop-lib is a drop-in replacement for `lib.exe` (and `llvm-lib`) that can
keep one copy of what C++ objects duplicate: inline functions, template
instantiations and other COMDATs, and `/Z7` type records. This page says
how to use it; [turbonop-lib.md](turbonop-lib.md) is the design and its results.

## In one paragraph

**With no options, turbonop-lib writes exactly what `lib.exe` or `ar` would.**
That is permanent: its defaults are the tool it replaces (`lib.exe` and
`llvm-lib` with `/Brepro`, `ar`, `llvm-ar`, `ranlib`, and
`llvm-libtool-darwin` in deterministic mode, byte for byte; without
`/Brepro`, only the members' dates can differ), and compaction is always
opt-in.
Put `turbonop-lib.exe` where the build looks for `lib.exe`, named `lib.exe`,
and add one flag, `/TURBONOP:compact`, to the archiver's flags to compact
the libraries: identical copies folded and shared types, the complete,
recommended mode. If folding ever fails, turbonop-lib still writes the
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

turbonop-lib picks its personality by its file name:

| Named | Behaves as |
|---|---|
| `lib.exe` (any case) | `lib.exe` 14.52: options, messages (on standard output), LNK numbers and exit codes |
| `llvm-lib.exe` | `llvm-lib` (messages on standard error, exit code 1) |
| anything else | `turbonop-lib lib ...` or `turbonop-lib llvm-lib ...` selects one |

**Get it** from the repository's
[releases](https://github.com/turbonop/turbonop-utilities/releases): each
`turbonop-lib-v<version>` release has a zip for Windows x64
(`turbonop-lib-<version>-x86_64-pc-windows-msvc.zip`) and one for ARM64
(`aarch64-pc-windows-msvc`), each holding a signed `turbonop-lib.exe`, its
license and notices, and this guide; its symbols (`turbonop-lib.pdb`) are in
the `-symbols.zip` beside it, and `SHA256SUMS` has every file's SHA-256
(`certutil -hashfile <zip> SHA256`, or `Get-FileHash`, to check one).
`turbonop-lib.exe` needs nothing beside it (the C runtime is linked in).
Or build it with `cargo build --release -p turbonop-lib`; the binary
is `target\release\turbonop-lib.exe`.

- **Buck2.** Point the `cxx_toolchain`'s archiver at a copy of turbonop-lib
  named `lib.exe` (the toolchain's `archiver` attribute, or the tool the
  toolchain rule wraps), and add the flag to its archiver flags:
  `archiver_flags = ["/TURBONOP:compact"]`.
  Prefer flags over the environment variable: remote execution doesn't
  pass the local environment, and flags are part of the action's key, so
  turning compaction on or off changes the cache key as it should.
- **CMake.** `-DCMAKE_AR=C:/path/to/lib.exe` (the copy), and
  `-DCMAKE_STATIC_LINKER_FLAGS=/TURBONOP:compact`.
- **MSBuild.** `/p:LibToolPath=C:\path\to\dir` (the directory holding the
  copy named `lib.exe`), and in the project or a `Directory.Build.props`:
  `<Lib><AdditionalOptions>/TURBONOP:compact %(AdditionalOptions)</AdditionalOptions></Lib>`.
- **Anything else.** Set `_LIB_=/TURBONOP:compact` in the environment the
  archiver runs in: `lib.exe` reads more options from `_LIB_`, after its
  command line's, and so does turbonop-lib. (It reads no environment
  variables of its own.)

The real `lib.exe` warns about `/TURBONOP:` options it doesn't know
(LNK4044) and ignores them, so flags left in place while the real tool
is swapped back in cost a warning, not a failure (unless the build uses
`/WX`).

## Options

On the `lib.exe` command line, in a response file, or in `_LIB_`,
`/TURBONOP:<option>` (one option each). Names and values are in any case.

`compact` is the one to use; the others tune it, or are for testing and
for the less conservative modes.

| Option | Default | What it does |
|---|---|---|
| `compact` | off | compaction on, in its complete, recommended mode: `fold=identical precomp=library max-members=auto`, with the safe defaults of the rest (`pull=preserve`, `locals=keep`, `min-saving=4096`, `size-guard=on`, `verify=full`) |
| `fold=none\|identical\|select-any` | `none` | `identical` keeps one copy of each COMDAT whose copies are identical; the library links as the original does. `select-any` is less conservative (see turbonop-lib.md) |
| `precomp=none\|library\|clustered[=n]` | `none` | `library` moves the type records two or more members share into one precompiled-types member, which the others refer to as `/Yu` objects refer to a PCH |
| `min-saving=<bytes>` | `4096` | a synthesized member is made only if it saves at least this many bytes of the library, net: what it removes from the members that gave up copies, less everything it adds (its own bytes and headers, the records each giver gains, its index entries), counted so the saving is never overstated. The copies of one that would save less stay where they are. Each synthesized member a link loads is a module of the program's PDB, a stream of at least one 4 KiB block, so a smaller one costs every PDB more than it saves in the library. `0` makes every one, even one that makes the library larger |
| `max-members=auto[,min=<bytes>][,cap=<p>%]`, `none` | `none` (`auto` under `compact`) | fewer synthesized members, each worth making: `auto` makes only those that save at least 256 KiB each, and no more than half as many as the library has members. `min=` changes the minimum (`64k`, `1m`), `cap=` the cap (`100%`, `none`). A group of copies whose own set of members gets no member folds into the member of a subset of that set (the others keep their copies) or doesn't fold; no link loads, defines, or keeps anything it didn't. On LLVM's Debug build `auto` keeps about two thirds of folding's saving with a thirtieth of the members (the plan's 2.9). `none`: one member for each set of members that share copies |
| `pch=<path>` | none | an object, or a library of objects, holding PCH objects (`/Yc`) the library's `/Yu` members use but the library doesn't hold; repeatable. See [PCH objects in another library](#pch-objects-in-another-library) |
| `size-guard=on\|off` | `on` | after folding, if the folded library wouldn't be smaller than the unfolded one, write the unfolded one (`lib.exe`'s library) instead. Nothing is printed (`stats` says so), and it isn't a failure, under `strict` too. `off` writes the folded library whatever its size. COFF and ELF; off by default for Mach-O, and on there under `compact`. The `ar`, `llvm-ar`, and `libtool` personalities take `--size-guard=` too, on the command line |
| `verify=full\|links\|off` | `full` | after folding, check the written library against the unfolded one (`turbonop-lib verify`'s checks, in the same process); if the check fails, write the unfolded library instead. `full` (also spelled `on`, or `verify` alone) is every check; `links` is lighter and proves less (see [Checking a library](#checking-a-library)); `off` checks nothing |
| `strict` | off | a fold that fails is an error (`LNK1000`) and nothing is written, instead of the unfolded library: for testing turbonop-lib, not for builds |
| `stats` | off | print what was folded and shared, and how long each stage took |
| `diagnose` | off | say what was passed through, and why |
| `threads=N` | one per core, at most 16, shared with the other turbonop-lib processes running | `N` threads; `1` creates none. The output is the same for every `N` |
| `sections=<pattern>:<kind>[,...]` | none | what sections of your own hold, so that the members holding them fold (see [Sections of your own](#sections-of-your-own)): `data` or `initializers`, for each name or `start*` pattern (`.myinit$*:initializers,.mytable:data`). Section names keep their case. Given again, adds to the list; `sections=none` empties it. Every personality takes it (`--sections=` for `ar`, `llvm-ar`, `libtool`), and `turbonop-lib verify --sections=` checks with it |
| `pull`, `locals`, `pick`, `report=odr`, `extract-whole` | | less conservative modes and reports: see turbonop-lib.md. `pull=relaxed` lets a link stop loading a member it loaded only for a folded name, for little more saving than the default `pull=preserve` now (on LLVM's Debug build, 0.2% more of `compact`'s saving) |

**Tuning `compact`.** An option that is named wins over what `compact`
implies, before or after it, wherever each is given: `compact` only
fills in what no option names. So
`/TURBONOP:compact /TURBONOP:precomp=none` folds without shared types,
and `/TURBONOP:compact /TURBONOP:fold=none` turns compaction off (nothing
folds, and `compact` implies no shared types either; a named `precomp`
still shares them); `/TURBONOP:compact /TURBONOP:max-members=none`
makes a synthesized member for each set of members that saves at least
`min-saving`, as before the budget, and
`/TURBONOP:max-members=auto,min=64k` keeps more of the saving with more
members. The budget and shared types are independent of each other.
That lets a build pass `/TURBONOP:compact` to every library and turn it
off for one with `/TURBONOP:fold=none`, or set
`_LIB_=/TURBONOP:fold=none` to turn every library's `/TURBONOP:compact`
off for a build. Between options that are named, the last one given
wins, and `_LIB_`'s come after the command line's.

**Compaction is deterministic.** With `/Brepro`, `compact`'s library
depends only on the input bytes, the member names the command line gives
them, and the options: not on the run, the thread count, the working
directory, or where the inputs are (checked on eleven LLVM libraries up to
858 MB: turbonop-lib.md's requirements). That is what a remote cache such as
Buck2's needs. Without `/Brepro` the members carry the time, as
`lib.exe`'s do.

Without `compact`, `fold`, or `precomp`, nothing is folded and the
library is `lib.exe`'s, byte for byte apart from member dates: with
`/Brepro`, byte for byte. This is tested on every change
(`apps/turbonop-lib/src/defaults.rs`, against archives the real tools made,
and in CI against the runner's own `lib.exe` and GNU `ar`).

## PCH objects in another library

A build that precompiles headers often archives its PCH objects (the
`/Yc` objects, which hold the PCH's types) apart from the libraries
whose `/Yu` objects use them: all of them in one library of their own,
say. turbonop-lib can't share a `/Yu` member's types (`precomp`) without its
PCH object's records, and can't fold the units of a member built with
`/Yl-` (which doesn't name its PCH's symbol) at all, so by default those
members keep everything. `pch=<path>` gives turbonop-lib those PCH objects:

    lib /OUT:x.lib <objects> /TURBONOP:compact /TURBONOP:pch=C:\build\pch\all-pchs.lib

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

      turbonop-lib: pch: signature 0x05ac5575, C:\build\pch\all-pchs.lib(xpch-a.obj): 3 user(s) (3 naming it, 0 /Yl-); its records 54684 bytes; cost 9780 bytes, saving 25212 bytes (0 of it folding's, estimated), net 15432; used: its users' types shared with the library's

- **The path** is the rest of the option, as given: colons, commas, and
  `=` are part of it. Quote it if it has spaces, as the command line or
  the response file quotes any argument: `"/TURBONOP:pch=C:\My PCHs\all.lib"`.
  A relative path
  is from the archiver's current directory. A file that can't be read is
  a warning, and folding goes on without it (under `strict`, an error).
- **The self-check** reads every member whose types changed through the
  PCH objects, those given included (see
  [Checking a library](#checking-a-library)).
- **ELF and Mach-O** (`ar`, `llvm-ar`, `ranlib`, `libtool`): `--pch=<path>`
  is accepted, on the command line and in a response file, and does
  nothing: it is CodeView's, as `precomp` is.

**Buck2 must see the PCH library as an input of the archive action.**
Buck2 tracks the artifacts that appear in an action's command line, and
only those: it makes them available to the action (locally and on remote
execution) and part of the action's cache key. So the PCH library (or
object) has to be an artifact in the archiver's own arguments, on the
command line or in the response file Buck2 writes from them, as the
`/TURBONOP:pch=` argument: not found through a directory the action
searches, and not in `_LIB_`, which Buck2 neither tracks nor
passes to remote execution. Otherwise the action may run without the
file (turbonop-lib then warns and leaves those users as they are) or be
served from the cache after the PCH library changed. How the archiver's
arguments are added depends on the toolchain rules a build uses. As an
illustration only (a sketch, not checked against any particular
prelude): a rule that makes the archive action itself would put the PCH
library's artifact into that argument, something like
`cmd_args(pch_lib, format = "/TURBONOP:pch={}")`, so that the command
line holds the artifact, not a string of its path.

## Sections of your own

turbonop-lib folds a member only if it knows what each of its sections is.
It knows the compilers' (`.text`, `.data`, `.rdata`, `.pdata`, `.xdata`,
`.debug$*`, `.CRT$*`, the `/guard` tables, and the rest: turbonop-lib.md's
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
`.mydata`), long ones too. turbonop-lib's own rules win over a declaration
(`.CRT$*:data` changes nothing), and when two declarations match a name,
the later one decides. Declaring a table `data` that your code runs in
order would let its COMDAT entries run in another order: when in doubt,
`initializers`.

**Finding which to declare.** Fold a few large libraries with `stats`
(add `diagnose` too, for the per-member lines): for each section name
that kept members from folding, turbonop-lib says how many members it kept,
how many of them have no other such section (declaring this one alone
lets those fold), and how many bytes of their COMDAT copies have a
foldable copy elsewhere (at most what declaring it would save, before
`pull`, `min-saving`, and `max-members`):

    turbonop-lib: unknown sections: 2 names kept 4 members from folding (declare them with sections=<pattern>:data or :initializers)
    turbonop-lib: unknown section .myinit$m: 2 members (2 with no other unknown section), 5013 bytes of copies left unfolded
    turbonop-lib: unknown section .myreg$m: 2 members (2 with no other unknown section), 2750 bytes of copies left unfolded

Then decide each one's kind from what your code does with it, and add
`/TURBONOP:sections=...` to the archiver's flags; the self-check checks
the folded library with the same declarations (and `turbonop-lib verify
--sections=...` by hand). `turbonop-lib analyze --sections=...` takes them
too.

## What it prints

- Without `/NOLOGO`, a banner where `lib.exe` prints Microsoft's:
  `turbonop-lib 0.0.1 (TurboNOP), a library manager compatible with lib.exe`.
- `lib.exe`'s own warnings and errors, numbered and worded as `lib.exe`
  words them (LNK4006, LNK1104, LNK1181, ...), with its exit codes.
- If folding fails, one line, and the library is written unfolded:

      turbonop-lib: warning: folding x.lib failed, so it was written unfolded: <why>

  (A library too large for `lib.exe`'s format unfolded, past 4 GiB, has no
  unfolded library to fall back on: if its folded library passes the
  self-check, that is written; otherwise turbonop-lib says why and fails with
  `LNK1248`, as `lib.exe` would.)
  `<why>` is a panic's message and place (`panic: ... at crates\link\fold\src\...:123`),
  a library that couldn't be laid out, or the self-check's first failure
  (`the self-check failed: <what> (<count>, e.g. <member and symbol>)`).
  This line isn't a `lib.exe` warning: `/WX` doesn't turn it into an
  error, and `/IGNORE` doesn't silence it. MSBuild may show it as a
  warning. Please report it, with the library's inputs if they can be
  shared.
- With `stats`, lines starting `turbonop-lib:` with counts, sizes, and times;
  among them the folded and unfolded libraries' sizes
  (`turbonop-lib: size: <n> bytes folded, <m> bytes unfolded (<saved> saved)`),
  or, when the size guard wrote the unfolded library, why
  (`turbonop-lib: size guard: the folded library (<n> bytes) wouldn't be
  smaller than the unfolded one (<m> bytes), so it was written unfolded`);
  and what `min-saving` left unmade (`turbonop-lib: min-saving: ...`).
- When the size guard writes the unfolded library, nothing else: it is
  `lib.exe`'s library, as with folding off, and not a failure.
- With `stats` and `pull=relaxed`, the members whose loading can change:
  each member with side effects (or passed through, its side effects
  unread) that a synthesized member took index entries from, with the
  first names (`diagnose` lists them all). A link that loaded one of them
  only for those names no longer does, and its initializers don't run
  (see turbonop-lib.md's "`--pull=relaxed` on LLVM"); `tools/turbonop-lib/loads`
  compares two links' loads to find out.

## Checking a library

The self-check (`verify=full`, the default) already runs on every folded
library before it replaces the output. To check one by hand:

    lib /OUT:plain.lib <the same inputs>                       (real lib.exe, or turbonop-lib without options)
    turbonop-lib verify plain.lib folded.lib                       (--check=links for the lighter check)
    turbonop-lib verify --pch=<path> plain.lib folded.lib          (with pch=: the same files, for the types check)

It prints what it checked and any failure by category, and exits with 1
if anything failed.

What each mode proves, of the folded library against the unfolded one
(the self-check runs in the `lib` and `llvm-lib` personalities; the
others accept the option and have no self-check):

| | `full` (default) | `links` | `off` |
|---|---|---|---|
| every original member there, in order; added members all synthesized; passed-through members (import, `/GL`) byte for byte | yes | yes | no |
| every name the original defines still defined, with its kind (code, data, ...; COMDAT selection); no new names but turbonop-lib's own | yes | yes | no |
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
changed but whose original PCH object wasn't given (`turbonop-lib verify`
without `--pch`) is reported unchecked, not failed. With
`locals=copy` or `merge`, `links` is `full` (those modes' units are keyed
by content). `turbonop-lib compare-images a.exe a.pdb b.exe b.pdb`
compares two programs linked against the two libraries (functions, data,
unwind, and the PDBs' contents).

## Turning it off

- Drop `compact` (and any `fold` and `precomp` options), or add
  `/TURBONOP:fold=none`: turbonop-lib then writes `lib.exe`'s library.
- Or put the real `lib.exe` back. The libraries are ordinary libraries
  either way: nothing downstream needs turbonop-lib.

## ELF and Mach-O: `ar` and `libtool`

Experimental (see [Formats](#in-one-paragraph)). Named `ar`, `llvm-ar`,
`ranlib`, `llvm-ranlib`, `libtool`, or `llvm-libtool-darwin` (or run as
`turbonop-lib ar ...`, `turbonop-lib libtool ...`), turbonop-lib takes that tool's
command line. turbonop-lib's options are `--<option>` words there (and
`-j N`), anywhere before a `--`; their names and meanings are COFF's (the
gaps are listed in TODO.md's turbonop-lib section).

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
| Mach-O | `--fold=identical`, with the size guard on (it is off by default for Mach-O). **Experimental, and not profitable**: on the Mach-O corpus folding made the archives 5.0% larger (turbonop-lib.md's 7.7); wherever the folded archive wouldn't be smaller, the size guard writes the plain one |
| COFF | nothing: COFF objects (a Rust `.rlib`, an `llvm-ar --format=coff` archive) are folded by the `lib` personality, which writes these archives as `lib.exe` and `llvm-ar` do (`turbonop-lib lib /Brepro /TURBONOP:compact /OUT:x.rlib x.rlib`). The archive is written unfolded, with one line saying so (`strict`: an error) |

Plain archiving is faster than the tools it replaces: see turbonop-lib.md's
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

## Known limitations

- **Combine folded libraries with `compact` on.** Archiving a folded
  library together with other inputs without folding (`lib.exe`, or
  turbonop-lib without `compact`) lets the synthesized members take the index
  entries of the names they hold, so a link may stop loading a member it
  loaded only for such a name (and its initializers stop running):
  `pull=preserve`'s promise is for the library turbonop-lib folds. Copying a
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
- **Switching an incremental build to turbonop-lib**: the first incremental
  relink of a program whose libraries' `/Yu` members changed can fail
  with `LNK1236` (seen on 5 of 58 LLVM programs); link.exe has then
  deleted the `.ilk`, and the next build links in full and succeeds.
  Deleting the `.ilk` files (or the programs) when switching avoids it.
- **COFF only for folding in this personality**; `/GL` (LTCG) objects,
  import objects, resources, and anything turbonop-lib doesn't recognize pass
  through untouched (the library still links).
- **`/EXTRACT`** of a member of a folded library gives the object without
  the COMDATs that moved to a synthesized member.
- **Thin libraries** (`/llvmlibthin`) are read but not written. A thin
  library names its members' files (against its own directory) instead of
  holding them; turbonop-lib reads each member from its file, in both
  personalities, so a thin library can be listed, extracted from, remade
  as a regular library, or compacted. Neither tool does this: `lib.exe`
  can't read a thin library (LNK1107), and `llvm-lib` crashes on one. A
  member's file missing is the missing input's error (LNK1181).
- **`/DEBUG:FASTLINK` and incremental linking** were checked on small
  programs only (`tools/turbonop-lib/incremental/run.py`: x64, x86, ARM64),
  not on large ones. link.exe 14.52's incremental relink can fail after a
  `/Yu` member of a library changes (LNK1235 with `lib.exe`'s library,
  LNK1236 with a folded one); the next link is a full one and is right.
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
  `__turbonop$alias`, the old default of the aliases): `lib.exe` combining
  one with anything else warns LNK4006 for it, once per extra definition,
  and so fails under `/WX`. Libraries folded since don't define it (the
  default is `__ImageBase`, which the linkers define; [the alias
  technique](turbonop-lib.md#the-alias-technique)), so `lib.exe` and `llvm-lib`
  combine them without a warning. Fold an old library again (turbonop-lib
  turns it into the new form), or make it again; don't link old and new
  folded libraries of the same code together: lld-link refuses such a
  link (duplicate symbols; measured with `tools/turbonop-lib/refold`'s
  objects, where link.exe linked it).
- **The self-check's cost**: on a loaded machine `full` adds about 0.65×
  the CPU folding takes on `clangSema.lib` (3.6 s against 5.5 s) and
  0.5× on `LLVMCore.lib` (0.94 s against 1.8 s); `links` about 0.5×
  (2.6 s) and 0.4× (0.74 s); each adds about 45 MB (`clangSema.lib`) and
  90 MB (`LLVMCore.lib`) of peak commit, and a fifth to a third more peak
  working set (mostly the written library, mapped to be read back).
  `verify=off` saves it all. (Measured beside other work at 100% load:
  noisy; see turbonop-lib.md's "The self-check".)
- **ARM64 libraries archived again** (with objects added, or `/REMOVE`):
  of the SDK's and MSVC 14.52's 477 ARM64 libraries (Windows SDK
  10.0.26100.0, Visual Studio 2026 Professional), archived again with
  `/REMOVE` of a member that isn't there, turbonop-lib writes `lib.exe`'s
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
  several times what `lib.exe` uses, and many turbonop-lib processes at once
  share the machine's cores and memory.
- **Output in use**: if another process holds the output open, turbonop-lib
  tries the rename again for up to 5 seconds, then fails with LNK1104 as
  `lib.exe` would. A read-only output fails at once (LNK1104), as with
  `lib.exe`.
