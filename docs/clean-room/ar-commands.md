# Clean-room specification: ar / ranlib command-line behaviour

This document specifies how GNU `ar`/`ranlib` and `llvm-ar`/`llvm-ranlib`
are driven and what they print, return and change, precisely enough to
build a drop-in replacement for each. The bytes of the archive format are
specified elsewhere; this document only touches them where they are
visible on the command line (listings, extraction, `@file`, MRI).

## Provenance

| Tool | Version string (first line(s) of `--version`) |
|---|---|
| GNU ar | `GNU ar (GNU Binutils for Ubuntu) 2.46` |
| GNU ranlib | `GNU ranlib (GNU Binutils for Ubuntu) 2.46` |
| llvm-ar, llvm-ranlib | `LLVM (http://llvm.org/):` / `LLVM version 24.0.0git` / `Optimized build.` (llvm-project c74b358f44c3, Linux build; `llvm-ranlib` is a symlink to `llvm-ar`) |

Environment: Ubuntu 26.04 under WSL 2, glibc 2.43 (`Ubuntu GLIBC 2.43-2ubuntu2.7`),
`/etc/localtime` → `America/Los_Angeles`, `/usr/share/zoneinfo/posixrules` →
`America/New_York`, no `/usr/share/zoneinfo/EST5EDT`. Locale `C` unless stated.

Sources used, and only these:

1. Running the binaries on inputs created for the purpose (experiments `E-…`,
   all reproduced by `tools/clean-room/ar/command_experiments.py`).
2. Documentation: `man ar` and `man ranlib` in WSL (binutils-2.46,
   2026-03-15), cited as **[man ar]**, **[man ranlib]**; the binutils manual
   at `https://sourceware.org/binutils/docs/binutils/` pages `ar.html`,
   `ar-cmdline.html`, `ar-scripts.html`, cited as **[BM ar-cmdline]**,
   **[BM ar-scripts]**; the glibc manual
   `https://sourceware.org/glibc/manual/latest/html_node/TZ-Variable.html` and
   `…/Proleptic-TZ.html`, cited as **[glibc TZ]**, **[glibc Proleptic]**.
3. LLVM sources (Apache-2.0 with LLVM Exceptions), local tree at
   c74b358f44c3: `llvm/tools/llvm-ar/llvm-ar.cpp`,
   `llvm/lib/Support/CommandLine.cpp`, `llvm/lib/Support/Chrono.cpp`,
   `llvm/lib/Object/ArchiveWriter.cpp`, `llvm/docs/CommandGuide/llvm-ar.md`,
   `llvm-ranlib.md`, cited as **[L file:function]**.
4. POSIX conventions where noted.

**No GPL or LGPL source code was opened, fetched, searched or read** (not
binutils, bfd, libiberty, glibc, gnulib or any mirror or quotation of them),
and none of the repository paths excluded by the task were read. Every GNU
behaviour below comes from the documentation or from measurement.

Confidence wording: a claim backed by an experiment is **measured** on the
inputs that experiment uses; a generalisation beyond those inputs says
*likely*. Where the documentation and the measurement disagree, the
measurement is stated and the disagreement is noted.

## Conventions

* `G:` applies to GNU ar/ranlib, `L:` to llvm-ar/llvm-ranlib; unmarked
  claims apply to both.
* `{prog}` is `argv[0]` **exactly as passed** (not its base name), e.g. `ar`,
  `/usr/bin/ar`, `./my-ar`.
* `{stem}` (LLVM only) is the file name of `argv[0]` without directory and
  without extension (`/x/y/llvm-ar.exe` → `llvm-ar`).
* Text in `code` is exact; `\n` is LF. "stderr: X" means stderr is exactly X.
* "help" for L means the llvm-ar help text H-L1 (or H-L2 for ranlib); "usage"
  for G means the text H-G1.
* Experiments run with `LC_ALL=C TZ=UTC` and a clean environment unless
  stated.

---

## 1. Personality and program name

**C1.** G: `ar` and `ranlib` are separate executables. Starting the `ar`
executable under a name containing `ranlib` (e.g. `./x-ranlib`) still gives
`ar` behaviour. [E-NAME]

**C2.** L: one executable; the personality is chosen from `{stem}`,
case-insensitively, by the *last* occurrence of each tool name, tested in
the order `dlltool`, `ranlib`, `lib`, `ar`; a name matches when it ends the
stem or is followed by a non-alphanumeric character (so `arm-none-eabi-ranlib-7`
is ranlib, `my-AR` is ar, `arx` and `frob` are neither). If none matches:
stderr `{prog}: error: not ranlib, ar, lib or dlltool\n`, exit 1.
[L llvm-ar.cpp:llvm_ar_main; E-NAME]

**C3.** Both families prefix diagnostics with `{prog}` verbatim
(`/usr/bin/ar: …`, `/x/y/llvm-ar: error: …`). [E-NAME]

**C4.** L diagnostic forms: errors `{prog}: error: MSG\n`, warnings
`{prog}: warning: MSG\n`; inside an MRI script errors are
`{prog}: error: script line N: MSG\n`. When an error carries a context
(usually a file name) it is `CONTEXT: MSG`; with an empty context the
`CONTEXT: ` part is omitted (e.g. an empty file-name argument gives
`{prog}: error: No such file or directory`). [L llvm-ar.cpp:fail, failIfError, warn; E-RSP-SPECIAL]

**C5.** G diagnostic forms (measured; no further structure is claimed):
most are `{prog}: MSG\n`; a few have **no** prefix: `no entry NAME in archive\n`,
`No member named `NAME'\n` (stdout, see C52), extraction failures
`PATH: STRERROR\n` (C69), MRI `Syntax error in archive script, line N\n`
(stdout, C96). [E-DASH, E-PRINT, E-EXTRACT, E-WRITE-ERRORS, E-MRI-GNU]

## 2. Exit status

**C6.** L: 0 on success, 1 on every error (usage errors included). [L llvm-ar.cpp:fail, badUsage; all L experiments]

**C7.** G: 0 on success; 1 for usage errors and most failures; **9** when the
archive named for `t`, `x`, `p` does not exist (`{prog}: NAME: No such file or directory`,
also when `--` makes `-v` the archive name), and for MRI errors (C98).
"Not found" member names for `t`, `p`, `x`, `d` are *not* errors (exit 0, C52,
C59, C60, C66). [E-CREATE, E-DASH, E-NAME, E-MRI-GNU]

## 3. Help and version texts

**C8.** Version texts go to stdout, exit 0, nothing else is done (even with
other arguments, e.g. `tV nonexistent.a`). G `ar`: `--version`, `-V`, or `V`
in the key bundle print H-G3 with `{name}`=`ar`. G `ranlib`: `--version`,
`-v`, `-V` print H-G3 with `{name}`=`ranlib`. L: `--version` anywhere before
`--`, `V` in the key bundle (either form) print H-L3; llvm-ranlib: `-V`,
`--version`. [E-VER; L llvm-ar.cpp:handleGenericOption, parseCommandLine, ranlib_main]

**C9.** G `ar --help` or `-h` (anywhere on the line) prints H-G1 followed by
`Report bugs to <https://sourceware.org/bugzilla/>\n` to stdout, exit 0.
G `ranlib --help`, `-h`, `-H` print H-G2 plus the same line, exit 0. [E-HELP]

**C10.** G usage errors print the triggering message (if any) and then H-G1
(ranlib: H-G2) to **stderr**, without the "Report bugs" line, exit 1.
`ar` with no arguments, or with a key but no archive (`ar t`, `ar -tv`,
`ar s`), prints only H-G1; `ranlib` with no arguments prints only H-G2. [E-NOARGS, E-DASH]

**C11.** L `--help` or `-h` as a separate argument anywhere before `--`,
or `h` in the key bundle, prints H-L1 (with `{stem}`) to stdout, exit 0.
llvm-ranlib: `--help`, `-h`, or `h` in a `-` bundle (e.g. `-hD`) prints H-L2.
[E-HELP; L llvm-ar.cpp:handleGenericOption, printHelpMessage]

**C12.** L usage errors ("badUsage") print `{prog}: error: MSG\n` to stderr
**and** H-L1 (H-L2 for ranlib) to **stdout**, exit 1. Other errors print only
the stderr line. Which messages are usage errors is listed in C27.
[L llvm-ar.cpp:badUsage; E-NOARGS, E-COMBO]

### H-G1, H-G2, H-G3 — GNU texts

GNU's help and version texts are GPL-licensed text, so they aren't
reproduced here or in the experiments; the experiments identify each by the
SHA-256 of what the tool printed (`GNU_TEXT_SHA256` in
`tools/clean-room/ar/command_experiments.py`).

* **H-G1**, `ar`'s usage: a `Usage: {p} …` line and a `-M` line, the
  operations, modifiers, and options, and last a line
  `{p}: supported targets: …` listing this build's BFD targets. It depends
  on `{p}`.
* **H-G2**, `ranlib`'s usage: likewise, for ranlib's options.
* **H-G3**, the version: five lines naming the program (`{name}`), the
  binutils release (2.46), its copyright, and its license.

turbonop-lib prints its own texts in their places, which name it and describe
the options it takes (apps/turbonop-lib/src/unix/texts.rs), and its own help's
last line names turbonop-lib's issues. Its version is one line:
`turbonop-lib {version} (TurboNOP), an archiver compatible with GNU ar` (for
ranlib, `an archive indexer compatible with GNU ranlib`). With `--turbonop-lib`
the experiments expect these instead.

[E-HELP, E-NOARGS, E-NAME, E-VER]

### H-L1, H-L2, H-L3 — LLVM texts

H-L1 is the text of `printArHelp` in [L llvm-ar.cpp] with `ToolName` =
`{stem}`: `OVERVIEW: LLVM Archiver\n\n`, then
`USAGE: {stem} [options] [-]<operation>[modifiers] [relpos] [count] <archive> [files]\n`,
`       {stem} -M [< mri-script]\n\n`, then the `OPTIONS:` … `[V] - display the version and exit\n`
block verbatim. H-L2 is `printRanLibHelp` likewise (`OVERVIEW: LLVM ranlib\n\nGenerate an index for archives\n\nUSAGE: {stem} archive...\n\nOPTIONS:\n…`).
Both are reproduced byte-for-byte in the experiment script (constants
`LLVM_AR_HELP`, `LLVM_RANLIB_HELP`). turbonop-lib prints its own help and version in
their places too (`turbonop-lib {version} (TurboNOP), an archiver compatible
with llvm-ar`; for llvm-ranlib, `an archive indexer compatible with
llvm-ranlib`). H-L3 is
`LLVM (http://llvm.org/):\n  LLVM version 24.0.0git\n  Optimized build.\n` for
this build (the third line depends on the build). [E-HELP, E-VER]

### 3.1 turbonop-lib's wording of GNU's diagnostics

The messages this document quotes for G are what GNU's tools print, as
measured. turbonop-lib's GNU personalities print none of GNU's wording: every
error, warning, and MRI message is worded as `llvm-ar` words it where it has
an equivalent, else in turbonop-lib's own plain words. Behaviour is unchanged:
the exit status (9 included), the stream, when it is printed, and the help
after a usage error are GNU's. Data formats are kept: archive bytes, `t` and
`tv` listings, `x - NAME`-style verbose lines, `p`'s `\n<NAME>\n\n` headers,
and strerror texts.

The format is `llvm-ar`'s: errors `{prog}: error: MSG`, warnings
`{prog}: warning: MSG`, and errors in an MRI script
`{prog}: error: script line N: MSG`, N being the line the command starts on.
Messages G printed without a prefix get it too, but for those on stdout.
(The prefix after a bad key letter stays the argument before it, C105.)

| G prints | turbonop-lib prints |
|---|---|
| `invalid option -- 'c'` | error `unknown option c` (ranlib, which goes on: warning) |
| `unrecognized option '--x'` | error `unknown option --x` (ranlib: warning) |
| `option '--name' requires an argument` | error `--name requires an argument` (ranlib: warning) |
| `option '--name' doesn't allow an argument` | error `--name takes no value` |
| `option requires an argument -- 'l'` | error `expected text for 'l' modifier` |
| `option '--t' is ambiguous; possibilities: '--a' '--b'` | error `ambiguous option --t: could be --a, --b` |
| `no operation specified` | error `you must specify at least one of the operations` |
| `two different operation options specified` | error `only one operation may be specified` |
| `` `u' is only meaningful with the `r' option. `` | error `the 'u' modifier is only applicable to the 'r' operation` |
| `` `N' is only meaningful with the `x' and `d' options. `` | error `the 'N' modifier can only be specified with the 'x' or 'd' operations` |
| `` Value for `N' must be positive. `` | error `value for [count] must be positive` |
| `` `u' modifier ignored since `D' is the default (see `U') `` | warning `the 'u' modifier has no effect with 'D', the default (see 'U')` |
| `` `u' is not meaningful with the `D' option - replacement will always happen. `` | warning `the 'u' modifier has no effect with 'D': every file replaces its member` |
| `A: invalid bfd target` | error `A: unknown target` |
| `A: No such file or directory` (status 9) | error `unable to load 'A': No such file or directory` |
| `'A': No such file` | error `unable to open 'A': No such file or directory` |
| `A: no archive map to update` | error `A: no symbol index to update` |
| `F: file format not recognized` | error `F: The file was not recognized as a valid object file` |
| `` `x' cannot be used on thin archives. `` | error `extracting from a thin archive is not supported` |
| `Cannot convert existing thin library A to normal format` | error `cannot convert the thin archive A to a regular one` |
| `Cannot convert existing library A to thin format` | error `cannot convert the regular archive A to a thin one` |
| `no entry N in archive` (no prefix) | warning `'N' was not found` |
| `no entry N in archive A!` | error `'N' was not found in A` |
| `` No member named `N' `` (stdout) | `'N' was not found` (stdout) |
| `creating A` | warning `creating A` |
| `F: STRERROR` (no prefix: `x` writing a file) | error `F: STRERROR` |
| `error: @-file refers to a directory` | error `a response file is a directory` |
| `error: too many @-files encountered` | error `too many response files` |
| MRI: `Syntax error in archive script, line N` (stdout) | `script line N: syntax error` (stdout) |
| MRI: `Can't open input archive A` | error `could not open library A` |
| MRI: `A: No such file or directory` (`ADDLIB`, `DIRECTORY`) | error `could not open library A: No such file or directory` |
| MRI: `can't open file F` | error `could not open F` |
| MRI: `can't find module file M` | error `'M' was not found` |
| MRI: `no open output archive` | error `no output archive has been opened` |
| MRI: `Current open archive is A` (stdout) | `open archive: A` (stdout) |

Any other G error line `{prog}: MSG` is `{prog}: error: MSG`. With
`--turbonop-lib` the experiments map the measured texts by these rules
(`ours()` in `tools/clean-room/ar/command_experiments.py`).

---

## 4. GNU ar argument parsing

**C13.** G options are scanned GNU-getopt style over the whole command line
(options may follow the archive or the member names: `ar t t.a -v` and
`ar t t.a a -v` act as `ar tv …`). With `POSIXLY_CORRECT` set, scanning stops
at the first non-option (`ar t t.a -v` then treats `-v` as a member name).
`--` ends option scanning. [E-DASH]

**C14.** G the key (operation + modifiers) is given either as the first
non-option argument (the "bundle", leading dash optional per [man ar]) or as
dash options (`-t`, `-v`, …, combinable as `-tv`). Once a key letter was
given with a dash, the first non-option argument is the archive, not a
bundle (`ar -t x t.a` → archive `x`). A `-` inside a dash-less bundle is
ignored (`tv-` ≡ `tv`); inside a dash option it is an invalid option
(`-t-`). [E-DASH]

**C15.** G invalid key letter `L`: stderr `{prog}: invalid option -- 'L'\n`
followed by H-G1, exit 1. A dash-less bundle is parsed letter by letter, so
`ar t.a t` complains about `.`; an empty bundle (`ar "" t.a`) makes the next
argument the bundle. Unknown long option: `{prog}: unrecognized option '--bogus'\n`
+ H-G1, exit 1. Long options may be abbreviated (`--plu=x` ≡ `--plugin=x`).
[E-DASH, E-LONGOPT]

**C16.** G two operation letters (`rq`, or bundle `t` plus `-x`/`-t`):
stderr `{prog}: two different operation options specified\n`, exit 1
(not followed by usage). Exception: `s` combines with any operation (C80). [E-DASH]

**C17.** G long options: `--plugin NAME` / `--plugin=NAME` (accepted; a
non-existent plugin is not an error when no file needs it);
`--target NAME` / `--target=NAME` (an unknown target fails at archive open:
`{prog}: ARCHIVE: invalid bfd target\n`, exit 1); `--output DIR`
(`=` form too; ignored by operations other than `x`); `--record-libdeps TEXT`
(≡ `l`, C93); `--thin` (≡ `T`); `--help`, `--version`. `--format` and
`--rsp-quoting` are unrecognized options. [E-LONGOPT, E-LIBDEPS]

**C18.** G `-X32_64` is **rejected** like any invalid option
(`{prog}: invalid option -- 'X'\n` + H-G1, exit 1), wherever it appears.
This contradicts [man ar], which says an initial `-X32_64` is ignored. [E-LONGOPT]

**C19.** G positional arguments after the key, in order: `relpos` if any of
`a`, `b`, `i` is present (consumed for **every** operation, e.g. `ar ta t.a a`
takes `t.a` as relpos and `a` as the archive); then `count` if `N` is present;
then the archive; then member names. [E-COMBO]

**C20.** G `N` count is parsed with C `atoi` semantics (leading decimal
digits; `1x` → 1; `abc`, `t.a` → 0). A count ≤ 0: stderr
`{prog}: Value for `N' must be positive.\n`, exit 1. A count that starts
with `-` is taken by getopt as options (`-1` → `invalid option -- '1'` + H-G1).
[E-COMBO]

**C21.** G modifier/operation checks (stderr text, exit status):
* `u` with an operation other than `r`: `{prog}: `u' is only meaningful with the `r' option.\n`, 1.
* `ru` while deterministic (default): `{prog}: `u' modifier ignored since `D' is the default (see `U')\n`, operation proceeds, 0.
* `ruD`: `{prog}: `u' is not meaningful with the `D' option - replacement will always happen.\n`, proceeds, 0.
* `N` with an operation other than `x`, `d`: `{prog}: `N' is only meaningful with the `x' and `d' options.\n`, 1 (checked before the count value).
* `o` with `t`, `O` with `x`: accepted, no effect.
[E-COMBO, E-UPDATE]

**C22.** G `M` (bundle `M`, `-M`, or `M` combined with other letters such as
`Mt`) runs MRI mode reading stdin; all other arguments are ignored (§14). [E-COMBO, E-MRI-GNU-FILES]

**C105.** G while no operation letter has been given (by the first
argument's key or dash options), the next non-option argument is read as
more key letters: `ar v t t.a` is `ar tv t.a`. A bad letter in such an
argument is reported with the *argument before it* in place of `{prog}`,
the first argument's dash-less key counting as one dash option per letter
(`vc` as `-v -c`): `ar v t.a` and `ar vv t.a` and `ar -v t.a` print
`-v: invalid option -- '.'`, `ar c t.a` prints `-c: …`, each followed by
H-G1, exit 1; an empty first key leaves `{prog}` (`ar "" t.a`, C15). With
no argument left, only H-G1 (`ar v`). A second operation letter, even the
same one, is C16's error (`ar tt t.a`). [E-KEY]

**C106.** G getopt's messages (each followed by H-G1 on stderr, exit 1): an
ambiguous abbreviation `{prog}: option '--t' is ambiguous; possibilities: '--target' '--thin'`;
a value given to `--thin` `{prog}: option '--thin' doesn't allow an argument`;
`--plugin`, `--target`, `--output`, `--record-libdeps` at the end of the
line `{prog}: option '--plugin' requires an argument`; `-l` at the end of
the line `{prog}: option requires an argument -- 'l'`. G `ranlib -t` on an
archive that has an index writes, by default, the bytes `ranlib` writes.
[E-KEY]

## 5. llvm-ar argument parsing

All of §5 follows [L llvm-ar.cpp:ar_main, parseCommandLine]; the cited
experiments confirm it.

**C23.** L the command line is first expanded for `@file` (§6). Then each
argument, in order:
1. `--help` or `-h`: print help, exit 0. `--version`: print version, exit 0.
2. `--`: every later argument is positional; stop.
3. An argument not starting with `-`: if no key letters have been collected
   yet it is the key bundle (appended to the option letters), else it is
   positional.
4. `-M`: MRI mode. `--thin`: thin.
5. `--format=V` or `--format V`; likewise `--output`, `--plugin`,
   `--rsp-quoting` (value after `=` or as the next argument). The name must
   follow exactly two dashes: `-format=gnu` is not this option and falls
   through to rule 7.
6. An argument starting `-X`: error `-X… option not supported on non AIX OS` (fail, exit 1).
7. Otherwise the argument minus its first `-` is appended to the option
   letters (so `-tv`, `--t` → letters `-t`, which is invalid).
[E-DASH, E-LONGOPT]

**C24.** L option letters (from all sources, concatenated) are processed left
to right: operations `d m p q r t x` (count), `s` (sets index-on and "maybe
just s"), modifiers `c l o O P S u v D U T L`, `a`/`b`/`i` (each consumes the
next positional as relpos *at the moment the letter is seen*), `N` (consumes
the next positional as count), `V` (print version, exit 0), `h` (help, exit 0).
Any other letter: usage error `unknown option C`. Then the next positional is
the archive; the rest are members. [L llvm-ar.cpp:parseCommandLine; E-COMBO]

**C25.** L consequences of C23–C24: options may appear anywhere
(`t t.a -v`); a bundle containing `-` is invalid (`tv-` → `unknown option -`);
`-- t t.a` gives no operation; `--target=…`, `--record-libdeps`, `--bogus`
→ `unknown option -`; `-format=gnu` → letters `format=gnu` → `unknown option f`;
`f` and `M` in the bundle are unknown options; `l` takes no argument
(`rcl t.a a` is `rc t.a a`). [E-DASH, E-LONGOPT, E-COMBO, E-LIBDEPS]

**C26.** L option values: `--format` accepts `default gnu darwin bsd
bigarchive coff zos`, else fail `Invalid format V`; `--rsp-quoting` accepts
`posix windows`, else fail `Invalid response file quoting style V`; a value
option at the end of the line with no value: fail `NAME requires an argument`
(NAME without dashes, e.g. `format requires an argument`). `--plugin` values
are ignored. `--output` with an operation other than `x`: usage error
`--output is only applicable to the 'x' operation`. [E-LONGOPT]

**C27.** L usage-error messages (C12 form) and their conditions. First,
before anything else: (1) `cannot mix -M and other options` — `-M` with any
positional or letter. Then, raised as the letters are met left to right:
(2) `expected [relpos] for 'a', 'b', or 'i' modifier` — this one is **not** a
usage error (fail form, no help) — when no positional is left for relpos;
(3) `expected [count] for 'N' modifier`, `value for [count] must be numeric, got: V`
(the whole string must be a base-10 integer), `value for [count] must be positive, got: V`;
(4) `unknown option C`. Then, after the letters, in this order:
5. `an archive name must be specified`.
6. `the 's' operation takes only an archive as argument` (`s` without another operation, plus members).
7. `you must specify at least one of the operations`.
8. `only one operation may be specified`.
9. `you may only specify one of 'a', 'b', and 'i' modifiers`.
10. `the 'a', 'b' and 'i' modifiers can only be specified with the 'm' or 'r' operations`.
11. `the 'N' modifier can only be specified with the 'x' or 'd' operations`.
12. `the 'o' modifier is only applicable to the 'x' operation`.
13. `the 'u' modifier is only applicable to the 'r' operation`.
14. `the 'L' modifier is only applicable to the 'q' operation`.
15. `--output is only applicable to the 'x' operation`.
[L llvm-ar.cpp:parseCommandLine, getRelPos, getCountParam, getArchive; E-COMBO, E-NOARGS, E-MRI-LLVM]

**C28.** L `--output DIR` with `x`: DIR and missing parents are created; if
DIR then is not a directory: fail `'DIR' is not a directory`. [E-EXTRACT-OUTPUT; L llvm-ar.cpp:parseCommandLine]

**C29.** L `T`/`--thin` forces `P` (full-path matching). [L llvm-ar.cpp:parseCommandLine]

**C30.** L, Windows builds only (not measured): response files default to
Windows quoting, and member names compare case-insensitively.
[L llvm-ar.cpp:getRspQuoting, comparePaths; llvm-ar.md "Windows Paths"]

---

## 6. Response files (`@file`)

**C31.** Both: an argument that starts with `@` names a response file whose
whitespace-separated tokens replace the argument in place; expansion happens
before option parsing, so a response file may supply the key (`ar @ops o.a a`
with `ops` = `rc`). `@` elsewhere in an argument is literal (`x@inner`).
Absolute paths work. [man ar "@file"; E-RSP-SPECIAL]

**C32.** Both: a token `@name` inside a response file is expanded too, with
`name` resolved against the **current directory**, not the response file's
directory. [E-RSP-NEST; L CommandLine.cpp:ExpansionContext::expandResponseFile (RelativeNames=false)]

**C33.** Tokenizer, measured on the cases of E-RSP-TOKENS (both unless noted):
* Separators: G space, tab, LF, CR, VT, FF; L space, tab, CR, LF only (VT/FF are token characters).
* `"…"` and `'…'` group text including whitespace; quotes may start mid-token and adjacent pieces join (`a"b c"d` → `ab cd`); the other quote character is literal inside.
* Outside quotes, `\` makes the next character literal (`a\ b` → `a b`, `a\\b` → `a\b`, `a\qb` → `aqb`).
* Inside double quotes, `\` escapes the next character (`"a\"b"` → `a"b`).
* Inside single quotes: G `\` is literal (`'a\qb'` → `a\qb`); L `\` escapes (`'a\qb'` → `aqb`).
* Backslash-newline: G removes both (`a\⏎b` → `ab`); L keeps the newline (`a\⏎b` → `a⏎b`).
* Trailing lone `\` at end of file: G dropped (`a\` → `a`); L kept (`a\`).
* An unterminated quote runs to end of file, newlines included.
* `""` yields an empty argument.
* `#` is not a comment character.
* UTF-8 BOM at file start: G keeps it as part of the first token; L strips it (L also converts a UTF-16 BOM file to UTF-8 per [L CommandLine.cpp:expandResponseFile]).
* An empty or all-whitespace file contributes no arguments.
[E-RSP-TOKENS, E-RSP-SPECIAL; L CommandLine.cpp:TokenizeGNUCommandLine]

**C34.** Missing or unusable response files:
* G: a non-existent or unreadable file leaves `@name` as a literal argument (here it then fails as a member: `{prog}: @name: No such file or directory`). A directory: stderr `{prog}: error: @-file refers to a directory\n`, exit 1, nothing written.
* L: non-existent → literal (silently). A directory or unreadable file → an unprefixed line `cannot not open file '<absolute path>': <strerror>\n` on stderr, expansion stops there leaving that and later arguments unexpanded, and the command continues (typically failing on `@name` as a file). `@` alone names the current directory.
[man ar "@file"; E-RSP-MISSING; L CommandLine.cpp:expandResponseFiles]

**C35.** Recursion and limits:
* G: at most 1999 `@file` expansions per invocation, counted in total (siblings or nesting); the 2000th gives stderr `{prog}: error: too many @-files encountered\n`, exit 1, nothing written. A self- or mutually-recursive file hits this limit.
* L: no count limit (2000 siblings work); a file that (transitively) includes itself: unprefixed stderr line `recursive expansion of: '<absolute path>'\n`, expansion stops, the command continues with the unexpanded `@name` (here: `{prog}: error: @name: No such file or directory`).
[E-RSP-LIMIT, E-RSP-NEST; L CommandLine.cpp:expandResponseFiles]

**C36.** L `--rsp-quoting=windows|posix` (or with a separate value) selects
the tokenizer for **all** response files, wherever the option appears on
the original command line (even after the `@file`); default posix on
non-Windows hosts. Windows quoting: `"a b"` → `a b`, `a\b` → `a\b`, single
quotes are not quotes. [E-RSP-WINDOWS; L llvm-ar.cpp:getRspQuoting]

**C37.** Ranlib: G `ranlib` expands `@file`. L `llvm-ranlib` does **not**
(`@rsp` is an archive name). [E-RSP-RANLIB; L llvm-ar.cpp:ranlib_main]

---

## 7. Archive creation and access

**C38.** Archive does not exist:
* G `r`, `q`, `d`, `m` create it and print stderr `{prog}: creating NAME\n` unless `c` is given (for `d` an empty archive is written; for `m` the creation message is followed by the member error of C54).
* G `t`, `x`, `p`: `{prog}: NAME: No such file or directory\n`, exit 9. G `s`: `{prog}: 'NAME': No such file\n`, exit 1.
* L `r`, `q` create it with stderr `{prog}: warning: creating NAME\n` unless `c`; every other operation: fail `unable to load 'NAME': No such file or directory`.
[man ar "c"; E-CREATE; L llvm-ar.cpp:performOperation]

**C39.** Creation in a non-existent directory: G `{prog}: DIR/X.a: No such file or directory`, exit 1;
L prints the creating warning, then fail `DIR/X.a: No such file or directory`.
In an unwritable directory: G `{prog}: PATH: Permission denied`; L fail `PATH: Permission denied`. [E-CREATE, E-WRITE-ERRORS]

**C40.** A file that is not an archive (any content, including empty):
G `{prog}: NAME: file format not recognized\n`, exit 1; L fail
`unable to load 'NAME': file too small to be an archive` for files under 8
bytes and for the 100-byte non-archive tested (other L texts for other
malformed inputs belong to the format spec). The file is not modified. [E-NOT-ARCHIVE]

**C41.** Input member files: missing → G `{prog}: F: No such file or directory`,
L fail `F: No such file or directory`; unreadable → `…: Permission denied`;
a directory → G `{prog}: F: file format not recognized`, L fail `F: Is a directory`.
All exit 1, and in all cases the archive is not created or changed and no
temporary file remains. [E-WRITE-ERRORS, E-CREATE]

**C42.** Archives are replaced atomically: L writes `NAME.temp-archive-XXXXXXX.a`
and renames it. [L ArchiveWriter.cpp:writeArchive]. G leaves no temporary file
on success or on the failures of C41 (measured; its temporary naming is not
determined except in MRI, C99).

---

## 8. Operations

### r — replace or insert

**C43.** For each named file in command-line order: if a member with the
same name exists (matching: C55) it is replaced in place, otherwise the
file is appended at the end. G `v` prints `r - NAME\n` (replaced) or
`a - NAME\n` (added) per file on stdout, NAME as given on the command line;
L `v` prints nothing for `r`. [man ar "r"; E-REPLACE, E-CREATE]

**C44.** `a`/`b`/`i` with `r`: new **and replaced** members are placed
after (`a`) or before (`b`, `i`) the relpos member, in command-line order
(`rb a t.a d c` on `a,b,c` → `d,c,a,b`). [E-POSITION]

**C45.** relpos not found: G appends at the end silently; L fail
`insertion point not found` (archive unchanged). [E-POSITION]

**C46.** relpos naming a member that is itself being replaced
(`ra b t.a b d` on `a,b,c`): G → `a,b,d,c`; L → `a,c,d,b`. [E-POSITION]

**C47.** `u` (only with `r`): a file replaces its member only if the file's
mtime is newer than the member's recorded date. Equal dates: G keeps the
member; L replaces (L compares `file mtime < member date` → keep). Files
without a member are added. In deterministic mode member dates are 0, so
replacement always happens (with the G warnings of C21). G `v` prints only
for files actually inserted. [man ar "u"; E-UPDATE; L llvm-ar.cpp:computeInsertAction]

**C107.** G `r` (and `qs`) matches each file named only against the
members the archive had before the run that weren't replaced yet in it:
files added by the run are never replaced by later files of the same name,
and two files of one base name on a new archive's command line are two
members (`rc t.a a sub/a` → `a,a`, holding `a` then `sub/a`; on an archive
of one `a`, `rc t.a sub/a a` replaces it with `sub/a` and adds `a`).
[E-REPLACE-ONCE]

**C108.** G each member that `a`/`b`/`i` places goes right after (or before)
the relpos member as it stands at that point: with `b` the files keep their
command-line order, with `a` they end up in reverse (`rca a t.a c d` on
`a,b` → `a,d,c,b`; `rcb b t.a c d` → `a,c,d,b`; `qca a t.a c d` → `a,d,c,b`).
This refines C44 for `a`. [E-REPLACE-ONCE]

### q — quick append

**C48.** Appends every named file at the end without checking for
duplicates; G `v` prints `a - NAME\n` per file. No files: archive unchanged. [man ar "q"; E-QUICK]

**C49.** G `a`/`b`/`i` **do** position the appended files (`qa b t.a d` on
`a,b,c` → `a,b,d,c`), contradicting [man ar] ("do not affect this
operation"). L rejects them with `q` (C27 #10). [E-QUICK]

**C50.** `qs`: G ≡ `rs` (replacement semantics, `r -`/`a -` messages), as
[man ar] states; L is plain `q` with an index. [E-QUICK]

**C51.** The index is rebuilt by `q` (an existing archive without index gets
one) in both. [E-SYMTAB]

### d — delete

**C52.** Each name deletes one member: the first remaining member of that
name; repeating a name deletes successive instances (`d t.a a a` on
`b,c,a,a` → `b,c`). With `N count`, the count-th member of each name is
deleted. Names not found: silently ignored (G `v` prints
`No member named `NAME'\n` to stdout). No names: archive unchanged.
G `v` prints `d - NAME\n` per deleted member. [man ar "d"; E-DELETE]

### m — move

**C53.** Named members move to the end, or after/before relpos, keeping
their archive order (`ma b t.a c a` on `a,b,c` → `b,a,c`). G `v` prints
`m - NAME\n` per name in command-line order (`m - c`, `m - a` above). No names: unchanged. [man ar "m"; E-MOVE]

**C54.** Missing member: G `{prog}: no entry NAME in archive ARCHIVE!\n`,
exit 1; L fail `NAME: No such file or directory`. Missing relpos: G moves to
the end; L fail `insertion point not found`. [E-MOVE]

### Name matching (r, d, m, t, p, x)

**C55.** Without `P`, a command-line name is reduced to its last path
component and compared with member names (`r t.a sub/a` replaces member `a`).
Byte-exact comparison on Linux. [man ar "P"; E-FULLPATH; L llvm-ar.cpp:normalizePath]

**C56.** `P`:
* G stores the path as given (`sub/a`). A stored name containing `/` that
  fits the short-name field is read back only up to its first `/`
  (`sub/a` lists as `sub`); longer ones list in full. With `P`, names match
  the full stored path; without `P` a full stored path matches neither the
  argument's base name nor its full path. Rewriting the archive without `P`
  drops the directory part of stored names (as [man ar] says).
* L stores base names regardless; `P` only makes matching compare full
  paths, so `tP p.a sub/a` finds nothing.
[man ar "P"; E-FULLPATH]

**C57.** G `f` truncates member names to 15 bytes when writing, applied to
**every** member written, including members not named on the command line;
names compare after truncation, so `rcf` replaces a full-length member of
the same name. L rejects `f` (C25). [man ar "f"; E-TRUNCATE]

### p — print

**C58.** Without names, every member's bytes go to stdout in archive order.
G `v` precedes each member with `\n<NAME>\n\n`; L `v` precedes each with
`Printing NAME\n`. [man ar "p"; E-PRINT]

**C59.** With names: G processes the names in **argument order**, each name
taking the next not-yet-used member of that name (`p t.a b b` on
`a,b,c,b,a` prints the first then the second `b`); a name with no (further)
member prints `no entry NAME in archive\n` to stderr, exit 0. L walks the
archive in member order and prints each member whose name matches a
not-yet-satisfied argument (each argument is satisfied once); leftover
arguments each give `{prog}: error: 'NAME' was not found\n` and exit 1
(after the output). [E-PRINT; L llvm-ar.cpp:performReadOperation]

### t — table

**C60.** Without names: one line per member in archive order (no index or
name-table members). With names: same selection and ordering rules as C59
(G argument order with consumption; L archive order), same not-found
diagnostics. [man ar "t"; E-TABLE]

**C61.** `O` appends ` 0x` + the member's data offset in the archive file in
lower-case hex without leading zeros (e.g. `a 0x44`); with `v` it follows the
name. Thin archives: no offsets. [man ar "O"; E-TABLE, E-TV-FORMAT, E-THIN]

**C62.** Thin archive listing (both): member paths are shown relative to the
current directory: the archive's directory as given on the command line is
prefixed (`ar t ../th.a` → `../a`; `t sub/th2.a` → `sub/../a`), except for
absolute member paths. [E-THIN; L llvm-ar.cpp:doDisplayTable]

**C63.** `tv` line format, both:
`MODE UID/GID SIZE DATE NAME\n` where
* MODE is 9 characters, `rwx` triplets for owner/group/other;
* UID/GID are decimal without padding;
* SIZE is right-aligned in at least 6 columns (`%6llu`);
* DATE is `strftime("%b %e %H:%M %Y")` of the member date in local time (§10);
* separators are single spaces; with `O`, ` 0x…` follows the name.
Example: `rw-r--r-- 0/0      4 Jan  1 00:00 1970 a.txt`.
[E-TV-FORMAT, E-DETERMINISTIC; L llvm-ar.cpp:doDisplayTable]

**C64.** MODE special bits: G shows set-uid/set-gid in the owner/group
execute position as `s` (with x) / `S` (without), sticky in the other
execute position as `t` / `T` (e.g. mode 4751 → `rwsr-x--x`, 2644 →
`rw-r-Sr--`, 1777 → `rwxrwxrwt`, 7777 → `rwsrwsrwt`). L ignores these bits
(`rwxr-x--x`, `rw-r--r--`, `rwxrwxrwx`). [E-TV-FORMAT, E-TV-MODES-GNU; L llvm-ar.cpp:printMode]

**C65.** L reads member dates as non-negative decimal: a negative date field
(which G writes for files with negative mtimes, C84) makes L print the
partial line so far and then fail `truncated or malformed archive (characters in LastModified field in archive member header are not all decimal numbers: '-100' for the archive member header at offset 8)`. G lists it (`Dec 31 23:58 1969` for −100 in UTC). [E-MTIME-ZERO]

### x — extract

**C66.** Without names, every member is extracted in archive order; later
duplicates overwrite earlier ones. With names: G argument order with
consumption (`x t.a a a a` on an archive with two `a` extracts both and
reports `no entry a in archive` for the third, exit 0); L archive order,
each argument once (so `x t.a a a` writes both instances, the second last);
L not-found → `'NAME' was not found`, exit 1. With `N count`: only the
count-th member of each name. G `v` and L `v` print `x - NAME\n` before each
extraction, where NAME is the output path (`od/a` with `--output=od`).
[man ar "x"; E-EXTRACT, E-EXTRACT-OUTPUT]

**C67.** The extracted file is named by the member name's last component
(L) and gets the member's recorded permission bits; its mtime is the
extraction time unless `o` is given, in which case it is the member date.
[man ar "o"; E-EXTRACT; L llvm-ar.cpp:doExtract]

**C68.** `--output DIR`: G requires DIR to exist (else stderr
`DIR/NAME: No such file or directory\n`, exit 1, no prefix); L creates it (C28).
[man ar "--output"; E-EXTRACT-OUTPUT]

**C69.** Extraction failures: G prints `PATH: STRERROR\n` with no program
prefix, exit 1 — and if PATH existed read-only it is **removed**; L fail
`NAME: STRERROR` and leaves an existing file untouched. Unwritable directory:
G `rod/a: Permission denied`, L `a: Permission denied` (L uses the member name
as context). [E-WRITE-ERRORS]

**C70.** Thin archives cannot be extracted: G `{prog}: `x' cannot be used on thin archives.\n`,
L fail `extracting from a thin archive is not supported`; exit 1. [man ar "x"; E-THIN]

### s — index

**C71.** `s` alone (G: also `ar s ARCHIVE extra…`, extra names ignored; L:
extra names are a usage error) writes the archive index. G rewrites the
archive even when an index already exists; L leaves an archive that already
has an index untouched (does not rewrite the file). [man ar "s"; E-SYMTAB, E-SYMTAB-DATE; L llvm-ar.cpp:createSymbolTable]

---

## 9. Modifiers (summary and cross-reference)

| Letter | GNU ar | llvm-ar |
|---|---|---|
| a b i | relpos placement; consumed for any op (C19); with r, m, q (C44, C49, C53) | only with r, m (C27) |
| c | suppress creation message (C38) | same |
| D U | deterministic on / off; last one wins; **D is the default** in this build (C78) | same; D default |
| f | truncate names to 15 (C57) | unknown option |
| l TEXT | record dependencies (C93) | accepted, ignored, no argument (C25) |
| L | — | with q: add members of archive arguments (C96) |
| N count | with x, d (C20, C21) | with x, d (C27) |
| o | x: keep dates; else ignored | x only (C27) |
| O | t: offsets; else ignored | t: offsets; else ignored |
| P | full paths (C56) | full-path matching only (C56) |
| s S | index on / off; last one wins (C80) | same |
| T | ≡ --thin | ≡ --thin |
| u | r only (C21, C47) | r only |
| v | verbose (C43, C48, C52, C53, C58, C66) | p, x only (C58, C66) |
| V | version (C8) | version (C8) |
| h | invalid option | help (C11) |
| M | MRI (C22) | unknown option (only `-M`) |

[E-COMBO and the experiments cited in the referenced claims]

## 10. Time zones in `tv` dates

**C72.** Both tools convert the member date with the C
library's local-time conversion and format it with `%b %e %H:%M %Y` (C locale
month names; `%e` is space-padded). G's results equal glibc `localtime()`; L's
equal glibc `localtime_r()` **without** a preceding `tzset()` (the call L makes).
[E-TZ-LIBC; L Chrono.cpp:getStructTM, format_provider<TimePoint<>>]

**C73.** TZ unset: same as `TZ=/etc/localtime` [glibc TZ]. `TZ=""` → UTC
[glibc TZ]. An unparseable value (`garbage`) → UTC (measured). `:NAME` ≡
`NAME` for zone files (`:America/New_York`). [E-TZ]

**C74.** POSIX TZ strings with offsets and explicit rules follow POSIX
semantics: `JST-9` (UTC+9), `<+03>-3` (UTC+3), `ABC+3:30` (UTC−3:30),
`CET-1CEST,M3.5.0,M10.5.0/3`, `XYZ3ABC,M3.2.0,M11.1.0`; transition time
defaults to 02:00 local and the DST offset to std + 1 h [glibc Proleptic].
Both tools agree for these. [E-TZ]

**C75.** A TZ string that names DST but gives no rule (`EST5EDT` — no zone
file of that name exists on this system — and `XYZ3ABC`): glibc uses "the
daylight saving rules that would be used if TZ had the value posixrules"
[glibc Proleptic]; `posixrules` here is `America/New_York` [E-TZ-POSIXRULES].
Measured effect for 2000 and 2026 (std/DST offsets from the string, DST =
std + 1 h; times in UTC):

| | DST starts | DST ends, GNU ar | DST ends, llvm-ar |
|---|---|---|---|
| EST5EDT 2026 | Mar 8 07:00 | Nov 1 06:00 | Nov 1 02:00 |
| XYZ3ABC 2026 | Mar 8 09:00 | Nov 1 06:00 | Nov 1 04:00 |
| EST5EDT 2000 | Apr 2 07:00 | Oct 29 06:00 | Oct 29 02:00 |
| XYZ3ABC 2000 | Apr 2 09:00 | Oct 29 06:00 | Oct 29 04:00 |

That is, start = New York's start instant + (std − NY std) and end =
New York's end instant for G, + DST offset for L (offsets east of UTC);
the formula fits all eight points (*likely* general for other offsets and
years up to 2037, not proved). [E-TZ, E-TZ-LIBC]

**C76.** For instants from 2038 on, the same rule-less strings give New
York's own offsets and rules (e.g. `XYZ3ABC` shows Jan 19 2038 03:14 UTC as
`Jan 18 22:14 2038`, i.e. UTC−5), identically in both tools. [E-TZ]

**C77.** A drop-in replacement that must print identical dates should call
the same glibc function as the tool it replaces (C72); the table in C75 is
the observable consequence on glibc 2.43. [E-TZ-LIBC]

## 11. Deterministic mode, dates, environment

**C78.** Default is deterministic in both (G: this Ubuntu build, per its
help text `(default)` and [man ar] "--enable-deterministic-archives";
L: always). Deterministic members list as `rw-r--r-- 0/0 … Jan  1 00:00 1970`
in UTC (mode 644, uid/gid 0, date 0). `U` records the file's mode, uid, gid
and mtime. When both `D` and `U` occur, the last wins. [E-DETERMINISTIC]

**C79.** Members carried over from an existing archive: G keeps their
recorded mode/uid/gid/date even when the current run is deterministic;
L normalises carried-over members to the deterministic values unless `U`.
[E-DETERMINISTIC; L ArchiveWriter.cpp:NewArchiveMember::getOldMember]

**C80.** Index (`s`/`S`): an index is written when the archive is modified
unless `S`; with both, the last letter wins (`sS` → none, `Ss` → index). No
index is written when no member defines symbols. `q` rebuilds it (C51);
`qS`/`dS` drop it. G `t` with `s` lists nothing and writes the index; G `x`
with `s` extracts and leaves the archive unchanged; L `ts` lists and does not
modify. `v` adds no output to `s`. [man ar "s", "S"; E-SYMTAB]

**C81.** G `SOURCE_DATE_EPOCH` (when set, even empty) **replaces** the date of
every member added in `U` mode with its value parsed like `strtoll` with
invalid text → 0 (`1000000000` → `Sep  9 01:46 2001`, `abc`/`""` → 1970,
`-5` → `Dec 31 23:59 1969`); no effect in `D` mode. L ignores it. [E-ENV]

**C82.** `ARFLAGS`, `AR_FLAGS`, `ZERO_AR_DATE`: no effect on either tool
(L has no `ZERO_AR_DATE` handling). `POSIXLY_CORRECT` affects G option
scanning only (C13). `OBJECT_MODE` matters to L only on AIX. [E-ENV; L llvm-ar.cpp:ar_main]

**C83.** G `U` mode records a file whose mtime is 0 with the **current
time**; mtime 1 is kept. L keeps 0. [E-MTIME-ZERO]

**C84.** G `U` mode records a negative file mtime as such (mtime −100 lists
as `Dec 31 23:58 1969` in UTC); see C65 for L reading it. [E-MTIME-ZERO]

## 12. ranlib

**C85.** G `ranlib [opts] archive…` ≡ `ar s` on each archive (measured with
two archives: both get an index); `ranlib a.a nope.a` reports the missing
archive and exits 1 (whether archives after a failing one are processed was
not measured). Options: `-D`, `-U`, `-t`, `-h/-H/--help`, `-v/-V/--version`,
`--plugin NAME`, combinable (`-DUt`). [man ranlib; E-RANLIB]

**C86.** G ranlib diagnostics: missing archive `{prog}: 'NAME': No such file\n`;
non-archive `{prog}: NAME: file format not recognized\n`; exit 1. `-t` on an
archive without an index: `{prog}: NAME: no archive map to update\n`, exit 1.
An invalid option letter prints `{prog}: invalid option -- 'C'\n` per letter
(`-X32_64` → six lines) and is otherwise **ignored**: the archives are still
processed and the exit status is 0. `-v` prints the version and exits before
processing (`-vD a.a` leaves `a.a` unchanged). [E-RANLIB]

**C87.** G `ranlib` default is `-D`: a ranlib'd archive is byte-identical to one
with `-D`; `-U` gives a different archive (index header date). [man ranlib; E-RANLIB-DATE]

**C88.** L `llvm-ranlib`: arguments starting with `-` are letter bundles
(`D`, `U`, `h` → help exit 0, `V` → version exit 0, `X…` → fail
`-X… option not supported on non AIX OS`); any other letter → fail
`Invalid option: '-REST'` where REST is the rest of the bundle from that
letter (`-Dx` → `'-x'`, `-vD` → `'-vD'`, `--` → `'--'`, `--plugin` → `'--plugin'`).
`--help`/`--version` as whole arguments work. Options are processed before any
archive; then each archive gets `s` semantics in order (C71); the first error
stops processing (exit 1, [L llvm-ar.cpp:fail]); no archives: usage error `an archive name must be
specified`. Missing archive: fail `unable to load 'NAME': No such file or directory`.
[L llvm-ar.cpp:ranlib_main; E-RANLIB]

## 13. Thin archives, dependencies, L

**C89.** `T` or `--thin` creates a thin archive; member names are paths
relative to the archive's directory (C62). Adding to an existing thin
archive with `T`: both fine. Converting a regular archive: G
`{prog}: Cannot convert existing library NAME to thin format\n`, L fail
`cannot convert a regular archive to a thin one`; exit 1. [man ar "--thin"; E-THIN]

**C90.** Modifying a thin archive **without** `T`: G fails
`{prog}: Cannot convert existing thin library NAME to normal format\n`,
exit 1; L keeps it thin and succeeds. [E-THIN]

**C91.** Adding a regular archive file to a thin archive: G flattens it (its
members are added); L adds the archive file itself as one member. `p` works
on thin archives (reads the referenced file). L `--format=bsd|darwin|bigarchive|zos`
with thin: fail `only the gnu format has a thin mode`. [E-THIN; L llvm-ar.cpp:performWriteOperation]

**C92.** L `q` of an archive file adds it as one member; with `L` its members
are added instead. [llvm-ar.md "q"; E-ADDLIB-L]

**C93.** G `l TEXT` (TEXT is the next positional argument; measured without
relpos or count) and `--record-libdeps TEXT`/`=TEXT` add a member `__.LIBDEP`
whose content is TEXT followed by one NUL byte (where: C109).

**C109.** G `__.LIBDEP` goes right after the first file named on the
command line (`rc t.a a b c` → `a,__.LIBDEP,b,c`; on an archive of `a,b`,
`rc t.a c d` → `a,b,c,__.LIBDEP,d`), for `q` too; if the archive has one,
the new one takes its place. [E-LIBDEP-PLACE]
[man ar "l"; E-LIBDEPS]

## 14. MRI scripts

### GNU ar -M

**C94.** Input is read from stdin. If stdin is a terminal, `AR >` (no
newline) is printed to stdout before each line is read and errors do not
end the session (5 lines → 5 prompts; an error message is printed and exit
status is 0 at END). Otherwise there is no prompt. [BM ar-scripts; E-MRI-GNU-PROMPT]

**C95.** Lexical rules (measured):
* One command per line; empty lines allowed.
* Keywords are recognised in all-lower-case or all-upper-case only (`create`, `CREATE`; not `CrEaTe`).
* `*` or `;` starts a comment to end of line, also after arguments.
* A `+` that is the **last character** of the line continues the command on the next line; a `+` followed by anything (even spaces) is a file name.
* Names in a list are separated by commas and/or spaces (`a b`, `a,b`, `a , b`).
* Unrecognised characters are copied to stdout and otherwise ignored: double quotes (`create "out.a"` prints `""` and uses `out.a`), tabs (`create⇥out.a` prints a tab and works), and CR of CRLF lines (one CR per line printed).
[BM ar-scripts; E-MRI-GNU]

**C96.** Syntax errors print `Syntax error in archive script, line N\n` to
**stdout** and processing continues; the exit status is unaffected (0). The
number of such lines per bad line depends on the parser's recovery; measured
cases: an unknown single word → 1 line; an unknown word with an argument, or
`createl NAME` (CREATEL is **not** a command in 2.46) → 2 lines for that line;
`create` without a name → 1 line reporting the *next* line number; a last line
without newline (`save` at EOF) → 1 line for that line, the command still
takes effect; mixed-case `CrEaTe out.a` / `AdDmOd a` / `SaVe` → 2, 1, 1 lines.
[E-MRI-GNU]

**C97.** Commands (measured semantics; names in `(…)` lists and file lists as in C95):
* `CREATE NAME` — starts a new, empty current archive to be written to NAME at SAVE (replacing an existing NAME). A second CREATE discards the first unsaved one.
* `OPEN NAME` — makes a working copy of existing archive NAME the current archive. Missing: `{prog}: Can't open input archive NAME\n`, exit 9.
* `ADDMOD f1, f2 …` — adds files; each ADDMOD command's files go to the **front** of the archive, in the order listed (`addmod a` then `addmod b` → `b,a`; `addmod a` then `addmod b c` → `b,c,a`; with OPEN: `a,c,d` for lib `c,d`). Missing file: `{prog}: can't open file F\n`, exit 9, script aborted. Duplicates allowed.
* `ADDLIB LIB` — adds all members of LIB; `ADDLIB LIB (m1, m2…)` only those. Measured orders: all of `c,d` → `d,c`; `(c,d)` → `c,d`; `(d)` → `d`. Missing LIB: `{prog}: LIB: No such file or directory\n`, exit 9.
* `DELETE m1 m2…` — deletes members; unknown: `{prog}: can't find module file M\n`, exit 9.
* `REPLACE m…` — replaces existing members from files; a module not in the archive prints `{prog}: can't find module file M\n` and the file is **appended** (exit 0); if the file is also missing, the further message `{prog}: can't open file M\n` and exit 9.
* `EXTRACT m…` — writes members to files in the current directory; with VERBOSE on, prints `x - NAME\n`; unknown member: `{prog}: can't find module file M\n`, exit 0.
* `LIST` — prints `Current open archive is TEMP\n` (TEMP = the working file name, `st` + 6 alphanumerics) then one `tv`-format line per member (C63), regardless of VERBOSE.
* `DIRECTORY LIB` / `DIRECTORY LIB (m…)` / `… (m…) OUTFILE` — lists all members of LIB (archive order), or the named ones in **reverse** of the listed order, to stdout or to OUTFILE; plain names, or `tv` lines while VERBOSE is on. Works without an open archive.
* `VERBOSE` — toggles the DIRECTORY/EXTRACT verbose flag.
* `CLEAR` — discards the current archive's contents since the last save (`addmod a`, `clear`, `addmod b`, `save` → `b`). Without an open archive: no effect, no error.
* `SAVE` — writes the current archive and closes it; later commands that need an archive fail with `{prog}: no open output archive\n`, exit 9.
* `END` — exits with status 0 immediately; unsaved changes are discarded and later lines are not read. Without END, end of input behaves the same.
Commands needing an open archive when there is none (measured: ADDMOD, LIST, SAVE): `{prog}: no open output archive\n`, exit 9.
[BM ar-scripts; E-MRI-GNU, E-MRI-GNU-FILES]

**C98.** MRI errors other than syntax errors stop the script at once with
exit status 9 (non-terminal stdin), leaving unsaved changes unwritten. [BM ar-scripts "abandons execution"; E-MRI-GNU]

**C99.** OPEN creates the working copy as a file `stXXXXXX` in the current
directory; SAVE renames it over the archive; if the script ends (END or EOF)
without SAVE the file is **left behind**. [E-MRI-GNU-FILES]

**C100.** The archive is written only at SAVE; nothing is written for scripts
without SAVE. [BM ar-scripts; E-MRI-GNU, E-MRI-GNU-FILES]

### llvm-ar -M

All of this follows [L llvm-ar.cpp:runMRIScript]; experiments confirm it.

**C101.** L reads all of stdin; lines are split on LF (CRLF handled); for each
line, text from the first `;` and then from the first `*` is removed, the rest
trimmed of whitespace; empty lines are skipped but counted for line numbers.
The command is the text up to the first **space** (a tab is part of the
command word: `create⇥out.a` → `unknown command: create⇥out.a`), compared
case-insensitively; the argument is the rest trimmed, with one pair of
surrounding double quotes removed. There are no lists or continuations: the
whole argument is one file name (`addmod a,b` → file `a,b`). [E-MRI-LLVM]

**C102.** L commands: `CREATE NAME`, `CREATETHIN NAME`, `ADDLIB LIB`,
`ADDMOD FILE`, `DELETE NAME`, `SAVE`, `END`. Anything else (including OPEN,
CLEAR, LIST, DIRECTORY, EXTRACT, REPLACE, VERBOSE):
`unknown command: WORD`. Members are appended in script order; ADDLIB
appends the library's members in archive order; DELETE removes every member
whose name equals the argument's last path component; END is ignored
(processing continues); SAVE only marks the archive to be written when the
script ends; nothing is written without SAVE. [llvm-ar.md "MRI SCRIPTS"; E-MRI-LLVM]

**C103.** L MRI errors (`{prog}: error: script line N: MSG`, exit 1, nothing written):
`no output archive has been opened` (ADDMOD/ADDLIB before CREATE);
`editing multiple archives not supported` (a second CREATE, even after SAVE);
`file already saved` (CREATE after a SAVE that had no CREATE before it);
`missing archive name`; `unknown command: WORD`; `could not open library LIB: STRERROR`;
`could not parse library: MSG`; `cannot add a regular archive's contents to a thin archive`;
`FILE: STRERROR` for ADDMOD. A SAVE without CREATE fails when writing, outside the
line context: `{prog}: error: No such file or directory`. [E-MRI-LLVM]

**C104.** L `-M` with positionals or option letters: usage error
`cannot mix -M and other options`. `-M` with `--format`, `--thin`, `-M` again
is allowed; `--thin -M` makes the CREATE archive thin. [E-MRI-LLVM; L llvm-ar.cpp:parseCommandLine]

## 15. Undetermined or not covered

* G: the general rule for how many `Syntax error` lines a malformed MRI line
  produces (C96 lists only measured cases); the exact random-name scheme of
  the MRI working file beyond `st` + 6 alphanumerics; whether the `AR >`
  prompt behaviour depends on anything other than `isatty(stdin)`.
* G: behaviour of `--plugin` with a real plugin and of `--target` with
  non-default targets (only acceptance/rejection was measured).
* G and L: `%b` month names in non-C locales (no other locale is installed
  on the test system).
* L: Windows-host behaviour (C30) and AIX-only `-X`/`OBJECT_MODE` behaviour
  are taken from the source, not measured.
* L: `--format` effects on bytes belong to the format specification.
* TZ: the C75 formula is proved only for the eight tabulated transitions.

---

## Appendix: experiment index

| Experiment | Claims |
|---|---|
| E-VER | C8 |
| E-HELP | C9, C11, H-G1, H-G2, H-L1, H-L2 |
| E-NOARGS | C10, C12, C27 |
| E-NAME | C1–C3, C7 |
| E-DASH | C5, C7, C13–C16, C23, C25 |
| E-LONGOPT | C15, C17, C18, C23, C25, C26 |
| E-COMBO | C19–C22, C24, C25, C27 |
| E-KEY | C105, C106 |
| E-REPLACE-ONCE | C107, C108 |
| E-LIBDEP-PLACE | C109 |
| E-CREATE | C7, C38, C39, C41, C43 |
| E-REPLACE | C43 |
| E-POSITION | C44–C46 |
| E-MOVE | C53, C54 |
| E-QUICK | C48–C50 |
| E-DELETE | C52 |
| E-PRINT | C5, C58, C59 |
| E-TABLE | C60, C61 |
| E-TV-FORMAT, E-TV-MODES-GNU | C61, C63, C64 |
| E-EXTRACT, E-EXTRACT-OUTPUT | C28, C66–C68 |
| E-WRITE-ERRORS | C5, C39, C41, C69 |
| E-NOT-ARCHIVE | C40 |
| E-UPDATE | C21, C47 |
| E-FULLPATH | C55, C56 |
| E-TRUNCATE | C57 |
| E-SYMTAB, E-SYMTAB-DATE | C51, C71, C80 |
| E-DETERMINISTIC | C78, C79 |
| E-ENV | C81, C82 |
| E-MTIME-ZERO | C65, C83, C84 |
| E-TZ, E-TZ-LIBC, E-TZ-POSIXRULES | C72–C77 |
| E-RSP-TOKENS, E-RSP-SPECIAL | C4, C31, C33 |
| E-RSP-NEST, E-RSP-LIMIT, E-RSP-MISSING | C32, C34, C35 |
| E-RSP-WINDOWS, E-RSP-RANLIB | C36, C37 |
| E-RANLIB, E-RANLIB-DATE | C85–C88 |
| E-THIN | C62, C70, C89–C91 |
| E-LIBDEPS | C93 |
| E-ADDLIB-L | C92 |
| E-MRI-GNU, E-MRI-GNU-FILES, E-MRI-GNU-PROMPT | C94–C100 |
| E-MRI-LLVM | C101–C104 |
