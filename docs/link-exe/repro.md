# link.exe: repro cases (`/LINKREPRO`)

Tests: `outputs.rs`, `types.rs`, `relink.rs`;
`apps/turbonop-link/tests/repro.rs` (in `crates/link/linker/tests/it` unless
said otherwise).

`crates/link/linker/src/repro.rs`. What link.exe 14.52 does, measured, and what
turbonop-link does:

- **`/LINKREPRO:dir`** (or the `LINK_REPRO` variable; the option wins,
  `/NOLINKREPRO` turns either off). `dir` must exist: else LNK1144 (`LINK_REPRO
  names what can't be opened: '<dir's full path>\link.rsp'`) and no link. It is
  not emptied first. The case is made whatever the link's outcome (an
  unresolved symbol too): the link notes each file it reads (`repro::Reads`),
  and the case is made after it, the copies on every core (`std::fs::copy`: a
  hard link would change when the build rewrites an input in place).
- **Lines:** `LINK : writing a LINK_REPRO case to '<dir as given>'`, then
  `Copying: <file>` for each copy: as the link opened it (as given, or a
  library's path where it was found, `LIB`'s `...\10\lib\...` as is), a type
  server's full path in lower case. link.exe copies as it reads: the options'
  files, the inputs, then default libraries and type servers as found. Its type
  servers come wherever its threads open them (they move from run to run);
  turbonop-link copies them last, in the order of the objects that name them.
- **Copies:** every file read: objects, libraries (the command line's, and the
  default libraries found by search), `.res` files, `/DEF`, `/NATVIS`,
  `/ORDER:@file`, `/SOURCELINK`, `/BASE:@file`, `/MANIFESTINPUT`,
  `/WHOLEARCHIVE:lib`, `/DEFAULTLIB:lib`, and each type server an object's
  debug information names (`vc140.pdb`, `libcmt.amd64.pdb`; read only with
  `/DEBUG`). A file is copied once; a second file of a name already taken is
  `b.2.obj`, a third `b.3.obj`.
- **`link.rsp`:** UTF-16LE with a byte-order mark, each argument in double
  quotes on a line ending CR LF. First the options, in order (`LINK`'s, the
  command line's with response files expanded, `_LINK_`'s): `/LINKREPRO`,
  `/LINKREPROTARGET`, `/LINKREPROFULLPATHRSP`, `/NOLINKREPRO` and `/LIBPATH`
  dropped; those naming a file read rewritten to its copy, the option's name in
  lower case (`/def:.\x.def`, `/order:@.\order.txt`, `/base:@.\bases.txt,b`,
  `/wholearchive:.\user32.lib`, `/defaultlib:.\gdi32.lib`); those naming a file
  written rewritten to its file name (`/out:.\x.exe`, `/pdb:`, `/map:`,
  `/implib:`, `/ilk:`, `/manifestfile:`, `/pdbstripped:`); the rest as written.
  Then the inputs, in the command line's order (objects and libraries mixed as
  given), as `.\name`, then the `/WHOLEARCHIVE` libraries no input is. Default
  libraries are copied but not named: the case's directory is searched first.
  Last, for each type server, `/pdbmap:<where it was found: full path, lower
  case>=.\<its copy>`. (link.exe's `/pdbmap` lines come wherever its threads
  happen to be; turbonop-link's after the inputs.)
- **`env.setting`:** the environment block, `NAME=value` lines ending CR LF, in
  its order, the hidden `=C:=C:\...` variables too. link.exe's is ANSI;
  turbonop-link's is UTF-8 (the same for ASCII). It holds whatever the
  environment holds, secrets included.
- **`/LINKREPROTARGET:name`:** the case is made only if the output's full path
  is `name` or ends with `\name` (case aside): `x.exe`, `out\x.exe`, the full
  path; not `7.exe`, `zzz\x.exe`, `out\..\out\x.exe`.
- **`/LINKREPROFULLPATHRSP:file`:** `file` (written as `link.rsp` is) lists the
  options naming a file read, each with its full path (`/BASE:@file,key`
  without its key: link.exe's), then the inputs' full paths (not the default
  libraries). With a repro case made as well, also `/pdbmap:<server>=<server>`
  for each type server.
- **`/ONFAILREPRO:dir`:** a failed link's case, in `dir\<output's stem>\{GUID}`
  (made if need be). link.exe links again for it, with `/noonfailrepro /nologo`
  after its words (which its `link.rsp` holds, `/ONFAILREPRO` kept), saying so
  and printing the errors again; turbonop-link makes the same case from the
  failed link, without linking again. `/ONFAILREPRO` alone: LNK1146.
- **`/pdbmap:from=to`** (undocumented): a type server that would be read from
  `from` (as an object names it, or where it is looked for beside its object or
  library; a full path, case aside) is read from `to`. It makes a case link
  again where the original type servers aren't.
- `LINK_REPRO_NOCLEAN` changes nothing measured; it isn't read.
- Not done: link.exe's `/PDBSTRIPPED` in `link.rsp` is named by a new GUID
  (`/pdbstripped:.\{GUID}.pdb`), turbonop-link's by the file's name; a command
  line turbonop-link rejects before linking (an option it doesn't support yet:
  `/BASE:@file`) makes no case, where link.exe's has the options read up to its
  error. link.exe's incremental relink copies only the PDB; turbonop-link makes
  a whole case (and links fully, not by a patch).

A case links again from inside its directory, `turbonop-link @link.rsp` (or
`link.exe @link.rsp`): turbonop-link's and link.exe's cases of the same link
give turbonop-link the same image, byte for byte, as the original link (with
`/Brepro` and `/PDBALTPATH:%_PDB%`, which keep the case's directory out of the
image).
