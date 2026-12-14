# link.exe: names, objects and libraries

How link.exe 14.52 reads objects and libraries, and which definition a name
gets.

Tests: `symbols.rs`, `alternate.rs`, `whole_archive.rs`, `absolute.rs` (in
`crates/link/linker/tests/it` unless said otherwise).

## Libraries

The command line's first, in order, then the default libraries in the order
objects name them; each searched for what is undefined, passes repeated. A
library's members load in the order the symbols that need them were first seen
(not by offset).

## The library walk

For each library, the undefined symbols in order; a member is loaded as soon as
one is found (what it leaves undefined joins the end of the list and is reached
in the same walk). `_load_config_used` is asked for only once the rest is
resolved, in a last round. A member's directive `/INCLUDE`s join the list after
its own symbols (libucrt's `_file.obj`'s `__acrt_stdio_initializer` is searched
for after its `__pioinfo`). The command line's `/INCLUDE`s, then its `/ENTRY`,
are before every object's names; an inferred entry point, or a directive's,
after them. The exports join the list, by the names they are exported by, only
when the walks find nothing more (those a member's directive gives too), and
then the weak externals' defaults and the alternate names.

## Libraries for another machine

Every library is searched, whatever its members are for: a member of another
machine than the image's is passed over without a word. LNK4272 is said only
once symbols are undefined, after them, about each library that gave the link
nothing and whose first symbol, by name (the second linker member's order), is
in a member of another machine; a machine link.exe doesn't know (32-bit ARM's
too) is LNK1113, and ends the link. What the archive's first member is doesn't
matter, nor what isn't in the index: a stray file, or the table of type hashes
(`/<XFGHASHMAP>/`) that the import libraries of the Windows SDKs 10.0.22000
and 10.0.22621 have after their linker members. Measured on altered copies of
user32.lib.

## Inputs

An object named twice is taken once (LNK4042); NULs separate directives as
spaces do; an external absolute symbol defines its name; `/WHOLEARCHIVE[:lib]`
loads every member (a `/WHOLEARCHIVE:lib` not among the inputs is one); an
input that can't be read stops the link (LNK1xxx); a long section name with no
string table is LNK1328.

## Associative COMDATs

Associative COMDATs name an earlier section: LNK1243 for the section itself, a
later one or none, and for selection 8 (a symbol's; LNK1235 in link.exe when
the symbol exists).

## Function overrides

A name ending in `_$fo$` (`memcpy_$fo$`, `_guard_check_icall_$fo$`) is never
searched for; if nothing defines it, it is the image base (RVA 0: a `REL32` to
it reaches the image's start, an `ADDR64` is the base with a base relocation),
even with an `/ALTERNATENAME` for it, and it is no error. Only that suffix:
`f$fo$` and `f_$fo_bdd$` are ordinary names.

## Alternate names and weak externals

Alternate names and weak externals (found with lld's COFF tests,
[turbonop-link-lldtests.md](../turbonop-link-lldtests.md)): a library's
definition still replaces an `/ALTERNATENAME`'s alias (its target is then not
needed); a regular weak external of a name wins over an anti-dependency of it,
whatever their order; neither a weak external's default nor an `/ALTERNATENAME`
target may be an anti-dependency's alias (the name stays undefined). A weak
`main` or `WinMain` counts for the subsystem and the entry point.

An `/ALTERNATENAME` whose target has an alternate name of its own: link.exe
looks for the second only if something but the first refers to that name, or if
another round of searching the libraries comes after (for some other name's
sake); else the first name is unresolved (LNK2019). turbonop-link follows
alternate names to the end, however many: where link.exe makes an image, it is
the same.

## Locally imported symbols

`__imp_x` that nothing defines while `x` is defined is a pointer to `x` the
linker adds after the debug directory in the `.rdata` group (8 bytes, a base
relocation), listed as `<linker-defined>`; LNK4217 when a function refers to
it, LNK4286 otherwise.

## Which options an object's directives may give, and what counts

Which options an object's directives may give, and what counts
(`directives.rs`; every option tried as one with link.exe 14.52; the others are
LNK4229, `/RELEASE`, `/DEPENDENTLOADFLAG`, `/LTCGOUT` and `/NOENTRY` among
them):
- `/BASE`, `/HEAP`, `/STACK`: the command line's, then the first directive's.
  `/ALIGN`, `/SUBSYSTEM`, `/VERSION`: the last one's, over the command line's.
- `/ENTRY`: the command line's `/ENTRY` or `/NOENTRY`, then the first
  directive's; another name is LNK4258.
- `/OUT`: the image's name if the command line gives none (the import
  library's, the map's and the manifest's too; the PDB is named for the first
  object), LNK4070 if another was given.
- `/DLL` makes a DLL (named `.exe` without `/OUT`). `/WHOLEARCHIVE` takes
  libraries read before the object too.
- `/EDITANDCONTINUE` (an object of `/ZI`) is LNK4075, said once, if `/OPT:ICF`,
  `/OPT:REF`, `/DRIVER` or `/INCREMENTAL:NO` (the first that does) rules it
  out.
- An `/INCLUDE`'s unresolved symbol (LNK2001) and a `/MERGE`'s warnings are
  about the object.
- `/CLRNETCORE` (on the command line too) sets the file header's DLL bit
  (0x2000), and nothing else of a native image's.
- Not yet: `/HOTPATCHCOMPATIBLE` without `/FUNCTIONPADMIN:6` (LNK1367); and
  `/COFFSECTTOPDBSTRM`, `/DIDATOWNSECTION`, `/ENCPADSIZE`, `/HYBRIDDEFUPGRADE`,
  `/ICFSECTION`, `/INCLUDECOFFSECTION`, `/NOCOMENTRY`, `/NOFUNCTIONPADSECTION`
  and `/NOILINKCOFFGRPPAD`, which are warned of and skipped. (None of VC++'s
  or the Windows SDK's libraries gives one of these.)

## `/FAILIFMISMATCH` and `/DISALLOWLIB`

`/FAILIFMISMATCH` and `/DISALLOWLIB` (objects' directives). The first value a
`/FAILIFMISMATCH` key is given, in the order the files load, is what the rest
must match: each file whose value differs is LNK2038 (`b.obj: 'K' is 'Two'
here, but 'One' in a.obj`, a library member as `lib(member)`), and the link
ends with LNK1319 (`n disagreements between objects (/FAILIFMISMATCH)`,
`/FORCE` or not) unless unresolved symbols end it first (LNK1120; with
`/FORCE:UNRESOLVED`, the LNK1319). On the command line the option is unknown
(LNK4044). A default library a `/DISALLOWLIB` names (as written, either case,
`.lib` or not) is still used, but is LNK4098 once, searched or loaded: named
for the disallowing file if the library came after it, the link's if before; a
command-line library isn't checked.

## Thin libraries

Thin libraries (`!<thin>`, as `llvm-lib /llvmlibthin` writes them, and Chromium
builds every library) are read as lld-link reads them: each member from its
file, named against the library's directory, and the link is the one the
regular library of those members gives. (link.exe can't read them: LNK1107.) A
member's file missing is LNK1181, and stops the link. Incremental relinks never
trust a thin library's time stamp: its members change without it, so they are
hashed each time.
