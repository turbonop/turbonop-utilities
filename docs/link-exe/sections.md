# link.exe: sections

Which sections an image has, in what order, and where each input section goes
in them.

Tests: `sections.rs`, `folding.rs` (in `crates/link/linker/tests/it` unless
said otherwise).

## The sections' order

The sections' order is link.exe's: code first, then uninitialized data, then
initialized data (then `.rsrc`, then what is discardable). Within each,
link.exe's own sections first (`.bss`; `.rdata`, `.data`, `.pdata`, `.tls`),
then the rest as the link meets them (in input order, a discarded section's
name too, the linker's own where it makes them), then those a `/MERGE` made. So
an object's code section of its own (a driver's `PAGE`) follows `.text`, and a
`#pragma bss_seg` section comes before `.rdata`. A section `/SECTION:x,!P` pins
comes first of all, `/DRIVER` or not. BaseOfCode is the first section's
address, whatever it holds.

## What isn't in the image

`.debug`, `.debug$...`, `.chks64` and the `/GUARD` tables' sections. DWARF's
(`.debug_info`...) are, as any.

## Groups in a section

Sorted by full name (`.CRT$XCA` before `.CRT$XCU`), sections merged in sorting
among the section's own (`.00cfg` before `.CRT` before `.rdata` before `.xdata`
in `.rdata`); except `.idata$5` (the IAT) first and the rest of `.idata$` last.
The export directory (`.edata`, an empty group without exports) follows the
inputs' groups, among the last ones by name (after `.didat$`, before `.idata$`
but `$5`, before uninitialized data); its directory entry's size is rounded to
4 bytes unless it is last in its section; then link.exe's `.rdata$voltmd` and
`.rdata$zzzdbg` each go before the first group whose name sorts after theirs (a
DLL without imports or unwind data: `.rdata`, `.edata`, `.rdata$voltmd`,
`.rdata$zzzdbg`; with unwind data: `.rdata`, `.rdata$voltmd`, `.rdata$zzzdbg`,
`.xdata`, `.edata`).

## Groups' alignment

A group starts at the largest alignment of its contributions (an 8-byte `.bss`
starts on 16 when another `.bss` of the group wants 16). Uninitialized groups
(`.bss`) come after the rest. Padding after code in a code section is `int3`
(0xCC), after data merged there zeros. A group whose every section `/OPT:REF`
discarded is kept, empty, and still starts at their alignment:
guard_support.obj's 128-byte-aligned `.rdata$CastGuardVftablesA` and `C` put
the next group (`.rdata$r`, `.rdata$T`, `.rdata$voltmd`) on 128 bytes. A
discarded section counts in a group that keeps others too: LIBCMTD's `.rdata`
starts on 32 bytes though nothing kept in it wants more than 16.

## Sections of one name, other attributes

Sections of one name, other attributes stay apart (LNK4078: a read-only `.CRT`
and a writable one are two sections). `/MERGE` moves only the first section of
its name; `/SECTION` sets every one.

## `/MERGE`

`/MERGE` is carried out as link.exe does it (`merge.rs`): in the order given,
over the sections that exist (the inputs', and those link.exe always has:
`.rdata`, `.data`, `.bss`, `.pdata`, `.edata`, `.xdata`, the `/GUARD` tables',
`.debug`). A merge into a section no input has makes it, with the source's
attributes; the destination keeps its memory attributes and takes the stronger
contents (code over initialized data over uninitialized), and with them its
place in the order. Diagnostics, as link.exe's: LNK4254 (attributes that
differ; not for read-only data into code), LNK4253 (merged already; link.exe's
own `.xdata` merge, after the command line's, says it too), LNK1145 (a cycle,
about the merge that closes it), LNK1272 (`.idata`, `.didat`, `.rsrc`,
`.reloc`), LNK1184 (a `$` in a name). Uninitialized data (`.bss`) goes where
`.data` goes, after the inputs' groups, unless either has become code or
`.data` went into `.bss`; merged by name, it is a group as any, its zeros in
the file. The function table goes wherever `.pdata` went (the exception
directory follows it). LNK4210 warns of a `.CRT` section in the image, about
each object with a `.CRT` contribution (a library member as `lib(member)`), in
the contributions' order. LNK4078 ("another section '.foo', with attributes of
its own (C0300040)") is said as each object loads, after its directives'
messages and before its symbols' (LNK2005, LNK4006): for each set of attributes
a section name (before any `$`) hasn't had yet, after its first, about that
object, with that section's raw characteristics. Alignment and the COMDAT, info
and remove flags don't count; a library member's come after the command line's
objects. The image is the same with or without it. link.exe's own placings in
`.rdata` (`.edata`, `.00cfg`, the `/GUARD` tables', the TLS template's) come
after the command line's merges, each silent; one that closes a cycle is
LNK1145 for its source (`/MERGE:.rdata=.00cfg`: `.00cfg`). The TLS template's
is of wherever `.tls` went, and changes no attributes: `/MERGE:.tls=.x` takes
`.x` into `.rdata` (`.tls=.text` takes the code there, `.rdata` staying
read-only data), and `.tls=.rdata` is LNK1145 for `.rdata`.

## Where link.exe's own contents go

Where link.exe's own contents go follows the attributes that `/MERGE` and
`/SECTION` leave:
- `.xdata` and `.edata` go to `.rdata` only if it has their attributes; else
  they are sections of their own (`/SECTION:.rdata,RW`).
- `.idata` (with `.00cfg`) is a section of its own when `.rdata` was merged
  into a writable or executable one: that one alone counts, not where a later
  `/MERGE` took it.
- `.00cfg`, with `/GUARD`'s tables and no import loaded (in the image or not;
  delay-loaded ones don't count), is a section of its own.
- Imports loaded, none of which is in the image, leave their `.idata` groups,
  empty.
- The delay-load address tables (`.didat$5`) go where `.data` goes, or with
  `/GUARD:CF` to a `.didat` of their own, after `.pdata`.
- `.bss` follows `.data` only if both have the same access.
- An `.edata` the command line merged is a group as any, by its name. The
  export directory's size reaches to what follows it.

## `/ORDER:@file`

Each line a decorated name (x86's C names without their underscore), `;`
starting a comment; the functions named go first in their group (each group
apart: a `.text$mn` function stays in `.text$mn`), in the file's order, the
rest after them as they were; each function's associative sections (its unwind
data) move with it. A name no external symbol defines (a static function's too)
is LNK4037, `file : warning LNK4037: 'name' is listed in the order file, but
isn't in the link`.

## `/ORDER`

`/ORDER` orders COMDATs alone: a function whose section isn't one is LNK4065,
ignored.

## `/FUNCTIONPADMIN[:n]`

`n` bytes of `int3` (6 on x64, 5 on x86 without a number) before each section
that starts with a function (a symbol at offset 0 whose type is a function's: a
COMDAT or not, an external or a static), then the section's alignment; and
before import thunks, delay-load thunks, and tail merges. None before an
assembler's code (its symbols have no type), nor before a section whose
function isn't at its start. A group starts as aligned as its sections; the
padding before its first counts from the end of what is before it, so that
section is at the group's start or past the padding, aligned only as it asks.

## Commons

Commons go at the end of `.bss`, module by module: the command line's objects,
then each library's, the last loaded first in each, and last those of the code
generated for `/GL` objects. Each is the first object's that declares it,
though a later one's is larger, and an object's go from its last symbol to its
first.

## ICF

Folds code (only the C/C++ compiler's: an assembler's identical functions stay
apart), unwind data (`.xdata`), a function's C++ EH `FuncInfo` (associative
read-only data that defines a `$cppxdata$` symbol, in `.rdata`), and vtables (a
COMDAT named `??_7`: LLVM's `CheckAllNode` and `CheckAnyNode`'s, once their
destructors fold), not other read-only data however identical (`??_8` vbtables,
`??_R` RTTI, string literals, constants). The copy kept is the first, at the
largest alignment of its class (main's unwind data on 8 when handlers.obj's, on
8, folds into it). A folded function's `.pdata` goes, even when it hangs off an
unfolded parent (a C++ funclet's). Copies are the same only if their unwind
data names the function the same way: by a label in it (`$LN4`, as cl writes it
for an external function), by its own static symbol (a static function), or by
its own external symbol; LIBCMTD's static `ReadNoFence64` doesn't fold into
cpp.obj's identical `_Bit_cast`. Likewise a reference to another function
counts by the kind of symbol that names it as well as by what that function
folds to: a jump through an external symbol and one through a static symbol
stay apart even when their targets fold (LLVM's static `get_deleter`s). And by
the type the referring object gives that symbol: a call through a function
symbol (type 0x20) and one through a symbol of no type stay apart, the same
function as they name (std's drop glue for `ThreadInit` calls its own
`Arc<Inner>::drop_slow`, a function; procupine's copy calls it as rustc writes
undefined symbols, of no type). A function with an associative section other
than code, unwind data (`.xdata`, `.pdata`), debug information and a `FuncInfo`
never folds, however identical, nor does that section: link.exe tells
associative data by the names of the symbols defined in it, and of read-only
data folds only a section that defines a `$cppxdata$` (or `??_7`) symbol, at
any offset, of any type (not `$ip2state$`, `$stateUnwindMap$`, `$tryMap$`,
`$handlerMap$` or any other name). LLVM's jump tables, an associative `.rdata`
with no symbol but its section's, keep std's `decode_error_kind` apart from its
copy in another crate; so does any writable associative data. Under `/DEBUG`
only, functions fold only with as many associative debug sections (`.debug$S`,
`.debug$T`, `.debug$F`; neither their contents nor their places among the other
associative sections count): std's `Error::provide`, a `ret` with a `.debug$S`,
stays apart from the allocator shim's `ret`, which has none, though without
`/DEBUG` they fold. (Found on rustc's links: with these three rules, and #295
for rustc's raw-dylib import descriptors, every optimized Rust link of this
repository's crates is byte-identical to link.exe's.) Dynamic initializers and
atexit destructors (`??__E`, `??__F`) never fold, whatever their group; other
functions fold across groups (a `.text$di` copy with a `.text$mn` one), the
copy kept the one first in the image (its group by name, then the link's
order), and a group whose every section folded away stays, empty and aligned
(its padding before it, at the end of the section, zeros rather than `int3`).
Import thunks are in the `.text$mn` group.

## A COMDAT's discarded copies

A COMDAT's discarded copies count toward its group's alignment as any discarded
section does (a group starts on 64 bytes when a discarded copy wants 64 and the
kept one 1).

## Code's `int3` padding

Code's `int3` padding goes up to an empty piece of an object's section as to
any other (not zeros).
