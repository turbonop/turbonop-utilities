# turbonop-link: incremental linking

A real `/INCREMENTAL` for debug builds. A relink after an edit should cost
roughly what the edit costs: rewrite the functions and data that changed,
patch what refers to them, and update the PDB in place. It should not
redo the link. The target is clang's one-function relink (see
[turbonop-link-speed.md](turbonop-link-speed.md)) in well under a second, against
link.exe's 5.5 s. Correctness comes before speed: every incremental link
must be equivalent to a full link of the same inputs, and a machine checks
that (below).

## Why a second mode

The first plan was a warm link server whose output is a full link's, byte
for byte. Its relink of clang after a one-function edit takes 5.1 s,
against 7.0 s for a cold full link: 27% saved. An identical output makes
that the ceiling. One function that grows by a byte moves every function
after it, every relocation that reaches past it changes, and the PDB's
type numbering can shift. So a relink redoes most of a full link. The
server also holds gigabytes between links, while the user runs and debugs
their program. It is shelved.

Traditional incremental linking gives up identical output and does work in
proportion to the change. That is a second mode, with its own layout, and
it needs its own testing. That is the cost, and the equivalence tester and
the fuzzer below are how it is paid.

Scope:
- **Full links** (release, CI, `/INCREMENTAL:NO`) stay as they are: laid
  out as link.exe lays them out, byte-identical where possible.
- **Incremental links** are for the debug edit loop only. `/INCREMENTAL`
  is honored only where link.exe honors it. It is off with `/OPT:REF`,
  `/OPT:ICF`, `/LTCG` and `/ORDER`, and on by default with `/DEBUG`.
  Anything unusual falls back to a full link (written in the incremental
  layout, so that the next link can be incremental). A full link takes
  about 7 s for clang, so a fallback is slow but never a failure, and the
  incremental path can afford to bail out often.

## The image

**Layout.** The image is laid out as for a full link, with three changes:

- **Slack after each function.** Each contribution to an executable
  section is followed by padding (`int3`). It is proportional to the
  contribution's size, with a minimum, so that a function can grow in
  place. Data sections get slack per object rather than per
  contribution: data grows less often, and a growth that doesn't fit
  just moves the datum.
- **Room to grow at the end of the image.** A PE image's sections must
  be ascending and adjacent (no gaps between them), so a section in the
  middle can grow only into its own slack. What doesn't fit goes into a
  new section appended after the last one (code in an executable one,
  data in a data one): sections can have any names, and code can live in
  any executable section. The headers keep room for about 100 more
  section headers (a page), so appending never moves anything.
- **A stub table.** Every function that other objects can call gets a
  stub: a `jmp` to the function. References from other objects go to the
  stub, so a function that moves costs one stub rewritten, not every
  caller patched. References within an object, and to data, go direct and
  are patched when what they name moves. (link.exe's incremental link
  table works this way. The full design checks whether direct references
  plus a reference index are cheaper.)

**The state file** (`<output>.ilk`, or the file `/ILK` names; turbonop-link's own format) holds what a
relink needs without rereading every input:

- each input's identity (path, size, time, a content hash) and the symbols
  it defined and referenced;
- each contribution's place: section, RVA, size, slack;
- the relocations that cross contributions, indexed by target, so that a
  moved target finds who refers to it;
- the stub table;
- the PDB's state (below).

A relink first takes the state's validity away (its superblocks' magic),
then changes the image, the PDB and the import library, then commits a
new superblock. An interrupted link leaves a state that isn't valid, and
the next link does a full link. So does one after a link that `/WX`
failed: the warnings are said again. The state file holds hashes of the image and
the PDB as written. If either was changed by anything else (a
post-processing tool, a debugger's patch, a copy), that is a full link.

**A relink:**
1. Find the changed inputs (identity), and the inputs added or removed.
2. Re-resolve symbols for those inputs only: what they define and
   reference, against the state's symbol table. A new undefined symbol
   that a library must satisfy loads that member as an added input. A
   symbol that changes which definition wins (a different COMDAT
   selection, a different weak target) falls back. A changed library
   resolves alike if it has every member it had (known by name and
   ordinal, not place: lib.exe's `/REPLACE` moves a member to the end),
   and each name whose lookup loaded a member (kept in the state) is
   still that member's first: the walk looks a name up only while it's
   undefined, so each of its lookups finds what it found. Other names may
   pass between members that define them (a header's inline function
   added to one).
3. Lay out each changed contribution: in place if it fits its slack, else
   in an overflow section appended to the image (its old place becomes `int3` and slack).
   New contributions go to an overflow section too.
4. Rewrite the changed contributions, their relocations, the stubs of
   moved functions, and the references into moved data. Rewrite each
   moved function's unwind and exception data, and the tables that list
   functions: `.pdata`, CFG tables, base relocations. Each table is
   patched in place where possible, else rewritten whole. These tables
   are small next to the code.
5. Update the PDB (below) and the debug directory.
6. Commit.

**Overflow, and compacting.** Running out of slack is never a reason for
a full link. A function that outgrows its slack, a new function, or a new
datum goes into an overflow section, and its old place becomes `int3` or
zeros. The stub table grows the same way: stubs need not be contiguous. A
few structures must be one contiguous range. They are moved whole into the
overflow section, and their data directory is pointed at the new place:
- the exception table (`.pdata`, one sorted table);
- the base relocations, the CFG tables, and the debug directory.

They are small, so moving one is cheap. Overflow sections and the holes
they leave pile up, so a cap triggers a compacting full link: say 16
overflow sections, or a quarter of the image wasted. That is a deliberate
policy, not an error path.

To check before relying on it: new imports. Code refers to each import's
slot in the import address table by address, so the table can't move. A
new import gets its own import descriptor with its own slots in the
overflow section. Whether the loader writes slots outside the IAT data
directory's range, in a read-only section, needs testing.

**Falling back.** A full link when:
- the linker's version, the `LIB` variable, an option, a file an option names (`/ORDER`, `/STUB`, `/BASE:@`,
  `/MANIFESTINPUT`, `/NATVIS`), a library list or the entry point changed;
- a map is asked for (`/MAP`), which a patch doesn't write;
- the `.CRT$X*` initializer arrays or the TLS template must grow beyond
  their slack (each must stay one range between its markers, and they
  rarely grow). (An object's piece of an initializer array that shrinks,
  or goes, is patched in place: its pointers first, as a full link's, the
  freed slots null, which the CRT skips, and their base relocations made
  type 0, which the loader skips; every removed section's base
  relocations are made so too.);
- resources changed;
- an exported symbol or the entry point would move and its address isn't a
  stub's;
- the import library or its `.exp` is gone;
- a changed member's name is also another member's of its library, or a
  changed object's name another's;
- a COMDAT or weak selection changed;
- the state file is missing, stale or damaged;
- anything not yet handled happens.

With `/Brepro`, a relink patches as link.exe's does, and warns. The full
link's time stamp is a hash of the whole image. A patch would have to read
all of it to hash it again, so, as link.exe's patch does, it puts the time in
the file header and leaves the debug directory's stamps and hash as the full
link wrote them. The image is then no longer reproducible until the next
full link, which the warning says.

Each fallback records why. The fuzzer counts the reasons, so we know which
ones are common enough to handle.

## The PDB

The MSF format was made for updating in place. A stream can be rewritten
into free blocks, and the free block maps say which blocks are free. The
relink:

- **Types and ids:** new records are appended to the TPI and IPI, and their
  hash streams are updated. Records that nothing refers to any more stay:
  they cost space, not correctness. A full link compacts them. The merge's
  hash tables (records to indices) are kept in the state file, so a
  changed type server's records are merged without rehashing the others.
- **Modules:** a changed object's module stream is rewritten (its
  symbols, lines, checksums), in new blocks. Unchanged modules aren't
  touched: their addresses are function-relative where it matters, and
  functions that moved are fixed up from the contributions' moves.
- **DBI:** the module list, section contributions and section map are
  rewritten. They are small.
- **Globals and publics:** the changed modules' entries are replaced, and
  the hash tables are rebuilt. For clang that is about 3.5 million
  records, roughly 0.1 s. They can be rebuilt incrementally later if the
  traces say so.
- **`/names`:** strings are appended.

The PDB's GUID and age: the age increments on each relink, as link.exe's
does, and the image's debug directory is updated to match.

### Garbage collection, not a full link

link.exe's incremental PDBs only grow: replaced module streams, types
nothing refers to, and dead symbol records (the fuzzer found moved
functions' old publics still in the symbol record stream). In time the
PDB reaches a limit (its size, its block count, its 16-bit stream
numbers), and link.exe falls back to a full link. We collect the PDB's
garbage instead, and keep the image's relink incremental. Options, to be
chosen by measurement:

- **Never let rewritten streams grow the file.** A stream rewritten into
  new blocks frees its old ones in the free block map, and later writes
  reuse them. Growth is then only what is really new: types, ids,
  strings. Done: an update writes into the old file's free blocks first
  (those no stream, nor its directory, uses), and grows the file only for
  the rest. On clang the PDB holds at 1.47 GB from one relink to the next.
- **Compact what's append-only when the garbage passes a threshold** (a
  share of the file, or a margin to a limit), during the relink:
  - types and ids: unreferenced records dropped, the rest renumbered, and
    every stream that holds a type index (modules' symbols, globals) has
    those indices remapped. That is most of a full PDB write, but not a
    relink of the image, and our PDB writer is the fast part of a full
    link;
  - the symbol record stream: only live records kept (the hashes'
    targets);
  - `/names`: strings nothing refers to dropped, offsets remapped.
- **Or keep type indices stable:** a dead type's record is replaced by a
  small placeholder of its own size class. Nothing is renumbered, so
  nothing else is rewritten. It saves bytes but not indices, so a full
  compaction is still needed eventually.
- **When:** in the relink that crosses the threshold (its cost is paid
  then, visibly), or spread over relinks (one stream class each time). Not
  in a process that stays behind after the link: the debugger may have
  the PDB open, and nothing should linger.
- **Measured by the fuzzer:** the PDB's size, and its garbage, after each
  step, with each option. A long sequence of edits must never hit a limit,
  and must stay within a bounded factor of a full link's PDB.

## With turbonop-lib

turbonop-lib's `compact` libraries fold duplicate COMDATs into synthesized
members and share types through precompiled-types members. Against
link.exe's `/INCREMENTAL` they were hard to make work (PR #166 and
docs/turbonop-lib.md's "Incremental linking"):

- link.exe knows a library member by its offset and time stamp, and
  re-reads modules where they used to be (LNK1235, LNK1236, LNK1107).
- It refuses a re-read member that only refers to a COMDAT name unless
  the index names the member whose copy the image uses. Folding moves
  copies between members, so a header edit or a fresh fold after a sync
  meant a full link (9 s became 56 s at work).
- `previous=`, sticky fold decisions and commons were needed to keep
  members and offsets still. `previous` reads the old output, so it doesn't
  suit remote-cached builds (Buck2).
- It re-reads every precompiled-types member at every relink (about 2 ms
  each, plus 1 ms per MB), and each becomes a PDB module: two streams per
  module in an incremental PDB, 16-bit stream numbers (LNK1140), and about
  11% more PDB from padding.

turbonop-link owns both ends, so it can avoid all of these:

- **Contents, not members.** The state file knows each contribution by
  a hash of its contents, and each symbol by the contribution that
  defines it, never by member or offset. A COMDAT that moved from one
  member to another, unchanged, is no change. Folding afresh after every
  sync costs a relink nothing, so turbonop-lib needs no `previous` for
  turbonop-link's links, and remote-cached builds can fold however they like.
  Member time stamps aren't trusted for anything.
- **The copy a full link would keep.** Where copies of a COMDAT differ
  (an initializer's, or an ODR violation), an incremental link keeps
  exactly the copy a full link of the same inputs would. The names
  involved are re-resolved under the full link's rule, which is cheap. The
  tester compares initializer tables, so a difference is a failure.
- **Types-only members are type sources, not modules.** A synthesized
  types member has no symbols and no lines, so it needs no PDB module (the
  tester checks that the debugger sees the same program). That removes
  the stream count, LNK1140, and the padding. Its records' hashes stay in
  the state file, so an unchanged one costs a relink nothing.
- **Work done at archive time (optional).** turbonop-lib reads every member
  anyway. In `compact` mode it could store, in an index member that other
  linkers ignore:
  - each COMDAT's content hash;
  - each shared type record's hash (GHASH-like);
  - the symbol table in turbonop-link's form.

  turbonop-link would then skip hashing those types and most of the library
  search, in full links as much as incremental ones. The index changes
  nothing for link.exe or lld-link, and nothing about what `compact` means.
- **One tester for both.** "A `compact` library links to an equivalent
  program" is the same check as "an incremental link is equivalent to a
  full link". The bar is the same: functions may move, but code, data,
  initialization order and debug information must not change. The
  equivalence tester proves turbonop-lib's compaction as well as turbonop-link's
  incremental links.

turbonop-lib's link.exe incremental work (`previous=`, sticky fold decisions,
commons; PR #166) is backed out, unmerged. turbonop-lib's output stays
deterministic: a function of its inputs and options only, never of an
earlier output. The PR's branch keeps the record of link.exe's rules and
of what was tried.

## Proving it: the equivalence tester

An incremental link must be **equivalent** to a full link of the same
inputs. Identical is impossible: the layout differs. Equivalent means the
program behaves the same, and the debugger sees the same program.

The diffing engine is hexcavator's `diff`. It already matches functions
and data by name, compares instructions with each reference resolved to
the name it reaches, and compares PDBs by what they say (types compared
by structure, so renumbering is no difference). It moves out of the
hexcavator app into a library crate, `turbonop-binary-diff`.
hexcavator's `diff` command becomes a thin front end over it. The
equivalence checks are added to the library, and the tester and fuzzer are
a tool of their own.

What equivalence checks:

- **Every function, on its own,** instruction by instruction, with
  references resolved to names. A reference to a stub resolves to the
  stub's target, so a call through a stub equals a direct call. The
  padding and the stub table are expected, and checked only for being
  `int3` and well-formed stubs.
- **Every datum,** byte by byte, with relocated values (pointers, RVAs,
  vtables) resolved to names. Every absolute address in the image must have
  a base relocation, and every base relocation must be at one.
- **Each function's unwind and exception data,** resolved to names.
- **The tables, as sets of names:** imports, exports, TLS callbacks, CFG
  and guard tables, the load configuration's functions, the entry point,
  resources.
- **The PDB, by what it says:** each symbol's address as "this function,
  plus this offset", line tables relative to their functions, section
  contributions per function, publics by name and target, types by
  structure. Types that nothing refers to are reported but allowed.

**The tester is tested first.** A full link must be equivalent to itself,
and to link.exe's link of the same inputs (with any known differences
explained). Then mutation testing: change one byte in one function,
redirect one call, drop one base relocation, swap two line records,
misnumber one type reference. The tester must catch every one. A fuzzer
whose tester can't catch a wrong image only says that nothing crashed.

## Proving it: the fuzzer

- **Edits compiled ahead.** A corpus project, small for speed. Then
  clang's edit loop for scale. For a few dozen of its sources, generate
  variants:
  - grow or shrink a function, or add or remove one;
  - add a global, or change a struct's layout or a type;
  - change an inline function's body, or add an import;
  - add or remove an object or a library member.

  Each variant is compiled once and cached, so the fuzzer only links.
- **Random edit sequences,** seeded. At each step: an incremental link, a
  full link of the same inputs, the tester between them. A failing
  sequence is shrunk to a minimal one, then kept as a regression test.
- **Robustness:**
  - a link killed at random points;
  - the state file deleted, truncated or corrupted;
  - an output changed behind the linker's back;
  - options and libraries changed between links.

  The next link must notice and do a full link, never write a wrong image.
- **The harness comes before the incremental linker.** At first the
  "incremental" side is a full link in the incremental layout. That shows
  the harness, the edits and the tester work before there is anything to
  find.
- **Fallback statistics:** how often each fallback reason fires, per
  corpus. They say what to handle next.

### The harness today

`apps/turbonop-equivalence` has `compare` (the tester, images and their
PDBs) and `fuzz`. `tools/equivalence/fuzz.cmd` runs it in the MSVC
environment. Its program is generated, not a corpus project: units of
functions (switches, local statics, string literals), globals,
thread-locals, kernel32 imports, a class with a virtual function, and a
shared struct every unit reads. Its edits are a developer's: functions
changed, grown, shrunk, added and removed; globals and thread-locals
added, removed and changed; an import toggled; the struct's layout
changed; units added and removed. With `--pch`, the units are compiled
with a precompiled header (the shared header, `/Yc` and `/Yu`), its
object one of the objects or (`--pch library`) the first library's first
member, as LLVM's builds put theirs: a patch of a `/Yu` library member
needs its precompiled header's object from its library, and a header
edit compiles that object again with a new signature.

Until turbonop-link links incrementally, its incremental side is link.exe
`/INCREMENTAL`. That proves the tester on a real incremental linker: what
it flags is either a gap in the tester (fixed as found) or something
link.exe does differently from a full link. In 960 steps (32 sequences of
30), link.exe linked in full when an object was added or removed, and
when a contribution's padding ran out ("padding exhausted").

### What link.exe's incremental links do differently

Found by the fuzzer, and allowed when link.exe is the incremental linker
(`--omissions link.exe`). Each is a choice our own linker makes for
itself.

- **Left out:** volatile metadata; the POGO debug entry; once relinked, a
  new function's `LF_FUNC_ID` in the PDB's IPI.
- **Kept:** an import the program no longer calls (its slot, thunk,
  hint/name entry, and PDB symbols).
- **Reordered:** a new import's DLL goes first in the import directory.
  Its import descriptors then come from another library, so the PDB's
  import modules change.
- **Stale:** the name of a DLL's import address table terminator stays
  where a new import's slot now is. Dead symbol records stay in the PDB's
  symbol record stream. turbonop-pdb now reads only the records the hashes
  refer to (`Pdb::live_symbol_records`).
- **Not the same copy:** on the full link it does in incremental mode
  (after an object is removed), link.exe can keep a different copy of an
  inline function (a COMDAT) than `/INCREMENTAL:NO` keeps. The code is the
  same, but the PDB credits it to another module. The tester rightly
  flags this. It is the fuzzer's one failure left with link.exe.

### The incremental layout today

`/TURBONOP:incremental` (opt-in, for now) makes a full link in the
incremental layout:

- `.idata`, `.didat`, `.00cfg` and `.tls` are kept apart, as link.exe keeps
  them in an incremental image;
- room is left after each plain code and data contribution (`.text`,
  `.data`, `.rdata`, `.bss` groups): `/TURBONOP:slack=N` percent of its
  size, 20 by default (link.exe's, measured). There is none in what the
  image reads as one table: initializer and TLS-callback lists, the TLS
  template, imports, unwind data, guard and debug data, resources;
- a table of `jmp rel32` stubs (`.text$il`, first in `.text`), one for each
  external symbol defined in kept code, with room for more. Code and data
  refer to functions through it; unwind and exception data and debug
  information refer to the functions themselves. There are no stubs with
  `/GUARD:CF` yet;
- no folding (`/OPT:ICF` off), as link.exe does incrementally.

The fuzzer proves it: turbonop-link's incremental layout against its own
full link, with nothing allowed, compares equivalent in 336 steps of 16
sequences. Doing so found a full-link bug: a SECREL in debug information
was given its TLS-template offset for any symbol in `.tls` (so the PDB put
`_tls_start` at the start of `.rdata` where `.tls` is merged). link.exe
gives that offset only in a thread-local's record (`S_LTHREAD32`,
`S_GTHREAD32`), and so does turbonop-link now.

Not yet: static functions through stubs, which to measure; the state
file; the relink itself.

### Two relinks, measured floors

clang on the ThreadRipper, turbonop-link's phases (`/TIME+`):

| | full link | incremental layout |
|---|---|---|
| resolve (library search 0.8 s) | 0.91 s | 0.92 s |
| layout (ICF 1.2 s, marking 0.3 s) | 2.46 s | 1.37 s |
| base relocations | 0.31 s | 0.42 s |
| write and PDB (type merging) | 2.46 s | 3.41 s |

link.exe's incremental relink after a one-function edit: 5.5 s.

- **(B) Pinned:** a relink resolves and lays out every input again, as a
  full link does, but places each contribution it can match to the last
  link at its old address (into its slack, else into an overflow section),
  then writes only what changed, and updates the PDB. Its floor is resolve,
  layout and base relocations: about 2.7 s on clang, half of link.exe's
  relink. It reuses the whole linker, so it is simple to make right.
- **(A) From the state file:** a relink rereads only the changed inputs,
  and takes the rest (symbols, places, cross references) from the state
  file. Its floor is well under a second.

**What a pinned relink would do, measured.** Each incremental link
writes its state (`<output>.ilk`: each contribution's place and room, by
an identity that survives recompiles; the stubs' numbers) and says what a
relink pinned to the last link's state would do. The fuzzer adds these
up. Over 640 relinks (32 sequences of 20 edits):

| room after contributions in | would link in full | why (relinks) |
|---|---|---|
| .text, .data, .rdata, .bss | 167 | `.xdata` changed or new 120, TLS 40, new import 10, RTC lists 7 |
| the same and `.xdata` | 54 | TLS 40, new import 10, RTC lists 7 |

The rest are pinned: the same contributions in place, grown ones in
their room (617) or overflowed (184), new ones (249) to an overflow
section. Settings to compare: `/TURBONOP:slack=N` and
`/TURBONOP:slack-in=.text,.data,...` (or `+` between them). What remains
is the next policy question: room for TLS (a thread-local added or
removed), for new imports (the open question above), and for initializer
lists (`.rtc$IMZ`/`.rtc$TMZ` appear with a unit's first `/RTC` object).

**The pinned relink, built.** `/TURBONOP:incremental` with a state
behind it lays out every input again, then pins the layout to the last
one (`Layout::pin`). Under the fuzzer, against turbonop-link's own full
link, it is equivalent in every one of 672 steps, 586 of the 640 relinks
pinned. On clang, a relink with nothing changed is pinned (732,379
contributions in place). Its time, today (ThreadRipper):

| | |
|---|---|
| resolve | 0.91 s |
| layout (as a full link's, 1.4 s; preparing the relink, 1.6 s) | 3.1 s |
| base relocations | 0.19 s |
| write and PDB (the PDB's types the long pole) | 2.5 s |
| the state written | 0.33 s |

So it is as slow as a full link: it still writes the whole image and
PDB. Next, by size:
1. The PDB. Measured under the fuzzer (each object's `.debug$T` hashed in
   the state): over 640 relinks, 36,533 objects' types were the same as
   the last link's, 542 changed, 7 new; but in only 157 relinks (a
   quarter) was every object's the same. So keeping the last PDB's type
   and id streams whole would serve a quarter of relinks. What serves all
   of them is the design above: the type and id streams append-only, a
   changed object's records merged against the last link's (its hash
   tables kept in the state, so the unchanged objects' aren't rehashed),
   and the unchanged modules' streams kept as they are.
   What stands in the way, in turbonop-link's PDB writer today:
   - **Numbering is global.** A record's index is its first occurrence in
     (source, record) order, counted across all sources before it; then
     types nothing reaches are dropped and the rest renumbered densely.
     One changed object renumbers everything after it. The relink needs an
     append model: the last link's hash-to-index table kept (its 256
     shards), a changed object's records looked up there, misses appended
     at the end of the TPI or IPI; and no pruning (unreferenced records
     stay: the tester must allow types nothing refers to).
   - **Module streams hold more than types:** module indices (in
     `S_PROCREF`, contributions, `LF_UDT_MOD_SRC_LINE`), `/names` offsets
     (in checksums), and addresses. So: a module's slot kept by its file's
     identity; `/names` append-only; and the layout pinned (it is), or a
     moved function's records patched. Which COMDAT's `.debug$S` is kept
     must not change, else that module is rebuilt.
   - **Globals and publics** are rebuilt each link (fine), but an unchanged
     module's globals come from its last stream, so they are read back or
     kept in the state.
   - **The MSF writer** always lays out a fresh file. It needs a mode that
     opens the last file, rewrites streams into free blocks, appends to
     the TPI and IPI, and alternates the free block maps.
   - **The GUID** is a hash of the whole file; the age is always 1. A
     relink keeps the GUID and increments the age, as link.exe does.

   Done, as a first step: the incremental layout prunes nothing, and its
   merge takes the last link's PDB as its first source, so each record
   keeps its index and what's new is appended (the fuzzer checks the last
   PDB's records are the new one's first, every relink). Source lines
   (`LF_UDT_MOD_SRC_LINE`) are left out for now: appended after the ids
   each link, they would take the next link's new ids' places. On clang it
   is slower, as expected: the last PDB read (0.76 s) and hashed again
   with every object (the hash 0.98 to 1.68 s; the write and PDB 2.4 to
   4.2 s). The next step makes it fast: the hash-to-index table kept in
   the state, so that only the changed objects' records are hashed and
   looked up, nothing else read.

   The hashes are now kept (`<pdb>.hashes`, with the PDB's GUID, and
   `Prehashed::from_hashes`, tested to merge as hashed again): clang's
   hash is back to 0.98 s. But reading the last PDB and its hashes takes
   1.1 s, and the PDB, unpruned, is larger to write: a relink's write and
   PDB is 4.8 s, against a full link's 2.4. The saving comes with the next
   stage: a relink's merge sources only the last PDB and the changed
   objects, and the unchanged modules' streams are copied, so neither the
   unchanged objects' records nor the last PDB's need be read beyond what
   is kept.

   Copying unchanged modules is done too: a relink's merge sources only
   the last PDB and the changed objects; an unchanged module's stream is
   copied (its symbols run through again, its C13 subsections as they
   are), and its globals restored from `<pdb>.globals` (its references'
   module renumbered). An unchanged module: its object's contents the same
   (a hash in the state), its contributions in place, the relink pinned,
   and as many sections as the last link (an absolute symbol's section is
   the one after the last). Equivalent in 672 fuzzed steps. On clang, a
   relink with nothing changed copies all 4,141 modules, but its PDB still
   takes 5.2 s, all of it the whole PDB read and written again: the last
   PDB read (1.0 s), the objects' type records gathered (0.9 s, needlessly
   for the copied ones), its 7.4 million records numbered (0.65 s) and
   emitted again (1.0 s), the 1.2 GB file written (2.0 s). That is what
   updating the MSF in place removes: the last PDB's types never read or
   merged, only the new records numbered (against a hash-to-index table
   from the kept hashes) and appended.

   In stages, each under the fuzzer: (a) stable numbering and no pruning
   in the incremental layout (a full link), with the tester allowing
   unreferenced types; (b) the numbering's tables in the state, a relink
   merging only changed objects' types; (c) module slots and `/names`
   kept, unchanged modules' streams copied; (d) the MSF updated in place.

   The MSF is now updated in place (all four stages done, equivalent in
   672 fuzzed steps). A relink whose last PDB's side files are its own
   (`<pdb>.hashes` and `<pdb>.globals`, keyed by the PDB's GUID and age)
   takes the last PDB as a known source: its records are numbered first
   from their hashes alone and never read; only the new ones are emitted
   and appended to the TPI and IPI (their hash streams appended too). An
   unchanged module keeps its stream's blocks. Every other stream is
   written into the old file's free blocks first, then past its end; the
   directory follows, and the superblock is written last, naming the other
   free block map, so an update cut short leaves the last PDB whole. The
   GUID is kept and the age goes up, in the image's CodeView record too.
   The records the merge knows only by hash (a function id's type, a
   typedef's tag) are read from the last PDB one at a time, by its hash
   stream's index. Every record is kept, so the merge no longer walks
   from roots (`Prepared::finish_all`). The side files are appended to per
   update: the new records' hashes, and the changed modules' globals
   (rewritten whole past twice what they hold). Their header is cleared
   first and written last, so a link cut short leaves files of no PDB, and
   the next link writes its PDB whole.

   Measured on clang (ThreadRipper, a relink with nothing changed, all
   4,141 modules kept): 8.5 s with the whole PDB written, 6.0 s updated in
   place. The PDB file's writes take 0.10 s, the side files 0.4 ms, and
   the PDB holds at 1.47 GB from one relink to the next (the first relink
   grows it from 1.29 GB; the later ones reuse the blocks the one before
   freed). Where the 6.0 s go: resolve 0.91, layout 1.45 (of which the
   incremental preparation 0.76), base relocations 0.19, the image and
   the PDB at once 2.99, the state 0.33. The PDB's part: the kept hashes
   read (0.32 s, 148 MB) and the known ones numbered again (0.66 s in
   all), modules' files from `/names` (0.43 s), the globals' typedef
   filter (0.21 s), the GSI rebuilt (0.37 s), the DBI and the update's
   blocks (0.4 s).

   Then, each step under the fuzzer (672 steps equivalent each time),
   and full links unchanged (clang's image and PDB byte-identical to the
   linker's before, run from the same path):
   - the known records a table (`<pdb>.hashes`: their indices by hash,
     sorted, a base and a delta, mapped and searched in place;
     `Prehashed::known`): another source's record is looked up in it, and
     only the new ones are numbered. The last link's types 0.32 s to
     0.02, their numbering 0.66 s to 0.01;
   - a copied module's kept globals restored on every core, its symbols
     not run through again, its debug sections not relocated, its
     globals kept filtered (each module's filtered as it is built):
     modules' files 0.54 s to 0.04, the typedef filter 0.21 s to none,
     the relocation 0.16 s to none;
   - the state encoded with the image and the PDB, and written last
     (0.34 s to 0.08, and never ahead of the image).

   A relink with nothing changed: 6.0 s to 3.9 s. Resolve 0.92, layout
   1.47, base relocations 0.19, the image, the PDB and the state at once
   1.08, the PDB's file 0.09, the image's 0.05, the state's 0.08. What is
   left, by size:
   - the layout's incremental part, 1.0 s: the objects' contents hashed
     (0.31 s), the layout pinned (0.19), the pins (0.13, a copy of the
     chunks among them), the identities (0.16), the state read (0.10),
     the chunks found (0.10), the plan (0.10);
   - resolve (0.92 s) and the layout's full-link part (0.33 s): a full
     link's too;
   - the PDB: the GSI rebuilt whole (0.41 s), publics (0.11).

   Knowing an object unchanged by its file's size and times (as link.exe
   and build systems do, chosen by the user) took the contents' hash from
   0.31 s to 0.01: an object whose file's stamp is the last link's isn't
   read for it.

   **A one-object edit, measured.** The driver's object compiled again
   (a function's body changed: `editprep.ps1`, on the ThreadRipper), then a relink
   (`editrelink-nr.cmd`, without `/Brepro`: an incremental debug link has
   none; its image hash alone was 0.3 s). Before the GSI work, 3.65 s:
   resolve 0.92, layout 1.15, base relocations 0.20, the image and the
   PDB at once 1.14 (the image 0.43, the PDB the long pole: its GSI made
   afresh 0.32, the symbol records written again, every copied module's
   globals restored for it). With the GSI updated in place (`<pdb>.gsi`:
   each module's records where they are, the records kept once counted;
   a changed module's records appended to the symbol record stream, the
   old ones dropped from the globals' table and the new put in their
   buckets, the publics kept when they are the same; afresh past as many
   dead bytes as live), its state read while the image is laid out and
   written while the image is: the image and the PDB 0.70, the relink
   3.2 s.

   **What is left is the front half.** Resolve (0.92 s: every input's
   symbols added, the libraries searched) and layout (1.16 s: marking,
   chunks, and the relink's matching and pinning, 0.75 of it) are two
   thirds of an edit's relink, and they do whole-program work. Shaving
   them within (B) might save half a second. Under a second needs (A)'s
   front half, as a patch relink:
   1. **When.** Every changed object (by stamp, then hash) has the shape
      it had: the same symbols (names, kinds, sections, and the external
      ones' values), sections (names, characteristics, COMDAT
      selections), relocations' targets and directives; and each of its
      contributions fits its room. Then resolution, marking and the
      layout are the last link's, and no other object's bytes change
      (calls reach changed functions through their stubs). Anything else
      relinks as (B) does.
   2. **The state, more of it.** Each object's shape hash; every global's
      address (by name, mapped and searched, as the known types are);
      what the relocations of the changed objects need beyond that.
   3. **A small link.** The changed objects alone are resolved against
      the state's addresses (and stubs), laid out at their pinned
      places, and written with the image writer as it is, chunk by chunk.
   4. **The image patched.** Their contributions' pages written into the
      last image, `.pdata`'s entries for their functions replaced (the
      table stays sorted: the functions are where they were), the base
      relocations of their pages (the table read back, patched,
      written: within `.reloc`'s room, else (B)), the CodeView age.
   5. **The PDB patched.** Their types merged (as now), their modules'
      streams and globals (the GSI as now), the DBI's contributions'
      sizes and module infos, `/names` appended; the publics kept.
   Its floor: the changed objects' work, the state's lookups, and the
   writes (the PDB's types for a PCH user, 0.2 s today, the largest).

   **The patch relink, built** (`/TURBONOP:patch`, opt-in while it is
   proven). Each half was first built as a check beside the pinned
   relink (in the linker then; now `tests/it/relinked_programs.rs` does
   each relink both ways and compares them): the last image patched from the
   state alone is the relink's, byte for byte, in all 197 fuzzed relinks
   a patch could do, and on clang's one-object edit (226 MB); the last
   PDB patched for the changed objects alone is the relink's update,
   stream for stream (167; the other 30 were due a GSI made afresh,
   which isn't a patch's). Then the patch itself: before resolution, the
   state names what changed (stamps, then contents); a changed object
   that keeps its shape, fits its places, refers only to what the last
   image had, and keeps its base relocations where they were is linked
   alone into the last image and PDB, in place, and the side files and
   the state follow. Anything else links as the pinned relink does. Under
   the fuzzer, 167 of 672 steps were patches, every step equivalent
   (later pinned relinks build on states patches left).

   On clang, a one-object edit (ThreadRipper): 3.2 s pinned, 0.94 s
   patched: the state read 0.13, the changed object's types merged 0.26
   (its precompiled header's types hashed again, 0.1), the DBI made again
   and the update 0.13, the image and PDB written 0.06, the state written
   0.18. Next: the state read lazily and updated in place (fixed-size
   records); the precompiled headers' hashes kept; then the shapes that
   only call another function (per-symbol reference counts), to patch
   more of the edits there are.

   Since then 0.70 s (the state read lazily and its changed records
   rewritten in place; the GSI's state a base and a change log), then
   0.57 s: the type server the edited object uses (/Zi: a 60 MB PDB, not
   a precompiled header) hashed on from what the last patch kept of it
   (`<pdb>.tsh`: its records' hashes, proven by their bytes' hashes in
   4,096-record chunks; 96 ms to 0.5), its records found in parts at
   once, split where its hash stream's index says (40 ms to 26); the
   state mapped, its stubs not read (66 ms to 44); the last PDB's DBI
   file info kept whole when the changed modules name the files they did
   (the update 128 ms to 70). link.exe's own `/INCREMENTAL` relink of the
   same edit takes 4.7-5.1 s (its first link 21.4 s). What's left: the
   PDB 0.40 (the server's records looked up in the known table, 50 ms:
   a kept map from its records to the last PDB's indices would end it;
   the server read and check, 50 ms), the image and PDB written 0.06,
   the state read 0.04; and 338 threads started (about 80 us each on
   Windows, 27 ms: a pool would need unsafe code or a dependency).

   **Moving a function in a patch (planned).** Under the fuzzer with /Gy,
   the patches not done are mostly a function grown past its room (89 of
   672 steps) or a layout changed (206: functions and data added or
   removed). The pinned relink moves what outgrew its place to overflow
   sections; a patch can't add sections cheaply, but each section has a
   tail its alignment leaves unused (up to a section alignment, between
   its virtual size and the next section). The first step uses only that
   (no new policy; reserving more is an option to measure):
   - a code section grown past its room moves to its section's tail, if
     everything outside the object reaches it through stubs (each external
     symbol it defines has one), no base relocation is in it, and it isn't
     the entry point, exported or in a guard table; data sections that
     define no external symbol may move too;
   - its stubs are rewritten, `.pdata` re-sorted (the moved functions'
     entries replaced), the section header's virtual size grown, the old
     place filled as a gap;
   - the patcher's places and the moved symbols' targets overridden, so the
     object and its debug information are relocated to the new place;
   - the publics made again from the last PDB's, the moved ones' addresses
     changed (only when something moved);
   - the symbol table's, the state's places and sections' entries updated
     in place;
   - such a patch isn't the pinned relink's bytes (that one uses overflow
     sections): the fuzzer's equivalence check is what proves it.
   Done (PR #205): under the fuzzer with /Gy, 303 of 672 steps patch (175
   before the reference and move work), 191 without /Gy; every step
   equivalent.

   **Adding a function in a patch (planned).** The largest group left is
   a layout changed (206 /Gy steps): functions and data added or
   removed. Sections are known by name, COMDAT symbol and ordinal, so an
   added one leaves the others' identities as they were. First step,
   additions only:
   - `<out>.refs` keeps each object's sections' layouts (by identity:
     name, characteristics, selection, the externals defined in it), not
     one hash; a patch compares them section by section;
   - an added code COMDAT whose names nothing in the last image defines
     (else resolution, or which copy a full link keeps, could change),
     with its associated `.pdata` and `.xdata`, is placed in the tails of
     `.text`, `.pdata` (its entry added, the table sorted again) and
     `.rdata`;
   - its externals are reached directly (no stub: nothing outside the
     object refers to them yet), so it doesn't move later; the symbol
     table gains them (written again, sorted), and the publics;
   - the state gains places and kept bits: written whole (the stubs read
     after all), not in place;
   - the PDB gains contributions (sorted again) and the publics.
   Removed sections and data next.


2. The image: keep each section's file offset, and write only the chunks
   whose bytes changed (and the headers, `.pdata`, `.reloc`).
3. Preparing the relink: done, on every core (1.6 s on clang, now 0.8 s:
   identities 0.16, the state read 0.09, matched 0.10, the plan 0.10, the
   pins 0.14, the layout pinned 0.19).

(A) is (B) with its front half replaced: placing into slack and overflow
sections, patching in place, and updating the PDB are the same work. So
(B) is built first and proven by the fuzzer, then measured, and (A)
replaces its front half where the measurements say. Neither is a decision
yet.

## One `.ilk`

An incremental link kept its state in eight files: `<out>.ilk`, `.syms`
and `.refs`, and `<pdb>.hashes`, `.globals`, `.gsi`, `.pch` and `.tsh`. A
build system (Buck2's above all) must declare its outputs, and eight
undeclared ones beside the image are a problem. Now there is one `.ilk`,
as link.exe has (`crates/link/linker/src/ilk.rs`), mapped, each kind of
state a region of it, read where it is.

The file: 4 KB pages; two superblocks (pages 0 and 1, the one with the
higher generation and a sound checksum current), each naming the
directory: one entry per region (its kind, offset, length and capacity;
page-aligned, with room to grow: a quarter more when written whole, twice
its length when it outgrows it). An update writes:

- a region written whole into fresh pages past the file's end;
- a log appended within its capacity, or a fixed record, in place (each
  region's own header cleared first and written last, as the side files'
  were);
- at the end, its directory after the new pages, then the other
  superblock, last. Until then the file is the last link's: a link cut
  short leaves it whole, its new pages dead.

A file with more dead pages than twice its live ones (and 16 MB more) is
compacted when it's opened: its live regions copied into a fresh file
that takes its place. A first link, or one whose `.ilk` isn't one (an
older format, link.exe's), writes it afresh beside it and renames it into
place. A standalone full link (no `/TURBONOP:incremental`) writes no
`.ilk` at all.

The regions keep the side files' formats, the PDB's key in each that held
one: the PDB can be written without the `.ilk` committed (a link cut short
between them), and a region of another PDB's is none. Still to do: the
state's fixed-size tables read in place rather than decoded (reading the
state takes about 47 ms of a 0.5 s patch of clang, most of it decoding a
million places).

## Order of work

1. This design, reviewed.
2. `turbonop-binary-diff`: the engine moved out of hexcavator, with no
   change in behavior (hexcavator's tests pass as they are).
3. The equivalence checks in the library, mutation-tested, run on today's
   full links.
4. The fuzzing harness and the edit corpus, with the incremental side a
   full link in the incremental layout.
5. The incremental layout and state file: a full link that writes them.
6. The incremental relink, one feature at a time, each under the fuzzer:
   1. a function changed in place;
   2. a function moved;
   3. data;
   4. added and removed contributions;
   5. new symbols and library members;
   6. the PDB's types;
   7. the rest of the fallbacks, as the statistics say.
7. Measured on clang's one-function edit, against link.exe's 5.5 s.

## Open questions

- **Stubs or direct references:** stubs make a moved function cheap. Direct
  references with an index of who refers to what avoid the extra jump, and
  the debugger's step-into lands where it should. Measure both.
- **Slack sizes:** too little and functions move to overflow sections often,
  too much and the image grows. link.exe gives every contribution about
  20% slack, data and thread-local data too: in clang's incremental image
  the TLS template is 2,140 bytes against 1,352, the same eleven
  contributions spaced out (788 bytes more per thread). Options, to be
  measured with the fuzzer's statistics:
  - the same slack everywhere, as link.exe;
  - slack per section kind: code, data, and `.tls`, each its own;
  - no slack in `.tls`, its growth moving the whole template into an
    overflow section (it must stay one range);
  - slack sized by how often a contribution has changed before. Start with link.exe's choices, then tune with the fuzzer's
  move statistics.
- **Hot patching and Edit and Continue:** out of scope, but don't make the
  layout incompatible with them.
- **The warm server's code** was removed with the rename to turbonop-link
  (it was reached only through an environment variable).
