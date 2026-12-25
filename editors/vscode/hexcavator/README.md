# Hexcavator for VS Code

Explore your binaries in VS Code: PE images, COFF objects and libraries,
ELF and Mach-O files and archives, and WebAssembly modules, with their
PDBs or DWARF. A sidebar opens each binary to its headers, build
information, debug information, symbols, types, source files, data, and
disassembly. You can ask why any function or datum is there and what
refers to it, compare two builds, and see where the bytes go as an
interactive treemap, sunburst, or tree, with measured ways to make it
smaller. It runs `hexcavator`, and each view can show its command line.

## The sidebar

The Hexcavator icon in the activity bar opens a list of the binaries and
diffs you've opened (**Hexcavator: Open Binary…** and **Hexcavator: Diff
Binaries…** in the Command Palette and the pane's title bar, **Open in
Hexcavator** in the Explorer's context menu, or any report opened
elsewhere). The pane's **…** menu also has **Close All**, **Show hexcavator's
Log**, and **Restart hexcavator**. Under each
binary, as `hexcavator info --json` says it supports them (by its format and
whether its debug information was found, not by its name: an ELF or
Mach-O file with DWARF gets what a PE image with its PDB does):

- **Headers** and **File Format**: `hexcavator`'s output, as text.
- **Dependencies**: the Dependencies page (below).
- **Resources**: the Resources page (below).
- **Build Information**: the Build Information page (below).
- **Signature**, of a JAR or an Android package: that page's section of the
  name, alone.
- **Debug Information** (its PDB's summary, or its DWARF's units, lines,
  and frames; a Mach-O image without a dSYM, each object's of its debug
  map): `hexcavator`'s output, as text.
- **Initialization**: the Initialization page (below).
- **Symbols**: the Symbols page (below).
- **Types**: the Types page (below).
- **Sources**: the Symbols page grouped by source file (each byte of code
  by the file its line tables name), each file opening to the symbols
  whose code came from it; its grouping is remembered apart.
- **Size Reduction Opportunities**: what could be smaller, and by how much
  (below).
- **Compare With Another Build…**: adds a diff of it.
- **Miscellaneous Queries**: the rest: unreachable code and data,
  unreferenced vtables, identical functions, **Function Templates** (those
  with several instances: what folding the identical ones would save, and
  each instance; select a template for its own), inlined functions, a Rust
  program's **Generic Functions** (what all the copies of each take, and which
  crates caused them), **Panics** (the code and data there only for them, by
  crate and function), and **Futures** (of its async functions, by size, and
  what each holds over its waits), and **Query
  Symbols…** (filter, group, and sort them: `name~'^std::' group by
  compiland`; the query is edited above its answer).
  (`hexcavator annotations` lists the strings MSVC's `__annotation` attaches to
  code, as drivers' WPP tracing does; few binaries have any.) (Disassembly, **Why Is This Here?**,
  **About This Symbol** (everything known of a function or datum: where it
  is, what was folded into it and inlined into it, what its class and PGO
  say of it; or why the binary doesn't have it), **Compare Disassembly
  With…** (another function of the binary, side by side: another instance
  of its template, say), **References**, a type's layout, and
  **View Definition** are on the Symbols and Types pages' context menus;
  types by padding and by code on the Types page; code by source file on
  the Sources page.) Each section and COFF group says what it holds, after
  its name and in its hover card.
  Hover one for its `hexcavator` command line; right-click to copy it (quoted
  for the shell VS Code's terminal runs: PowerShell, cmd, or a POSIX one) or
  run it in a terminal. Each opens as tables (from `--json`): its numbers as a
  summary, each list sortable by any column, filterable, and copyable as
  CSV, with names that open their symbols (right-click for more) and
  source paths that open their files; **Open as Text** shows `hexcavator`'s own
  output, and **Save as Excel…** saves all of it as a workbook.
- The answers asked for (why a symbol is there, what refers to it) follow,
  each reference opening into its own, until closed.

No list is cut short, whatever its length: only the rows in view are drawn,
and filtering, sorting, finding, selecting, and copying are of all of them.
In any of the lists:

- the arrows, Page Up and Page Down, Home, and End move (with Shift, they
  select; Ctrl+A selects all); Right and Left open and close a tree's rows;
- **Ctrl+F** finds, in the rows not drawn too, with a count (Enter and
  Shift+Enter, or F3 and Shift+F3, for the next and the previous; Esc closes
  it);
- Ctrl+C copies the rows selected, tab-separated.

Where a function, symbol, or type is asked for, `hexcavator` looks for what is
typed among all there are (its words, in order, any case); the title says how
many are listed of how many, and the last item lists more.

**Go to Symbol or Address…** (Ctrl+G in Hexcavator's pages) opens a symbol,
found by part of its name, source file, or object among all there are, or the
one at an address (`0x140001062`, or ``00007ff6`1b2a1062`` as WinDbg writes it
for an image loaded where it prefers): its code, or its bytes and fields.

A symbol's name in its page is a link: followed in place, with **Back** and
**Forward** (Alt+Left and Alt+Right, or a mouse's own buttons), or, with
Ctrl+click, in a page of its own. Right-click one for the rest. A page reads its
binary again when it is rebuilt (once it is in view), and comes back after
VS Code reloads.

**Copy Link to This Page** (Command Palette) copies a link that opens the
page again, from a document or a chat; so can a build make one:
`vscode://turbonop.hexcavator-vscode/open?file=<path>&page=report`, or
`&about=<symbol>` in place of the page. (The path is a whole one, of this
machine; `&`, `%`, and `#` in a value are encoded twice.) A page of the
sidebar's tools is `&tool=<id>` and a query's `&query=<query>`: a link names
what to show, never a command line. A Symbols page's says how it is grouped
(`&by=sections&by=symbols`), its filter (`&filter=`), whether it is as if
stripped (`&stripped=1`), and whether its constants are by use
(`&constantsbyuse=1`).

**Query Symbols…** and **About a Symbol…** (a name typed: all that is known
of it, or, if the binary doesn't have it, why not) are also in a binary's
context menu and in the Command Palette, where they ask which binary if
several are open. **About a Symbol…** in a diff's context menu shows it before
and after.

A diff has its **Symbols** page (the change: below), **Sections
Compared**, **Functions Compared** (changed, renamed, added, and removed),
**Findings Compared** (what each build's gained and lost), its **Types**
(the types whose layout changed, and those added or removed; select one for
its **Layout Before and After**: each base, member, and hole, by whether it
was added, removed, moved, resized, or given another type, with the types
whose own layout changed a link to theirs), and
**Everything Compared** (what differs, part by part: bytes, headers,
sections, imports, exports, resources, and functions).

**Before and After** says what differs of a symbol from one build to the other:
its size, address, section, object, and source line; its code, line by line,
addresses left out, or what the same code refers to by other names; or a
datum's bytes and pointers; and, of one that only one build has, why the other
doesn't. It is ⇄ on a symbol's row in a diff's Symbols page (or `D`), in the
context menu of a symbol in any of a diff's tables, and a button on the page of
a symbol opened from one.

The list is kept per workspace, in the order the binaries were opened (one
opened again keeps its place), and a binary rebuilt is read again.

In source files, a lens above each function the opened binaries have code
from (by their debug information's line tables) shows its size in each,
with links to its code and why it is there (`hexcavator.codeLens` turns
them off).

Source paths a binary recorded on another machine (a build server's, a
mapped drive) are found here by `hexcavator.sourcePathMap` (prefixes, from
the build's to yours), else by their last directories under the
workspace's folders and the binary's directories; lenses match them the
same way.

Where neither a binary nor its debug information says which library an object
of it came from, the static libraries it may have been linked with can:
`hexcavator.archives` has them, by the binary's path or its file's name
(`{"app": ["/build/libfoo.a"]}`). The pages that name libraries then compare it
with them, and say of each what is found so: likely, if the code and data are
the same, or only possible.

## The Dependencies page

What the binary loads (`hexcavator deps --json`): each library it names, where
its platform's loader would find it (a known DLL, the application's
directory, `System32`, an API set's host, a side-by-side assembly in
`WinSxS`; rpath, runpath, `ld.so.conf`; `@rpath`, `@loader_path`), what
that loads, and what's missing: libraries not found (or only for another
architecture), and symbols imported that a library doesn't export. Whether
it loads comes first, then the problems (click one to show its library in
the tree), then what its process gets, in short. Its views:

- **Tree**: each library's own are shown once (later, "(above, under ...)":
  double-click to go there).
- **Libraries**: each once, how much the binary needs it, and what its file
  says of it: version, link time, checksum (and whether it's right),
  subsystem, preferred base, sizes, symbols.
- **Process**: what a process gets and needs by the marks of every module in
  it (shadow stacks, a stack that isn't executable, address randomization,
  library validation...), which modules prevent it and what loads them, and
  what happens when a library is loaded later.
- **By name**, with **Loaded by name** on: each call of the program's code
  that loads a library, finds one, or looks a symbol up by name as it runs
  (`LoadLibrary`, `GetProcAddress`, `dlopen`, `dlsym`...), how the name is
  known (certain, likely, possible, or not), and what it comes to. They are in
  the tree too, marked, and aren't problems when they aren't there. **and what
  those load** follows them.

Select a library to see what's imported from it, the missing marked, beside
all it exports, those used first, with the modules that use each. **System
libraries' own** reads what system libraries load too (by default they're
leaves). **Explore it** adds a library to the sidebar, to look inside it.
On Windows, the system searched is this machine's; for other platforms'
binaries, give `hexcavator deps --sysroot` a copy of their system (or their
system libraries are listed as not searched). Of a class file, a JAR, a DEX
file, or an Android package, the native libraries its code loads by name, and
what those the package holds load in turn.

**Search order** has where libraries are looked for, in order. Move a step, leave
one out, or put a directory first, to see what would load then; the order can be
saved to a text file (`hexcavator help deps` has its form) and read from one.
**Save graph...** writes the whole graph to a file that **Hexcavator: Open a Saved
Dependency Graph...** opens on any machine, without the libraries; **Compare
with...** says what differs from another build, or from a graph saved on another
machine: libraries only one has, other files or versions, imports newly missing,
protections changed.

## The Initialization page

What runs when the binary is loaded, before its `main` (or, a library,
when it's loaded): `hexcavator init --json`. The phases in the order they run
(TLS callbacks, the entry point, the CRT's lists of C initializers and
global objects' constructors; `.preinit_array`, `DT_INIT`, `.ctors`,
`.init_array`; `__mod_init_func`), each with its functions in order, and
then the program's own code (`main`, `WinMain`, `DllMain`). Each function
opens to what it calls (in the order its code calls them), and those to
what they call, asked of `hexcavator` as you open them. Double-click a function
to open its source; its context menu disassembles it, says why it's there,
and what refers to it.

## The Resources page

What the binary holds besides its code, and what it says of itself: `hexcavator
resources --json`. On the left, each resource (a PE image's, by type, name,
and language), or a Mach-O image's Info.plist, entitlements, and versions,
or an ELF image's notes, or a WebAssembly module's custom sections, or a
package's manifest, resource table, and files (a JAR's, an APK's), grouped,
each with what it says in a line; a filter. On the right, the one selected,
decoded (`--show`): version information as a table; a manifest, Info.plist,
or HTML as text; string and message tables; a dialog drawn from its
template, with its controls listed; a menu; accelerators; an icon or cursor
group's images; a bitmap or another picture; compiled XML as XML; anything
else as bytes. **Save…** writes it out
(an icon group as an `.ico` file, a cursor group as a `.cur` file, a bitmap
as a `.bmp` file, a package's file by its own name); **Copy** copies its text.

## The Build Information page

How the binary was built, from its headers and debug information (`hexcavator
security --audit --json`):

- **Security Options**: each exploit mitigation (ASLR, DEP, CFG, CET,
  stack cookies, RELRO, PIE, pointer authentication, and so on), on, off,
  or partial, with what says so; or not known, where the binary doesn't
  show it, with why.
- **Signature**: what the file says it is (a PE image's version resource:
  company, description, product, versions, copyright, original name; a
  Mach-O image's versions and Info.plist), then its signatures (`hexcavator
  signature --json`), verified by hexcavator the same on any platform: Authenticode's (and those nested in it),
  each architecture's Apple code signature, or a JAR's or an Android
  package's (with the files changed, missing, or not signed). The verdict; the signer, when
  it was timestamped, the program, the algorithms, and the signed hash;
  each check (the file's hash, the signature, the chain, validity, usage,
  trust; for Mach-O, every page of code, the special slots, and the
  cdhashes); the certificate chain, each certificate's details (subject,
  issuer, serial, validity, key, usages, thumbprints) a click away; the
  timestamps, checked too; and for Mach-O the identifier, Team ID, flags,
  hardened runtime, code directories, requirements, and entitlements.
- **Mismatching Build Options**: the options its objects were built with
  differently, worst first (a mismatch that can break at run time; a
  mitigation some objects lack; other differences), each value with its
  number of objects. Click a value to show only its objects below.
- **Toolchain**: the linker's command line (from the PDB), and the
  compilers and languages, by objects.
- **Objects**: every object (a PDB's modules, DWARF's units, a debug map's
  objects) with its library, compiler, language, and command line.
  Group by Library, Directory, Compiler, or Language (the chips, dragged
  into order); filter as you type (a substring of the name, library,
  source, compiler, or command line, or a regular expression); sort by any
  column (a third click restores the link order). Click an object for how
  it was built: its source, directory, tool, PDB, full command line (to
  copy), and options.

The debug information names one library per object (the one the linker
read it from): a library made of other libraries isn't recorded.

## The Symbols page

Every symbol of a binary (or a diff's change), with its file and virtual
sizes:

- **As a tree** at first (no rows folded: only those in view are drawn),
  or as a nested treemap or a sunburst (which fold what they can't draw).
  In the tree each row has its share of its parent and of the whole and
  its count of rows inside; the arrow keys move, open, and close, Enter
  toggles. In the maps, click a box to zoom in, and Backspace or the
  breadcrumbs to zoom out; hover for sizes, shares, and the path; the table
  below lists the current level (sort by any column, copy as Markdown).
- **Group by** chips: **Section**, **Library**, **Object**, **Symbol**,
  **Group** (a PE image's COFF groups), **Crate** and **Crate origin**
  (Rust's), **Source** (the source file each byte of code came
  from, by the line tables: a header's inlined code is the header's; data
  stays in its section), and the custom sources there are. Click one to group
  by it, or not; drag the ones on (or Alt+Left and Alt+Right) to order them,
  outermost first: any of them, in any order, each inside the one before,
  symbols too (by symbol, then section, say). With symbols alone, they are a
  list. The grouping is remembered. (`hexcavator` sends every
  symbol's labels once, `hexcavator size --table`; the page regroups them itself,
  at once. The source files' are sent apart, when **Source** is on, being
  costlier: `hexcavator size --table -d sourcefiles,...`.)
- **More…** opens the rest of what `hexcavator size` can do as Bloaty does:
  - **Levels**: every data source there is, with what it is; each checked is a
    level, moved up or down.
  - **Source filter**: only the bytes that some level's name for matches a
    regular expression (`--source-filter`); what is left out is counted.
  - **Custom sources**: another source's names, rewritten by regular
    expressions: directories from objects' paths, say, or components from
    symbols. Choose a configuration file (Bloaty's; what is wrong with one is
    said, and it isn't kept), or define a source here: its rules' effect on
    this binary's names is shown as they are typed, every name listed. They
    are kept with the workspace, and can be saved as a configuration file that
    `hexcavator` and Bloaty read.
  - **Files**: more files, summed with the first (a diff's base too), and the
    debug information, linker's map, or separate DWARF file to use if the one
    found isn't it. (For this report: a page opened from it finds its own.)
  - **Copy Command Line**: the `hexcavator size` that prints this report.
- **File**, **Virtual**, or **Larger** (the larger of the two): the size the
  shares are of and the maps are drawn by.
- **Filter** (`/`): as you type, the symbols whose name or mangled name has
  the text, and what they are in (opened), their sizes summed again; or, by
  the list beside it, what another level's names have, or any level's, with all
  that is in it; `.*`
  makes it a regular expression (one that doesn't compile is marked, and
  the last that did stays). Esc clears it.
- **Mangled names** (in the tree's bar): a column of each symbol's mangled
  (decorated) name; the name's tooltip has it either way.
- **Addresses** (beside it): a column of where each symbol is, to sort by (of
  one binary; several of one name have the first's, and how many more).
- **Right-click a symbol**: **Disassemble**, **View Data**, **Why Is This
  Here?** (the chain of references from a root, as a page), **References**
  (what refers to it and what it refers to, as a page), **View
  Definition** (a function's source file, at its line: `hexcavator size
  --definition`), **Copy Name**. The button in the first column (or `D`) opens its code or
  its data.
- **Stripped** (in the header, for ELF, Mach-O, and WebAssembly files): this
  page's sizes as if the file were stripped (`hexcavator size --stripped`). The
  file isn't changed, and its debug information and symbol tables still
  name everything, but their own bytes aren't counted. Each page has its
  own box, unchecked when it opens.
- **Constants by Use** (in the header, for Java's and Android's files): each
  constant, string, and id counted as the class's, method's, or field's that
  alone uses it (`hexcavator size --constants-by-use`), not as the constant
  pool's or the DEX file's table's. The total is the same.
- **Compare** (⇄ in the header): the difference from a base build, growth
  in red and shrinkage in green, stronger for larger changes. In the tree,
  each row is marked: **+** added, **−** removed, **↗** grew, **↘** shrank
  (a group by its total). Click **File** or **Virtual** to sort by the
  change (growth first; again, shrinkage first), or **Name**; the order is
  remembered. **Show** chips (**Added**, **Removed**, **Grew**, **Shrank**)
  keep only those symbols (with the filter), their groups summed again. The
  grouping chips regroup a diff at once too (`hexcavator size --table new -- old`:
  each set of labels either build has, with its change and its base's
  sizes). Right-click a function in both builds: **Compare Disassembly**
  opens its code in each side by side (VS Code's diff editor), without
  addresses (which move between builds: branches are labeled, calls and
  data named), so that only what changed differs. **Refresh**
  (⟳) runs hexcavator again; **Export** (⤓) saves the report as CSV, TSV,
  JSON, or an Excel workbook; or all of the binary's tables (its sections,
  objects, symbols, and inlined copies) as a workbook, or as SQL for SQLite.
  A section, COFF group, library, or object has a page of its own (▤, or D):
  its symbols, what it is made of, and what it was built with. One nested in
  another (an object in a section, or the other way around) opens what of the
  one is in the other: its share of each, and its symbols there; so does **Its
  share** on their pages. In a diff, ▤ shows the part before and after: which of
  its symbols, objects, and sections were added or removed, or have another
  size, and what it was built with, where that differs.

**Open With… → Hexcavator Size** on a binary opens it too. The status bar shows the
active page's totals. The views take their colors from the editor's theme.

## The Types page

Every class, structure, and union of a binary (from its PDB or DWARF), with
its size and the bytes its padding wastes, and (for a binary, from its
symbols) the code and data it owns (its member functions, static members,
vtables, and RTTI): by name at first, or sorted by any column; filtered as you type (name or mangled name; `.*` for a regular
expression); with an optional **Mangled names** column (a PDB's unique
names; for DWARF, the Itanium name where it can be made exactly). `hexcavator`
keeps the types in memory and sends the rows in view, so a program with
hundreds of thousands scrolls, sorts, and filters at once (the first page
waits for its debug information to be read). Double-click a type, or
right-click **View Layout**, for its layout; right-click **References** for
the types it is a base or member of, and the variables and functions whose
types name it; right-click **View Definition** for its source file, at the
line that defines it (where the debug information records it: a PDB's
`LF_UDT_SRC_LINE`, DWARF's declaration; `hexcavator types --definition`). A
layout lists, below its parts, the type's functions and data in the
binary, and the methods it declares that have no code there (inlined
wherever called, or never called and removed).

Source paths recorded on another machine are found here as lenses' are
(`hexcavator.sourcePathMap`, else by their last directories).

## The Size Reduction Opportunities page

What could make the binary smaller, each kind a section, its total in its
heading: **Build changes** (`hexcavator recommend`: changes to how it's built,
such as compiling an object with `/Gy` or linking with `/OPT:REF`, each
measured on this build: its saving is the bytes it would no longer hold;
its duplicated variables are left to the next section), **Duplicate
data**, **Wasteful virtuals**, and **Template families**. The header's
**Recoverable** sums them. Wasteful virtuals leave out COM classes, whose
virtual functions are interfaces other code calls, unless **Include COM
classes** is checked; a template family's **compare…** picks two of its
instances to see side by side.

## The Layout page

A type's bases, vfptr, vbptr, members (bitfields by bit), and holes, by
offset; a base or member that is a class, structure, or union (or an array
of them) opens to show its own, a layer at a time, at its offsets in the
outermost type. A Rust enum (from DWARF) shows its discriminant, and each
variant with its members and the discriminants it is live for.

## Data

A datum (**View Data** on a symbol in a data section) opens as its value,
read as its type from the debug information (a PDB, or DWARF), beside its
bytes as a
debugger shows memory (`db`, `dw`, `dd`, `dq`): each base, member
(bitfields by bit), element, padding, enumerator, and pointer, the
pointer named by the symbol it points into and a link to it. Point at a
member to light its bytes, or at a byte to see its member. Pointer slots
the loader fixes up (base relocations, dynamic relocations, Mach-O
fixups) are marked in the bytes and listed.
`hexcavator data <image> <name>` prints the same.

## Disassembly

**Disassemble** (⟨/⟩ on a symbol's row, `D`, the sidebar, or a source
file's size code lens) shows a function's code, for PE images, ELF and
Mach-O files (x86, x86-64, ARM64, 32-bit ARM, RISC-V), and WebAssembly
modules, four ways:

- **Raw**: a line per instruction, with its address and label.
- **Blocks**: each basic block set apart, its label (`L1`, `L2`, …) above
  it, where control comes from beside that, and where it goes below.
- **Source**: under each source line (from the line tables), the
  instructions it became, with its text if the file is on this machine;
  click the line to open it.
- **Graph**: the blocks and the branches between them: green taken, red
  not taken, blue jumps, gray falling through, loops dashed up the right.
  Drag to pan; Ctrl+wheel or the buttons zoom; Fit fits it.

A .NET method compiled ahead of time has its IL and its native code (and
that of its handlers, which are functions of their own): the buttons beside
the views choose which. Each piece of native code is under the IL it is of.
A generic method's IL lists the native code of its instantiations.

**Variables** (from the debug information's records of where each parameter
and local lives over which code) names what registers and memory hold, as
windbg does: `; rcx = this`, `; edx = s.count` (a field in a register),
`; [rsp+40h] = buf.len` (on the stack), `; [rbp+4] = p->b` (through a
pointer, its bases' members too); the list of them, with their places,
is above the code. Point at a register to light every use of it (eax,
ax, and al are rax); click to pin it.

Labels are links to their blocks, and calls to their callees' code. **Bytes**
shows each instruction's encoding. **Open as Text** opens the listing as a
document. `hexcavator.disassemblyView` picks the first view; after that,
the last one picked is used.

It runs `hexcavator`: `hexcavator.path` if set, else the build in the repository
it is in (`target/release`, then `target/debug`), else `hexcavator` on `PATH`. Images need their
debug information for most tools, found as `hexcavator` finds it: beside the
image, in the symbol directories (`hexcavator.symbolPath`, and
`_NT_SYMBOL_PATH`'s), or on the symbol servers `hexcavator.symbolServers` and
`hexcavator.debuginfod` name (nothing is asked of a server unless one is
set; `hexcavator.symbolCache` keeps what they send). `hexcavator.arch` picks
the image of universal Mach-O files.

`hexcavator.path` is a machine setting: a workspace can't set it. In a
workspace that isn't trusted, its other settings that name places to read
from or write to, or servers to ask, are not used either. Virtual workspaces
(whose files aren't on disk) aren't supported. If hexcavator can't be run, the
sidebar says why, under each binary, with a link to the setting; it tries
again when the setting changes.

## Development

The extension is plain JavaScript with no dependencies and no build
step. To try it, press F5 in VS Code with the repository open (it builds
hexcavator in release, then opens a window with the extension loaded, on the
repository's test binaries), or run VS Code with
`code --extensionDevelopmentPath=<this folder>`. The helpers' tests
run under any Node, or VS Code's own; the sidebar's reads the test
binaries with the hexcavator given:

    set ELECTRON_RUN_AS_NODE=1
    "%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe" test\treemap.test.js
    "%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe" test\disasm.test.js
    "%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe" test\graph.test.js
    "%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe" test\list.test.js
    "%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe" test\table.test.js
    "%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe" test\sidebar.test.js <hexcavator.exe>

`test/harness.py` renders the views in headless Edge with real reports (a
treemap, a zoom, a search, the disassembly actions, a sunburst, the tree,
a diff, the findings, each disassembly view, and a table of a million rows) and checks what they
drew; with a directory as a fourth argument, it also saves a screenshot
of each there:

    python test\harness.py <hexcavator.exe> <image> <base image> [shots]

`test/integration/run.js <VS Code's executable> <hexcavator>` runs the
extension in a VS Code of its own (its own settings and extensions): it
activates, its commands exist, and every kind of page, of a program in each
format, draws what `hexcavator` says with no script's error. It opens a
window; `xvfb-run -a` gives it a screen of its own on Linux, as CI does.
