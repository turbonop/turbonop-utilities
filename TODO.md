# To do

What's planned for TurboNOP's tools (Hexcavator so far) and their
libraries, and what's waiting on something. Items
leave this list when they ship.

## TurboNOP's tools

- **Hexcavator's first release**: the plan and its order are in
  [docs/hexcavator-release.md](docs/hexcavator-release.md).
- **Stripped images, what's still to do.** Functions are found from
  unwind data, exports, pointers, and calls (`turbonop_size::inferred`).
  Left:
  - A function nothing refers to, right after another with no padding
    between, is taken to be the other's end; so is any that nothing refers
    to where code isn't padded with what tells it apart (all but x86, if
    no unwind data covers it).
  - x64 Windows' termination handlers with no unwind data (`f$dtor$0`)
    aren't found: only their function's exception data names them (it is
    read, but not to find functions).
  - Virtual function tables without type information (`-fno-rtti`, `/GR-`)
    aren't found in WebAssembly. (Elsewhere, by what holds their address.)
  - Findings, types, and source lines still need debug information.
- **Hexcavator, `symbols`' source column, of DWARF's functions**: the file of
  their first code, which may be of a function inlined there. (`about` and `init`
  read the function's own record; for every function of a program that costs too
  much, unless the symbols' own reading of it keeps the place.)
- **Raising images without FIXUP** (docs/raising-images.md, *As built,
  8.6.5*): tiers B and C infer, raise, lower byte-identical, and move
  code around what they pin (*Moving in tiers B and C*); left:
  - Tables that grow in pinned data now go to the overflow section
    (docs/raising-images.md, *As built: tables that grow, and chained
    unwind*); where the image has no room for its header they still keep
    their functions in order.
  - Fewer pins (docs/raising-images.md, *Free to move*): x64 LLVM jump
    tables whose base is loaded outside the jump's run of code (`lea r14,
    [table]` hoisted), or whose bound a `cmov` or the type gives, aren't
    found and pin their function; ARM64's jump tables (MSVC's, in code,
    byte entries scaled by 4) aren't read, so their cases' `ADRP`s are
    likely and pin whole pages.
  - Tier C keeps in order every function whose exception handler it
    can't name (a statically linked `__C_specific_handler`,
    `__GSHandlerCheck_EH4`, ...): the handler's kind found from its code
    or its data would let them move. Chained x64 unwind information is
    rewritten; a fragment whose chain ends in a handler whose tables may
    name its code (C++'s, a scope bound inside it) is still kept (16 of
    hexcavator.exe's): rewriting the parent's tables for the fragment's
    new layout would move them. Tier A's last 6 of hexcavator.exe's
    functions: a procedure over several functions whose padding has less
    room (5), and a prolog that would move (1).
  - The overflow section: an `S_SECTION` record for it in the tier B
    PDB's `* Linker *` module; ARM64 pieces with short branches out
    (`TBZ`, `B.cond`) placed in reach rather than kept.
  - Memory (docs/raising-images.md, *As built: lowering at speed*):
    shuffling an image still peaks at some 200 times its size
    (hexcavator.exe: 4.5 GB), and its remaining page faults are first
    touches of that: the raise to functions' module, the PDB's module
    streams laid in as `.debug$S`, lowering's copy of the module. Tier
    C's raise to functions (inference and pinning, 4.7 s of
    hexcavator.exe's 7.3 s); the largest `.debug$S` module's rebuild
    (most of a second alone); the PDB rewrite (1.5 s).
  - Tier C's cuts: functions reached only through tables the image
    doesn't describe (jump tables in data, vtables) start no piece, so
    references into them name the piece before plus an offset.
  - Images refused today that tier C could take once modelled: dynamic
    value relocation tables (4,880 in the identity check), XFG (14).
- **Raising x86** (docs/raising-images.md, *As built, 8.6.6*): tiers A,
  B and C raise, lower byte-identical and shuffle; tier A gives two
  roads one image; left:
  - Tier B cuts the CRT's `CallUnexpected` into blocks where tier A
    doesn't (one function per program): find the label it adds.
  - One x86 printer driver in this PC's system directory is refused
    (its FIXUP stream read): a record whose field isn't inside one
    piece. Find what the record is (a field straddling two
    contributions?).
  - An object's frame records when its functions move (road 1):
    `DEBUG_S_FRAMEDATA` rebuilt as the PDB's rewrite does
    (`rebuild_frames`), and `.debug$F` records split or resized; today
    they describe the old code (the image is right).
  - Two roads with delay loads on x86 (turbonop-link's x86 delay-load
    thunks are laid out unlike link.exe's).
- **turbonop-link's `/INCREMENTAL`** (docs/turbonop-link-incremental.md).
  The equivalence tester (`turbonop-binary-diff`'s equivalence mode) and
  the fuzzer (`apps/turbonop-equivalence`) work, proven on link.exe's own
  incremental links. Next:
  - Options link.exe has that we don't yet (2026-12-08, the user's list):
    /GUARD:RETPOLINE (a dynamic value relocation table in .reloc, of the
    objects' indirect control transfers; LNK4287 for an object without
    /guard:retpoline metadata) and /GUARD:XFG (the function hashes);
    ODR checking, done well (link.exe's /ODR is noisy): the design,
    docs/turbonop-link-odr.md, awaits review. Of /LINKREPRO:
    env.setting in the ANSI code page, /PDBSTRIPPED's GUID name, a case
    of a command line rejected before linking. And the warnings link.exe
    gives that we don't (to find).
  - Incremental speed on a large program (the user's: 12,349 modules, 869
    libraries, 3.57M sections, a 4 GB PDB): a patch took ~18 s there
    (before 2026-12-08's changes). Left: the user's "hashes and
    globals kept" (9.8 s, now split by /TIME+).
    Repro: X:\scale\gen.py and scale.cmd on the ThreadRipper.
  - CI's `web` job (editors/web/test/run.py, the runtime page) fails
    intermittently: `hexcavator serve` in WebAssembly ends with no exit code
    and nothing on stderr before info, size and xref answer (3 of 4 runs on
    PRs #205 and #218, which don't touch it; main passed). Likely a race in
    the wasm runtime's threads or its memory: find and fix.
  - the patch relink, coverage (2026-12-07): about 7,530 of 7,936 fuzzed
    steps patch, 0 failed. What still links in full, a run:
    - a library member taken anew: patch it in as an added object, at the
      libraries' end;
    - library members no longer taken, where several go at once or with
      another removal (~30), and a removal that leaves a library member
      nothing refers to (~3);
    - imports of a DLL new to the image, or that reorder the DLLs (~25),
      and removing an import. Measured: a full link's DLL order follows
      when the walk first pulls each DLL's import member (kernel32.lib on
      the command line before the default libraries: KERNEL32 first if an
      object imports from it, last if only the CRT's members do), not the
      first importer's place, and not fixed;
    - an object becoming a library member name's first referrer (the
      members' order would change).
    Re-relocating the objects that refer to a datum that moved (built on
    branch incremental-dependents, dropped) was never needed by the
    fuzzer's edits; worth it once data moves are.
  - `/OPT:REF` in the incremental layout, which prunes nothing now
    (options for the user);
  - the tester on clang's pair: the PDB half is too slow on its 1.3 and
    1.7 GB PDBs (hours), so find the part that is superlinear;
  - keeping a failing sequence the fuzzer shrank as a regression test;
  - the robustness edits (a link killed, the state file damaged);
  - edits to libraries: the fuzzer archives units in lib.exe libraries
    (`--library-units N|FRACTION`, `--library-update rebuild|replace`),
    with a precompiled header too (`--pch object|library`, 2026-12-05: a
    `/Yu` library member's precompiled header's object found in its
    library, LLVM's case; clang's LLVMSupport edit patched in 0.3 s, with
    lib.exe's libraries and turbonop-lib's compact ones alike). Next: the
    fuzzer's libraries archived by turbonop-lib `compact` too;
  - COMDAT copies: an equivalence rule for the same code kept from
    another object (link.exe's incremental-mode full links do it);
  - the in-place PDB (docs/turbonop-link-incremental.md, "Measured on
    clang"), what's left, by size:
    - the front half shared with full links: resolve 0.92 s, mark and
      chunks 0.33 s; or the state-based relink, (A);
    - the layout's incremental part (1.0 s): pinned 0.19, pins 0.13
      (a copy of the chunks), identities 0.16, state read, found and
      plan 0.1 each; the contents' hash 0.31 (an option: file size and
      time instead, as link.exe; not taken without the user);
    - type records gathered only for the objects not copied (0.9 s);
    - the fuzzer: a link killed mid-update leaving a PDB the next link
      reads or replaces;
    - x86: modules aren't copied (their FRAMEDATA, the DBI's new FPO,
      is made each link from the relocated debug sections); carrying it
      over would let them be.

- **`hexcavator diff`, what's still to do.**
  - Bytes that don't decode as instructions are compared as bytes, a
    field's width at a time. Comparing for equivalence, so is x86's
    (32-bit) code, and identical bytes are taken as the same: an
    instruction that refers to the same address in both images is not
    checked for what each image has there (the data parts tell).
  - With map-only names, statics one map lists and the other doesn't
    become "only in a"; functions without exception data are bounded by
    the next name either image has.
  - PDBs: symbol kinds the decoder doesn't model are compared as bytes
    (but S_CALLEES, S_CALLERS, S_INLINEES, S_HEAPALLOCSITE,
    S_CALLSITEINFO, and S_FILESTATIC have their indices mapped);
    LF_UDT_MOD_SRC_LINE's file is compared as its string and its module
    by name. The debug header's streams are compared (FPO and FrameData
    by the function each is for, OMAP, the section headers), but the
    exception, fixup, token/RID, xdata, and pdata streams, and
    `/LinkInfo`, only as bytes.
  - DWARF: an index only one image has isn't compared with the units
    (the output says so), nor are GDB's (`.gdb_index`), nor a debug map's
    objects' indexes. Where only
    one image names what is at an address, how many weren't compared is
    said, not which.
  - link.exe's own PDBs differ from one `/Brepro` link of the same inputs
    to the next (same GUID): which module's copy of a type
    `LF_UDT_MOD_SRC_LINE` names, and which copy of a type S_UDT names. A
    turbonop-link PDB should be compared knowing that. (compare-images now
    compares those picks by what they say: the globals' and every
    module's top-level S_UDT and S_CONSTANT as one set, tag-blind; a
    UDT's source line in the same header file, or one line in common,
    as a pick.)
  - compare-images on thread-local variables: `S_GTHREAD32` and
    `S_LTHREAD32` (`_Init_thread_epoch`, `PrettyStackTraceHead`) differ
    between an original and a folded llvm-nm link, and with them their
    modules' own records (`Parallel.cpp.obj`, `PrettyStackTrace.cpp.obj`,
    `TimeProfiler.cpp.obj`): likely their `.tls` offsets aren't named
    through the image as other addresses are. Find out, and compare them
    by what they name.

- **One site for every tool's web version.** GitHub Pages has one site per
  repository, and a deploy replaces all of it: hexcavator's release
  deploys `/hexcavator/` (and a root that sends visitors there). Once a
  second tool has a web version, assemble the site from each tool's
  latest release (its site as a release asset) in one workflow, so that
  no tool's release removes another's.
- **A release workflow for each tool.** `<tool>-release.yml` on
  `<tool>-v*` tags, signing through the shared actions
  (`.github/actions/sign-windows`, `sign-macos`), with the release
  environment's tag rule allowing its tags.
- **macOS Intel until its runner goes.** `x86_64-apple-darwin` is built on
  `macos-15-intel`, GitHub's last Intel macOS image (said to go around
  August 2027); macOS Tahoe 26 is the last macOS for Intel Macs, and Rust
  made the target Tier 2 in 1.90. When the runner goes, drop the build
  (or cross-compile it from Apple silicon, untested).
- **hexcavator on crates.io.** `cargo binstall hexcavator` finds the crate
  on crates.io (its metadata names the release's programs); until it is
  published there (and with it every `turbonop-*` crate it depends on),
  `cargo binstall --git https://github.com/turbonop/turbonop-utilities
  hexcavator` reads it from the repository.
- **Packages where they fit.** GitHub Packages holds container images and
  npm, NuGet, and Maven packages, not programs: a container image of
  hexcavator; the web version as an npm package.
- **winget's token.** Microsoft's enterprise, which owns
  `microsoft/winget-pkgs`, refuses classic tokens that live more than 8
  days, and a fine-grained token can't open a pull request on another
  owner's repository: each release needs a fresh classic token
  (`public_repo`, 7 days) in `WINGET_TOKEN`, or its winget job fails
  (rerun it with `hexcavator-winget.yml` by hand). Find a way that doesn't
  need a person each release: a GitHub App's token, if the enterprise
  takes one.
- **musl's speed.** With mimalloc in musl's allocator's place, the test
  suite still runs about four times as long under musl as under glibc
  (35 s against 9 s, in WSL): musl's `memcpy`, `memchr`, and string
  functions are simple loops. Measure where the time goes; what's fast
  enough to ship in the static Linux build matters more than the tests.

## Dump Analyzer

A post-mortem debugger for Windows, Linux, and macOS crash dumps
(minidumps and core files) that replaces WinDbg for dumps: `apps/dump-analyzer`
(the command line, `serve`, `mcp`), `editors/vscode/dump-analyzer` (the
"Dump Analyzer" extension), and `crates/debugger/*`. The plan, its
decisions, and its status table are in `docs/dump-analyzer.md`. Neither
the app nor the extension is released: publishing is a step of its own,
when they're ready. What's left:

- **Where to pick up.** Everything through the first "how did we get
  here" (x86-64) is merged; the next big step is the IR and its
  lifters, then the corpus run below. Fixtures are rebuilt by
  `tools/minidump/make.cmd x64|x86` (Windows, in the repository's
  `target` directory so no other path lands in them) and
  `tools/coredump/make.sh` (Linux, in WSL); their oracles' output
  (`cdb.txt`, `dv.txt`, `gdb.txt`) sits beside them. Not yet run: the
  nightly exhaustive ARM64 access test on the merged code.
- **Release.** `dump-analyzer-release.yml` on `dump-analyzer-v*` tags (its
  builds, signing, and VSIX packaging, as hexcavator's), and the
  Marketplace's listing for `turbonop.dump-analyzer`.
- **Checked against the corpus.** Stacks and locals on every Windows and
  Linux dump in `hexcavator-private`, against DbgEng, minidump-stackwalk,
  and gdb. Fetching measured there: cold, the first open of the test
  dumps took 43 s (x64) and 168 s (x86) once, warm 0.4 s and 2 s; find
  where the cold time goes (first reads of big system PDBs?) and make it
  fast.
- **Frames.** Windows ARM64 dumps (no fixture yet: cl can build one, but
  only an ARM64 machine runs it); macOS's `_sigtramp`; x86 frames by
  FrameData programs that read `$T0` from a register the walk doesn't
  know. x86 symbols show decorated (`@BaseThreadInitThunk@12`).
- **Values.** x86's virtual frame (`$T0`: the unwinder computes it, and
  doesn't say), TLS, implicit pointers, DWARF's typed operations, NatVis,
  and a value whose pieces are partly available (all or nothing now).
- **Sessions.** `dump-analyzer serve` keeps every dump it opens for its
  life (a session's parts borrow from one another): free them, without
  `unsafe` (owning the parts differently).
- **The extension.** The web host's debug-UI shim (its panes, for the web
  version); a disassembly view with the dump's values beside the code
  (shared with hexcavator's); `paths` and `reconstruct` in the UI, not
  only the debug console.
- **The IR and its lifters.** `turbonop-ir`, and x64 and ARM64 lifters for
  the instructions compilers emit, tested on real CPUs (the access data,
  done for both, gives their write sets).
- **How did we get here.** Now: branches decided by control flow, or by
  the flags' operands where their values survive to the PC, on x86-64.
  Left: values computed from others (the IR's symbolic execution and a
  solver), memory operands past stores that can't alias, the dead
  stack's evidence below the stack pointer, outer frames' stale return
  addresses, ARM64, likely (heuristic) claims beside certain ones, and
  ground truth from TTD and single-step traces.
- **macOS and iOS.** The dyld shared cache; real Mach-O core files and
  Crashpad dumps on a rented Mac VM, with lldb as the oracle (and which
  byte order Crashpad's and Breakpad's Mach-O UUIDs are in: Crashpad's
  is assumed).
- **Instruction access data's questions.** Should `syscall`-like
  instructions write every register (now), or only what each OS's ABI
  lets the kernel? Should `rep` string instructions' memory be their
  whole range (rCX elements)? ARM64's memory accesses have no size yet,
  and MSR SVCR and SMSTART's operands don't decode.
- **SLEIGH, then the decompiler.** Ghidra's, ported.
## Procupine

- **CI's macOS jobs don't start.** They fail to start (seen 2026-12-23; why
  isn't known). Until that is looked into, they are optional: nothing waits
  for them.
- **The extension's server test on macOS.** On CI's macOS runner,
  `editors/vscode/procupine/test/server.test.js` waited 20 s for a sample
  event that never came, though `apps/procupine/tests/serve.rs` (the same
  watch, kill and end, from Rust) passes there. The test says which wait
  timed out, the last events, and procupine's stderr; its live part is
  skipped on macOS until that's found and fixed.
- **The system's CPU on macOS.** In `turbonop-process`'s live
  `cpu_usage` test on CI's macOS runner, the system's CPU share over a
  300 ms busy loop was once 0 (this process's own share was right): the
  `host_statistics` load ticks, unchanged or misread. That check is
  skipped on macOS (`crates/system/process/tests/live.rs`) until fixed.
- **A release.** `procupine-release.yml` on `procupine-v*` tags, as
  hexcavator's: signed binaries for each platform, the extension packaged
  per platform with `bin/procupine`, its licenses test and third-party
  notices (serde_json, mimalloc, libc, rustc-hash).
- **An elevated helper.** Without administrator rights (root), other
  users' processes show less and can't be acted on. A second `procupine
  serve`, started elevated on request (UAC on Windows, `pkexec` on Linux,
  an authorization prompt on macOS), that the extension talks to over a
  pipe only it may open.
- **Details on demand.** For the selected process: its modules (DLLs,
  shared libraries), threads (with stacks, symbolized by
  `turbonop-symbolize`), handles and open files, environment, memory
  regions, and network connections. On Windows, its image's version
  information (description, company) from `turbonop-pe-image`, as Process
  Explorer's Description and Company columns.
- **Finding a handle or module** across every process (Process
  Explorer's Find), on every core.
- **Lifetimes.** Processes too short-lived for a sample, from the
  system's own events (ETW's kernel process provider, Linux's process
  connector, macOS's `kqueue`): a timeline of every process that started
  and exited.
- **More counters:** GPU use (D3DKMT on Windows), per-process network
  bytes, Linux's cgroups and namespaces (which container), Windows' job
  objects, services' names for svchost.
- **macOS, run.** The collector is built and its parsing tested on every
  platform, and CI runs its live tests on macOS; it hasn't been used by a
  person on a Mac.

## Stackrabbit

The trace viewer (`apps/stackrabbit`, `editors/vscode/stackrabbit`). The
plan, the decisions behind it, and where the work stands are in
[docs/stackrabbit](docs/stackrabbit/README.md). Nothing is published
until the extension is mostly done. What's left, roughly in order:

- **Trees in 50 ms** on the big build traces (0.29 s on l01, measured on
  a busy machine): build them from the stack trie, not each stack's
  frames. `loops` (time by loop) costs a whole `functions` pass, 0.35 s
  on l01, and gets faster with it.
- **Import and reopen** budgets on s04 (6.9 GB): 14 s to import now.
- **Saved names for every image**: images named from their own files
  (DWARF, exports) are not saved in `.hxsyms` yet, only PDBs' tables.
- **One set of parallel helpers**: Stackrabbit's `on_every_core` and
  friends against `turbonop-par`.
- **WPA filters and regions left**: the sampled CPU table's DPC/ISR
  column, Disk's Init Time, filters on Regions; regions by Duration,
  endpoints, Parent, SelfNest and Filter.
- **Differences from WPA still open**: Idle's sample weight (WPA counts
  time no sample covers as Idle); DPC/ISR runs of KMDF drivers (WPA
  credits the client driver, Stackrabbit names the framework); WPA leaves
  out each processor's first DPC/ISR run; WPA's CPU Frequency shows
  nominal speeds (Power event 51). GPU and Frequency have no comparison:
  no built-in profile has the columns. Context switch version 5's last 4
  bytes are still unnamed (8c9fa26 says what they are not).
- **Re-record l03 and l04**: neither contains a build (cargo failed at
  once), which is why they have almost no stacks. Delete both, then run
  `record-corpus.cmd large` as administrator.
- **M5 tables left**: hardware counters (PMC samples); then TCP/IP, UI
  delays, boot phases, working sets, battery and energy. Each needs a new
  recording.
- **M6, the Profile Explorer ideas, left**: source servers and
  SourceLink; annotations by call path or thread; time per branch arm
  (needs LBR or branch counters: samples alone can't say which way a
  branch went). Gap: no end-to-end engine test of `assembly` (it needs a trace naming an image file that
  is here: patch a synthetic trace's image path, size and timestamp to
  testdata's lines.exe).
- **Robustness**: fuzz the index, saved names and WPA
  profiles; peak memory on the largest traces; 32-bit, ARM64 and
  unmerged traces end to end; the Edge harness on corpus traces, not only
  synthetic ones.
- **Release (M7)**: a `stackrabbit-release.yml` and VSIX packaging. The
  Marketplace publisher is `turbonop`; the name isn't final.

## Every format alike

Every command and analysis should work the same, and as well, on PE,
ELF, Mach-O, and WebAssembly, with a PDB or DWARF. What's left:

- **MIPS16.** MIPS16 code isn't decoded: LLVM's disassembler has no
  decoder for it to generate one from (its records encode MIPS16, for
  clang's `-mips16`, but no decoder tables), nor llvm-objdump text to
  test one against. What's left is a decoder written from the MIPS16e
  specification, tested against clang's own MIPS16 output (`-mips16 -S`
  against `-c`).

- **Object files' references.** Placed objects
  are compared with a linker's output byte for byte for ELF only
  (`turbonop-object-placed`); COFF's and Mach-O's relocations are checked
  against `llvm-objdump -r`.

## Instruction sets alike

Every decoder is on `turbonop-isa`'s interface (docs/isa.md), so that tools
are written once over any instruction set. Left, in this order (the review
of 2026-11-28):

1. **PC-relative addresses.** PowerPC's `paddis` (how its immediate is shifted, confirmed against the ISA
   book, then typed); and addresses on 32-bit targets wrap at 32 bits
   nowhere (targets, PC-relative addresses): an `Isa`'s address width,
   asked once, so that tools don't each mask.
2. **What an instruction computes** (`turbonop_isa::Assignments`):
   `turbonop-fingerprint` over it, as `turbonop-xref`'s sweep is, and
   wider coverage (PowerPC's rotates, x86's shifts and `movzx` of a
   register).
3. **`turbonop-isa-any`, the right decoder made once, everywhere.**
   `turbonop-size`'s listings still make each instruction set's features
   themselves (`disasm.rs`: RISC-V's attributes, MIPS's flags).
4. **xref's sweep**, about 15% slower than the seven scanners it
   replaced (assignments, memory accesses, and sets per instruction).
5. **One API, the same names.** `flow(address)` alone (RISC-V's and
   PowerPC's take `&Features`: RISC-V's for a compressed form's
   expansion, PowerPC's for 32-bit targets' wrap) and `branch_target` a
   method in every crate; jump tables (`table_targets`) where an ISA has
   them.
6. **Provenance and evidence**: every instruction set's documentation
   names what it borrows from (LLVM, Arm's AARCHMRS, Intel's XED or
   its tables, objdump), its license, and its oracle, in an Evidence
   section as the formats' crates have (only MSIL's and WebAssembly's do).

Then, and in parallel where they don't touch the same files:

- **ARM64's formatter** should classify its tokens (`TokenKind`s, not one
  `Text` after the mnemonic).
- **ARM64's register accesses, faster.** `register_accesses` costs ~60
  ns an instruction (the write set alone, ~20): a table of each record's
  accesses, made as the tables are generated, would make it a lookup.
- **x86's MXCSR reads.** The access data has no MXCSR read (its rounding
  mode) for SSE and AVX floating-point arithmetic, nor writes of its
  sticky flags: `Attributes::FP_EXCEPTION` over-approximates (every
  instruction with an x87 or vector register) until it does.
- **RISC-V, MIPS, PowerPC, LoongArch' formatters.** MIPS's and PowerPC's
  still choose aliases by `match i.name()` (by opcode instead), and all
  write one `Text` token (tokens classified). The engine's own names
  (`Operand::Reg`/`Imm`) want their full names.
- **32-bit ARM**: the formatter's `field("Rn")` and its encodings' names as
  numbers; big-endian code (BE32) in listings.
- **The linker's stubs of 32-bit PowerPC**, which reach their slots from a
  register their callers set, are compared as changed when those moved.
- **WebAssembly and MSIL**: stack effects as a capability.
- **The tools, once**: `turbonop-size`'s listings and `hexcavator diff`
  each one generic path over the traits (their `match arch` gone), with
  one dispatch per buffer (`turbonop-isa-any`). Fingerprints' ARM64 shape
  still hashes encoding names' parts: an opcode's class (its encoding
  less its width) should be a generated number.
- **ARM64's compile time.** Its 8 MB of generated tables take 9 s to
  compile (a clean build's longest crate): a denser encoding (packed
  bytes, read by accessors) should be measured.

## Formats alike

Every format family is read and edited the same way, so that tools are
written once over any of them (the review of 2026-11-28, #130 to #144; the
checklist is docs/architecture-review.md). What its steps left, by their
numbers:

3. **The family layout.**
   - The flag sets are constants everywhere (COFF's
     `file_characteristics` and `section_characteristics`, ELF's
     `section_flags` and `segment_flags`, Mach-O's `header_flags`,
     `section_flags`, `segment_flags`), typed bit sets nowhere;
     relocation types and ELF's note types stay numbers (their meaning
     is the machine's, or the owner's).
   - CodeView's CPU for each machine (`CV_CFL_*`) is mapped in moduledef
     and the linker (five places), which formats can't take from
     `turbonop-codeview`.
4. **Readers alike.**
   - Kinds still numbers where their set is open or the owner's: PE's
     base relocation and debug directory types, ELF's note types,
     relocation types (typed bit sets for the flags, above).
   - The debugger, trace analysis, and stackrabbit read a universal
     file's host image (`AnyImage::parse`): their modules are a process's,
     which should say (the process's architecture).
5. **The common views.**
   - size's loader relocations (`relocations`: each table, its type names,
     its share) are the view's `pointer_slots` and the formats' tables read
     again; a view of the loader's relocations, typed (not the names as
     strings it keeps now), would serve it, the debugger, and hexcavator's
     `relocations`.
   - The object view's section kinds are its formats' flags read (code,
     data, read-only data, zero-fill, debug, linker information,
     metadata), not what each section's name says beyond them.
6. **Models alike.**
   - **One engine behind the driver.** The phases are alike in the three
     (read every member on every core, its units hashed; group by
     identity; decide; lay out synthesized members by the set of givers and
     environment; rewrite givers and synthesize on every core), and ELF's
     and Mach-O's deciders are near copies ("follows the ELF engine"):
     every definition of a unit's names a copy of it, the first definer
     without side effects under `preserve`, and a fixpoint over the names a
     unit calls that its member keeps. They differ in what would change
     outputs if merged: ELF hashes units in shards only where a key repeats
     and abandons the fold on any member's failure, Mach-O keeps a failing
     giver whole and drops only synthesized members' failures; Mach-O
     orders synthesized members by givers then first unit and salts its
     anchors, ELF by first unit; Mach-O's fixpoint also drops a group left
     with copies in one member. A shared `Unit` (key, hash, names, the
     names it calls, why it stays) and `decide`/`lay_out` over it, with
     each engine's order and failure rule as parameters, is the next step;
     COFF's decider (selection, select-any, locals, side tables, the member
     budget, precompiled types) stays its own above it. Each engine's
     `Output` and `Report` are still three: one `Output` of members as
     parts (COFF's skeleton with holes and ELF's `Written` are the same
     thing; Mach-O's are whole bytes) and one `Report` (ELF's and Mach-O's
     are nearly one) come with it.
   - **COFF's fold units are still found twice**: `coff::member` (on the
     zero-copy `ObjectFile`, for `turbonop-lib analyze`) and
     `coff::rewrite::units` (on the model, for folding). They differ:
     `member` analyzes members with sections it doesn't know (`units`
     passes them through), keeps `NODUPLICATES` and `NEWEST` leaders as
     units, keys environments by machine, `@feat.00`, and
     `/FAILIFMISMATCH` alone (`units` also by the other `@` markers,
     `S_COMPILE3`, and a `/Zi` type server), and hashes identities without
     the COMDAT checksum and with symbols named otherwise; so `analyze`'s
     estimates aren't of the units `rewrite` folds. One finder (`units`,
     `analyze` reading members as models) changes `turbonop-lib analyze`'s
     numbers, and its speed (a model per member): to measure.
   - The models' raw fields (`shndx`, `n_sect`, `symbolnum`, ELF's
     `link`/`info`) are numbers beside typed accessors; Mach-O's
     `move_sections` and the fold engines' internal indexes are `usize`.
   - Then ELF's and Mach-O's image models (PE's is in, #351).
7. **Archives over objects.**
   - **WebAssembly objects on the view**: `turbonop-wasm` reads their
     `linking` section's symbols (by kind and index, not by section), but
     there is no object view of them, and `llvm-ar`'s rules for them
     (`WasmObjectFile`'s flags) aren't modeled: `llvm-ar`'s index of a
     WebAssembly member is still refused ("not modeled").
   - The archive still names COFF's member kinds for the Microsoft dialect
     (coff-object's `ImportObject` and `LtcgObject`): an import object on
     the view (as LLVM's `COFFImportFile` is a symbolic file) would let the
     rules take it too. `lib.exe`'s rules for archiving import objects again
     (`archived_import_symbols`'s caller), the import descriptors' copies in
     `/<ECSYMBOLS>/`, and LTCG objects' IL symbols are still turbonop-lib's
     (`msvc/library.rs`): the last needs the demangler, a higher layer;
     `coff::Contents::reindex` lists import objects as `lib /DEF` does and
     refuses LTCG objects (`set_index` takes what a caller computes).
   - GNU `ar`'s empty index of Windows-triple bitcode needs the triple,
     which the view doesn't carry: `member_symbols` applies it,
     `object_symbols` over a view can't.
   - fold's ELF `Index` keeps view symbols with their names apart
     (`IndexSymbol::view`); an owned symbol in turbonop-object would serve
     it and other holders of symbols past their files.
   - Damaged members are read as the format crates read them: an ELF
     symbol table of an entry size larger than its class's is read at that
     stride and of a smaller one gives no symbols (the archive's reader
     refused both), and an unreadable member's error names what its reader
     says (`malformed: <what>`, which named the archive's own reads).
   - The `unix` and `coff` fronts still share helpers by `pub(crate)`
     items of `unix` (headers, padding, the layout's parts), which the
     dialects' modules use: a private `layout` module of the crate would
     hold them.
   - The object crates' tests read testdata's archives with
     turbonop-archive (dev-dependencies), which depends on them through
     object-any: a cycle cargo allows for tests, which the container as a
     crate of its own (below the object crates) would break.
8. **MSIL and LLVM IR under isa.**
   - **The instructions trait without bytes.** The smallest extension of
     turbonop-isa that would put the IR on the interface: the queries
     that need no bytes (`Instruction`, `Opcode`, `opcode`, `flow`,
     `table_targets`, `attributes`) in a supertrait of `Isa`, with a
     borrowed context (a generic associated `Context<'a>`: the decoded
     body), and a successor list in `ControlFlow`'s stead for an IR's
     terminators; every instruction set's impl splits in two. Then CFGs,
     call graphs, and fingerprints run on IR too.
   - MSIL's `Registers`, `Memory`, `Operands`, and `Assignments`: a stack
     machine's arguments and locals (up to 65,535 of each) as registers
     need a register set other than a `BitSet`; the evaluation stack has
     no names. (MSIL is in `turbonop-isa-any` as `Arch::Msil`, with
     WebAssembly, A32 and T32: decoding and encoding, not the other
     capabilities. An image's `Arch` doesn't say MSIL: a managed image's
     CLI header does.)
9. **Names.**
   - turbonop-image's `SymbolKind` (function, data, other) beside
     turbonop-object's (with sections, files, TLS, debug entries): one
     concept, two enums; merging them changes what image symbols say.
   - Outside the formats: `turbonop_dwarf::consts` (the DWARF crate's
     definitions, as PE's were), the demangler's `pub use bumpalo::Bump as
     Arena`.
   - Two `SectionNumber`s: the object view's (a section's number) and COFF
     model's (a symbol's section number field, with its special values);
     coff-object's view names the view's by its path.
10. **Evidence.**
    - ELF and Mach-O images have no model, so no round trip; their goldens
      are the readers' (elf-image's `readobj.rs`, macho-image's `tests/it`), not
      new ones: no new image fixtures (dynamic sections, versions, chained
      fixups) were built for this step.
    - The fixture scripts run in WSL by hand; tools/fixtures.py (Windows,
      R:) doesn't run them.
    - ELF's extended numbering has no golden (65,280 sections make a
      4 MB fixture): the unit tests build one.
    - `turbonop_elf::relocation_name` gives a 64-bit MIPS entry's type
      alone where llvm-readobj names all three (`R_MIPS_32/R_MIPS_NONE/...`).
    - Rustdoc's broken links (pre-existing): moduledef's
      `ModuleDefinition::directives`, pe-image's `ScopeTable`, clr's
      `<int32>`, msil's `MetadataNames` without its feature.
11. **Test layout.**
    - The linker's `config/tests.rs` (alone in `config/`) and its
      `tests/rules.rs` (a binary of its own): a sibling or `tests/it`, by
      what each reaches.
    - Many crates' unit-test binaries hold a few tests each: a crate whose
      tests could all be outside (`[lib] test = false`) would save a
      binary; not looked for beyond the moved files.

## Managed and other non-native binaries

(After the first release's other work: [docs/hexcavator-release.md](docs/hexcavator-release.md).)

Binary analysis and size analysis for code that runs on a virtual
machine, not only native images (PE, ELF, Mach-O) and WebAssembly:

- **.NET assemblies.** Every command that opens a program answers of them,
  from their metadata and portable PDB
  (`turbonop_debuginfo::clr_backend::ClrInfo`, a kind of `DebugInfo`), or
  says why it can't. Left:
  - **C++/CLI images** answer as native ones do, with their IL's methods and
    metadata beside (kind `il-code`). Not yet: the .NET types they define in
    `types` (its list is the PDB's); without the PDB, the functions that the
    `.pdata` and exports of the native code have.
  - **What trimming would remove** (`recommend`, by what an assembly's IL,
    signatures, and attributes name). Microsoft's ILLink takes away all of
    that of three programs, and more (`turbonop_references::trimming` says
    what). Not yet: where a `Type` goes, and what is asked of it, so that
    less is kept of a type that code takes the `Type` of; constants, and
    the branches they rule out; the saving's metadata rows and names; a
    composite image's native code; several assemblies followed together
    (each is by what the others name, used or not); names in XAML and
    descriptor files; and what of a program's types another assembly's
    interface has (every public virtual method of a type with one is taken
    to be used).
  - **What an assembly loads** (`deps` has its assemblies, framework, and
    P/Invokes' libraries). Not yet: satellite assemblies and netmodules;
    .NET's environment variables (`DOTNET_ROLL_FORWARD`,
    `DOTNET_ROOT`, startup hooks); names that IL loads (`Assembly.Load`,
    `NativeLibrary.Load`) for `--dynamic`; .NET's native libraries on Linux
    and macOS (its names there, `lib<name>.so`, are said not to be known);
    WinRT components' metadata (`.winmd`).
  - **Applications in one file** (`dotnet publish /p:PublishSingleFile=true`):
    `deps` of another system's host says only that it is one, and which path
    has the application's own answer. The sizes stop at each file:
    `hexcavator size app.exe!/app.dll` has what is in one.
  - **ReadyToRun, the rest** (its methods' native code, instantiations,
    import cells, fixups, and lists of what was inlined into which method
    are read, and its debug information): its garbage collection information,
    in a listing. A composite image's methods are named by their
    assembly and token (`[System.Linq]0x06000012`), but by `dump dotnet`,
    which reads the assemblies beside it for their names: the other commands
    could.
  - **Native AOT programs** (`turbonop-native-aot` reads the runtime's
    header, metadata, and tables; `turbonop_debuginfo::native_aot_backend`
    names their methods, types, and data as .NET does, with their PDB or
    without). Not yet: the names of types that the image keeps no metadata
    of (`types` has the compiler's: `S_P_CoreLib_System_...`); `types` of a
    program without a PDB, from the fields its metadata has; `size` of an ELF
    or Mach-O image, whose symbols are the symbol table's; and what a method
    table's interface dispatch map says. Checked with .NET 8's and 9's compilers' programs for Windows;
    those of .NET 10 and 11, and for other systems, are read as their
    sources write them, and no such program has been.
  - **Portable PDBs, what is read but not used**: `dynamic` locals' and
    tuples' names in a method's variables; a source file's hash, to say that
    the file on this machine is another; and other debug information's
    embedded sources (DWARF 5's `DW_LNCT_LLVM_source`).
  - **Windows PDBs of .NET code**: their lines and locals are read; not their
    constants (`S_MANCONSTANT`) and `using`s (`S_UNAMESPACE`).
  - **Custom attributes naming other assemblies' enums**: their
    underlying types are only known from those assemblies
    (`EnumTypes::add_assembly`); hexcavator should load the references it
    can find (int32 is assumed otherwise, as System.Reflection.Metadata's
    decoder does).
  - **Mixed images' other metadata**: native method bodies (code type
    native, not IL), field-kind stand-alone signatures; and
    edit-and-continue deltas (ENCLog, ENCMap applied).
- **Java and Android alike.** Class files, JARs, DEX files, and packages (APKs,
  app bundles, AARs, WARs, EARs, JMODs) are a kind of
  `DebugInfo` (`turbonop_debuginfo::bytecode_backend::BytecodeInfo`): every
  command that opens a program answers of them, or says why it can't.
- **Java.** (`turbonop-java` and `turbonop-zip` read class files and JARs.)
  Left:
  - **Bytecode on turbonop-isa**: `turbonop_java::bytecode` as a crate of
    its own under crates/isa, on turbonop-isa's interface, as MSIL's is
    (turbonop-msil).
  - **javap of other JDKs**: the renderer follows JDK 21's javap; JDK 22's
    (the java.lang.classfile rewrite) writes some attributes differently.
- **Android DEX files.** (`turbonop-dex` reads them.) Left:
  - **Signatures**: scheme v4's (a file beside the APK, `.idsig`), v3.2's;
    source stamps.
  - **Optimized formats**: odex/vdex/oat (ART's AOT output, ELF with
    `oatdata`), CompactDex (`cdex`); dexdump's `-l xml` and `-g` CFGs
    aren't needed.
  - **Hidden-API flag names beyond 0–7 and 15**: dexdump calls 8–14
    `UNSUPPORTED`; ours say `value-N` until ART's source says what they
    are.
- **Others to weigh:** Python bytecode (`.pyc`), Lua bytecode, BEAM
  (Erlang), and anything else with its own instruction set and metadata
  a user would want sized.

Each format alike, as native ones: `info`, `dump`, `symbols`,
disassembly, `size` with its findings, and the extension's pages.

## arm64e

- **hexcavator as arm64e.** macOS and iOS 26 run third-party arm64e
  programs (big apps, at least; command-line programs too, to be
  checked). Rust's `arm64e-apple-darwin` is a tier-3 target, not yet
  fully ABI-compatible with Apple's arm64e; build and ship one (a
  universal program with arm64) once it is tier 2, or sooner if it
  proves sound.

## ARM64

- **Unallocated PSTATE fields.** MSR (immediate) with a field no row
  names (`D503417F`: SVCR's with neither SM nor ZA) doesn't decode; LLVM
  writes it as the MSR (register) it would be with op0 0 (`msr
  S0_3_C4_C1_3, xzr`). Which to follow (dumpbin's golden words have
  none).
- **The fixes in `tools/arm64/extract.py`** (`FIXES`: BTI's, SMSTART's,
  and SMSTOP's operand) correct lines its reading of AARCHMRS writes
  wrong; when AARCHMRS is next read, see whether the reading of such
  rules (no encoded field; alternatives starting with a space) can be
  fixed itself.

## The web version

- **Faster reading by range.** A PDB is read by its streams in the
  browser (as a command asks for them), which keeps clang.exe's whole
  session within 4 GiB, but its reads go through the file system worker
  one at a time (FileReaderSync, then a copy into WebAssembly's memory):
  clang.exe's `types` takes 6 s, against 2.6 s with the PDB read whole.
  Reads on several workers at once, or a stream's blocks read ahead.
- **DWARF by range.** DWARF (an ELF or Mach-O file's, a dSYM's) is still
  read whole in the browser: its sections could be read as a PDB's
  streams are.

## LTCG objects

- **turbonop-lib's `/GL` index from the reader's rule.** `Globals::lib_listed`
  reproduces lib.exe's index exactly (443 objects, three architectures);
  turbonop-lib's `ltcg_symbols` (apps/turbonop-lib/src/msvc/library.rs) still uses
  its own heuristic (virtual members by demangling, data not referred to
  by inline functions) and could use it.
- **The IL, what isn't known** (docs/ltcg-il.md, "Not known"): the
  bytecode in `.cil$ex` (units are found by their opening, checked against
  `.cil$sy`'s count; decoding the operations would make that exact and
  give each function's calls and sizes), `.cil$gl`'s header and its 0x18
  records, `.cil$db` past its id lists, and the flag bits marked not known.
- **The back end's interface, the rest** (docs/turbonop-link-c2.md): the
  back-end switches each link option produces (the probe over a matrix
  of options), `CodeGen6`'s outputs, `SymType`'s values (1, 2, 4, 6 and
  8 seen), and what hands native objects to the back end.
- **`ltcg-drive`'s gaps.** Libraries' members (opened at their offset),
  incremental LTCG, and the written object's debug information
  (`LNK4255` for two objects).
- **`hexcavator vtables` without RTTI.** With RTTI, tables are found and
  bounded by their locators (a stripped PDB's lambdas' tables too);
  without it (`/GR-`: link.exe), a table of no known size is bounded by
  the next address code takes or data holds. A table no symbol names isn't
  listed: code takes the address of a hand-written table of functions
  alike, so it could only be said to be likely. And a table RTTI names is named in the
  demangler's long form (`` `int __cdecl main(int,char * *)'::`2'::<lambda_1> ``)
  where functions' names have the short one (`` `main'::`2'::<lambda_1> ``):
  its own class's slots aren't told from others' yet.

## LLVM bitcode

`turbonop-llvm-bitcode` reads the bitstream (any: IR, serialized diagnostics,
remarks; its dump is llvm-bcanalyzer's, byte for byte) and LLVM IR
modules, every instruction of every body, debug information's compile
units, files, and subprograms, and the `irsymtab`, in bitcode files and
embedded in objects and archives. `hexcavator info` describes a bitcode
file and an object's embedded bitcode, and every other command answers of a
bitcode file. What's left:

- **Bitcode in libraries and objects.** Every command reads a bitcode file,
  one in a library by its path, and a library whose objects are all bitcode.
  Of one that has native objects too, `size` counts its bitcode by function,
  and the other commands answer of the native objects. An object's `.llvmbc`
  opens by its path (`a.o!/.llvmbc`), and is one section to `size` of the
  object. A universal file's bitcode opens by an architecture's
  (`lib.a!/arm64`), not by `--arch`.
- **Symbols of inline assembly.** `irsymtab` has those that module-level
  assembly defines; without an assembler's view of it, `symbols` doesn't.
- **Summaries.** A module's summary for ThinLTO or full LTO is read and
  written as llvm-dis does, but for parameters' accesses (`params`) and
  memory profiles (`callsites`, `allocs`): a comment says how many of its
  records those are. Records before version 7 aren't read. Combined
  index files (`MODULE_STRTAB_BLOCK`, ThinLTO's `.thinlto.bc`) have no
  module, and aren't read.
- **LLVM's upgrades.** Old bitcode reads as it was written: what LLVM's
  reader rewrites on the way (debug intrinsics to debug records, an old
  `cmpxchg`'s implied `extractvalue`, constant expressions LLVM no longer
  has expanded into instructions, intrinsics' new signatures and
  attributes) isn't applied, so an old file's text isn't llvm-dis's, and
  nothing checks it. Once LLVM has upgraded them, its own test inputs' text
  is the same, but for one label's name in one of them (`llvm_test_inputs` in turbonop-llvm-ir's
  tests, run by hand; its Evidence section has the counts).
- **The module hash.** `MODULE_CODE_HASH` is read, not checked
  (llvm-bcanalyzer's `--check-hash`: SHA-1 of the string table and the
  module block).
- **Apple's bitcode bundles.** A linked Mach-O image's
  `__LLVM,__bundle` is a xar archive of its objects' bitcode: not read.

## Dependencies' unsafe code

- **An audit of all of it.** Our own crates deny `unsafe` but for a few
  audited places; what we depend on has more, some of it reached by files
  nobody vouches for. For each dependency: what `unsafe` is compiled on our
  targets (not only what is in its source), what it is for, and whether
  hostile input reaches it. Then keep it with a written reason, turn it off
  (a feature, a backend), replace it, or drop it. By a rough count in the
  source, of the cryptography `hybrid-array`, `block-buffer`, `zeroize`, and
  `crypto-bigint` have the most; `zeroize` wipes secrets, of which checking
  signatures has none. A check in CI should then keep the list from growing
  unseen.

## Speed

Every command should be as fast as the hardware allows (on clang.exe,
175 MB with a 1.1 GB PDB, as measured). What's left:

- **`hexcavator types` and `about`, slower than a week before**: the nightly
  benchmark of 2026-12-25 on hexcavator.exe has `types` at 734 ms from 248,
  and `about` at 989 ms from 653. (On the WebAssembly build both are faster.)
  To be profiled.
- **A program's symbols** (1.1 s under most commands on clang.exe): the
  PDB's symbols read (0.43 s, on every core), then named (0.15 s, on
  every core) and resolved (0.45 s); what is left is a few sequential
  steps of 50 ms each.

## Size

hexcavator itself has grown: 12.8 MB to 16.3 MB on Windows x64 from
0.0.7 to 0.0.10 (`hexcavator size -d crates,symbols` on each, with its
PDB), and 17.1 MB (glibc, dynamic) to 22.9 MB (musl, static) on Linux
x64. Where the 3.5 MB went:

- **The decoders' tables.** Their read-only data was 4.3 MB of the
  6.7 MB `.rdata` (16.8 MB in all, on 2026-11-25). The four TableGen
  decoders' (MIPS, PowerPC, RISC-V, LoongArch: 1.3 MB) are 315 KB
  smaller: buckets in one array with 16-bit starts (16 bytes a bucket
  before, and PowerPC's 4,096 64-bit ones held 105 entries), and an
  instruction's name and syntax one string (72 bytes an instruction
  before, 56 now). arm64's (2.0 MB) are 450 KB smaller: its 8,182
  encodings are 48 bytes, not 120 (names, `ne` pairs, conditions, and
  templates by index into shared tables). arm32's (690 KB) are 214 KB
  smaller the same way: names and templates in one string, features,
  aliases, operands, fields, and conditions by 16-bit index, and the
  buckets flat with 16-bit starts. What's left, the same way:
  - **arm64's other ~1 MB** (its symbols are 24 bytes now, not 168, and
    its templates' tokens 4, not 24: 597 KB): `SYSREGS` (44 KB), the
    32 KB `BUCKETS` (`&[u16]`s), `TOK_LISTS`' slices (16 bytes each),
    and its semantics and operand specs.
  - **arm32's rules** (`RULES`: `&str`s and slices of pairs of them, and
    their texts' and alternatives' `%{rule}` references, as templates'
    were before they became a character each) and its operand and field
    lists' `&str` names.
  - **x86's, 270 KB** (`ENTRIES`, 186 KB).
  - The TableGen decoders' instructions are still 56 bytes: an index
    into a string table, and into a table of operand lists, would make
    them about 24.
- **Generic code, about 1.15 MB**, counted to `core` (+668 KB), `std`
  (+306 KB), and `alloc` (+180 KB): our generics instantiated for each
  type, much of it likely `turbonop_par`'s (+111 KB itself, new)
  closures and sorts, a copy per caller. Which, by symbol; then fewer
  copies (a non-generic core taking `&dyn Fn`, as `map_range` could).
- **Features, about 0.5 MB**: the app (+178 KB), `turbonop_size`
  (+205 KB), `turbonop_debuginfo` (+85 KB), and the rest.
- **Base relocations, +88 KB**: more pointers in data (vtables, tables
  of strings).

## turbonop-lib

COFF is the supported, recommended format. ELF and Mach-O are kept in
full but are **experimental: a proof of concept, not profitable** (ELF
folding saves 1.0 to 2.4%; Mach-O folding makes archives 5.0% larger by
default; DWARF isn't per function as CodeView is). With no options,
every personality writes the replaced tool's archive, byte for byte, for
every format, permanently (the defaults test:
`apps/turbonop-lib/src/defaults.rs`, and CI's `turbonop-lib-defaults` job);
compaction is opt-in, with `compact` (the plan's "Settings").

- **Thin libraries: written, and verified.** Read since 2026-12-10 (both
  personalities, and turbonop-link: each member from its file), for
  Chromium, which builds every library thin. Not yet: writing them
  (`/llvmlibthin` is refused), and `turbonop-lib verify` of a thin
  library (it takes bytes, not paths: the regular library made of it is
  verified instead). Reference tools are no help (2026-12-10): `lib.exe`
  and `link.exe` can't read a thin library (LNK1107), `llvm-lib` crashes
  remaking one, and `lld-link /lib` crashes (Chromium's LLD 24) or indexes
  1 of 182 symbols (LLVM c74b358f44c3); worth an LLVM bug report, with the
  user's say.
- **clang-cl's `.llvm_addrsig` in folding.** Chromium's 2,176 `chrome.dll`
  libraries (2026-12-10, release, `symbol_level=2`, clang-cl): all remade
  and compacted, 9,276 MiB regular to 6,767 MiB compact (27% smaller,
  22 s on the ThreadRipper), but 3 folds fell back to unfolded when the
  self-check failed (`icui18n.lib`, litert's `litert_core.lib` and
  `tflite_framework_core.lib`): "side-table entries neither in their member
  nor in a synthesized member it anchors", each a `.llvm_addrsig` entry
  for a symbol that moved (`icui18n/winnmfmt.obj`: `__unnamed_4`). The
  address-significance table should follow its symbols as the other side
  tables do (or drop entries for folded-away copies, as lld-link ignores
  them for those).
- **Option parity across formats.** Every option is accepted in every
  personality, with the same names, but in the `ar`, `ranlib`, and
  `libtool` personalities (ELF and Mach-O) these don't do what they do
  for COFF yet:
  - `fold=select-any` (and so `pick`) and `locals=copy|merge`: errors
    ("isn't written for ELF yet", also said for Mach-O members);
  - `precomp`: an error (CodeView's only; DWARF has no counterpart yet);
  - `verify`, `strict`, `inject-failure`: accepted and ignored (no
    self-check in these personalities, so a failed fold isn't caught and
    written unfolded; `turbonop-lib verify` checks by hand);
  - `report=odr`, `extract-whole`, `diagnose`: accepted and ignored;
  - `debug-types` is Mach-O's only (ignored for COFF and ELF);
  - `compact` is `fold=identical` with the size guard on (no `precomp`).
  - COFF objects aren't folded there (one warning line, `strict` an
    error; since 2026-12-01, silent before): the COFF engine runs in the
    `lib` personality only. Wiring it into the `ar` personalities (with
    the `llvm-ar` COFF dialect's writer and index, `precomp`, the budget,
    and the self-check) would let `llvm-ar --compact` compact Rust
    `.rlib`s; today `turbonop-lib lib /TURBONOP:compact` does, and writes the
    same plain archive (turbonop-lib.md's "Rust's `.rlib` archives").
- **Rust `.rlib`s** (turbonop-lib.md's "Rust's `.rlib` archives",
  2026-12-01: windows-rs). Open:
  - `compact` saves 5.8% on Debug rlibs, all of it shared types: Rust's
    objects have almost no COMDATs (198 units in 67 rlibs, none folded).
    What else repeats across codegen units (local copies of inlined
    generics, their `.debug$S`) is unmeasured;
  - LTO builds' rlibs hold LLVM bitcode, passed through (nothing saved);
  - the windows-rs build here is 16 packages; the whole workspace, and
    rustc's `staticlib` and `-C prefer-dynamic` paths over compacted
    rlibs, weren't tried;
  - a check in CI that the `lib` personality writes an rlib rustc made
    back byte for byte (the defaults test has no rustc archive).
- **Sections of your own (`sections=`, the plan's "Sections of your
  own").** Open:
  - not tried on real ELF or Mach-O objects with sections of their own
    (the rules are applied and unit-tested through the COFF engine's
    tests only: ELF's C-identifier tables and Mach-O's unknown sections);
  - cl writes `/INCLUDE:<variable>` for each inline variable whose
    dynamic initializer `#pragma init_seg` puts in a section of the
    program's own, which gives the member side effects, so under
    `pull=preserve` the names it first defines don't fold. An `/INCLUDE`
    of a name the member defines itself loads nothing else; counting it
    as no side effect is likely safe but unmeasured;
  - `compare-images` pairs two `static` functions of one name and the
    same code from two objects (clang-cl's dynamic initializers of
    `static`s) by their lines' object, so after a fold moves their
    addresses lld-link `/OPT:NOREF` images "differ" in line blocks
    (`tools/turbonop-lib/sections/run.py`); likely a pairing to fix in
    compare-images, not shown.
- **Whether `--pull=relaxed` is still worth having**, for 0.2% more saving
  (the plan's "`--pull=relaxed` on LLVM").
- **`preserve` doesn't survive archiving a folded library with other
  inputs unfolded** (`lib.exe`, or turbonop-lib without `compact`): the
  synthesized members' definitions take the givers' aliases' index
  entries (the plan's "The alias technique"). Since the side-effects rule
  is gone, that can drop a member with initializers from a link. Options:
  find a giver record that `lib.exe` indexes as a definition and the
  linkers resolve as an alias; or have turbonop-lib's `lib` keep a folded
  input's index (no longer `lib.exe`'s bytes for such inputs).
- **The rest of phase 0 of [the plan](docs/turbonop-lib.md).**
  - Whether incremental linking uses `.chks64`: neither linker checks it
    in a full link.
  - Which sections of ASan and SanCov objects are per object.
  - Whether `/DEFAULTLIB` directives that differ from the rest of a
    library's count as side effects for `--pull=preserve`.
- **Side tables (2.3): what is untested.** A large `/guard:cf` library
  (the corpus is built without it); whether the EH continuation checks
  were enforced when `tools/turbonop-lib/tables` ran (CET shadow stacks); the
  ARM64 programs, linked but not run; `.voltbl` and `.retplne` from
  compilers other than cl 14.52.
- **Hardening (docs/turbonop-lib-guide.md).** Open:
  - the self-check (the plan's "The self-check") adds about 0.65-0.70x
    folding's CPU (`clangSema.lib`, `LLVMCore.lib`, loaded machine) and a
    quarter more peak working set. A third of its CPU is kernel time,
    mostly faulting in the mapping of the library just written
    (prefetching the view would need new unsafe FFI); the compare stage
    hashes names (interning names once per library would make its maps
    integer-keyed). Most of what it costs, with `verify=links` too, is
    reading the members and faulting in the written library; profile the
    read stage next;
  - **Bug: `verify=links` refuses 20 of MSVC 14.52's libraries that
    `verify=full` passes** (found in the formats review's step 6, e.g.
    `libcpmt.lib`): "moved COMDATs that no synthesized member holds (in
    their environment)", with `max-members` and without; those libraries
    are then written unfolded, with the warning. Likely `links`' check of
    which synthesized member holds a moved COMDAT keys environments
    otherwise than the fold does; not yet looked into;
  - **Bug: folding a `libtool`-made Mach-O archive with `turbonop-lib ar s`
    falls back** ("indexes not computed from their members"), while the
    builds' own archiver commands (`llvm-ar qc` then `llvm-ranlib`,
    `llvm-libtool-darwin -static`) fold the same members fine (found in
    step 6). The index check compares the archive's index with the one
    `llvm-ar`'s rules compute from the members, and `libtool`'s index is
    likely libtool's own (its order, or a member's symbols it lists
    otherwise); step 7's indexes from the members' views didn't change
    what is computed, so not fixed by it;
  - of the SDK's and MSVC's 477 ARM64 libraries archived again
    (`tools/turbonop-lib/corpus/rearchive.py`, the ThreadRipper's VS 2026
    Professional), 47 differ in bytes and 4 in
    messages only without `/MACHINE`, 63 and 44 with `/MACHINE:ARM64X`
    (the rest are lib.exe's bytes and messages);
    mostly libraries with ARM64EC objects beside ARM64 ones (lib.exe's
    LNK4006 between them, which members keep a name). Known in the
    fixtures: where an ARM64EC and an x64 import define one name in an EC
    archive, lib.exe sends `__imp_X` and `__auximpcopy_X` to the later
    (x64) one and warns about the other four (turbonop-lib: all to the first,
    no LNK4006 in `/<ECSYMBOLS>/`), and doesn't warn about x64 and ARM64
    descriptor objects' common names (turbonop-lib does). Not yet tested:
    whether any of it changes a link (link.exe on the differing pairs);
  - `turbonop-lib verify` (not the self-check, which skips index checks the
    original fails too) reports Microsoft's ARM64X libraries' EC
    definitions as missing from the index: it doesn't read
    `/<ECSYMBOLS>/`;
  - folding a folded library (the plan's "Folding a folded
    library"; `tools/turbonop-lib/refold/run.py`):
    a link of an old-form and a new-form library of the same code fails
    with lld-link (duplicate symbols; could the new form keep the name
    `__turbonop$alias`, as a NOLIBRARY weak external defaulting to
    `__ImageBase`? measure both linkers); `refold/run.py` fails on main
    too: link.exe's PDBs differ between links in UDTs' source lines (which
    cases, at random), and lld-link's clang-od `more` programs differ under
    /OPT:NOREF (every run); the inputs'
    precompiled-types members stay beside the new one, so combining
    folded libraries can grow them (drop an input's types member when
    every user of it in the library was absorbed, and teach `verify` that
    it may go); compare-images compares FH4 C++ EH tables'
    image-relative words (`$ip2state$`, `$stateUnwindMap$`) and `.pdata`
    COMDATs' as bytes, not by what they name, so any two links of code
    with them differ;
  - link.exe's incremental relink after a `/Yu` library member changes
    fails with lib.exe's library too (LNK1235; LNK1236 folded).
- **Phase 1: what is left of the writers.**
  - CodeView:
    rewriting a record whose binary annotations' file offsets change
    length (`remap` reports it; `annotations::rewrite_files` does the
    bytes), and the kinds whose layouts nobody documents (S_FRAMEREG,
    S_FASTLINK, S_GPROC32EX and the rest `symbol_refs` lists as unknown)
    if a compiler is found writing them.
  - `/DEF`: `lib.exe`'s ARM64EC hints (memory it
    didn't set: not reproducible); LLVM's demangler's `$$h` place for
    template and special C++ names; `/DEF` with `/GL` objects, and
    ARM64EC objects' exports (untested); and the `Hint on symbols that
    could potentially match` lines after LNK2001.
  - What `lib.exe` and link.exe do with `.def` values the import library
    doesn't show: `BASE`, `HEAPSIZE`, and `STACKSIZE` past 32 bits or
    negative (read as `strtoul` reads them; untested what the image
    gets).
  - The SDK's and MSVC's libraries whose index isn't computed from their
    members (103 of 1,851; see the plan's 1.2): the ARM64 CRT's EC
    symbols, and UCRT's members that win a name.
- **Why link.exe ended library sweeps early** with the anchors last (fixed
  by putting them first; see the plan's "The alias technique"): it
  reproduces with `LLVMObject.lib`'s `Error`, `Binary`, `ObjectFactory`,
  `Archive` and `SymbolicFile` members and `turbonop_lib197.obj` (anchored by
  `Binary` alone), and not without `Error`; hand-made objects of that shape
  (aliases, plain records, anchors, unresolved names) didn't. Knowing the
  rule would show whether some other shape of input can still end a sweep
  early.
- **Link equivalence (phase 2.6)**, in `turbonop-lib verify` and
  `turbonop-lib compare-images` (the plan's "The tools"):
  - compare-images on an ARM64 image (only synthesized instructions are
    tested; x86's code is decoded since raising 8.6.6);
  - the members each link loads, from `/VERBOSE` (the PDB's module list is
    compared now, which shows the same for loaded members);
  - the test programs' own test suites, linked against folded libraries;
  - `/<ECSYMBOLS>/` in verify; C13 subsections other than lines and
    inlinees (frame data, cross-scope imports and exports) in
    compare-images.
  - Rules the red-team pass (`image::tests::equiv`, on
    `tools/turbonop-lib/equiv`'s Debug fixture) left loose: an aligned RVA
    in data whose bytes are equal in both images isn't checked to name the
    same thing (only jump tables' entries are now); an equal 32-bit
    displacement `SECREL` (`/O2`'s `mov eax, [rcx+SECREL]`) isn't checked
    to name the same variable (only `mov r32, imm32` is); `$S<n>\0` at a
    string's start is masked in any data, a literal's too (its public
    still differs); a synthesized member's own module records
    (`S_OBJNAME`, `S_COMPILE3`) are compared with nothing.
  - **The proof run's relinks compare equivalent** (branch
    turbonop-lib-equiv; see the plan's "The tools" for the rules): llvm-objdump,
    clang, lld, and opt, relinked against the 205 folded libraries of the
    Debug /Z7 /RTC1 PCH build, link.exe /OPT:REF and NOREF, lld-link REF
    and NOREF, FULL and GHASH. Every failure was compare-images's own, or
    debug information of another translation unit's copy of a COMDAT
    (the code identical); none was a difference in a program. Open:
    - the other three programs against libraries refolded with the
      engine as of #88 (llvm-objdump's 33, refolded, are the same size as
      before and compare equivalent with both linkers, REF and NOREF);
    - the debugger sessions on a folded
      link (`proof/debug.py`);
    - which copy of a duplicate COMDAT a folded library makes the link
      keep differs from the original link's when the copies' debug
      information differs (another TU's lines for a compiler-generated
      function, its classes' implicit members, lambdas' tags, `/RTC1`
      temporaries' names): harmless to the program, visible in a
      debugger. The synthesized member could hold the first definer's
      copy where they differ, if that matches link.exe's pick often
      enough to matter (measure).
  - **Synthesized members and the PDB's module limit** (the plan's "The
    proof run"): without `--min-saving` (before #111), 50,951 in a Debug
    LLVM build, `clang.exe` loading 50,119 PDB modules, and link.exe's
    `/INCREMENTAL` link failing with LNK1140 (seven programs). The default
    `min-saving=4096` links them all. Left: link.exe's exact limits
    (incremental and not) on a synthetic library, and a guard that keeps
    a link's synthesized members well below them whatever the option.
  - The proof run (the plan's "The proof run"): each library archived alone
    (`proof.py archive-times`) for turbonop-lib's time against lib.exe's on a
    quiet machine; the proof again on ARM64 and x86 builds, `/Zi`, and
    clang-cl.
- **Phase 2.4's open ends** (folded units' CodeView, done for x64 MSVC
  and clang-cl).
  - `lib.exe` refuses two aliases of one name with
    different defaults (LNK1227); turbonop-lib's `lib` takes them.
  - Untested: x86 frame data and cross-scope imports and exports in a
    COMDAT's `.debug$S` (renumbered, but no compiler seen writing them
    there), `/Zi` objects in a link, and clang-cl's PCHs.
  - PDBs in `relink.py`'s matrix: `corpus/pdbcompare.py` compares them
    structurally (2.4's check); run it there too.
- **Synthesized members in a PDB (the plan's 2.7).** Each one a link loads
  is a module, an MSF stream of whole 4 KiB blocks: LLVM's Debug lld.pdb
  was 10.8% larger folded (21,410 members, 20,676 of them one block of
  356 bytes on average). `--min-saving` (default 4096) leaves members that
  save less unmade: +5.1% for 3% of the libraries' saving. The saving it
  counts is net, a proven lower bound (the plan's 2.8), and the size guard
  writes the unfolded library when a fold wouldn't be smaller. Open:
  - the accounting makes members again when one before them isn't kept
    (their names and anchors count the members before them): 28,089 in
    `build-z7`; the fold stage takes up to a third longer
    (`clangCodeGen.lib` 0.42 to 0.56 s, medians of 3 interleaved rounds),
    the whole run the same within the noise (`clangSema.lib` 3.04 to
    2.79 s, `clangAST.lib` 1.47 to 1.60 s). Patching a made member's name and anchor in place (both
    fixed-width but for the name's digits) would save it;
  - the bound leaves uncounted what a giver's string table loses beyond
    the names counted (LLVM's merged tables) and the members' locals
    absorbed under `--locals=copy` (up to 0.8% of a library's saving,
    `clangSema.lib`): count them;
  - `--min-saving` for ELF (none yet; the size guard covers whole
    archives) and Mach-O;
  - `--max-members=auto` (the plan's 2.9; `compact` implies it) folds to
    a budget of synthesized members by partial folds (a group into the
    member of a subset of its set; the rest keep their copies), exact: the
    members that save at least 256 KiB each, at most half the library's
    member count. On `build-z7` it adds 1,004 members (29,854 without a
    budget) for 64.7% of folding's saving. Merging members of different
    sets is shown unsafe (both linkers: an undefined reference, an extra
    member and its initializer, NOREF keeping the code, a member that no
    longer loads). Open:
    - the cap costs the largest libraries a few points (`clangSema.lib`
      75.0% kept with 44 members, 79.1% with 79 uncapped): revisit with
      the user;
    - the choice is greedy over the groups' sets and the 256 heaviest
      pairs' intersections; a better bound (an LP relaxation) would show
      what it leaves (doubling the candidates or the cost estimate changed
      `clangSema.lib`'s savings by under 0.1%);
    - weigh a member by how many links likely load it (its givers' count),
      as the PDB cost is per loaded member, not per library;
    - ELF and Mach-O have no `--max-members` (nor `--min-saving`);
    - the Threadripper's PCH build (289 libraries): the same measurements,
      and the proof run's test suites against `compact`'s fold;
  - anchors' publics (1.8 MB in lld.pdb): a shorter anchor name;
  - lld-link's import data differed (10 failures in `* Linker *`'s import
    pieces and `__imp_` slots) in the lld link with every member made
    (`--min-saving=0`, main's behavior), and not at 4096: find what it is
    (a compare-images gap, or a real difference in which imports a link
    has).
- **Phase 3: shared types** (the plan's "Phase 3 results"). Still open:
  - 3.5, `--precomp=clustered[=<n>]`: an option for its weight (16) and the numbers of
    groups tried; seeds that model real links (several members' closures
    at once) rather than one member's; the same groups when a clustered
    library is compacted again; and its 0.1 to 0.25 s a library, mostly
    finding the first definers and closures again (reuse the engine's
    definers).
  - Folding's time against `lib.exe`'s on `build-z7`'s 20 largest
    libraries, measured again on a quiet machine (since 863ae3d6).
  - Prove `library` (part of `compact`) in more links: the test
    programs' own suites, clang-cl's PCHs, `/Zi` neighbors, ARM64 and
    x86 objects (all untested), and incremental linking with the kept
    `.chks64` (0 for changed sections; untested).
  - The analyzer's projection for PCH builds: it counts users of a PCH in
    another library as sharing (3.1 GiB projected on `build-z7`, 1.16
    GiB made). Project what the engine does: through in-library PCH
    objects' records, and not for users of other libraries' PCHs.
  - Users of a PCH in another library keep their types (most of what
    `build-z7` doesn't save) unless `pch=` names its PCH object (3.6,
    done). Without it, a precompiled-types member that itself names their
    PCH might let them share; likely not readable by lld-link (it reads
    `.debug$P` as plain records). Spike it with both linkers before
    writing anything.
  - `pch=` (3.6) follow-ups:
    - Folding's gain in a PCH object's weighing is an upper bound: it
      doesn't know what `--max-members` and `--min-saving` will leave
      unmade (under `compact`'s budget, a PCH object whose types alone
      don't pay can be taken for folding that then doesn't happen; the
      size guard still holds the library). Weigh folding with the budget's
      choice, or count it only once the members are chosen.
    - Each PCH object is weighed alone against none: what two PCHs'
      users would share with each other isn't counted (the estimate errs
      low), and weighing k objects plans the shared types k + 2 times.
      Try a greedy pass (all at once, then drop the worst) if libraries
      with many outside PCHs show up.
    - Not tried: clang-cl's PCH objects (`-Yc`) with `pch=`, ARM64 and x86,
      `/Zi` neighbors, and the clustered mode on a real build (the tests
      cover `library` and folding alone).
    - `verify=full`'s types check reads every member whose types changed
      (not only absorbed users): about 1.9 s of `clangSema.lib`'s 28 s on
      2 threads (the plan's 3.6); measure it again on a quiet machine.
  - An option for the threshold (`min`, 2 now). The PDB cost per link is
    measured (`corpus/linkcost.py`; lld-link only, 2 to 17% more TPI
    records with `library`); the analyzer could project it too.
  - Speed: finding the shared types is about 0.35 s of
    `clangCodeGen.lib`'s 1.6 s; rewritten members' `.debug$S` is copied
    twice (renumbered, then into the skeleton).
  - The PCH signature is 32 bits (the CodeView field's width), so two
    libraries' PCH members in one link can share one by chance (about
    n²/2³³ for n libraries). Measured (two libraries, the signature forced
    equal by a local patch): link.exe matches users by name and signature
    and links correctly (each function's locals have their own library's
    types); lld-link fails the link ("a PCH object with the same signature
    has already been provided"; it matches by signature alone, read in
    `lld/COFF/DebugTypes.cpp`). Two libraries whose shared records are
    the same get the same signature, name, and symbol: harmless with both
    (one PCH member loads). A signature of 0 isn't a way out (lld-link
    registers no PCH whose signature is 0). So the risk is a loud lld-link
    failure, never wrong debug information; not handled further.
- **Phase 4: less conservative folding** (the plan's "Phase 4 results").
  Still open:
  - Synthesized members that name a compiler PCH object's symbol for a
    member that didn't (a PCH user's copy of a unit non-users gave up too;
    phase 2.4's key is the survivor's): under `preserve`, a link loading
    such a member alone now loads the PCH object. `verify` reports it as
    expected (2 libraries of `build-z7`). Fix: key synthesized members by
    every giver's PCH, or keep a PCH user's copy out of non-users' groups.
  - `--locals=copy` folds no unit that reaches code outside COMDATs: LLVM's
    Debug build has no `/Gy`, so its `static` functions are there, and
    clang-cl puts each `static` function in a section of its own that
    isn't a COMDAT. Copying such a section whole (with its `.pdata` and
    `.xdata` entries) when it holds one function is the next step.
  - Local units that code which stays reaches are copied, not shared:
    giving them an external name in the synthesized member would let the
    members share one (and fold local units nothing that moves reaches).
  - Pieces are copied only for x64 and x86 relocations (their addends are
    read in place); ARM64's (PAGEBASE_REL21 with PAGEOFFSET_12A, and the
    rest) aren't read, so those units stay. Untested on x86 and ARM64
    objects of any compiler.
  - Under `preserve`, select-any requires every copy to refer to the same
    names; a survivor whose references are a subset of every copy's would
    be enough.
  - `--report odr` prints lines; a `--json` form, and an option to list
    only findings within one environment, if users want them.
  - lld-link's `.tls` is 8 bytes larger against folded libraries in
    `llvm-nm` (`/OPT:NOREF`, `build-z7`), with `--fold=identical` as with
    phase 4's modes: not explained yet.
- **Phase 6: ELF** (see the plan's "Phase 6 results"). Still open:
  - **DWARF (6.5)**: not read (the folded functions get none): 64-bit
    DWARF, REL machines (i386,
    ARM), compressed debug sections (`-gz`), or `DW_FORM_ref_addr` to
    another unit (`--stats` counts each). `.dwp` packages and type units
    (`-fdebug-types-section`, in COMDAT groups of their own, which stay)
    are untested. A synthesized member's DIEs are always the first
    member's copy; `witness.py` proves each description `compare-images`
    finds differing to be another unit's copy (the plan's 6.6). The images' DWARF grows
    about 2.4% (the givers' DIEs stay, and each synthesized member adds
    declarations and a line header): share line headers or declarations
    between a library's synthesized members (one unit per survivor
    member?), and measure what lld and mold then write. Untested: lldb
    (not installed), AArch64 objects.
  - `--pull=preserve` keeps the units whose first definer has side
    effects: on the gcc corpus, 344,949 copies, mostly LLVM's `cl::opt`
    initializers (`.init_array`), and with them (a unit naming what stays
    in its member stays too) 466,557 more. Find what an ELF link could
    keep loading them instead (there is no `NOLIBRARY`); and whether a
    synthesized member could keep a reference to a name that stays in
    its givers without mold taking it from another member.
  - `--locals=copy` and `merge` for ELF: references into `SHF_MERGE`
    sections (string literals) are content references the linker merges
    anyway, so copying the pieces is semantics-preserving; the main reason
    units stay ("reaches a local symbol outside it").
  - `.note.gnu.property` is in the environment key as bytes: merge it
    instead (AND-type properties by OR over a unit's copies, OR-type by
    AND), so objects with different `ISA_1_USED` notes fold together.
  - `--fold=select-any` for ELF.
  - ELF `verify` and `compare-images` (the plan's 6.4):
    the older folded index of 4 libraries of the gcc corpus listed 1 or 2
    empty names for a rewritten member with extended section numbering
    (`SLPVectorizer.cpp.o` of `libLLVMVectorize.a`); this build's output of
    all 265 verifies, but why the older one didn't isn't known. `compare-images`
    doesn't compare bytes outside sized symbols (string and constant
    pools, jump tables, `.gcc_except_table`: name them by content or by
    the references into them) and has decoded no ARM64 ELF image;
    `verify` leaves synthesized members' DWARF to `compare-images`.
    Content naming stops at a constant's end only for loads of a known
    size (the accessed bytes are compared, the plan's 6.7); an address
    taken (`lea`) still names its contents to 4096 bytes or a NUL
    (`SHF_MERGE` entry sizes are lost in the image).
  - Untested: REL machines (i386, ARM) and big-endian objects in a fold;
    AArch64, RISC-V, MIPS objects at all; GCC LTO objects and LLVM
    bitcode members (the `ar` personality refuses to index them); BSD
    archives from GNU `ar` (this binutils can't write them); thin archives
    and `--fold` (refused); `ar` on Windows hosts beyond the unit tests.
  - GNU `ar -M`'s `DIRECTORY`, `EXTRACT`, `LIST`, `VERBOSE`, and `FULLDIR`.
  - **Folding's speed** (the plan's 6.7 and 6.8): profiled and reworked
    (6.8); the gcc build's 20 largest libraries fold in 1.88× a Release
    `llvm-ar`'s time (3.46× before; clang build 2.72×, from 4.73×) and
    0.34× GNU `ar`'s; `libclangSema.a` in 1.40 to 1.59 s, from 2.94 to
    3.22 s (a quiet machine). The `relib.py` runs aren't quiet ones
    (another session's runs came and went; `llvm-ar`'s own times differ by
    40% between runs): measure them again when the machine is idle. Left:
    reading members is now the largest phase (every symbol and relocation
    parsed); `.debug_info` is still copied to apply its relocations to
    debug sections (reading through them needs the shared DWARF reader to
    read through relocations; reading the relocations in place by binary
    search was slower, 6.8); a unit's DIEs are walked on one thread;
    renumbering a rewritten member's relocations copies each relocation
    section; writing the archive (the kernel's copy, 0.25 to 0.6 s for
    1.4 GB) and freeing memory end each fold on one thread; minor page
    faults vary twofold from run to run. Other mimalloc options (arena
    eager commit, eager commit delay 0, no decommit on purge) showed
    nothing beyond the noise of a shared machine, so only the purge delay
    is set.
  - CREL objects are read, written, and folded (the plan's 6.7; LLVM's
    encoder reproduced byte for byte on clang's objects). Not handled: CREL
    without addends (the member passes through), CREL on MIPS64 (left as
    bytes, so the member passes through), and GNU ld, which refuses CREL
    (gold accepts it and applies none of its relocations). A synthesized
    member's DWARF relocations are RELA even when its units' are CREL.
- **Smaller ELF and Mach-O libraries beyond folding** (measured in the
  plan's "What else could make ELF and Mach-O libraries smaller"; tools in
  `tools/turbonop-lib/unix-size`). In order:
  1. **Fold members with compressed debug sections** (`-gz`,
     `-gz=zstd`). Today `fold::dwarf` refuses them ("compressed debug
     sections", `dwarf.rs`) and `verify`'s DWARF check skips them, so a
     build that already compresses gets no folding at all. Decompress
     (`turbonop-debuginfo`'s `decompress.rs`), fold, and write the
     synthesized members' and givers' debug sections compressed with the
     input's codec. About half an agent-day.
  2. **Recommend `-gz=zstd` in the guide** (clang 16+, gcc 13+ built
     with zstd): it gives item 3's saving at compile time.
  3. **Compressed `.debug_*` in members** (`SHF_COMPRESSED`, zstd by
     default, zlib as an option): 42.4% of the gcc corpus, 31.9% of
     clang's. GNU ld, gold, lld, mold, gdb, and binutils accept it, and
     links give byte-identical images. Only for builds that can't pass
     `-gz` (prebuilt third-party libraries), so low priority. Rewrite
     members as parts and compress on every core. About 1 agent-day.
  4. **Opt-in CREL** for lld and mold: another 21.6% and 16.6%. Never by
     default: GNU ld refuses it, and gold links a crashing program
     silently. Warn loudly. Clang writes it itself
     (`-Wa,--crel,--allow-experimental-crel`), so this too is only for
     builds that can't change their flags.
  5. **One tail-merged `.strtab` for GNU `as` objects** (section names
     in it): 2.6% of gcc's.
  6. **ELF givers' leftover DWARF pruned** (7.5's prune for ELF): about
     1.5% more than folding.
  7. **Duplicate DWARF type definitions removed across members** (a
     DWARF rewriter): ceiling 31.8% of gcc's subset, 5.5% of clang's;
     about 6.8% and 1% left after compression and CREL. Hard: types are
     DIEs inside each unit, so removing one re-encodes the unit (offsets,
     lengths, `.debug_str_offsets`, location and range lists,
     `.debug_names`, relocations); pointing into another member needs
     `DW_FORM_ref_addr` with a relocation, which compilers rarely write;
     the shared member needs a pull symbol (as the PCH symbol); ELF
     linkers don't merge types, so every consumer sees what we write; and
     it needs a DWARF equivalence check first (DWARF 4 and 5, split
     DWARF, gcc and clang).
  8. **Mach-O synthesized members' DWARF cut to the minimum**: about 1%
     of the arm64 corpus while staying correct for dsymutil (ceiling
     2.3%).
  9. **`--pull=preserve`'s side-effects rule dropped for ELF and Mach-O**,
     as it was for COFF (2026-11-30), if the alias technique (or an
     equivalent that keeps the index) carries over to their linkers.
  - Measured and left alone: Mach-O `__compact_unwind` (2.2%; only
    folding removes any); section headers, `.group`s, and the archive
    index (inherent to `-ffunction-sections` and COMDATs); CIEs, notes,
    and padding (under 0.1%).
  - Not worth building:
    - type units (a net loss even fully folded);
    - a cross-member `.debug_str`;
    - Mach-O compression (LLVM's Mach-O reader doesn't decompress).
  - Open: a dsymutil-safe deduplication of Mach-O type definitions
    (ceiling 39% of the arm64 corpus; unsolved: dsymutil keeps a
    definition only through its own object's live DIEs).
- **Plain archiving's speed (ELF and Mach-O; the plan's 7.7).** Mach-O's
  default is plain archiving, byte for byte `llvm-ar`'s and
  `llvm-libtool-darwin`'s (160 of 160 corpus archives), in 0.59 to 0.75×
  the Release tools' wall time (0.62 to 0.64× at `-j 1`). Left, if these
  formats matter again: the index stage (about 40 ms for `libLLVMCore.a`'s
  86 Mach-O members; on ELF, 1.74× `llvm-ar`'s CPU and more private
  memory on the clang build), threads that don't pay for plain archiving
  (more memory, no gain measured), mimalloc's 32 MiB at start (a
  single-architecture `llvm-ar` peaks at 10 MiB private, turbonop-lib 26 MiB);
  Apple's `libtool` format (`__.SYMDEF SORTED`) isn't written.
- **Phase 7: Mach-O** (see the plan's "Phase 7 results"). Still open:
  - **The size DWARF costs, and class versions** (7.6): by default
    (`--debug-types=complete`, 7.5's classes and dSYMs) the folded `llvm-ar`
    archives are still 5.0% larger (7.5: 5.9%). `--debug-types=shared`
    makes them 0.95% smaller, but which unit's version of a class template
    specialization dsymutil keeps changes: the corpus links have 70 to 133 definitions whose original contents
    (member lists) aren't in the folded dSYM (7.5: 21 to 38), and 4 to 6
    lost (7.5: 9 to 11). It is dsymutil's completeness cascade (a version
    is canonical only if complete, which depends on what earlier objects
    made canonical), not a rule a member's DWARF can follow; 7.4's whole
    classes changed versions too. Find whether lldb sees any difference
    (it merges a class's declarations by name); measure the versions a
    Mac build's dSYM has from build to build. Givers' classes hold only
    without `-dead_strip` (see `relink.py --dead-strip`'s results in the
    plan), and only when a giver loads the synthesized member. Making
    `shared` the default needs those answered.
  - **What's left of synthesized members' DWARF** (84 MB arm64 by
    default, 40 with `shared`; most of the rest of a synthesized member is its load
    commands and symbols): a unit with one code range could use
    `DW_AT_low_pc`/`DW_AT_high_pc` and no `__debug_ranges` (about 1.3 MB
    and a section header per member); `DW_FORM_ref2` in units under 64
    KiB.
  - **`compare-images` on the corpus links isn't clean** (see 7.4): code
    and data past a local constant that a sizeless symbol can't bound
    (2 to 24 per program; bound them by the dSYM's variables' types);
    `RTTIRoot::anchor`'s unwind encoding (0 in the original, not
    explained); 1 to 9 subprograms described by another unit's copy with
    other DIEs (spot-checked, not proven: write a Mach-O `witness.py`);
    type definitions only in the original and with other contents (see
    the first point).
  - **Speed**: 3.55× the real tools' time folding in 7.4 (0.82× without),
    and 7.5's pruning adds about a quarter more CPU (every giver's DWARF
    walked; lookups, strings, accelerator tables, a second cut); most
    of it rewriting givers (their whole DWARF read, line programs
    decoded and encoded again, every member written afresh) and building
    synthesized members' DWARF; `ranlib` after `ar qc` folds again.
  - **DWARF 5** (macOS 15 targets' default): givers with DWARF 5 lists,
    `__debug_aranges`, or several units are kept whole (their copies stay
    in synthesized members too, which is allowed); handle `__debug_rnglists`
    and `__debug_loclists`.
  - **lldb** isn't in this LLVM build: no debugger session was compared;
    Apple's accelerator tables aren't written for synthesized members.
  - **What keeps units from folding**: string literals and other
    `__cstring`/literal-section references (`l_.str`: `--locals=copy`
    for Mach-O); x86-64's local relocations (`L` labels), data in code,
    optimization hints (`-O2` arm64 objects have LOH: dropping the hints
    of moved code is allowed).
  - **x86-64's `__eh_frame` in links** grows by a CIE per synthesized
    member (ld64.lld keeps each object's CIEs while dropping FDEs of
    functions with compact unwind); FDEs are copied anyway (Apple's ld
    with `-keep_dwarf_unwind` keeps them).
  - **Apple's linkers** (ld64, ld-prime), Apple's `libtool`/`ranlib`
    (cctools: `__.SYMDEF SORTED`), and Apple's dsymutil were neither run
    nor read here: the loading-order argument is ld64.lld's. Check on a
    Mac: `ld -t` member order, `-why_load`, `dyld_info`, dsymutil, lldb,
    and running the programs.
  - `--pull=relaxed`, `--fold=select-any` and `--locals` for Mach-O;
    32-bit targets (i386, armv7, arm64_32: passed through); universal
    files with `--fold` (untested); `ar` (GNU) on Mach-O members (its index
    isn't modeled); `verify` doesn't read universal files.
- **COFF speed and memory (the plan's Phase 5, "Memory and many
  processes").** Left:
  - From the profile on the ThreadRipper (the plan's "Speed on a 16-core
    Threadripper"): on 32 threads, page faults and unmappings
    wait on the kernel's page-list and working-set locks (compaction uses
    2 to 3 times the CPU on 32 threads that it does on one, and doesn't get
    faster past 12 to 16). Measure again now that turbonop-par keeps its
    threads (and their heaps). Fewer fresh pages would help most: a
    smaller object model, the self-check reading the written library
    through the views it was written by rather than mapping it again.
  - mimalloc commits the main thread's first segment whole (32 MiB) during
    its own process start, before any initializer of turbonop-lib's can turn
    eager commit off (tried `.CRT$XCU`, `XCB`, `XIAA`); only
    `MIMALLOC_EAGER_COMMIT=0` or building mimalloc with
    `MI_DEFAULT_EAGER_COMMIT=0` (every binary of the workspace) avoids it.
    llvm-lib's peak commit is 2 MiB on a small library, turbonop-lib's 38.
  - The output's old file is deleted when the new one replaces it (0.1 s
    for a 1 GiB library, in a rebuild): could be renamed away first and
    deleted while the library is made.
  - Per-thread memory is still about 60 MiB a thread on clangSema.lib
    (from 91): the 8 largest members' objects at once, and what is made of
    them. Freed memory is reused across steps (mimalloc reclaims the
    exited threads' segments: with `MIMALLOC_MAX_SEGMENT_RECLAIM=0`,
    240 MiB more); what isn't reused is pages left part-used (purging at
    once, `MIMALLOC_PURGE_DELAY=0`: 330 MiB less commit, 23% more CPU).
    Left: a smaller object model (96 bytes a symbol, 128 a section, in
    `turbonop-coff-object`), writing members as they are made rather than holding
    them all (222 + 58 MiB on clangSema.lib).
  - Slots for the `ar` and `libtool` personalities (only `lib` takes them).
- **The analyzer's speed.** It reads 13.7 GiB in 14.7 s on 8 threads, and
  scales 3.2× from 1 thread to 8 on this PC. Its shards now read only
  their own units and records. Measure again, and profile with
  Stackrabbit.
- **compare-images on C++/WinRT** (`tools/turbonop-lib/winrt`, the plan's
  "C++/WinRT"): compact links it can't prove equivalent, though they run
  and hexcavator finds their functions and data the same by name. Each
  class a false positive so far, none reduced to a fixture yet:
  - UDTs' source lines from unchanged CRT modules (`_LARGE_INTEGER`:
    winnt.h in one, ntdef.h in the other; `__crt_seh_guarded_call<int>`):
    link.exe picks another module's `LF_UDT_MOD_SRC_LINE` once the types
    come from a precompiled-types member;
  - RTTI's base class arrays "naming other" descriptors (every vftable's
    complete object locator, hierarchy, and base classes walked in both
    images of `threading`: the same);
  - line blocks naming the same header in another directory (composition's
    client and component use two cppwinrt outputs, identical files);
  - `std::vector<...>::_Emplace_reallocate` and other procedures "whose
    symbols differ" (another client's copy kept: what differs?);
  - the ordinals fix (`name_by_content`) has no small fixture: the
    funclets one passes without it;
  - an RVA whose bytes read as text isn't taken for one: in an image
    under 0x8000 bytes, most of `.text`'s (the funclets fixture links with
    `/ALIGN:0x40000` for that).
- **hexcavator diff on folded layouts** (`-only functions,data`, the C++/WinRT
  run's second opinion): a switch's jump table of image-relative offsets
  differs when its function moved; data at the end of `.data` without
  file bytes differs from the same zeros with them.

## turbonop-link

[What it is](docs/turbonop-link.md), and
[link.exe's rules](docs/link-exe/README.md). What links so far: C and C++ with every
CRT, DLLs and import libraries, resources, delay loading, `/DEBUG` (the
PDB), LLVM's `llvm-tblgen`. Byte for byte link.exe's images (time stamps
aside): C and C++ with the dynamic, static, and debug CRTs, a DLL with
exports (and its x64 import library, byte for byte, and export object),
delay loading, resources; with `/DEBUG /INCREMENTAL:NO`, the
same but for the PDB's GUID, age, and name.

- **ARM64, the rest** (docs/link-exe/arm64.md; plain ARM64 links
  byte for byte: C, C++, DLLs, `/DEBUG`, delay loading). Left:
  - Range-extension thunks: islands' `* Linker *` contributions in the
    PDB (as for the `/DEBUG` room); an island between code sections of
    different output sections or groups of other alignments isn't
    measured.
  - Range-extension thunks in the FIXUP stream and the PDB (found by
    raising 8.6.4, testdata/raise-image/thunk-arm64-tnl.exe against
    thunk-arm64.exe): link.exe lists each thunk's `ADRP` and `ADD`
    (PAGEBASE_REL21, PAGEOFFSET_12A, to its target) and a branch through
    a thunk to the thunk; turbonop-link lists no thunk records and the
    branch to the final target. link.exe's `* Linker *` has an
    `S_TRAMPOLINE` (branch island) for each thunk, by target;
    turbonop-link's none. (turbonop-raise reads both and keeps each
    style when it rewrites a PDB.)
  - The PDB: `* Linker *` contributions for the `/DEBUG` room for thunks;
    the publics of assembler labels in code (flags 0 in link.exe's) and
    the `_$fo_default$` absolutes link.exe doesn't list.
  - x64: a `/DLL /NOENTRY` with `/GUARD:EHCONT` whose object's `.gehcont$y`
    lists a target in its kept `.text`: link.exe's image has no EH
    continuation table (its `.reloc`'s empty block all the same),
    turbonop-link's has one.
  - Rust: `aarch64-pc-windows-msvc` links of this repository's crates,
    replayed through both linkers.
- **x86, the rest** (docs/link-exe/x86.md; x86 links byte for
  byte: C, C++, SEH, TLS, DLLs, `/DEBUG`, delay loading, `/GUARD:CF`,
  exports, Rust). Left:
  - `TOKEN` relocations (CLR's): not supported.
  - A `.def`'s syntax error's wording: link.exe's `k.def(3) : fatal error
    LNK1118: syntax error in '1.0' statement`, turbonop-link's names the
    file only, with its own words (all machines).
  - The PDB: the same gaps as x64's (IPI's `LF_UDT_MOD_SRC_LINE`, named
    streams), and the new FPO's string offsets follow turbonop-link's
    `/names` order (logically the same).
  - `/TURBONOP:incremental` for x86 (x64's only); modules' frame data
    would need patching in the DBI.
- **ARM64EC and ARM64X images, and EBC's** (`/MACHINE`): refused as not
  supported yet.
- **Edits undone link in full** (2026-12-14, tests/it/relinked_programs.rs): a function,
  an object or a library's member added back after a patch removed it isn't
  patched: the last image's names still have it ("a name added that the
  last image defines"), or a library's member would be taken anew. Right,
  but slow, for what undoing an edit does.
- **ICF's leader among copies with and without `.chks64`** (found
  2026-12-05, cause found 2026-12-06). link.exe orders the copies of a
  section `/OPT:ICF` folds by the compiler's section checksums
  (`.chks64`), and, for a section of an object without one, by a value
  of its own: identical copies with checksums tie, and the first (as
  turbonop-link keeps) leads, but between copies with and without one the
  leader is either (a vtable's: the one without; a large class of unwind
  data's: the one with). turbonop-lib's synthesized members had none;
  now they have their givers' (and clang's images against compact
  libraries are link.exe's, with and without /DEBUG). Still differing:
  links mixing objects with `.chks64` (cl) and without (clang-cl, the
  assembler's, turbonop-lib's from givers without), whose leaders
  turbonop-link would need link.exe's own value to choose as it does.
  The repro tools (carving objects, moving sections and symbols): on the
  ThreadRipper in `X:\cl` (`vtreal.cmd`, `carve.py`, `cyc.py`).
- **Rust: the PDB, what's left** (measured again 2026-12-14 on procupine at
  opt-level 0 and turbonop-link's release link; the images are identical,
  with `/OPT:NOREF` appended too, and so are the counts of types and
  publics): the `Import:` modules below (3 and 6 fewer), more
  `LF_UDT_MOD_SRC_LINE` records (14 and 5,352) and a few more `S_UDT`
  globals (3 and 38) than link.exe's.
- **`/MAP`'s speed** (2026-12-15: the map now costs no measurable wall
  time). hexcavator's release link (`/DEBUG /OPT:REF,ICF`, a 36 MB map of
  134,000 lines), replayed on the laptop, medians of 15 interleaved runs:
  0.524 s with the map, 0.521 s without, 0.555 s before (link.exe 1.65 s);
  user CPU 1.27 s with or without it, 1.36 s before. The lines are
  formatted by hand (not `fmt`), names and origins borrowed, publics and
  statics ordered by small keys, and the map written to its temporary
  while the image and PDB are made; the end writes its header and renames
  it (4 ms, most of it replacing the last map). Left, if it ever shows:
  formatting straight into the file at known offsets on every core (no
  36 MB body in memory, its page faults, or the single-threaded write of
  it, 15 ms beside the PDB's work).
- **Speed and working set, what's left** (2026-12-05; see
  docs/turbonop-link-speed.md):
  - Without /DEBUG (1.75 s for clang; link.exe 9.5 s), the link is
    bound by its main thread. Resolve spends 0.33 s adding symbols (hash
    probes that miss the cache; `Global` is 56 bytes, so a hot/cold split
    or 48 bytes might help) and 0.23 s waiting on chains of library
    members, each a 0.7 ms parse that is mostly page faults. Layout's
    chunks hash each section's name serially (0.13 s; hashing in the
    parallel fates would help).
  - chrome.dll against turbonop-lib `compact` libraries (2026-12-12,
    ThreadRipper, warm cache): 15.68 s against lib.exe's libraries'
    15.57 s, the same commit. Compaction leaves the link little to skip:
    5.8% fewer sections (13.58M against 14.41M), 26% fewer type records,
    more members loaded (synthesized ones, 920 precompiled-types
    objects); about 20,000 of its 45,000 objects come from the command
    line, not libraries. ICF has the same 2.37M candidates (folding
    merges copies of one COMDAT, which resolution drops anyway). The
    headers' 20,069 users once cost 0.6 s of one thread's copying (fixed:
    shared, packed). Next: measure with a cold cache (where the smaller
    libraries should win), and on a build that takes more of its code
    from libraries; the type pipeline's parallel steps still crowd
    layout's (ICF) on the shared pool.
  - With /DEBUG the types are the critical path: the write waits about
    0.4 s for them. Moving work earlier, into resolve, only moved the
    contention (see "Tried, and not kept").
  - Peak working set (longer term; 2026-12-06): 12.57 GB for /Z7 clang
    against compact libraries (link.exe 15.3 GB), after #258 freed the
    merge's hashes shard by shard. Peak live memory is only 4.58 GB:
    private (7.2 to 7.8 GB) is mostly what mimalloc keeps (purge delay -1,
    `for_batch_work`); a 10 ms purge delay gives 10.94 GB but 7.61 s
    against 5.90. The thread count barely matters (8 to 64 threads: 11.9
    to 12.7 GB), so per-thread heaps aren't it. What's left, measured with
    the allocation profile (local branch `TEMP-alloc-profile`, never
    merged: allocations of 1 MiB or more with their stacks): about 2.5 GB
    of the peak is allocations under 1 MiB, in the PDB stages; the
    largest are the merge's `finish_with` closure (428 MB), the image (167
    MB), `TypeLookups::filtered` (153 MB) and `Image::relocated` (152 MB).
    Ideas: fewer and smaller small allocations in the PDB stages; the
    merge's per-record state (a u128 hash, flags, a bin entry, an index:
    25 to 45 bytes for each of about 60 million input records); trimming
    input pages from the working set once their last use is past
    (`VirtualUnlock` of unlocked pages drops them; re-touching them costs
    soft faults). Tried and not kept: packed record offsets (see
    docs/turbonop-link-speed.md).
- **`/DEBUGTYPE:PDATA` in a patch relink:** the patch would remake the
  PDB's copies of the function table and unwind data (a relink now links
  in full). Also `/DEBUGTYPE:FIXUP`'s order of objects, if anything
  needs link.exe's.
- **Odd images, the rest** (measured 2026-12-13, x64):
  - Every import of a `/DELAYLOAD` DLL discarded by `/OPT:REF`: link.exe
    makes a `.reloc` section with one empty block, and its `coffgrp` debug
    data is 4 bytes longer; turbonop-link does neither.
  - On purpose: `/DELAYLOAD` of two DLLs whose names differ only in case
    (`foo.dll`, `FOO.dll`) is one descriptor in link.exe's, whose name
    table has only the first one's imports; two, with all of them, in
    turbonop-link's.
  - `/WHOLEARCHIVE` of an import library nothing refers to: link.exe keeps
    the DLL's descriptor, with no imports (so Windows loads it), and no
    null descriptor's group (`.idata$3`) after it; turbonop-link drops it.
  - `/MERGE:.rdata=.tls /MERGE:.tls=.foo`: an image (with LNK4078) in
    link.exe; LNK1145 in turbonop-link.
  - ARM64, `/MERGE:.rdata=.text` (with `/OPT:REF`): link.exe rounds the
    section's virtual size up to 4 bytes (and the last group's); without
    `/OPT:REF`, or with only other sections merged into the code, it
    doesn't, as turbonop-link never does.
  - x86 with few relocations: link.exe's `.reloc` is padded with zeros to
    a provisional size in some layouts (`/FILEALIGN:8192`).
- **Not yet, for native x64 images:** `/GUARD:XFG`; `/INCREMENTAL`'s
  padding (it links fully),
  the rest of link.exe's messages' wording
  (checked: LNK2001, 2019, 2005, 1120, 1169, 1181, 4006, 4037, 4044, 4078,
  4088, "Creating library"; unresolved symbols' order and every referring
  object),
  long-form import objects (old `.idata$`
  members), `IMAGE_REL_AMD64_TOKEN` (CLR's: link.exe 14.52 crashes on
  it in a native link).
- **`/MERGE`, the rest** (the matrix of section kinds in the private
  data, `turbolink/merge/all.py`, is link.exe's for every pair):
  - Code in a section that isn't code (`/MERGE:.tls=.text` takes `.text`
    into `.rdata`, which stays read-only data): link.exe pads after the
    code with 0xCC (turbonop-link: zeros) and its `__guard_flags` is 0
    (turbonop-link: 0x100).
  - Sections of one name, other attributes (LNK4078) in a merge: only the
    first section of the name moves, as before; not checked against
    link.exe's merges.
- **The map's import `.debug$S` statics with `/DEBUG`:** link.exe's offset
  back from the end is larger than SizeOfImage by 0 to 0x14000 in Rust
  links (0x8000 in hexcavator's release link; more with more code).
  turbonop-link uses SizeOfImage, so those maps differ in those lines
  (the only map difference left in the Rust replays). Measured
  2026-12-09:
  - The offset is `.reloc`'s RVA plus a provisional size for `.reloc`,
    rounded up to a page: with `/FIXED` it is SizeOfImage exactly.
  - In the 19 Rust links, 2 bytes for each base relocation plus 10 for
    each page of the image fits. But in small DLLs, pages of `.bss`,
    `.data` or `.rdata` without relocations add nothing.
  - Varying only the number n of 8-byte pointers in a DLL's `.data`
    (one `.reloc` block per page), the step to the next page comes where
    2n + g > 4096. g lies in (48, 50] with 4 blocks, (568, 570] with 56,
    (1584, 1586] with 157, and about 3413 with 342 one-entry blocks.
    That is not linear in the final blocks, so the estimate probably
    comes from link.exe's provisional layout. Scripts: the ThreadRipper's
    Z:\jm\tmp\edge3.py, fit2.py, fit3.py.
- **Options' values, the rest** (docs/link-exe/messages.md; the probes are the session's scratch `opts\sweep.py`,
  `nums.py`, `edge.py`, `rng.py`):
  - `/INFERASANLIBS` (link.exe's LNK1394 when it can't find the ASAN
    libraries) and `/SECTION:x,R,ALIGN=n` with `/DRIVER` aren't probed.
  - `/VERBOSE` and `/TIME` print turbonop-link's own lines, not
    link.exe's.
- **Drivers and other subsystems, the rest** (docs/link-exe/image.md; the probes are the session's scratch `drv\drv2.py`,
  `sec.py`, `sec2.py`, `rsrc.py`, `ssv.py`, `ssv2.py`, `efi.py`; all
  else in them matches link.exe's bytes):
  - `/DRIVER` and `/KERNEL` turn function overrides on in link.exe 14.52
    (no option of its own does: `/FUNCTIONOVERRIDE` is LNK4044): a program
    with the CRT's `memcpy` gets `overrides.amd64.obj`, a `fothk` section
    (a page of thunks after the code), `_RDATA` and the override records in
    the dynamic relocations. turbonop-link keeps `f_$fo$` the image's base.
    (Nothing in the drivers tried has such names.)
- **Exports, the rest** (LNK4197, LNK4051, LNK1161, LNK1119, forwarders'
  LNK2001 are link.exe's):
  - link.exe's .def probes (218 cases, scratch `probe.py`) cover x64 DLLs
    only: check `NAME` for an EXE, x86's decorated names (`_f@4` with
    `/EXPORT:f`), and the `.def`'s `BASE=` against `/BASE`.
  - link.exe's "Hint on symbols that are defined and could potentially
    match" for unresolved symbols other than an export's `@` names
    (turbonop-link says it only for those).
  - Odd values: `/EXPORT:f,=` (link.exe exports `f,` wanting `=`?);
    LNK4051's rule for trailing empty fields is inferred from probes.
  - The map's statics for a forwarder (the `.exp`'s static named for the
    export, at its string) aren't checked against link.exe's map.
- **x86 exports, not measured yet** (after #394's export rules):
  - A directive from a library member loaded after the exports were looked
    up (the case `drop_late_exports` truncates): its reserved ordinal and
    import-library slot are kept, and slots past the end are clamped.
  - `Directives`' `ExportNames` index goes stale when a given export is
    dropped later; only such late directives read it, with checked access,
    so at worst LNK4197 compares against the wrong export.
  - Whether `/ENTRY`'s undecorated matching takes a C candidate over C++
    ones, as exports do.
- **Found 2026-12-15, not fixed yet:**
  - An `ADDR64` relocation to an absolute symbol (`@feat.00` in the test):
    link.exe's and turbonop-link's images match but for the `/Brepro` hash
    and time stamp, so link.exe's hash takes in something besides the
    image's bytes. Not looked into further.
  - turbonop-fuzz's `link` target: one input (8,492 bytes, a seed, the
    470th its child ran) exited with an access violation (0xc0000005) in
    about 1 child in 50 on the loaded ThreadRipper's coverage build. Its
    sequence (`replay link <finding>.seq`) replays clean on the laptop and
    on the ThreadRipper, so it races. No unsafe code of ours is near a
    link; look at the in-process link's threads still running after it
    returns, and at the coverage runtime. The finding and its sequence are
    kept privately on the laptop. (The link-relink findings of the same
    runs were a damaged state believed: fixed in #398.)
  - turbonop-fuzz's `link-relink-605b340b5fe38306.bin` (a finding fixed
    before): "the link panicked" once, in CI on windows-11-arm on
    2026-12-22, with nothing of the linker changed. It passes elsewhere:
    a race, or Arm's.
- **Under the linker, found by the tidies (2026-12-15), left as they were:**
  - Quadratic on crafted input, no panic: coff-object's `Globals::scan`
    when the `.cil$gl` walk fails (a head tried at every byte, each to the
    next NUL) and `find_directives` on repeated `0A 00 00` (turbonop-lib's
    `ltcg_symbols` and hexcavator, not the linker); linkerlog's
    `members_by_library`; linkmap's per-symbol search of ld64's sections;
    turbonop-verify's relocation lookup in pdb.rs (`find` per byte).
  - turbonop-verify: crafted PDB contribution sizes up to 4 GB allocate
    that much (`Linked::bytes`, compare); `section_of` assumes sorted PE
    sections (a wrong answer, no panic, if they aren't).
  - linkerlog's `symbol_at` takes the first `" ("` where its comment says
    the last: a display name holding `" ("` splits early.
  - `turbonop_coff::SymbolTable::name` has its own long-name check
    (coff-object's `symbol_name_offset` could serve; it is on the linker's
    hot path, so measure).
  - Literals that want shared constants: `"@comp.id"` and `"@feat.00"`
    (ltcg, moduledef, fold); turbonop-fold's private `APPLE_MAGIC`
    (turbonop-dwarf has one); `0x9E37_79B9_7F4A_7C15` in about 20 crates.
  - `LtcgObject::parse` reads the COFF header and sections itself, more
    leniently than `turbonop_coff::Coff`; merging them could change what
    it accepts.
- **Byte identity, still different:** the import library and export
  object on other machines than x64 (x86's decorated names; the
  descriptors' CodeView machine for x86 and ARM64 is assumed, 3 and
  0xF6); the map's `$R` symbols with two or more
  `.res` files or an embedded manifest (cvtres's object for them: which
  offsets, which origin), and a map of an LLVM-size link checked line for
  line. llvm-tblgen, llc, opt,
  llvm-mc, llvm-ar, llvm-nm and llvm-objdump are link.exe's images.
- **link.exe's behavior to check, not assumed:** `/OPT:ICF`'s default
  under `/DEBUG` with `/OPT:REF`; the Rich
  header's walk when a library is searched in several passes (each pass's
  modules made in offset order?).
- **Speed** (the plan and the clang benchmark: [docs/turbonop-link-speed.md](docs/turbonop-link-speed.md),
  whose "Next" is the list). Earlier: on a quiet machine, `llc` (73 MB, every target) links in
  1.29 s (median of five) against link.exe's 3.15 s. On a loaded machine
  (other programs on every core, the disk busy) turbonop-link on all threads
  lost to turbonop-link on one (11-27 s against 4-6 s, link.exe 8-12 s),
  using no more CPU: its threads wait on each other. The mark (twice,
  32 steps each) was most of it; it is one traversal now
  (`turbonop_par::traverse`, no steps), 1.1-2.0 s to 60-160 ms each under
  load. ICF refines classes now (only those of two or more, a class
  that can't split seen at a glance, the rounds serial): 230 ms to 130 ms
  quiet, its rounds 130-590 ms to 17-44 ms. Left, by `/TIME` under load:
  the library search's serial walk
  (adding each member's symbols, about 200 ms; its members are parsed
  ahead by helper threads now, waiting on them 210 ms-1.8 s to
  70-140 ms). Tried without gain: work in pieces taken from a
  counter in turbonop_par's maps, and a parallel sort for ICF's class
  count (slower, and once 2 s under load). Also: layout hashes owned
  copies of names per chunk; symbols are interned on one thread.
- **The PDB (`/DEBUG`), the rest.**
  - **Speed:** llvm-tblgen with `/Z7` objects only ties link.exe (the
    PDB about 300 ms of 390). Per stage:
    - the merge's reachability pass: about 60 ms, serial;
    - hashing: 30 ms;
    - shard maps: 25 ms;
    - reading `.debug$T`: 30–50 ms;
    - `/names`, DLL modules, contributions: 25 ms;
    - the streams and the MSF: 40 ms;
    - writing the PDB file at the end: 40 ms, not overlapped.

    Ideas: reachability by shard; hashing ids and types in one pass; the
    file written as it is built (or mapped).
  - **Agreement:** about 20 more ids than link.exe's (it keeps fewer
    `LF_UDT_MOD_SRC_LINE`s: which?), and with `/Zi` 7 fewer types (what
    link.exe roots that turbonop-link doesn't).
    On a `/MT` program (`hexcavator diff` of the PDBs, after the CRT's
    type servers are found beside their libraries): 74 fewer ids (the
    `LF_UDT_MOD_SRC_LINE`s), three more `KERNEL32.dll` modules, no module
    of the `.exp` (link.exe has one, named for it), and globals
    (`S_CONSTANT`s link.exe leaves out, `S_LPROCREF`s it has).
  - **Not written:** `/LinkInfo`, `/TMCache`, `/UDTSRCLINEUNDONE`.
- **Large pages, as an option:** link with large (2 MB) pages for the
  linker's own memory, where page faults are a fifth to a third of a large
  link's CPU time (docs/turbonop-link-speed.md). Off unless asked for
  (`/TURBONOP:large-pages`, say; radlink's is `/rad_large_pages`): it
  needs the lock-memory privilege (`SeLockMemoryPrivilege`), which
  accounts don't have by default. Without the privilege, or the pages, a
  message and ordinary pages, not a failed link. radlink's README claims
  25% off the link, and warns that large pages fragment a machine's memory
  until it is restarted: measure both, over many links in a row.
- **radlink, measured again:** chrome.dll with `/DEBUG` took it 191 s on
  the 16-core benchmark machine (one run, 2026-12-11, about 5 cores busy),
  far from what its authors show for 64 cores. Find out whether the run
  was at fault: several runs, `/rad_workers`, large pages, a profile.
- **lld's COFF tests** ([the results](docs/turbonop-link-lldtests.md),
  `apps/turbonop-link-lldtests`): the images that differ, compared with
  link.exe's; and the ARM64 and 32-bit x86 tests, not run yet.
- **Directives not followed yet** (warned of and skipped): what
  `/COFFSECTTOPDBSTRM` (a section's contents as a PDB stream),
  `/DIDATOWNSECTION`, `/ENCPADSIZE`, `/HYBRIDDEFUPGRADE`, `/ICFSECTION`,
  `/INCLUDECOFFSECTION`, `/NOCOMENTRY`, `/NOFUNCTIONPADSECTION`, and
  `/NOILINKCOFFGRPPAD` do. (One small x64 program's image is the same with each of the others; its
  PDB wasn't compared.) The options refused on the command line as not supported yet are
  the last arm of `config::apply`'s match.
- **LTCG: the rest** ([docs/turbonop-link-c2.md](docs/turbonop-link-c2.md),
  "turbonop-link's LTCG"). `/GL` objects, on the command line and in
  libraries, link and run as `link.exe /LTCG`'s builds do, with
  `CodeGen6`'s three lists and `Init`'s switches as link.exe's. Still to
  do:
  - **The switch mapping:** link options to the back end's
    code-generation switches (`-GA`/`-GD`, `-ThrowingNew` done), learned
    with the probe. `Init`'s are done (`/D2`, `/CGTHREADS`, `/LTCGASMLIST`,
    `/OPT:REF`, `/GUARD:CF` and `EHCONT`, `/DEBUG`), and `/CETCOMPAT` has
    none: a small program's images are link.exe's with each.
  - **More of LLVM with `/GL`:** `llvm-min-tblgen`, `llvm-tblgen`,
    `llvm-nm` and `llc` (with `Process.cpp` native, for the back end's
    crash; scripts in the private data, `llvm-ltcg`) are link.exe's byte
    for byte, maps included. Next: the rest of LLVM's tools, and with
    `/DEBUG` (the PDB only logically equivalent).
  - **The map's statics of discarded sections:** link.exe lists some at
    negative offsets (`0002:ffffc000`, an unused DLL's `.idata$6`, import
    objects' `.debug$S` and the CRT's `__guard_fids_*` with `/DEBUG`);
    turbonop-link doesn't. Not LTCG's alone, likely.
  - **COMDATs against native copies:** the generated copy replaces a
    native object's earlier one unless that is a "largest" copy at least
    as large (the CRT's `std::exception` vtable), as seen in
    `llvm-min-tblgen` and a C++ program. Other selections against a
    native copy loaded *after* code generation aren't checked.
  - **Kind 6 (weak aliases) in stand-ins:** a `??_E` vector deleting
    destructor isn't defined by its stand-in, so a native reference to
    one wouldn't find it before code generation.
  - **Not supported yet, each a warning when the link has `/GL` objects**
    (the code is generated whole, as `/LTCG` has it, and the program is
    right):
    - incremental LTCG: `/LTCG:INCREMENTAL` (Visual Studio's default for
      Release) and its `.iobj`, `/LTCGOUT`;
    - profile-guided optimization: `/GENPROFILE`, `/FASTGENPROFILE`,
      `/USEPROFILE`, and `/LTCG:PGINSTRUMENT`, `PGOPTIMIZE`, `PGUPDATE`;
    - `/LTCG:OFF`: each `/GL` object's code generated by itself.
  - **Refused:** `/GL` objects for x86 and ARM64 (LNK1257), and
    `/GUARD:RETPOLINE` and `XFG` (with `/GL` or without).
  - **Speed:** run native work while `CodeGen6` runs, and read the
    `ICOFFObj` directly with no COFF round trip.

## rtti-strip

- **Phase 0 of [the plan](docs/rtti-strip.md).** A corpus with RTTI
  (LTCG release builds); the bytes at stake; descriptor alignment; where
  `.data$r` lands; the FIXUP stream's coverage under LTCG over a
  corpus (one small program's is complete: testdata/fixup); FH4's
  encoding.
- **Phase 1: pad mode**, its checker, and the test program.

## Ideas

- **A size check for pull requests.** A GitHub Action that comments on a
  pull request with the size it adds and why (`-budget` and diffs exist).
- **Size history.** Sizes across many builds: when each regression came,
  and from which commit.
