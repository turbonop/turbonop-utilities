# To do

What's planned for TurboNOP's tools (Hexcavator so far) and their
libraries, and what's waiting on something. Items
leave this list when they ship.

## TurboNOP's tools

- **Raising images without FIXUP** (docs/raising-images.md, *As built,
  8.6.5*): tiers B and C infer, raise and lower byte-identical (every image
  the identity check raises); left:
  - Moving with tiers B and C: lowering that keeps pinned pieces at their
    RVAs (pinned data, functions an unknown RVA may name), and
    `turbonop-shuffle` on images without a FIXUP stream (tier B: the PDB
    rewritten without one; tier C: no PDB), shuffling only within
    functions whose handlers we read; checked with `turbonop-shuffle
    check` and our own programs run.
  - Tier C's cuts: functions reached only through tables the image
    doesn't describe (jump tables in data, vtables) start no piece, so
    references into them name the piece before plus an offset.
  - Images refused today that tier C could take once modelled: dynamic
    value relocation tables (4,880 in the identity check), XFG (14).
- **turbonop-link's `/INCREMENTAL`** (docs/turbonop-link-incremental.md).
  The equivalence tester (`turbonop-binary-diff`'s equivalence mode) and
  the fuzzer (`apps/turbonop-equivalence`) work, proven on link.exe's own
  incremental links. Next:
  - Options link.exe has that we don't yet (2026-12-08, the user's list):
    /GUARD:RETPOLINE (a dynamic value relocation table in .reloc, of the
    objects' indirect control transfers; LNK4287 for an object without
    /guard:retpoline metadata) and /GUARD:XFG (the function hashes);
    ODR checking, done well (link.exe's /ODR is noisy: a design first).
    Done: /WX; /DEBUGTYPE:PDATA and FIXUP; /ILK; /ERRORREPORT (accepted,
    never sends); the CET options; /BASE:@file,key and /BASE's size
    (LNK4013, LNK4198, LNK4281, LNK1224); a link of no objects (LNK4001,
    LNK4068); /GUARD:MEMCPY and DELAYLOADSIGNRET; /EMITVOLATILEMETADATA, /EXPORTPADMIN, /FASTFAIL (no change
    found), /PDBINJECT:MAPFILE (the map, zstd, as /CompressedMapFile);
    /LINKREPRO and its family, /PDBMAP, LINK_REPRO
    (docs/turbonop-link.md; left: env.setting in the ANSI code page,
    /PDBSTRIPPED's GUID name, a case of a command line rejected before
    linking). Also: warnings link.exe gives that we don't (to find; LNK4075 is done).
  - Incremental speed on a large program (the user's: 12,349 modules, 869
    libraries, 3.57M sections, a 4 GB PDB): a patch took ~18 s there.
    Done (2026-12-08): the references appended (TNREF014), the GSI's
    publics kept in place, regions read whole touched on every core, the
    full link's symbol table and references written while its PDB is
    made; the state's overlay (places added and removed, kept bits
    changed) written apart, the state whole only past an eighth. Left:
    the user's "hashes and
    globals kept" (9.8 s, now split by /TIME+). Done too: the inputs
    given back before the worker says it's done (lib.exe rewriting one
    failed, LNK1104, and deleted it).
    Repro: X:\scale\gen.py and scale.cmd on the ThreadRipper.
  - CI's `web` job (editors/web/test/run.py, the runtime page) fails
    intermittently: `hexcavator serve` in WebAssembly ends with no exit code
    and nothing on stderr before info, size and xref answer (3 of 4 runs on
    PRs #205 and #218, which don't touch it; main passed). Likely a race in
    the wasm runtime's threads or its memory: find and fix.
  - the patch relink, coverage (2026-12-07, after #268): about 91% of
    fuzzed steps patch (256 sequences × 30 steps, 0 failed; 93% in 100-step
    sequences). Left, per 7,936 steps: a library member's name referred to
    anew or no longer ~115, a DLL's first import ~100, a new import's
    reference ~70, an object removed ~65; the first link's 256 have no
    state. Done: an object added after the others (#268).
    - Next, the library walk (the user's priority: projects with many
      intermediate libraries): where a changed object refers anew or no
      longer to a library member's name, or to a DLL's first import, run
      the resolver itself on the link's inputs (only then: about 1.5% of
      steps; a resolve, 0.9 s on clang), and compare with the state: the
      members taken, their order, and the DLLs' order. The same: patch.
      A member taken anew: patch it in as an added object (#268's), at the
      libraries' end. A member no longer taken: free it as a removed one.
      Measured (reverted attempts): a full link's DLL order follows when
      the walk first pulls each DLL's import member (kernel32.lib on the
      command line before the default libraries: KERNEL32 first if an
      object imports from it, last if only the CRT's members do), not the
      first importer's place, and not fixed.
    - New imports, done (2026-12-07): 16 null slots after each DLL's
      lookup and address entries and 1 KB after the hint/names; a patch
      writes an import the walk adds to a DLL the image imports from, its
      thunk in `.text`'s tail and its `Import:` module's records; the Rich
      header recounted, the PE header moved if the padding changes. Fuzz:
      7,431/7,436 of 7,936 steps patched (7,360/7,378 before), 0 failed.
      Left: imports of a DLL new to the image, or that reorder the DLLs
      (~25 a run); removing an import (declined: the walk checks it).
    - An object removed from the command line (2026-12-07): patched; the
      next object's COMDAT copies take over the removed one's; its weak
      names (TNREF013) taken out; the walk checked; sections the link never
      places (directives, .chks64) don't hold it. Fuzz: 7,470/7,478 of
      7,936 patched (7,431/7,436 before), 0 failed.
    - A library member the walk no longer takes (2026-12-07): removed as
      a command-line object is (one at a time; its PDB module by its key;
      the Rich header a full link's, from the walk). Fuzz: 7,530/7,527
      patched, 0 failed. Left: ~30 a run still "no longer takes members"
      (several at once, or with another removal: being measured), and a
      removal that leaves a library member nothing refers to (~3).
  - the patch relink, coverage (2026-12-05, PRs #203-#212): of 672 fuzzed
    steps, 410 patch with /Gy and 381 without (175 and 167 before), all
    equivalent. Left, and what was learned:
    - `.rdata`/`.data` "layout changed": a data section whose alignment
      grew with its size. Done: alignment out of the section's form, the
      place checked to have it (else moved), and the PDB contribution's
      characteristics updated (the stale alignment was what the tester
      flagged): 435 of 672 with /Gy, 405 without;
    - re-relocating the objects that refer to a datum that moved (built on
      branch incremental-dependents, dropped): never needed by the fuzzer's
      edits; worth it once data moves are;
    - `.tls$` added, grown or removed: done (2026-12-06: placed in the template's room before `_tls_end`; a removed one's place left; fuzz /Gy 583/672, no /Gy 576); and an
      object becoming a library member name's first referrer (the
      members' order would change).
  - the patch relink (`/TURBONOP:patch`): clang's one-object edit 0.57 s
    (link.exe's `/INCREMENTAL` relink of it 4.7-5.1 s). Next: a type
    server's records' indices in the last PDB kept beside its hashes (the
    known-table lookups, 50 ms: done, 0.525 s); reference changes patched
    when /OPT:REF is off and no library member's name is referred to anew
    or no longer (`<out>.refs`; members are pulled in in first-reference
    order); fuzz with `--compile-options /Gy` too (most debug builds have
    it): 244 of 672 steps patch with /Gy, 179 without. Next: a function that
    outgrows its room or moves within its section, moved and its stub
    rewritten (as link.exe does; the largest group left); `/OPT:REF` in the
    incremental layout (options for the user); the patch the default once
    proven; a thread pool
    for turbonop-par (338 threads a patch, 27 ms; needs unsafe or rayon,
    the user to decide);
  - the tester on clang's pair: the PDB half is too slow on its 1.3 and
    1.7 GB PDBs (hours), so find the part that is superlinear;
  - shrinking a failing sequence, and keeping it as a regression test;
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
  - the in-place PDB: done (relinks and patches update the last PDB in
    place: types and ids appended, changed modules' streams rewritten into
    free blocks, the GUID kept and the age on). What follows is its
    history and what's left of it (docs: "What stands in the way"):
    append-only type/id numbering done (the last PDB the merge's
    first source; source lines left out; S_FILESTATIC remapped). Next:
    1. done: the merge keeps each kept record's ghash (number(): a hash beside
       each winner; finish(): filtered by keep) in `Merged`; the linker
       saves them in the state; a relink builds the last PDB's source as
       `Prehashed` from them (not hashed again);
    2. done and on (equivalent in 672 fuzzed steps): a relink's merge
       sources only the last PDB and the changed objects, and unchanged
       modules' streams are copied from the last PDB (`/names` append-only
       is done and on). What's missing: a copied module's globals. Its
       stream doesn't hold its typedefs, constants and data (they're only
       in the globals), so each module's globals buffer must be kept beside
       the PDB (`<pdb>.globals`, with its GUID, like `<pdb>.hashes`), and,
       copied, its S_PROCREF/S_LPROCREF/S_DATAREF module index set to the
       new one: done. Small win left: gather type records only for the
       objects not copied (0.9 s on clang).
    3. done: the MSF updated in place (types and ids appended, unchanged
       modules' streams kept, the old file's free blocks reused, the GUID
       kept and the age on; side files appended to, keyed by GUID and age).
       Equivalent in 672 fuzzed steps; clang's no-change relink 8.5 to
       6.0 s, then 3.9 s (branch incremental-next: the known records a
       table, copied modules' globals restored on every core, the state
       written last). Next, by size (docs: "Measured on clang"):
       a. the layout's incremental part (1.0 s): pinned 0.19, pins 0.13
          (a copy of the chunks), identities 0.16, state read, found and
          plan 0.1 each; the contents' hash 0.31 (an option: file size and
          time instead, as link.exe; not taken without the user);
       b. the GSI rebuilt whole (0.41 s);
       c. the front half shared with full links: resolve 0.92 s, mark and
          chunks 0.33 s; or the state-based relink, (A);
       d. the fuzzer: a link killed mid-update leaving a PDB the next link
          reads or replaces;
       e. x86: modules aren't copied (their FRAMEDATA, the DBI's new FPO,
          is made each link from the relocated debug sections); carrying it
          over would let them be.
  - the incremental layout (branch incremental-layout,
    `/TURBONOP:incremental`): done as a full link (sections apart, slack,
    stubs), equivalent under the fuzzer; next, a regression test for
    `_tls_start`'s PDB address (the SECREL fix), the state file, then the
    relink.

- **`hexcavator diff`, what's still to do.**
  - Code is compared by its instructions, decoded (x64, ARM64: branches,
    RIP-relative operands, ADRP pairs, literal loads, each access in
    full); x86's (32-bit) code, and bytes that don't decode, still by
    bytes, a field's width at a time. Identical bytes are taken as the
    same: an instruction that refers to the same address in both images
    is not checked for what each image has there (the data parts tell).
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
  recording. Done: CPU idle states, frequency, GPU, .NET.
- **M6, the Profile Explorer ideas, left**: source servers and
  SourceLink; annotations by call path or thread; time per branch arm
  (needs LBR or branch counters: samples alone can't say which way a
  branch went). Done: annotated assembly with time per instruction,
  blocks and loops, time by inlinee, sampled call targets, source lines
  over the instructions, and a CodeLens per loop. Gap: no end-to-end
  engine test of `assembly` (it needs a trace naming an image file that
  is here: patch a synthetic trace's image path, size and timestamp to
  testdata's lines.exe).
- **Robustness**: fuzz the ETL reader, the index, saved names and WPA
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

## Instruction sets alike

Every decoder on `turbonop-isa`'s interface (docs/isa.md), so that tools
are written once over any instruction set. ARM64, x86, and the TableGen
four are on it. Next, in this order (the review of 2026-11-28):

1. ~~PC-relative addresses typed~~ (done: each target's `pc_relative`
   hook; branch targets by LLVM's operand types). Left: PowerPC's
   `paddis` (how its immediate is shifted, confirmed against the ISA
   book, then typed); and addresses on 32-bit targets wrap at 32 bits
   nowhere (targets, PC-relative addresses): an `Isa`'s address width,
   asked once, so that tools don't each mask.
2. **What an instruction computes** (a capability: the first slice of
   the IR). `turbonop_isa::Assignments` is in, for the TableGen four
   (generated: each target's hooks), ARM64, and x86; `turbonop-xref`'s
   scanners are one sweep over it (`sweep.rs`, with each ABI's facts in
   `generic.rs`), which on a corpus of every target finds every edge the
   seven did and 266 true ones they missed. Left: `turbonop-fingerprint`
   over it, and wider coverage (PowerPC's rotates, x86's shifts and
   `movzx` of a register); and the sweep's cost
   (about 20% over the seven's, its register sets': item 4). Each write's value as a small expression over registers,
   the PC, immediates, and loads (`pc + imm`, `imm << k`, `reg + imm`,
   `reg | imm`, `[reg + imm]`): the sources of what it writes. Then
   `turbonop-xref`'s seven scanners (1,100 lines) and
   `turbonop-fingerprint`'s per-ISA tables become one generic path.
3. **`turbonop-isa-any`: the right decoder, made once.** One enum over
   every ISA, made from an image's header (architecture, byte order,
   ELF flags, RISC-V's attributes, MIPS's `$gp`): today five tools make
   their own (`turbonop-size` reads RISC-V's attributes, `xref`,
   `fingerprint`, and `code` don't), so one function decodes two ways.
4. **Performance** (per instruction, 2026-11-28, release). Done: register
   sets built directly, cheaper than the accesses (x64 145 ns to 48,
   ARM64 85 to 40, the TableGen four ~50 to 15-23); RISC-V's `flow`
   without its compressed form's expansion (36 to 15). Left: the TableGen
   four's and x86's 160-byte instructions (operands decoded eagerly): no
   tool holds many at once (the sweeps one, the listings a function's),
   and reading operands when asked would decode them once per query (an
   instruction is asked several things): to measure before choosing; and
   xref's sweep, about 15% over the seven scanners' (assignments, memory
   accesses, and sets per instruction).
5. **One API, the same names.** Done: `memory_accesses` everywhere;
   `big_endian`; `RiscV`; `Features::standard(bool)` and `is_64_bit()`
   alike (LoongArch's `la32`/`la64`, PowerPC's `ppc64`, RISC-V's `rv64`
   gone; `contains(&str)` input's alone: the formatters ask by number);
   `Immediate::bits`. Left: `flow(address)` alone (RISC-V's and
   PowerPC's take `&Features`: RISC-V's for a compressed form's
   expansion, PowerPC's for 32-bit targets' wrap) and `branch_target` a
   method in every crate; addresses on 32-bit targets wrapped at 32 bits
   by the decoders (an `Isa`'s address width), not each tool; jump tables
   (`table_targets`) where an ISA has them.
6. **Provenance**: each generated file names its source's version (the
   TableGen four's don't name LLVM's); every crate's documentation
   names what it borrows from (LLVM, Arm's AARCHMRS, Intel's XED or
   its tables, objdump), its license, and its oracle; `NOTICE` files
   where a license asks for them.

Then, and in parallel where they don't touch the same files:

- **ARM64's operands without text.** Its operand evaluator reads its
  templates' text as it runs (`"<cond>"`, `"M"`, `Cond::parse`,
  `ShiftKind::parse`): the generator should write typed operand specs
  (kinds, fields, register files, enumerations as numbers), and the
  formatter classify its tokens (`TokenKind`s, not one `Text`).
- **ARM64's memory access sizes.** `MemoryAccess::size` is `None`:
  each encoding's size (`datasize`, element counts) is in the
  architecture's decode pseudocode, if AARCHMRS's open release has it
  (see whether it does; else from LLVM's records where they say).
- **ARM64's register accesses, faster.** `register_accesses` costs ~60
  ns an instruction (the write set alone, ~20): a table of each record's
  accesses, made as the tables are generated, would make it a lookup.
- **x86's representation**: its instruction (152 bytes, 62 ns to
  decode) as its bytes and a small decode header, operands read when
  asked: measured against today's eager decode.
- **x86's MXCSR reads.** The access data has no MXCSR read (its rounding
  mode) for SSE and AVX floating-point arithmetic, nor writes of its
  sticky flags: `Attributes::FP_EXCEPTION` over-approximates (every
  instruction with an x87 or vector register) until it does.
- **RISC-V, MIPS, PowerPC, LoongArch' formatters.** They are on the
  interface (opcode, operand-name, feature, and system-register
  constants; no caller matches names). Their formatters still choose
  aliases by `match i.name()` and features by name
  (`features.contains("booke")`), and write one `Text` token: aliases
  by opcode, and tokens classified. The engine's own names (`Reg`,
  `Inst`, `Op`, `Operand::Reg`/`Imm`) want their full names.
- **32-bit ARM**: `field("imm12")` and its encodings' names as numbers;
  an IT block as a function's `Context`.
- **WebAssembly and CIL**: `turbonop-wasm` (the format crate becoming
  `turbonop-wasm-module`) and a new `turbonop-cil` (from
  `turbonop-clr`'s `il.rs`, its tokens resolved by `turbonop-clr`
  through a `Resolver`), with stack effects as a capability.
- **The tools, once**: `turbonop-flow`, `turbonop-size`'s listings,
  `turbonop-fingerprint`, `turbonop-xref`, and `hexcavator diff` each
  one generic path over the traits (their `match arch` gone), with one
  dispatch per buffer (`turbonop-isa-any`). Fingerprints' ARM64 shape
  still hashes encoding names' parts: an opcode's class (its encoding
  less its width) should be a generated number.
- **ARM64's compile time.** Its 8 MB of generated tables take 9 s to
  compile (a clean build's longest crate): a denser encoding (packed
  bytes, read by accessors) should be measured.

## Formats alike

Every format family read and edited the same way, so that tools are
written once over any of them (the review of 2026-11-28; the checklist
is docs/architecture-review.md). The layout agreed for each family
(COFF/PE, ELF, Mach-O):

- a **shared crate** (`turbonop-coff`, `turbonop-elf`, `turbonop-macho`):
  the spec's definitions, and zero-copy reading of what objects and
  images share (Mach-O's also reads universal files);
- an **objects crate** (`turbonop-coff-object`, `turbonop-elf-object`,
  `turbonop-macho-object`) and an **images crate** (`turbonop-pe-image`,
  `turbonop-elf-image`, `turbonop-macho-image`; core files go with
  images), each with a zero-copy, memory-mapped file type
  (`ObjectFile<'data>`, `ImageFile<'data>`) and a model that reads,
  modifies, and writes (`Object`, `Image`);
- WebAssembly one crate (`turbonop-wasm-module`);
- the common views as traits in `turbonop-object` and `turbonop-image`,
  dispatched by `turbonop-object-any` and `turbonop-image-any`, as
  `turbonop-isa` and `turbonop-isa-any` are;
- one `turbonop-archive`, its dialects peers (COFF, GNU, BSD/Darwin),
  generic over the `Object` traits: members can be opened as models,
  edited, and replaced, and the index is computed from the members'
  models; the container itself knows no object format;
- CIL to `turbonop-cil` under isa, and LLVM bitcode split: its container
  stays a format (and an `Object`), its IR becomes `turbonop-llvm-ir`
  under isa, decoded from the record stream.

In this order:

1. **Provenance.** Done (2026-11-29): every port of LLVM's code and every
   table generated from its sources names the files and the LLVM version
   (LLVM 24, llvm-project `c74b358f44c3`), with LICENSE-LLVM in the
   crate and an entry in THIRD_PARTY_NOTICES.md. GNU's archive code was
   rewritten in a clean room (#127), and its texts and messages replaced
   by turbonop-lib's own (#127, #129).
2. **Base primitives** in `turbonop-core`. Done (2026-11-29): LEB128
   (lenient, bounded, and WebAssembly's strict rules) and reads in either
   byte order, replacing about 27 decoders and 20 helpers (#131); CRC-32,
   sliced and parallel, replacing three; one tail-merged string-table
   builder for COFF, ELF, and Mach-O, replacing three, byte-identical and
   5-20x faster.
3. **The family layout above.** COFF/PE done (2026-11-29):
   `turbonop-coff` holds COFF's definitions once (a typed `Machine` with
   its name, short name, and `Arch`; `StorageClass` and
   `ComdatSelection`, complete, the model's lists winning over pe's
   four storage classes and `NEWEST`-less selections; the flags; each
   machine's relocation types), the on-disk structures, `Coff` (what
   images and objects share, read in place), and `file_kind`;
   `turbonop-coff-object` the zero-copy `ObjectFile`, the model, import
   objects, and LTCG objects; `turbonop-pe-image` the zero-copy
   `ImageFile` and the image-only tables; `turbonop-pe` is gone, and
   `turbonop-image`'s `Image` has `Pe` and `CoffObject` (its section
   layout made once at parse). The linker's, hexcavator's, and
   turbonop-lib's own copies of the constants, and the machine mappings above
   formats, are `turbonop-coff`'s (but turbonop-process's, a peer of the
   formats layer).
   ELF done (2026-11-29): `turbonop-elf` holds ELF's definitions once (a
   typed `Machine` with its readobj name and `Arch`; `FileKind`, `OsAbi`,
   `SectionType`, `SegmentType`, `SymbolBinding`, `SymbolType`,
   `SymbolVisibility`, `DynamicTag`, `CompressionType`; the flags,
   section indexes (the gABI's `SHN_*`, `u32`, winning over
   elf-object's mixed `u32` and `u16` and elf's `u16`), note types; every
   machine's relocation types, generated from LLVM's `ELFRelocs/*.def`,
   whose `R_386_JUMP_SLOT` won over the hand-written `R_386_JMP_SLOT`),
   the on-disk structures, `Elf` (what every kind shares, read in
   place), and `file_kind`; `turbonop-elf-object` the zero-copy
   `ObjectFile` (images refused; the object layout, `OBJECT_BASE`) and
   the model, on those definitions; `turbonop-elf-image` the zero-copy
   `ImageFile` (objects refused: segments, dynamic section, RELR,
   address mapping, versions) and core files. `ElfFile` is gone, and
   `Image` has `Elf` and `ElfObject` (its section layout made once at
   parse). The archive's, fold's, verify's, size's, the image crate's,
   and hexcavator's own copies of the constants and machine numbers are
   `turbonop-elf`'s.
   Mach-O done (2026-11-29), and with it the family layout:
   `turbonop-macho` holds Mach-O's definitions once (a typed `CpuType`
   and `CpuSubtype` with readobj's names, `Arch`, and Apple's
   architecture names; `FileType` and `file_kind`, `LoadCommandType`,
   `SectionType`, `SymbolType`, `StabType`, `Platform`, `Tool`; the flags
   and masks, `header_flags` LLVM's complete list; each CPU's relocation
   types, generated from LLVM's `MachO.h` by tools/macho/names.py, which
   checks the rest against `MachO.h` and `MachO.def`), the on-disk
   structures, `MachO` (load commands, segments, and sections read once
   at parse), and universal files; `turbonop-macho-object` the
   zero-copy `ObjectFile` (images refused) and the model, on those
   definitions; `turbonop-macho-image` the zero-copy `ImageFile` (objects
   refused: dylibs, fixups, exports, the entry point, function starts,
   the code signature, compact unwind, the debug map, Objective-C,
   address mapping) and core files. `Image` has `MachO` and
   `MachOObject`. Where copies disagreed, the complete one won:
   hexcavator's readobj relocation names (x86, x86-64, and ARM64's only)
   gave way to LLVM's `getRelocationTypeName` (ARM's and PowerPC's now
   named, as llvm-readobj names them); `Tool` has LLVM's `TOOL_DSYMUTIL`;
   turbonop-lib's `-arch_only` table is TextAPI's (`armv8m.main` is
   `CPU_SUBTYPE_ARM_V8M_BASE`, `arm64e.x1` `CPU_SUBTYPE_ARM64E_X1`, as
   llvm-libtool-darwin has them). fold's, verify's, size's, deps',
   archive's, hexcavator's, and turbonop-lib's own copies of the constants
   and CPU numbers are `turbonop-macho`'s. Left:
   - The flag sets are constants everywhere (COFF's
     `file_characteristics` and `section_characteristics`, ELF's
     `section_flags` and `segment_flags`, Mach-O's `header_flags`,
     `section_flags`, `segment_flags`), typed bit sets nowhere;
     relocation types and ELF's note types stay numbers (their meaning
     is the machine's, or the owner's).
   - CodeView's CPU for each machine (`CV_CFL_*`) is mapped in moduledef
     and the linker (five places), which formats can't take from
     `turbonop-codeview`.
   - Dialects and formats peers everywhere: fold's and verify's are since
     step 6 (`coff/` beside `elf/` and `macho/`).
4. **Readers alike.** Done (2026-11-29): one shape, each shared crate
   documenting it. `parse(data) -> Result<Self>`; the section table (and
   ELF's program headers, Mach-O's load commands and segments) decoded
   once at parse, through the `raw` structures: `Elf` decodes its section
   headers (names resolved) and the ELF `ImageFile` its program headers,
   so `sections()` and `segments()` are slices everywhere and
   `Image::bytes_at` and `address_to_offset` no longer decode every
   header per call (`MachO::command` already found in the decoded list);
   coff-object's model reader and `MachO` (header, segments, sections,
   symbols, relocations, universal files' archs) read the `raw`
   structures instead of field by field. One name per concept:
   `symbols()` the file's symbol table (ELF's was `all_symbols`), ELF's
   per-table reads `symbols_in(table)`, `relocations_in(table)`,
   `notes_in(data)`; `relocations(section)` (COFF's was
   `section_relocations`); `section_by_name` and `section_data` on
   `Coff`, `Elf`, and `MachO` (Mach-O's by segment and section);
   `address_to_offset`, `word_at_address`, `bytes_at_address` (ELF's and
   Mach-O's were `vaddr_`/`vmaddr_`; PE keeps RVA and VA, its own two
   kinds of address); `build_id` and `uuid` stay, being different. The
   error rule: `parse` is `Result`, a lookup `Option`, a table read on
   demand the entries before any damage (as they were: no output
   changed). One parser per table: ELF's EXIDX (`arm::Elf::arm_exidx`
   gone; `Elf::arm_exidx` gives `arm_exidx::Exidx`), Mach-O's compact
   unwind (`info::unwind_info` gone; `ImageFile::unwind_info` gives
   `unwind_info::UnwindInfo`, with `functions(base)`), the CodeView
   record (minidump's parser gone; `turbonop_pe_image::CodeView`, with
   Breakpad's `LEpB`), and `LF_TYPESERVER2` (the linker's and
   debuginfo's by-hand reads: `TypeRecord::type_server`). A universal
   file's image passed in: `SliceChoice` and `fat_slice` replace
   `set_preferred_arch`/`preferred_slice` and their statics;
   `Image::parse_with`, `DebugInfo::parse_with`, `Opened::open_with`,
   `find_debug`, the cache's keys, and deps' `Options` take it, and
   hexcavator passes `--arch`'s to every command. hexcavator old and new
   gave byte-identical stdout, stderr, and exit codes over the corpus
   (testdata, System32, MSVC's libraries, WSL's ELF files, tlcorpus's
   Mach-O outputs; every command, and `--arch`: 26,542 runs) but for one
   fix: `info` on a dSYM no longer reports compact unwind information
   read from the Mach-O header (a dSYM's `__unwind_info` has no contents;
   the old parser took any version). Left:
   - Kinds still numbers where their set is open or the owner's: PE's
     base relocation and debug directory types, ELF's note types,
     relocation types (typed bit sets for the flags, above).
   - (Done in step 7: turbonop-archive reads no member itself, its own
     ELF reader, `unix/symbols.rs`'s `RawSection`, gone.)
   - The debugger, trace analysis, and stackrabbit read a universal
     file's host image (`AnyImage::parse`): their modules are a process's,
     which should say (the process's architecture).
5. **The common views.** Done (2026-11-29). `turbonop-image`'s
   `ImageView` is what every kind of file has alike, a method each (a new
   kind that misses one is a compile error): what it is (`format`, `kind`,
   `arch`, `hybrid`, `endian`), `symbol_prefix` (Mach-O's `_`, which
   `macho().is_some()` stood for in six places, the demangler's
   `source_name` taking the prefix, not a flag), sections (`sections`, a
   slice; `section_by_name`; `section_data`, a PE section's padding left
   out; `Section` has its segment's name), addresses and load layout
   (`image_base`, `shown_address`, `pointer_base`, `bytes_at`,
   `address_to_offset`, `entry`, `segments`: what the loader maps, PE's
   headers and sections, ELF's `PT_LOAD`, Mach-O's segments; `mapping`:
   where the file's first byte goes and what it spans; `extent`), code
   identity (`code_id`: PE's time stamp, size, and checksum, a build ID, a
   UUID) beside `debug_ids`, `symbols`, `libraries` (`LibraryKind`: needed,
   delay-load, weak, re-export, lazy, upward, a WebAssembly import's
   module), `exports` (an address, a PE forwarder, a Mach-O re-export, a
   WebAssembly index), `import_slots`, `pointer_slots`, `initializers`
   (size's loader lists, moved down: ELF's init and fini arrays, `.ctors`,
   `DT_INIT`; Mach-O's initializer sections; `relocated_words` with them),
   `tls_callbacks`, and `unwind_tables` (PE's exception directory, compact
   unwind, `.ARM.exidx`, `.eh_frame`, `.debug_frame`, in the order an
   unwinder tries them). Each kind's view is a type of `turbonop-image`
   (`PeImage`, `CoffObject`, `ElfImage`, `ElfObject`, `MachOImage`,
   `MachOObject`, `WasmModule`): its format's reader and what the view
   makes of it once, when first asked (its sections in the common form,
   segments, unwind tables, in `OnceLock`s: `Image::parse` reads no more
   than before). `Image` holds the kinds' views and dispatches to them,
   and `Image::visit` runs generic code on the kind's (as isa-any's does).
   There is no `turbonop-image-any`: the kinds' views hold what the view
   makes of the readers, which the readers' own users (dumps, linkers,
   archivers) don't make, so they live beside the enum, not in the format
   crates; generic code depends on `turbonop-image` either way.
   `ImageFile::of(&Elf)` is `ImageFile::from_elf(Elf)`, which gives the
   `Elf` back for an object: nothing is copied; readers of either kind
   (hexcavator's info and ELF dump, size's ELF units, exports,
   relocations, startup) take the image so.
   Callers on the view where the concept is common: the unwinder tries the
   view's unwind tables (no format matched), the debugger loads an image by
   its segments and mapping (no format matched), the image locator, trace
   analysis, and stackrabbit match `code_id`, debuginfo's DWARF sections
   are `section_data`, size's startup and graph roots take
   `initializers`, its importers' check `libraries`, its section names a
   Mach-O section's segment (about 42 sites, the twelve `ImageFile::of`
   among them). What stays on the accessors is format-specific (about 95
   sites): size's per-format tables and their costs (the export table's
   entries, ELF's `DT_NEEDED` and Mach-O's load commands, the loader's
   relocation tables, CRT groups, `.eh_frame`'s FDEs and LSDAs), its
   per-format reference graphs and toolchains, PE-only analyses (RTTI,
   C++ EH, the PDB model, map files), MIPS's flags, hexcavator's
   per-format reports (dump, resources, checksec's records, Mach-O's
   architecture names with subtypes).
   `turbonop-deps` is on the view: its own `Format` gone
   (`turbonop_image::Format`, with `Format::name`), its own detection gone
   (one `Image::parse` per file gives the format, the architecture, and
   hybrid-ness; before, three parses), and nothing re-parsed per call: what
   the search asks more than once (ELF's needed libraries, rpath, runpath,
   interpreter, executable-ness, dynamic symbols and versions; Mach-O's run
   paths and exports) read when first asked for and kept with the module
   (before, each library's resolution parsed its loader and the loader's
   loaders again), what it asks once read when it asks (a system library
   that stays a leaf has only its exports read). Its output was the same
   over testdata's deps trees and System32, in the same time.
   The `Any` enums exhaustive: `Image`, `Format`, and `Kind` lost
   `#[non_exhaustive]`, and the `_` arms that hid a format, a file kind,
   or a dependency kind name them (checksec, info, size's section
   descriptions, deps, archive's member formats per archiver, turbonop-lib's
   Unix fold, COFF's `FileKind` in bitcode, coff-object, fold, and
   verify, ELF's in the view and info).
   `turbonop-object` holds the object view, `ObjectView` (sections,
   symbols with binding, definition, and kind, each section's relocations,
   COMDAT groups, the machine as its format numbers it; sections numbered
   as each format's symbols number them, symbols as its relocations do),
   depending on `turbonop-core` alone, so that the archive can be generic
   over it; COFF's, ELF's, and Mach-O's `ObjectFile`s implement it in
   their crates, reading in place; `turbonop-object-any`'s `AnyObject`
   detects and dispatches (its iterators once, as made: `AnyIter`), with
   `visit`. Its tests check it against the readers over every object in
   testdata. hexcavator old and new gave byte-identical stdout, stderr,
   and exit codes over testdata, System32, MSVC's libraries, WSL's ELF
   files, and tlcorpus's Mach-O objects and archives (every command,
   `--arch` too: 27,888 runs), once a Mach-O object's section segment names
   were fixed (the comparison found them); the round-trip examples gave the
   same summaries, and turbonop-lib the same libraries and analyses. Left:
   - (Done in step 9: the enum is `AnyImage`; the trait stays
     `ImageView`, `Image` being the images crates' models' name.)
   - size's loader relocations (`relocations`: each table, its type names,
     its share) are the view's `pointer_slots` and the formats' tables read
     again; a view of the loader's relocations, typed (not the names as
     strings it keeps now), would serve it, the debugger, and hexcavator's
     `relocations`.
   - (Done in step 7: what the archive's index builders need is on the
     view, bitcode with it; WebAssembly objects aren't yet: see step 7.)
   - The object view's section kinds are its formats' flags read (code,
     data, read-only data, zero-fill, debug, linker information,
     metadata), not what each section's name says beyond them.
6. **Models alike.** Done (2026-11-29) for the object models, and fold's
   driver begun. One edit rule in COFF's, ELF's, and Mach-O's models, each
   crate's `edit` module saying it: a removed section takes with it the
   symbols defined in it and its relocations (ELF: its relocation sections,
   whatever the caller says of them; Mach-O: its data-in-code entries and
   optimization hints); something that stays never refers to something that
   goes, or the edit is refused (`EditError`) and the object is unchanged
   (a kept symbol of a removed section, a relocation or ELF group signature
   naming a removed symbol, an `sh_link`/`sh_info` or a Mach-O local
   relocation naming a removed section, a section of a removed ELF group,
   a Mach-O indirect symbol naming a removed symbol); a group loses its
   removed members. COFF's rule won: ELF made a kept symbol of a removed
   section undefined (its `shndx` alone) and pointed relocations and group
   signatures of removed symbols at symbol 0, set links to removed sections
   to 0, and kept a removed section's relocation sections (`sh_info` 0);
   Mach-O made such symbols undefined, set local relocations of removed
   sections to `R_ABS`, external ones of removed symbols to symbol 0, and
   their indirect entries to `INDIRECT_SYMBOL_LOCAL`. No caller relied on
   the rewriting: fold makes moved names undefined first in every format
   (COFF's weak externals, ELF's weak references, Mach-O's `N_WEAK_REF`s)
   and removes only locals nothing kept names; only the models' own tests
   and Mach-O's `remove_section` example used it (they remove the symbols
   with their sections now, or show the refusal). The operations and their
   names are COFF's in all three: `retain` (by section and symbol),
   `remove_sections` (with their symbols), `remove_symbols`,
   `reorder_symbols` (ELF's anchors-first and Mach-O's `move_last` and
   `sort_symbols` on it; COFF has it too), each giving a `Renumbering`
   (`section(old)`, `symbol(old)`); `forget_layout` (ELF's and Mach-O's
   `relayout`). ELF's relocations are renumbered in place, as before, and
   put back if one names a removed symbol (no extra pass over them).
   Typed ids in every model's API: `SectionId` and `SymbolId` (`index()`;
   `SectionId::number()`, the number the format's symbols use, and
   `from_number`): COFF's as they were, ELF's section header and symbol
   table indexes (section 0 and symbol 0 always stay), Mach-O's sections in
   file order (their ordinals one more); `reloc_symbol`, `symtab`,
   `Group::members`, `Symbol::section`, Mach-O's `section`, `local_address`,
   `cut` and its `Cut` and `Unadjusted` are typed. Raw fields (`shndx`,
   `n_sect`, `symbolnum`, `link`, `info`) stay the format's numbers. One
   error model: reading and writing fail with `turbonop_core::Error` (its
   kind, offset, and what), as COFF's model and every reader since step 4
   (ELF's and Mach-O's `ReadError` and `WriteError` gone: `NotElf` and
   `NotMachO` are `BadMagic`, `TooLarge` `Overflow`, `BadReference`
   `Malformed`; an error's text is `what: kind at offset`, which the
   round-trip examples' unread-object lines show), and editing with each
   crate's `EditError`, kinds with the offending ids (Mach-O's `CutError`
   is its `NoSuchSection` and `BadRanges`).
   The models are on the object view: `&Object` implements
   `turbonop_object::ObjectView` in each crate (names borrowed from the
   model), so a tool takes an object read in place or one being edited
   alike; each crate's two views share one mapping. The view's `data` went
   (a model has no file bytes once edited; nothing used it) and a section's
   `file_range` is its `contents`. object-any's tests check every model of
   testdata's objects against its file's view (sections, contents, symbols,
   relocations, groups; an ELF model's decoded tables hold no bytes).
   Fold's and verify's formats are peers: `turbonop_fold::coff` (`rewrite`,
   `member`, `analyze`) beside `elf` and `macho`; `turbonop_verify::coff`
   (`library`, `image`, `pdb`), `elf` (`library`, `program`), and `macho`
   (`library`, `image`, which was `macho_image`), with what they share at
   the top (verify's byte comparison, `bytes`, which was COFF's
   `image::bytes`; its `Options`, `Pull`, `Fold`, `Depth`, which were COFF's
   library's). One `Input`, `Pull`, and `Options` for fold's three engines
   (`turbonop_fold::{Input, Pull, Options}`, with `Fold`, `Pick`, `Locals`,
   `MIN_SAVING`; `Options` holds what any engine reads, each documented as
   reading its own, and `Options::DEFAULT`), and one driver:
   `turbonop_fold::fold::<E>` over a format's `Engine` (`Coff`, `Elf`,
   `MachO`), which turbonop-lib's `lib` and `ar` personalities call. The engines
   behind it: COFF's 9,776 lines to 9,685, ELF's 2,713 to 2,698, Mach-O's
   5,086 to 5,083 (outside tests), and 207 shared.
   Nothing folded changed: turbonop-lib old (c479e7d1) and new made the same
   libraries, byte for byte, with the same output text and exit codes, of
   MSVC 14.52's 477 libraries (every architecture) under `--compact`,
   `--compact --verify=links`, and `--fold=select-any --locals=merge`
   (1,431 runs), and of tlcorpus's 530 ELF libraries (build-clang,
   build-gcc) and 160 Mach-O archives (`llvm-ar`, `libtool`, universal), by
   the builds' own archiver commands, under `--fold=identical` with
   `verify=full` and `verify=links` and `--strict` (every self-check
   passed). The round-trip examples gave the same summaries (COFF: testdata
   and MSVC's libraries, 93,922 objects; ELF: testdata and the two builds'
   libraries, 11,770 objects, with `-relayout`; Mach-O: testdata and the
   corpus's archives and objects, 5,732), but the order of COFF's parallel
   `e.g.` lines; hexcavator old and new gave byte-identical stdout,
   stderr, and exit codes over testdata's 277 objects and archives (info,
   dump with each of its views, size, ltcg: 2,216 runs). Folding took the
   same time: `perflib.py single` (median of 5, `--fold=identical
   --precomp=library`), `clangSema.lib` 2.22 s to 2.23 s wall with 8
   threads (7.05 s to 6.94 s user), 9.49 s to 9.34 s with one,
   `LLVMCore.lib` 0.68 s to 0.67 s and 2.76 s to 2.73 s; against
   `lib.exe`'s 2.39 s and 0.56 s. ELF's `libclangSema.a` with one thread
   (`--stats`, three runs each) 12.5-13.0 s before, 12.4-12.6 s after, its
   fold phase 10.3-10.5 s in both; Mach-O's `libLLVMCore.a` 2.57 s to
   2.62 s with every thread, 8.44 s to 8.49 s with one (within the WSL
   machine's noise). `cargo xtask test`: 155 binaries, 2,280 passed (six
   new), 8 ignored.
   Left:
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
   - Then the image models.
7. **Archives over objects.** Done (2026-11-29). `turbonop-archive`'s
   container (reading, laying out, and writing archives) names no object
   format: it is given its members' bytes and the index's symbols. Its
   dialects are peers, each a module: `coff` (Microsoft's, which was
   `write`; `lib.exe`'s and `llvm-lib`'s index rules `coff::symbols`, which
   was `symbols`), `gnu`, `bsd`, and `darwin` (which were under `unix`);
   `unix` is GNU `ar`'s and `llvm-ar`'s way of writing any of them (theirs
   of COFF's, `coff::unix`), with the symbols those tools index
   (`unix::symbols`); what every dialect's members have (`Fields`,
   `IndexSymbol`) is at the top with the reader. The indexes are computed
   from the members through the object view, generic over it:
   `unix::symbols::lists` says whether GNU `ar` or `llvm-ar` lists a symbol
   of an object of a format, `object_symbols` applies it to any
   `ObjectView` (a file read in place or a model being edited; a GCC LTO
   object's LTO symbols for GNU `ar`), `member_symbols` reads a member
   through `AnyObject::parse_any` (any ELF or Mach-O file, as LLVM's
   `ObjectFile` reads every one); `coff::symbols::lists` and
   `object_symbols` are `lib.exe`'s and `llvm-lib`'s (a skeleton's object
   from `ObjectFile::parse_at`, which was `skeleton_symbols`). The archive's
   own readers are gone: its ELF reader (`RawElf`, `RawSection`), its
   Mach-O, COFF, and bitcode readings, `ElfSymbol`, `elf_symbols`,
   `gnu_lists`, `llvm_lists`, `coff_symbols`. It depends on
   `turbonop-object` and `-object-any`, and on COFF's crates for the
   Microsoft dialect's own members (import and LTCG objects), no longer on
   `turbonop-elf`, `-macho`, or `-bitcode`.
   The object view gained what the rules read, typed: a COFF weak
   external's record (`WeakExternal`: its default and `WeakSearch`),
   `ObjectSymbol::format_specific` (LLVM's `SF_FormatSpecific`: ELF
   machines' mapping symbols and the rest, `turbonop_elf::Machine::
   is_format_specific`; bitcode's flag), `Binding::Other` (an OS's or a
   processor's binding, which was `Local`), `Definition::Indirect` (Mach-O's
   `N_INDR`, which was `Undefined`) and `Definition::Intermediate` (bitcode's
   and GCC LTO symbols' definitions), `ObjectView::lto_symbols` (GCC's
   `.gnu.lto_.symtab`, `turbonop_elf_object::lto`, from the clean-room
   specification's F36a), and `ObjectView::external_symbols` (the symbols
   seen beyond the object; COFF's view reads no local's name, which
   reading made `lib.exe`'s index of `clangSema.lib`'s members take twice
   as long and touch 140 MB more of the inputs). The views say what the
   rules read: an ELF symbol's extended index is a section's whatever its
   number (`turbonop_elf::Symbol::xindex`), x86-64's large commons are
   commons, an
   ELF view's symbols are `.symtab`'s alone (not `.dynsym`'s), COFF's
   section numbers below -2 and Mach-O's `N_PBUD` and unspecified types are
   absolute (defined, as LLVM takes them), not undefined. LLVM bitcode is an
   object on the view (`turbonop_bitcode::ObjectFile`, its symbol table;
   `ObjectFormat::Bitcode`, `Machine::Bitcode`), and `AnyObject::Bitcode`;
   `turbonop_object_any::file_format` tells a file's format by its
   signature alone.
   Members are opened as models, edited, and replaced: `AnyModel` (COFF's,
   ELF's, or Mach-O's model; `write`, and its view through `visit`), and
   both dialects' `Contents::reindex` (the index made again from the members
   through the view) and `set_index` (the members' symbols given, as a
   caller computes them on every core or from a model it edited); the tests
   rename a member's symbol in its model, write it in its place, and find
   the index made again, and reindex every library of objects in testdata
   byte for byte.
   ARM64EC's manglings are `turbonop_coff::arm64ec`'s, once: `lib.exe`'s
   (`mangle`, `demangle`, from the archive's symbols), LLVM's
   (`llvm_mangle`, `llvm_demangle`, `Mangler.cpp`'s port, from moduledef's
   `llvm`), where `$$h` goes (`insertion`), and `is_ec_machine`;
   turbonop-coff carries LICENSE-LLVM for them.
   Bitcode depends on `turbonop-core`, `-par`, and `-object` alone: its
   embedded-bitcode search moved to `turbonop-bitcode-embedded`, above
   `turbonop-archive` and the object crates (objects' and ELF and Mach-O
   images' sections through the object view, archives' members by
   `turbonop-archive`; bitcode's own archive reader gone); `split` stays,
   `turbonop_bitcode::split`. The graph: archive -> object-any -> {the
   object crates, bitcode, wasm}; bitcode-embedded -> {archive, object-any,
   bitcode, wasm, macho}; nothing in the formats layer depends on
   bitcode-embedded.
   Nothing changed: turbonop-lib old (6d24633b) and new made the same
   libraries, byte for byte, with the same output and exit codes, of MSVC
   14.52's 477 libraries (every architecture) as `lib.exe` (`/OUT`, `/LIST`,
   `--compact`, `--fold=select-any --locals=merge`, and for the 146 ARM64
   and ARM64EC libraries `/MACHINE:ARM64X`, the `/<ECSYMBOLS>/` path) and as
   `llvm-lib` (2,531 comparisons); of tlcorpus's 564 ELF libraries
   (build-gcc, build-clang) and 160 Mach-O archives (`llvm-ar`, `libtool`,
   universal), each archive's `ar t`, `ar s`, `ranlib`, `llvm-ar t`,
   `llvm-ar s`, `llvm-ranlib`, and `x` then `rcs` and `qcT` of its members
   with both tools' personalities, and `llvm-libtool-darwin -static` of a
   Mach-O archive's (every file left compared: 5,196 comparisons, 17,824
   runs). The clean-room comparison (tools/clean-room/ar/compare.py: 29
   format experiments, 89 command experiments, 5 scenarios, bitcode and
   GCC LTO objects among them) found 0 differences. hexcavator old and new gave byte-identical
   stdout, stderr, and exit codes over testdata's 141 archives and bitcode
   fixtures (info, dump with five views, size, relocations, ltcg: 1,269
   runs). The same time: `perflib.py single` (median of 5,
   `--fold=identical --precomp=library`) `clangSema.lib` 1.70 s to 1.70 s
   wall with 8 threads, 5.13 s to 5.16 s with one, `LLVMCore.lib` 0.51 s to
   0.51 s and 1.50 s to 1.46 s; archiving alone (the index computed from
   the members) 0.38 s to 0.38 s and 0.96 s to 0.95 s, `LLVMCore.lib` 0.12 s
   and 0.24 s in both (`lib.exe` 1.45 s and 0.35 s). In WSL (median of 5 to
   21): GNU `ar rcs` of gcc's `libclangSema.a`'s members (1.4 GB) 0.46 s to
   0.47 s, one thread 0.49 s to 0.47 s, folding 8.48 s to 8.57 s and
   15.63 s to 15.76 s; GNU `ranlib`'s index of `libLLVMCodeGen.a` (236
   members) 26 ms to 24 ms, one thread 88 ms to 60 ms; `llvm-ar rcs` and
   `llvm-ranlib` of Mach-O's `libLLVMCore.a` 0.07 s and 0.09 s in both (one
   thread too), folding 4.02 s to 3.98 s and 8.70 s to 8.62 s. `cargo xtask
   test`: 156 binaries (the new crate's), 2,286 passed, 8 ignored.
   Left:
   - **WebAssembly objects on the view**: their symbols are their
     `linking` section's (by kind and index, not by section), which
     `turbonop-wasm` doesn't read yet, and `llvm-ar`'s rules for them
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
8. **CIL and LLVM IR under isa**, on `turbonop-isa`'s interface. Done
   (2026-11-29). `turbonop-cil` (crates/isa/cil) is CIL's decoder, moved
   out of turbonop-clr's `il`: `Opcode` (the 219 opcodes, dense, a
   `turbonop_isa::Opcode`; `OperandKind`), `decode` (an `Instruction`, a
   small `Copy` value, its `Operand` read from its bytes when asked),
   `instructions` (a body's code, as `il::decode` was), and `Cil` on
   `Isa` (control flow: branches, `leave`, `switch`'s table, calls by
   token and `calli`, `jmp`, returns from methods and handlers, throws)
   and `Format` (the IL text `instruction_text` wrote). A `switch` is
   longer than any other instruction: its `Instruction` holds its head,
   `Isa::len` its whole length, and the method's `Context` (the scan of
   its code) its targets, which turbonop-isa now says of an instruction
   longer than `MAX_LENGTH`. Tokens are named through turbonop-isa's
   `Resolver`, `ldtoken`'s by its one new `Reference::TokenWithKind` (named
   with `field` or `method`). turbonop-clr keeps the metadata, method
   bodies' headers and exception clauses, and what a token names
   (`Metadata::token_text`, which was `token_operand`); it can't implement
   an isa crate's trait (isa is the later layer) and the decoder needs no
   metadata, so the `Resolver` over it is turbonop-cil's `metadata`
   feature's (`MetadataNames`). The opcode table's oracle test is
   turbonop-cil's.
   LLVM bitcode split: `turbonop-bitcode` is the container (the bitstream
   reader and, promoted from the tests, its `Writer`; the wrapper; `dump`;
   LLVM's record codes, `tables`; the identification, string, and symbol
   tables, `Identification`, `top_level_blob`, `read_symtab`; bitcode as an
   object), depending on `turbonop-core` and `-object` alone (no longer
   `-par`); `turbonop-llvm-ir` (crates/isa/llvm-ir) the IR decoded from its
   record stream (`Bitcode`, modules, types, constants, metadata, function
   bodies on every core), depending on `turbonop-bitcode`, `-core`, `-par`,
   and `-isa`. In turbonop-isa's vocabulary as far as it fits: `Opcode` is
   a `turbonop_isa::Opcode`, `FunctionBody::flow` a `ControlFlow` (blocks
   as addresses; `successors`, `table_targets`), `attributes` turbonop-
   isa's. `Isa` itself doesn't fit: it decodes an instruction from bytes at
   an address, and an IR instruction is a bitstream record read with its
   block's abbreviations, its function's value numbering, and its module's
   types (a body is decoded whole); and a terminator has successors, not a
   next instruction (an `invoke` is a call that goes on at one of its
   successors, which `FlowKind::Call`'s "returns to the next instruction"
   doesn't say).
   Users moved: hexcavator's info, fuzz, bitcode-embedded's example and
   tests, clr's tests; the notices, README.
   Nothing changed: hexcavator old (46848f63) and new gave byte-identical
   stdout, stderr, and exit codes over testdata (every file) and 594
   bitcode files clang made of LLVM's sources (tlcorpus's build-clang
   commands: `-emit-llvm -O2 -g`, `-flto=thin -O2`, `-flto -O0`; info,
   dump, `dump /headers`, `dump /all`, size, batch, relocations: 9,394
   runs) and over 4,540 .NET files (the SDK's and shared framework's,
   .NET Framework 4's, testdata's; info, dump, `dump /headers`, size,
   checksec, resources, relocations: 31,780 runs). turbonop-clr's dump
   (ClrDump's text, every method's IL) of the 4,420 managed ones was the
   same, 5.25 GB of it, and everything the IR reader decodes (`{:#?}` of
   each module, its blocks and symbol table) of the 609 bitcode modules
   in those files and embedded in testdata's (24 GB of it). The same time
   (median of 21): the dump of `System.Private.CoreLib.dll` 201 ms to
   200 ms and 207 ms to 206 ms (once a method with no `switch` byte
   skips the scan for switch tables; 4% slower before), the IR of the
   largest bitcode (28.6 MB, `-O2 -g`) 106-110 ms to 98-99 ms (the
   bitstream reader's small functions `#[inline]` across the crates'
   boundary: 2-7% slower before), `hexcavator info` of it 169 ms to 164 ms
   wall, 578 ms CPU in both. `cargo xtask test`: 160 binaries (the new
   crates' four, the container's symbol-table oracle), 2,293 passed, 8
   ignored.
   Left:
   - **The instructions trait without bytes.** The smallest extension of
     turbonop-isa that would put the IR on the interface: the queries
     that need no bytes (`Instruction`, `Opcode`, `opcode`, `flow`,
     `table_targets`, `attributes`) in a supertrait of `Isa`, with a
     borrowed context (a generic associated `Context<'a>`: the decoded
     body), and a successor list in `ControlFlow`'s stead for an IR's
     terminators; every instruction set's impl splits in two. Then CFGs,
     call graphs, and fingerprints run on IR too.
   - CIL's `Registers`, `Memory`, `Operands`, and `Assignments`: a stack
     machine's arguments and locals (up to 65,535 of each) as registers
     need a register set other than a `BitSet`; the evaluation stack has
     no names. (CIL is in `turbonop-isa-any` as `Arch::Cil`, with
     WebAssembly, A32 and T32: decoding and encoding, not the other
     capabilities. An image's `Arch` doesn't say CIL: a managed image's
     CLI header does.)
   - hexcavator prints no IL (`dump`, `symbols`, disassembly of managed
     code: above, `.NET`), nor LLVM IR as text (llvm-dis's).
9. **Names.** Done (2026-11-29). One term, one meaning; what mirrors a
   spec's record keeps the spec's names (ELF's `addr`, `vaddr`, `shndx`,
   `si_addr`; Mach-O's `addr`, `vmaddr`, `n_sect`; load commands' `cmd`,
   `nsyms`), our own types full words. "Image" is a linked file:
   turbonop-image's enum of every kind's view is `AnyImage` (was `Image`,
   as `AnyObject` and `AnyIsa`), the trait stays `ImageView`, and `Image`
   is left to the images crates' models to come (beside `ImageFile`, as
   `Object` beside `ObjectFile`). "Kind": a field `kind` is the spec's
   "type" (`type` a keyword), its type named as the spec names it
   (`*Type`); ELF's `e_type` is `FileType` (was `FileKind`, as Mach-O's
   `filetype` is `FileType`; `from_value`, `value`), turbonop-image's
   `Kind` the general `FileType`; `FileKind` and `file_kind` say what a
   file is by its signature (COFF's, Mach-O's, and object-any's, which was
   `FileFormat` and `file_format`). `address` (was `addr`) in
   turbonop-image's `Section`, `Segment`, `UnwindTable`, `ImportSlot`,
   `PointerSlot`, `ImageSymbol` (and the view's parameters), the GNU map's
   records, Mach-O's debug map, fixups, and Objective-C records; Mach-O's
   `ImageFile::base_address` is `image_base`, as every image's. `relocation`
   (was `reloc`, `relocs`): PE's `relocation` module (base relocations and
   the DVRT: `RelocationBlock`, `relocation_blocks`,
   `base_relocation_blocks`, `BaseRelocation`, `base_relocations`,
   `base_relocation_type`), Mach-O's object model's `relocation`, ELF's
   codec module, ELF's model's `relocation_symbol`, `relocation_type`,
   `set_relocation_symbol`. The strings heaps' `get_str` is `string`
   (CLR's `#Strings`, the PDB's names). No aliases on re-export:
   `coff_section_flags`, `WASM_MEMORY`, `skeleton_parts` are their
   definitions' names. One spelling each: PE's header values at the crate's
   top (`magic`, `subsystem`, `dll_characteristics`, `directory`,
   `debug_type`; were `consts::*`) as the other formats' definitions are;
   Mach-O's `eh_frame` module (was `ehframe`); the object view's
   `SectionNumber` and `ObjectSection::number` (were `SectionIndex` and
   `index`: the number a format's symbols give a section, which the
   models' `SectionId::number()` calls a number). Kept as terms of art:
   `rva`, `va`, `vm_*`, `len`, `id`, `Symtab` (`LC_SYMTAB`, `.symtab`,
   LLVM's irsymtab), `eh_frame_hdr`, `Exidx`, MSVC's `FuncInfo` and
   `ip_to_state_map`, ECMA-335's `TypeDef`, `MethodSig`, `rid`, `cb`,
   LLVM's `Abbrev`, `DebugLoc`, `calling_conv`; no format crate chooses
   anything by a name at run time. Nothing changed: hexcavator old and new
   gave byte-identical stdout, stderr, and exit codes over testdata (every
   file; info, dump with seven views, size, relocations, checksec, batch,
   resources, init, signature, ltcg: 13,958 runs) and a sample of the
   corpus (353 of System32's images, 40 of MSVC 14.52's libraries, 254 of
   WSL's and tlcorpus's ELF files, 191 of its Mach-O files: 8,380 runs),
   and turbonop-lib old and new the same libraries, output, and exit codes
   over those 40 libraries (`/LIST`, `/OUT`, `/TURBONOP:compact`, as
   `llvm-lib`) and 73 ELF and Mach-O archives (`ar t`, `llvm-ar t`,
   `ranlib`, `llvm-ranlib`, `ar s` under `--compact`): 525 comparisons,
   the compacted libraries' members' time stamps aside (the clock's); the extension's tests and harness passed, the wasm targets
   built. `cargo xtask test`: 160 binaries, 2,293 passed, 8 ignored.
   Left:
   - turbonop-image's `SymbolKind` (function, data, other) beside
     turbonop-object's (with sections, files, TLS, debug entries): one
     concept, two enums; merging them changes what image symbols say.
   - Outside the formats: `turbonop_dwarf::consts` (the DWARF crate's
     definitions, as PE's were), the demangler's `pub use bumpalo::Bump as
     Arena`.
   - Two `SectionNumber`s: the object view's (a section's number) and COFF
     model's (a symbol's section number field, with its special values);
     coff-object's view names the view's by its path.
10. **Evidence.** Done (2026-11-30). Fuzz targets that call the format
    crates directly (apps/fuzz's `models.rs`): `coff-model`, `elf-model`,
    `macho-model` (read; written back unchanged, the same bytes; laid out
    afresh, read back the same and written the same again; COFF's skeleton
    and header conversion and import objects, ELF's parts and relocation
    codec, Mach-O's LLVM addresses), `object-view` (each model's view says
    what its file's says), `images` (PE, ELF, Mach-O, and WebAssembly
    readers, every table), `archive-write` (archives taken apart and
    written again; archives built from a recipe in every dialect and
    convention, thin, with and without an index, read back to the same
    members and index), `moduledef` (both grammars, the import libraries
    each tool makes read back, the export file). The harness gained
    `minimize`; every fixed finding is under testdata/fuzz/<target>/,
    shrunk, replayed by apps/fuzz's `regressions` test (72 inputs). Run
    about three hours at Idle priority on 8 cores (three runs,
    coverage-guided, after a few minutes blind), they found and this step
    fixed: COFF skeletons' holes overlapping other parts (a panic, or
    wrong bytes), a raw section definition's conversion between headers;
    ELF fresh layouts' alignment overflow (a capacity panic, runaway
    allocation), `SHT_NULL` sections' sizes lost (an unchanged object
    written back differently), string tables linked to no section of
    bytes (an index panic in `write_parts`, wrong names), a damaged name
    offset not found in a kept table (written back differently), a file of
    no sections at all; moduledef's NUL in a line (lib.exe ends the line
    there, measured; the writers panicked); an index-less Darwin archive's
    mode lost, an empty member name written as a linker member's `/`, a
    Microsoft member's name with a newline (read back cut), a BSD archive
    whose members are padded as Darwin's read as Darwin's; and
    the object view of each file and of its model disagreeing on damaged
    objects (COFF section numbers above 0xFEFF,
    strings to a table's end, `HighNumber` in regular records, relocations
    at pointer 0, uninitialized data's contents, raw section definitions
    and weak externals; ELF names from an `SHT_NULL` table, names past
    their table, tables of a size the model doesn't decode; Mach-O's
    scattered relocations, now LLVM's rule, x86-64 alone never scattered,
    and contents at offset 0). The goldens found one more: Mach-O's view
    took ARM64's `ADDEND` (and pairs') `r_symbolnum` for a section. Golden
    fixtures in CI: testdata/elf/model
    (23 objects: GCC, GNU `as`, LLVM 24, clang 21; 16 machines; CREL, GCC
    LTO, compressed debug sections, groups, symbol versions;
    tools/elf/model.sh) and testdata/macho/model (15 objects: x86-64,
    ARM64, arm64_32, i386, ARMv7; tools/macho/model.sh), each with its
    model's dump and fresh layout as goldens (`tests/golden.rs` in each
    object crate), checked privately against llvm-readobj (LLVM 24): 0
    differences, the fresh layouts' too. Every crate of crates/formats, and
    cil and llvm-ir, has an Evidence section: what it covers, leaves out,
    which oracle, and which test (CI or private). Left:
    - Images have no model, so no round trip; their goldens are the
      readers' (elf-image's `readobj.rs`, macho-image's `tests/it`), not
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
      `<int32>`, cil's `MetadataNames` without its feature.
11. **Test layout.** Done (2026-11-30). One layout (README's Testing,
    docs/architecture-review.md's Layout): tests that reach what they test
    from outside are the crate's integration tests, one binary,
    `tests/it/main.rs` with a module per file; tests of private items are
    a module file `foo.rs`'s sibling `foo_tests.rs` (`#[cfg(test)]
    #[path = "foo_tests.rs"] mod tests;`, the form size's, dwarf's, and a
    few others already had), a crate root's or a `mod.rs`'s `tests.rs`. A
    test module's own child is `foo_bar_tests.rs` (turbonop-lib's
    `run_links_tests.rs`, verify's `image_equiv_tests.rs` and
    `library_links_tests.rs`). Each file was compiled against its crate's
    public items alone (its module's imports beside them) to tell which:
    of the 43 directories that held only a `tests.rs`, 17 went to
    `tests/it` (coff-object's import objects; moduledef's descriptors,
    exp, exports, imports, option; wasm-isa's code; archive's COFF
    symbols; fold's COFF analysis and units; the linker's argument words;
    verify's report; codeview's C13, remap, type references, writing;
    pdb-write's merge) and 26 became siblings (turbonop-lib's nine: a program
    has no public API); the 4 directories of test files beneath others
    (turbonop-lib's `msvc/run/` and `run/tests/`, verify's `image/tests/` and
    `library/tests/`) went too. For one layout, the 10 `foo/tests.rs` in
    directories of foo's other submodules moved as well: 8 siblings
    (hexcavator's diff, turbonop-lib's unix, archive's COFF, fold's rewrite,
    precomp, DWARF, ELF, verify's COFF PDB; the rewrite's `loose_tests`
    is `rewrite_loose_tests.rs`), 2 to `tests/it` (fold's Mach-O, verify's
    ELF). Each move by `git mv`; only `use` lines changed (and a module's
    `clippy::cast_possible_truncation` allowance where its crate's root had
    allowed it); wasm-isa's tests, all outside it now, let it be
    `[lib] test = false`, as the isa crates are. The crates with a binary
    per integration test file have one (core, bitcode, clr, macho-object,
    pe-image, symbolize, trace-analysis, archive: 25 binaries made 8).
    `cargo xtask test`: 163 binaries to 149, 2,297 passed and 8 ignored
    in both; a clean build 363 s to 346 s, a run (warm, three each)
    22.4-23.1 s to 21.2-22.5 s. Left:
    - The linker's `config/tests.rs` (alone in `config/`) and its
      `tests/rules.rs` (a binary of its own) wait for #92, which changes
      both: then the same (a sibling or `tests/it`, by what it reaches),
      and `rules` into `tests/it`.
    - Many crates' unit-test binaries hold a few tests each: a crate whose
      tests could all be outside (`[lib] test = false`) would save a
      binary; not looked for beyond the moved files.

The formats review's eleven steps are done (2026-11-30). What's left of
it is each step's "Left" above; the larger pieces: typed bit sets for
the flag sets (3, 4); the image models, and with them the images' round
trip (6, 10); one fold engine behind the driver, and COFF's fold units
found once (6); WebAssembly objects on the object view (7); the
instructions trait without bytes, for LLVM IR, and CIL and WebAssembly
on the isa interface (8); one `SymbolKind` (9).

## Managed and other non-native binaries

Binary analysis and size analysis for code that runs on a virtual
machine, not only native images (PE, ELF, Mach-O) and WebAssembly:

- **.NET assemblies.** The parser is done: `turbonop-clr` reads a PE
  image's CLI header, the metadata root and every stream (`#~` and `#-`
  with its `Ptr` tables, `#Strings`, `#US`, `#GUID`, `#Blob`, `#Pdb`),
  every table of ECMA-335 II.22 and of the portable PDB with typed rows
  and the lookups between them, every signature kind, names as IL spells
  them, method bodies (tiny and fat, exception clauses) and their IL
  (every opcode, tokens resolved), custom attribute values, permission
  sets, marshalling descriptors, `.resources` files and their entries'
  sizes, the strong-name signature, v-table fixups, document names and
  sequence points, and the ReadyToRun header. Tested against
  System.Reflection.Metadata (tools/clr/ClrDump.cs) on its fixtures and,
  where there's a `dotnet`, on the framework's assemblies, every one. Left:
  - **`size`**: done for every data source (`turbonop_size::clr`): each
    type is a compiland in its namespace's library, owning its methods'
    IL bodies, its fields' initial data, its metadata rows, and the heap
    entries only it refers to (`[metadata] <member>` symbols, charged to
    the member); what no type owns is named for what it is (a table's
    rows, a heap's shared entries, the headers, each resource, the
    strong-name signature, ReadyToRun's header and sections). `crates`
    gives namespaces; `-disassemble` lists a method's IL. Left:
    - `-findings` and `-sizebench` on a managed image (they read
      `DebugInfo`: findings could take it optionally, and find duplicate
      field data and generic instantiations' bloat from the symbols);
    - `query`, and the other commands that load a program
      (`turbonop_program` has no managed images: give `Program` the
      metadata's model and symbols when there's no PDB);
    - a portable PDB's source lines for `sourcefiles` and `inlines`;
    - attributing a C++/CLI image's native code from its PDB alongside
      the metadata (such images are refused with a PDB now).
  - **`dump`, disassembly**: the tables, IL (as ildasm shows it, beyond
    `-disassemble`'s listing, from turbonop-cil's `Cil` and
    `MetadataNames`), and resources; `info -json`'s fields (only
    the text `info` has the metadata now).
  - **The extension's pages** for all of it (they read `size`'s output,
    so its managed reports show; nothing .NET-specific is drawn yet).
  - **ReadyToRun decoded**: method entry points (MethodDefEntryPoints'
    native array, InstanceMethodEntryPoints' native hashtable), and
    RuntimeFunctions (the native code: `size` labels the sections as
    wholes, and should charge each method its native code too, and
    disassemble it), import sections and fixups,
    inlining and debug info; composite images (whose header is the
    `RTR_HEADER` export, not ManagedNativeHeader).
  - **Native AOT images** (no CLI header: .NET's own metadata, the
    `__ReadyToRunHeader` of the runtime's type manager).
  - **Portable PDBs, the rest**: local constant signatures, import scope
    blobs, custom debug information by kind (embedded sources, source
    link, state machine scopes, dynamic locals); embedded PDBs (the debug
    directory's deflated entry) and finding a PDB from the CodeView entry.
  - **Custom attributes naming other assemblies' enums**: their
    underlying types are only known from those assemblies
    (`EnumTypes::add_assembly`); hexcavator should load the references it
    can find (int32 is assumed otherwise, as System.Reflection.Metadata's
    decoder does).
  - **C++/CLI mixed images**: the v-table fixups' native thunks, native
    method bodies (code type native, not IL), field-kind stand-alone
    signatures; and edit-and-continue deltas (ENCLog, ENCMap applied).
- **Java.** The parsers are done: `turbonop-java` reads class files of
  every version (Java 1.1's to 27's, preview features), the whole
  constant pool (dynamic constants, modules, packages, method handles and
  types), every standard attribute and the JDK's own (ModuleHashes,
  ModuleTarget, ModuleResolution, CharacterRangeTable), annotations of
  every kind with type annotations and defaults, StackMapTable frames,
  descriptors and generic signatures written as Java writes them, and
  every JVM instruction; `javap` writes a class as JDK 21's `javap -v -p`
  does. JARs on `turbonop-zip` (a general ZIP reader: ZIP64, data
  descriptors, extra fields, stored and deflated entries, data before the
  archive, encryption named, multi-disk refused): the manifest, the
  multi-release layout, signature files, each class's sizes. Tested
  against javap: every fixture class (tools/java, built by build.cmd)
  line for line, hand-built classes (jsr/ret, goto_w, condy, reserved
  opcodes, rare attributes) and a sample of the JDK's classes live where
  there's a JDK 21; every class of the machine's JDK reads with no
  errors. `hexcavator info` shows a class's declaration and members, and
  a JAR's main class, classes, packages, versions, and signatures. Left:
  - **`size`**: a JAR by package, class, and method (the class files'
    parts from `ClassFile::layout` and `Member::size`, each entry's
    compressed size and ZIP overhead from `Jar::classes`, the compression
    shared out over a class's parts), the constant pool's entries to the
    members that use them, resources and `META-INF` as their own groups;
    findings (duplicate classes across versions, unused versions, big
    constant pools, debug attributes a release build could drop).
  - **`dump`, `symbols`, disassembly**: classes as `javap::render` writes
    them, members as symbols, bytecode in the disassembly views; `info
    -json`'s fields; JMODs (`turbonop-zip` reads them already) and the
    runtime image (`lib/modules`, jimage: its own format).
  - **Signatures verified**: a signed JAR's digests (the manifest's
    against the entries, the `.SF`'s against the manifest) and its PKCS #7
    block (turbonop-signature has the cryptography).
  - **Bytecode on turbonop-isa**: `turbonop_java::bytecode` as a crate of
    its own under crates/isa, on turbonop-isa's interface, as CIL's is
    (turbonop-cil).
  - **javap of other JDKs**: the renderer follows JDK 21's javap; JDK 22's
    (the java.lang.classfile rewrite) writes some attributes differently.
  - **The extension's pages** for all of it.
- **Android DEX files.** The parser is done: `turbonop-dex` reads DEX
  files of versions 035 to 041 and 041's containers of several: the
  header (Adler-32 checksum and SHA-1 signature verified), the map, every
  id table (strings decoded from MUTF-8), type lists, class data, code
  items with tries and catch handlers, debug information run to
  positions and locals, annotations and every kind of encoded value,
  static values, call sites, method handles, hidden-API flags, Dalvik
  bytecode (every opcode and format, the payloads) rendered as dexdump
  writes it with indices resolved, Java type names, and each class's and
  method's bytes (`size::class_sizes`, `package_totals`). Tested against
  dexdump byte for byte on d8's output for each version
  (tools/dex/build.cmd), on hand-written files with every opcode, debug
  opcode, value kind and hidden-API flag (tests/it/writer), and live
  (hexcavator-private's `dex`) on a two-file container and on d8's own
  jar. `hexcavator info` shows each file's version, checksum and
  signature, and counts. Left:
  - **APKs and AABs**: the `classes*.dex` in them (the archive is
    `turbonop-zip`'s to read); and their resources and native libraries, as a container's members for `size`.
  - **`size`**: classes, methods, and packages as compilands (the
    numbers are `size::class_sizes`'), with what belongs to no class:
    ids, string data, the map, padding; shared annotation and debug
    items are counted for the first class that refers to them.
  - **`dump`, `symbols`, disassembly**: classes and methods as symbols
    (`names` for Java's spellings), bytecode from `insn` and `text`;
    `info -json`'s fields.
  - **The extension's pages** for all of it.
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
  bounded by their locators (a stripped PDB's lambdas' tables too); an
  image built without it (`/GR-`: link.exe) still infers a table with no
  symbol, right after one, as more of it (link.exe's `std::function`s).
  Heuristics to weigh: a second deleting destructor, or a run of slots
  all of one other class. And a table RTTI names is named in the
  demangler's long form (`` `int __cdecl main(int,char * *)'::`2'::<lambda_1> ``)
  where functions' names have the short one (`` `main'::`2'::<lambda_1> ``):
  its own class's slots aren't told from others' yet.

## LLVM bitcode

`turbonop-bitcode` reads the bitstream (any: IR, serialized diagnostics,
remarks; its dump is llvm-bcanalyzer's, byte for byte) and LLVM IR
modules, every instruction of every body, debug information's compile
units, files, and subprograms, and the `irsymtab`, in bitcode files and
embedded in objects and archives. `hexcavator info` describes a bitcode
file and an object's embedded bitcode. What's left:

- **`hexcavator size` weighing LTO objects.** Each function's block
  size in bits (`FunctionBody::bits`) is there, with its subprogram's
  source file and line: a bitcode file, an archive of LTO objects, or an
  object's `.llvmbc`, weighed by function, source file, and archive
  member, as `size` weighs machine code.
- **`hexcavator symbols` of bitcode.** The `irsymtab`'s symbols (as
  llvm-nm lists an LTO object's), and for bitcode without one, symbols
  made from the module as `irsymtab::build` makes them (name mangling by
  the data layout, and module-level inline assembly's symbols, which
  need an assembler's view of the asm).
- **`hexcavator dump` of bitcode.** The bcanalyzer dump is there
  (`turbonop_bitcode::dump`): a command for it, and IR as text
  (instructions with their operands, constants, types), llvm-dis's way.
- **Summaries.** The ThinLTO and full LTO summary blocks
  (`GLOBALVAL_SUMMARY_BLOCK`, `FULL_LTO_GLOBALVAL_SUMMARY_BLOCK`) are
  noted, not read: their per-function instruction counts, call edges
  with hotness, references, and type tests; and combined index files
  (`MODULE_STRTAB_BLOCK`).
- **The rest of the debug information.** Every metadata record is kept
  with its operands; only compile units, files, and subprograms are
  interpreted. Types, variables, scopes, and locations' inlining chains
  as `DebugInfo` gives them for DWARF and PDBs would let `query`,
  `types`, and `layout` read an LTO object.
- **LLVM's upgrades.** Old bitcode reads as it was written: what LLVM's
  reader rewrites on the way (debug intrinsics to debug records, an old
  `cmpxchg`'s implied `extractvalue`, constant expressions LLVM no longer
  has expanded into instructions, intrinsics' new signatures and
  attributes) isn't applied. Over LLVM's own test inputs (bitcode from
  3.2 on: `llvm_test_inputs` in the crate's tests, run by hand), those
  are the only differences from llvm-dis.
- **The module hash.** `MODULE_CODE_HASH` is read, not checked
  (llvm-bcanalyzer's `--check-hash`: SHA-1 of the string table and the
  module block).
- **Apple's bitcode bundles.** A linked Mach-O image's
  `__LLVM,__bundle` is a xar archive of its objects' bitcode: not read.

## Speed

Every command should be as fast as the hardware allows (on clang.exe,
175 MB with a 1.1 GB PDB, as measured). What's left:

- **x86 decoding** (60 ns an instruction, on clang.exe's code): building
  the instruction is half of it (`Decoder::build`: its operands, and the
  instruction returned), finding the entry among an opcode's candidates
  a sixth. (Building the operands in the instruction returned, rather
  than gathering them and copying them in, was slower.) What would pay:
  operands built lazily, or a decode for cross-references and
  fingerprints that builds only memory operands and branch targets.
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
  own").** Done 2026-11-30: `data` and `initializers` by name or prefix,
  in every personality, the self-check, `turbonop-lib verify`, and `turbonop-lib
  analyze`; `stats` lists the names that kept members from folding.
  Open:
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
- (Done 2026-11-30: `--pull=preserve`'s side-effects rule is gone on
  COFF, with the weak-external technique's remains (the `weak_externals`
  option, renamed copies, their accounting); the self-check now requires
  every index entry where it was. The plan's "`--pull=relaxed` on LLVM"
  has the evidence, `tools/turbonop-lib/preserve/run.py` the adversarial
  links. Open: ELF and Mach-O keep the rule, having no aliases; and
  whether `relaxed` is still worth having, for 0.2% more saving.)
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
- **Hardening (docs/turbonop-lib-guide.md).** Done: a failed fold (panic,
  layout, self-check) writes the unfolded library with one warning;
  `verify` (`full` by default; `links`, `off`), `strict`, `inject-failure`; output retries and
  cleanup; `tools/turbonop-lib/incremental` (incremental, FASTLINK, LTCG,
  lld-link; x64, x86, ARM64); `tools/turbonop-lib/corpus/everylib.py`. Open:
  - the self-check, made cheaper (the plan's "The self-check"), still
    adds about 0.65-0.70x folding's CPU (`clangSema.lib`, `LLVMCore.lib`,
    loaded machine) and a quarter more peak working set. Left: a third of
    what remains is kernel time, mostly faulting in the mapping of the
    library just written (prefetching the view would need new unsafe
    FFI); the compare stage's name hashing (interning names once per
    library would make its maps integer-keyed). `verify=links` is done
    (opt-in; `full` stays the default): every check but the contents'
    fingerprints, about a quarter cheaper with 8 threads (clangSema 3.57 s
    to 2.64 s, LLVMCore 0.94 s to 0.74 s; loaded machine), no commit
    saved. Most of what either mode costs now is reading the members and
    faulting in the written library; profile the read stage next (not
    yet done);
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
  - (Found: the 305 SDK libraries whose `--fold=none /Brepro` output
    wasn't lib.exe's were lib.exe copying a lone library input byte for
    byte; turbonop-lib now copies it too, also when folding leaves it
    unchanged or falls back.) (Done: ARM64X libraries archived again as
    lib.exe 14.52 does: for ARM64, ARM64EC and x64 members left out; the
    machine inferred from the first member in output order;
    `/<ECSYMBOLS>/` only for `/MACHINE:ARM64EC|ARM64X`; import objects
    listed with `__imp_aux_`, `__auximpcopy_`, `__impchk_`; see
    `tools/coff/arm64x.cmd`.) Left: of the SDK's and MSVC's 477 ARM64
    libraries archived again (`tools/turbonop-lib/corpus/rearchive.py`, the
    threadripper's VS 2026 Professional), 47 differ in bytes and 4 in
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
  - (Done: `libucrt.lib`'s and `Uuid.lib`'s fallbacks were cl's C and C++
    front ends' copies of one COMDAT, kept apart by the environment's
    `@comp.id`/`S_COMPILE3`: verify allows them now; `BufferOverflow.lib`'s,
    verify comparing `.retplne` as bytes: its records are entries now.)
  - `turbonop-lib verify` (not the self-check, which skips index checks the
    original fails too) reports Microsoft's ARM64X libraries' EC
    definitions as missing from the index: it doesn't read
    `/<ECSYMBOLS>/`;
  - folding a folded library works (the plan's "Folding a folded
    library"; `tools/turbonop-lib/refold/run.py`). Done: `lib.exe` (/WX)
    combines folded libraries without LNK4006: the aliases' default is now
    `__ImageBase`, which the linkers define, not `__turbonop$alias`, which
    every synthesized member defined (the alias technique has the options
    measured); libraries in the old form fold again into the new. Open:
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
  - (Done: `/GL` objects' index: the IL's compressed fields (a body's
    length, the reference count, each reference's use count) were read as
    bytes, losing every reference after a large body; `tools/coff/ltcg-refs.cpp`.)
  - link.exe's incremental relink after a `/Yu` library member changes
    fails with lib.exe's library too (LNK1235; LNK1236 folded).
- **Phase 1: what is left of the writers.**
  - CodeView: done (`symbol_refs`, `c13`, `write`, `remap`; checked on
    both corpora by `turbonop-codeview`'s `corpus` example). Still open:
    rewriting a record whose binary annotations' file offsets change
    length (`remap` reports it; `annotations::rewrite_files` does the
    bytes), and the kinds whose layouts nobody documents (S_FRAMEREG,
    S_FASTLINK, S_GPROC32EX and the rest `symbol_refs` lists as unknown)
    if a compiler is found writing them.
  - `/DEF`: done (plan 1.2). Left: `lib.exe`'s ARM64EC hints (memory it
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
- **Link equivalence (phase 2.6).** `turbonop-lib verify` and
  `turbonop-lib compare-images` are done (`turbonop-verify`; see the plan's
  "The tools"), and `relink.py` runs compare-images over link.exe and
  lld-link, /OPT:REF and NOREF, /DEBUG:FULL and GHASH. Still open:
  - compare-images on x86 (32-bit) images: decode x86 code, so relative
    calls between moved functions don't show as differences; and on an
    ARM64 image (only synthesized instructions are tested);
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
  - The proof run (the plan's "The proof run"): done. With turbonop-lib
    `3079a7f6`, `fold=identical` and `compact`, `check-llvm`, `check-lld`
    and the full `check-clang` have every test's outcome the same as
    lib.exe's build. Left: each library archived alone
    (`proof.py archive-times`) for turbonop-lib's time against lib.exe's on a
    quiet machine; the proof again on ARM64 and x86 builds, `/Zi`, and
    clang-cl.
- **Phase 2.4's open ends** (folded units' CodeView, done for x64 MSVC
  and clang-cl).
  - (Done: lld-link loaded members link.exe didn't, 2.8 MiB more code in
    `llvm-nm`, because a member that gave up a copy had the name
    undefined. With [the alias technique](docs/turbonop-lib.md#the-alias-technique),
    lld-link's images against folded libraries have the original's
    sections to the byte in size.)
  - (Done 2026-11-30: the self-check reads `.llvm_addrsig`, a side table
    of ULEB128 symbol indices, as the engine splits it; before, every
    fold of clang-cl objects with one failed the self-check and was
    written unfolded. Older fixtures still use `-fno-addrsig`;
    `testdata/turbonop-lib/sections`' clang-cl objects have the table.)
  - (Done 2026-11-30: turbonop-lib's index of clang-cl objects is
    `lib.exe`'s. `lib.exe` lets a later member take an alias's entry (any
    definer) and a common symbol's (a definition or common one); the
    writer, the self-check's and verify's index model follow it, and the
    defaults test has clang-cl objects whose `??_E` is an alias in three
    members. Folding keeps every entry (turbonop-lib indexes its own aliases
    as definitions). Open: `lib.exe` refuses two aliases of one name with
    different defaults (LNK1227), turbonop-lib's `lib` takes them.)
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
- **Phase 3: shared types.** 3.1 to 3.4 are done (`--precomp=library`;
  see the plan's "Phase 3 results"). Still open:
  - 3.5, `--precomp=clustered[=<n>]`, is done (the plan's "Phase 3.5
    results"). Open: an option for its weight (16) and the numbers of
    groups tried; seeds that model real links (several members' closures
    at once) rather than one member's; the same groups when a clustered
    library is compacted again; and its 0.1 to 0.25 s a library, mostly
    finding the first definers and closures again (reuse the engine's
    definers).
  - (Found: folding's 2.47× `lib.exe` on `build-z7` came from inserting a
    member's anchors one at a time, each renumbering the whole object;
    fixed in 863ae3d6, `clangSema`'s rewriting 11 to 15 s back to 0.3 s.
    Measure the 20 largest libraries again on a quiet machine.)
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
- **Phase 4: less conservative folding.** `--fold=select-any`, `--pick`,
  `--locals=copy` and `merge`, and `--report odr` are done (see the plan's
  "Phase 4 results"). Still open:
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
- **Phase 6: ELF** (see the plan's "Phase 6 results"). Done: the GNU and
  BSD archive writers and the `ar`, `llvm-ar`, and `ranlib` personalities
  (6.1), the ELF object model (6.2), a first `--fold=identical` for ELF
  (6.3), ELF `verify` and `compare-images` (6.4), and folded functions'
  DWARF in synthesized members, split DWARF 5 included (6.5). Still open:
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
  - ELF `verify` and `compare-images` are done (the plan's 6.4). Open:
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
- **Phase 7: Mach-O** (see the plan's "Phase 7 results"). Done: Darwin
  archives and the `libtool -static` personality (7.1), the object model
  (7.2), `--fold=identical` with `verify` (7.3), x86-64's FDEs and LSDAs
  moving with their units, givers' DWARF moving with their code,
  synthesized members' DWARF, and a Rust `compare-images` for Mach-O with
  dSYMs (7.4), givers' DWARF without the moved copies' DIEs (7.5),
  dsymutil's keeping rules read and applied: givers without named types
  no keepable DIE reaches, synthesized members declaring the classes
  their givers define (opt-in: `--debug-types=shared`), single-use strings inline (7.6), and the corpus
  scripts (`tools/turbonop-lib/macho-corpus`). Still open:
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
  processes").** Done: compact members, objects read one at a time when
  folding identical copies, a bounded writer, mimalloc's eager commit off,
  slots shared among turbonop-lib processes. Left:
  - Done (2026-11-28, the plan's "Speed on a 16-core Threadripper"): the
    matrix on a quiet machine, both LLVM builds (PCH and not), against
    `lib.exe` and llvm-lib, and links against compact libraries; an ETW
    profile (Stackrabbit); mapped output written on 8 threads, members read
    from their files; parallel open, index sorts and one-of-each, fold's
    definers; balanced per-member maps; slots capped at 16; the end left to
    the process.
  - Left, from that profile: on 32 threads, page faults and unmappings
    wait on the kernel's page-list and working-set locks (compaction uses
    2 to 3 times the CPU on 32 threads that it does on one, and doesn't get
    faster past 12 to 16). Fewer fresh pages would help most: a thread
    pool that keeps its threads' heaps (turbonop-par makes new threads for
    every step, and exited threads' memory isn't all reused), a smaller
    object model, the self-check reading the written library through the
    views it was written by rather than mapping it again.
  - Done: links against compact libraries. Before the member budget
    (#125) they were slower on the PCH build (link.exe up to 9%, lld-link
    0.64x on clang.exe with 4 times the commit); with it, every link of
    both builds is faster than against `lib.exe`'s libraries (1.04 to
    1.34x with PCH, 1.10 to 2.19x without), lld-link's commit as
    `lib.exe`'s libraries' (the plan's "Linking against compact
    libraries").
  - mimalloc commits the main thread's first segment whole (32 MiB) during
    its own process start, before any initializer of turbonop-lib's can turn
    eager commit off (tried `.CRT$XCU`, `XCB`, `XIAA`); only
    `MIMALLOC_EAGER_COMMIT=0` or building mimalloc with
    `MI_DEFAULT_EAGER_COMMIT=0` (every binary of the workspace) avoids it.
    llvm-lib's peak commit is 2 MiB on a small library, turbonop-lib's 38.
  - The output's old file is deleted when the new one replaces it (0.1 s
    for a 1 GiB library, in a rebuild): could be renamed away first and
    deleted while the library is made.
  - Done (2026-11-28, the plan's "Memory, round 2"): every mode reads
    its objects one at a time, shared types, select-any, `--locals`, and
    `--report odr` included; `strip` edits the object in place; unit facts
    are 176 bytes (from 288), their names borrowed.
  - Per-thread memory is still about 60 MiB a thread on clangSema.lib
    (from 91): the 8 largest members' objects at once, and what is made of
    them. Freed memory is reused across steps (mimalloc reclaims the
    exited threads' segments: with `MIMALLOC_MAX_SEGMENT_RECLAIM=0`,
    240 MiB more); what isn't reused is pages left part-used (purging at
    once, `MIMALLOC_PURGE_DELAY=0`: 330 MiB less commit, 23% more CPU).
    Left: a smaller object model (96 bytes a symbol, 128 a section, in
    `turbonop-coff-object`), writing members as they are made rather than holding
    them all (222 + 58 MiB on clangSema.lib), maybe a scoped thread pool.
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
- **hexcavator diff on folded layouts** (`-only functions`, the C++/WinRT
  run's second opinion): a switch's jump table of image-relative offsets
  differs when its function moved; data at the end of `.data` without
  file bytes differs from the same zeros with them.

## turbonop-link

[The plan](docs/turbonop-link.md). What links so far: C and C++ with every
CRT, DLLs and import libraries, resources, delay loading, `/DEBUG` (the
PDB), LLVM's `llvm-tblgen`. Byte for byte link.exe's images (time stamps
aside): C and C++ with the dynamic, static, and debug CRTs, a DLL with
exports (and its x64 import library, byte for byte, and export object),
delay loading, resources; with `/DEBUG /INCREMENTAL:NO`, the
same but for the PDB's GUID, age, and name.

- **ARM64, the rest** (docs/turbonop-link.md, "ARM64"; plain ARM64 links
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
  - The map of `/GUARD:CF` `/DEBUG` with the static debug CRT: each
    import's `.debug$S` line's offset is back from 0x1000 past the
    image's end in link.exe's (0000:ffeed000 for a 0x112000-byte image;
    turbonop-link: ffeee000); the image is the same.
  - x64 (ARM64 not measured): an object of `.gehcont$y` with no relocations
    and `/GUARD:EHCONT`: link.exe's image has a `.reloc` section and a Rich
    header that turbonop-link's lacks (the tables are the same).
  - The map of a `/DEBUG` delay-loading program: link.exe's empty
    `.edata` group sits 2 bytes before the end of `.didat$7`'s room
    (0x...ea where turbonop-link has 0x...ec); the image is the same.
  - A map without `/Brepro` prints its time stamp's time in UTC; link.exe's
    in local time.
  - Rust: `aarch64-pc-windows-msvc` links of this repository's crates,
    replayed through both linkers.
- **x86, the rest** (docs/turbonop-link.md, "x86"; x86 links byte for
  byte: C, C++, SEH, TLS, DLLs, `/DEBUG`, delay loading, `/GUARD:CF`,
  exports, Rust). Left:
  - `TOKEN` relocations (CLR's): not supported.
  - A `.def`'s syntax error's wording: link.exe's `k.def(3) : fatal error
    LNK1118: syntax error in '1.0' statement`, turbonop-link's names the
    file only, with its own words (all machines).
  - The PDB: the same gaps as x64's (import libraries' modules, thunks'
    contributions' characteristics, IPI's `LF_UDT_MOD_SRC_LINE`, named
    streams), and the new FPO's string offsets follow turbonop-link's
    `/names` order (logically the same).
  - `/TURBONOP:incremental` for x86 (x64's only); modules' frame data
    would need patching in the DBI.
- **`/TURBONOP:check-patch` reports a difference where the patch is
  equivalent** (found 2026-12-06 by the wide fuzz, seed 34, `/Gy` with
  library units: toggle-import, add-function, change-function; plan in
  `X:\fz\wide-gy\failures\seed-34-step-16\minimal.txt` on the
  ThreadRipper). The check, against the pinned relink, finds a library
  member's `.text$mn` and a stub's jump different (`Stubs+0x366`), and the
  link falls back to a full one; the same plan without the check patches,
  and the image is equivalent. Likely a function added or moved by an
  earlier patch, reached through a stub in one and directly in the other,
  beyond the case the check already declines ("a function a patch added,
  reached without a stub"). The fuzzer counts it a failure. Also with
  the linker from before #256 and #257.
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
- **Rust: the PDB isn't link.exe's yet** (the images identical; found
  2026-12-09 with hexcavator's PDB diff on procupine's opt-level 0 link):
  - `/NATVIS`: link.exe puts each file in the PDB (`/src/files/<path, in
    lower case>` named streams, and `/src/headerblock`) and its SHA-256
    in `* Linker *`'s checksums and source files; turbonop-link reads the
    option and writes none of it.
  - Modules: link.exe opens one module per (module name, object name), so
    an import library's descriptor, null descriptor and null thunk
    objects and the DLL's module (all `KERNEL32.dll` of kernel32.lib) are
    one module, their records one after another (S_OBJNAME and S_COMPILE2
    repeated); turbonop-link makes one module each (489 against 449). Not
    Rust's alone: a C link with one import library shows it (4 `a.dll`
    modules against 1). Merging moves records within a module's stream,
    so the globals that point into it must follow.
  - Types under `/OPT:REF`: link.exe keeps 24,210 TPI records (as many as
    with `/OPT:NOREF`), turbonop-link prunes to 22,356 (IPI: 19,135
    against 16,649): link.exe's pruning doesn't follow what /OPT:REF
    drops. rustc passes `/OPT:REF` even at opt-level 0, with `/DEBUG`.
- **`/OPT:REF,NOICF` followed by `/OPT:NOREF`**: procupine's opt-level 0
  link with `/OPT:NOREF` appended was 2,839,040 bytes from link.exe and
  2,207,744 from turbonop-link (found 2026-12-09; rustc never passes it).
  A small C program is the same from both (2026-12-13): try the Rust link
  again.
- **`/MAP`'s speed**: 0.94 s of turbonop-link's 1.9 s for hexcavator's
  release link (link.exe's whole link: 2.8 s with the map).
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
- The IPI difference between two links of /Z7 clang (`LF_UDT_MOD_SRC_LINE`
  records' module 0 in one, 1 in the other) came only from the two links'
  different output names (a.pdb, b.pdb): with the same names, the PDBs
  are byte-identical.
- **The PDB's modules and contributions, what's left after module merging**
  (measured 2026-12-09 on a C link and a Rust one, procupine, rustc's
  link line replayed):
  - **`Import:` modules, one per DLL and library.** link.exe makes one
    per (DLL, import library): `Import:ntdll.dll` twice, for an rlib's
    import library and the SDK's. It lists each import with
    `S_OBJNAME` and `S_COMPILE3`, and `S_THUNK32` and `S_END` only if it
    has a thunk. Rust's imports through `__imp_` have none, so
    turbonop-link writes those modules no stream. turbonop-link makes
    one `Import:` module per DLL and lists only the imports with thunks
    (Rust: 5 `Import:` modules fewer than link.exe's 136 modules).
  - **DLLs of one name in another case.** An rlib's raw-dylib-style
    import library (`advapi32.dll`) and the SDK's (`ADVAPI32.dll`) are
    two import descriptors in link.exe's image, with two directory
    entries, and two DLL modules in its PDB. turbonop-link folds them
    case-insensitively, which is an image difference: procupine's
    `.rdata` and `.idata` differ.
  - **The linker's pieces' characteristics.** link.exe gives what it
    makes an input section's characteristics: the debug directory's and
    the CodeView record's `0x40300040`, common data `0xC0401080`.
    turbonop-link gives the output section's. link.exe also lists no
    contribution for `.reloc`, nor any for `.pdata`; turbonop-link lists
    `.pdata`'s input sections and `* Linker *`'s `.reloc`.
  - The C link's modules now match link.exe's (47, the same names and
    objects, in its order). The Rust link is 131 to 136 for the reasons
    above.
- **`/DEBUGTYPE:PDATA` in a patch relink:** the patch would remake the
  PDB's copies of the function table and unwind data (a relink now links
  in full). Also `/DEBUGTYPE:FIXUP`'s order of objects, if anything
  needs link.exe's.
- **Odd images, the rest** (measured 2026-12-13, x64):
  - Every import of a `/DELAYLOAD` DLL discarded by `/OPT:REF`: link.exe
    keeps its empty `.didat` groups, makes a `.reloc` section, and drops
    the helper; turbonop-link keeps the helper and none of the groups.
  - On purpose: `/DELAYLOAD` of two DLLs whose names differ only in case
    (`foo.dll`, `FOO.dll`) is one descriptor in link.exe's, whose name
    table has only the first one's imports; two, with all of them, in
    turbonop-link's.
  - `/WHOLEARCHIVE` of an import library nothing refers to: link.exe keeps
    the DLL's descriptor, with no imports (so Windows loads it), and no
    null descriptor's group (`.idata$3`) after it; turbonop-link drops it.
  - `/MERGE:.rdata=.edata /MERGE:.edata=.foo`: LNK1145 about `.rdata` in
    link.exe; turbonop-link makes the image.
  - `/GUARD:CF` with `/SECTION:.text,R` (no code to execute): link.exe's
    function table leaves out what isn't in an executable section.
  - x86 with few relocations: link.exe's `.reloc` is padded with zeros to
    a provisional size in some layouts (`/FILEALIGN:8192`).
- **Not yet, for native x64 images:** delay loading on other machines;
  `/GUARD:XFG`; `/INCREMENTAL`'s padding (it links
  fully),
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
- **Options' values, the rest** (docs/turbonop-link.md, "Options'
  values"; the probes are the session's scratch `opts\sweep.py`,
  `nums.py`, `edge.py`, `rng.py`):
  - `/INFERASANLIBS` (link.exe's LNK1394 when it can't find the ASAN
    libraries) and `/SECTION:x,R,ALIGN=n` with `/DRIVER` aren't probed.
  - `/VERBOSE` and `/TIME` print turbonop-link's own lines, not
    link.exe's.
- **Drivers and other subsystems, the rest** (docs/turbonop-link.md,
  "`/DRIVER`"; the probes are the session's scratch `drv\drv2.py`,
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
  - When the exports pass ends the link, link.exe leaves the image empty
    (as turbonop-link now does) and, with `/DEBUG`, an `.ilk` and a
    `.pdb`; turbonop-link leaves neither. Probe what they hold.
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
  - **Not written:** `/LinkInfo`, `/TMCache`, `/UDTSRCLINEUNDONE`; x86
    FPO (only `FRAMEDATA`); incremental PDBs; page sizes over 4 KB (a PDB
    whose directory needs more than one block's list).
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
  link.exe's; `/GUARD:NOLONGJMP` (no longjmp table; not supported yet);
  run ARM64 and 32-bit x86 tests once those machines link.
- **hexcavator diff, sections of one name:** two `.foo` sections pair by
  name, so their contents are reported as differing when the images are
  the same.
- **LTCG: the rest** ([docs/turbonop-link-c2.md](docs/turbonop-link-c2.md),
  "turbonop-link's LTCG"). `/GL` objects, on the command line and in
  libraries, link and run as `link.exe /LTCG`'s builds do, with
  `CodeGen6`'s three lists and `Init`'s switches as link.exe's. Still to
  do:
  - **The switch mapping:** link options to the back end's
    code-generation switches (`-GA`/`-GD`, `-ThrowingNew` done; `/GUARD`,
    CET, `/DYNAMICBASE`...), learned with the probe. `Init`'s
    (`-optref`, `-msilDebug`) are done.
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
  - **Incremental LTCG, PGO, `/LTCGOUT`, `/cgthreads`.**
  - **Speed:** run native work while `CodeGen6` runs, and read the
    `ICOFFObj` directly with no COFF round trip.
  - **One COM wrapper:** move `ltcg-drive` onto `turbonop-linker`'s
    `c2` module.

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
