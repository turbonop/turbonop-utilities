# turbonop-link: speed

turbonop-link should link much faster than link.exe and lld-link, on every
core. The priorities, in order:

1. **Full native links with debug information** (a full PDB).
2. **Incremental links.** They should be far faster and scale far better
   than link.exe's, and be more robust. The first plan, a warm link server
   whose output is a full link's byte for byte, saved only 27% and holds
   memory between links. It is shelved in favor of a real `/INCREMENTAL`
   for debug builds ([turbonop-link-incremental.md](turbonop-link-incremental.md)).
3. **LTCG.** Start the back end (`c2.dll`) as early as possible, and do the
   linker's own work while the back end's single-threaded analysis leaves
   cores idle.

Full links come first for three reasons. They are what most links are:
clean builds, CI, release builds, cache misses and remote execution. They
are the warm server's fallback. And a warm relink with identical output
redoes most of a full link's back half anyway: layout, relocations,
writing the image, and the PDB's addresses. Each phase should be built as
per-input work plus a cheap combine. That shape parallelizes best, and it
is what the warm server will keep and rerun.

## The benchmark

The benchmark is clang, from LLVM built with `/Zi` (`LLVM_ENABLE_PDB`,
every target), linked with `/DEBUG /OPT:REF /OPT:ICF`:

- 6,049 objects (4.6 GB) and 583 compile PDBs (14.4 GB), of which the
  link reads 308;
- a 167 MB image and a 1.07 GB PDB;
- 106 million type records in, 7.3 million types and 2.4 million ids out.

It runs on a Threadripper 1950X (16 cores, 32 threads, 128 GB, NVMe), with
the build on NTFS. The response files are rebuilt from `build.ninja`. The
scripts and traces stay on that machine.

Every change is checked by linking clang twice, before and after, with
`/Brepro` and the same linker and output paths, and comparing the image
and the PDB byte for byte. The PDB's `S_ENVBLOCK` records both paths.
Times are the median of three runs.

| | full `/DEBUG` link of clang | peak private memory |
|---|---|---|
| link.exe 14.52 | 20.0 s | 11.3 GB |
| lld-link (built from the same LLVM checkout) | 30.0 s | 13.1 GB |
| turbonop-link, 2026-12-03 morning | 48.5 s | 29.0 GB |
| turbonop-link, after #167–#175 | 9.05 s | 13.6 GB |
| turbonop-link, main after #181 (2026-12-04) | 8.16 s (median of five, beside link.exe's 18.36 s and lld-link's 28.65 s that day) | |
| turbonop-link, after #187 (2026-12-04) | 6.57 s (median of five, outputs left in place as a build leaves them; link.exe 20.1 s, lld-link 28.0 s the same way) | |

### Incremental: the number to beat

This measurement links clang with a debug build's options (`/DEBUG
/OPT:NOREF /OPT:NOICF`). link.exe ignores `/INCREMENTAL` with `/OPT:REF`.
One function is then added to `driver.cpp` and only that file recompiled.

| | |
|---|---|
| link.exe `/INCREMENTAL`, first link | 18.89 s |
| link.exe, full | 17.68 s |
| turbonop-link, full | 9.20 s |
| link.exe `/INCREMENTAL`, the relink after the edit | 5.15 s |

turbonop-link's full link takes 9.20 s, slower than link.exe's 5.15 s incremental
relink. The warm server should relink in well under a second, with output
identical to a full link's.

After #185, the same edit with the debug options (`inc2.ps1`, outputs
left in place):

| | |
|---|---|
| link.exe `/INCREMENTAL`, first link | 19.12 s |
| turbonop-link, full, in its own process | 7.08 s |
| link.exe `/INCREMENTAL`, the relink after the edit | 5.51 s |
| turbonop-link's warm server, the relink after the edit | **5.09 s** |

The server's relink is a full link, byte-identical to a cold one, and
already faster than link.exe's incremental relink. There's no padding and
no thunks, and it never falls back.

### Without /DEBUG

The same clang, from the `/Z7` build (`build-z7`, its own response
file), linked with `/DEBUG:NONE` (so `/OPT:REF /OPT:ICF`), on the
ThreadRipper's Dev Drive, outputs left in place; medians of three:

| | link | peak working set |
|---|---|---|
| link.exe 14.52 | 9.5–9.9 s | 2.94 GB |
| link.exe 14.29 | 9.0 s | 2.92 GB |
| turbonop-link, 2026-12-05 evening | 2.17 s | 2.70 GB |
| turbonop-link, after #248 | 1.77 s | 2.75 GB |

What #248 changed: names hashed as their objects are read (in parallel)
and the table of names keeping the hashes (resolve 940 → 740 ms);
libraries' indexes built on threads of their own; ICF's rounds looking
again only at classes whose targets changed class (115 → 55 ms); the
mark's graph built once, in parallel, for both marks (layout 740 →
665 ms); base relocation sites found in parallel (92 → 31 ms). The link
is serial-bound: 8 threads link as fast as 32 (1.87 s and 1.89 s), and
the main thread is busy for 1.79 s of the worker's 1.9 s. Of resolve's
0.74 s, 0.33 s is adding symbols to the table (hash probes that miss the
cache) and 0.23 s is waiting for library members to be parsed.

### turbonop-lib's compact libraries

The `/Z7` build's 276 libraries (8.13 GiB) were archived again by their
own archiver commands with turbonop-lib (`tools/turbonop-lib/corpus/pchlib.py
archive`, 0 errors or warnings): `compact` is 6.40 GiB (21% smaller), and
`compact pch=` (with the build's 8 PCH objects outside the libraries) is
4.73 GiB (42% smaller). clang was linked against each set, from the same
directory, with the libraries' paths changed (2026-12-05, medians of
three; turbonop-link at the PDB work's head, #247, for /DEBUG; peak
working set of the linker's processes):

| | /DEBUG | | /DEBUG:NONE | |
|---|---|---|---|---|
| | link.exe 14.52 | turbonop-link | link.exe 14.52 | turbonop-link |
| the build's libraries | 26.7 s, 15.3 GB | 6.4 s, 15.6 GB | 9.9 s, 2.94 GB | 2.03 s, 2.70 GB |
| `compact` | 23.7 s, 12.0 GB | 6.1 s, 13.2 GB | 9.4 s, 2.86 GB | 1.88 s, 2.58 GB |
| `compact pch=` | 18.4 s, 8.7 GB | 5.5 s, 10.6 GB | 9.5 s, 2.86 GB | 1.88 s, 2.55 GB |

Compact libraries help where there are types to merge: with /DEBUG,
`compact pch=` saves turbonop-link 14% of its time and 32% of its working
set (link.exe 31% and 43%). Without /DEBUG they save 7%: the code is
nearly all still there, only folded copies and duplicate members fewer.
An incremental relink reads only what changed. After an edit inside a
library (StringRef.cpp's object in LLVMSupport.lib, its library archived
again: lib.exe 0.17 s, turbonop-lib `compact` 0.23 s), the patch takes the
one member that changed with either set: 0.27–0.31 s with the build's
libraries, 0.32–0.34 s with compact ones, against 11 s for a full link.
(Before the library's precompiled header's object was known to the
state, a patch of any `/Yu` member of LLVM's libraries fell back to a
full link.) Of the compact library's members the link takes, rebuilding
it changed only the edited one (the patch found one object changed, and
the library's layout the same).

turbonop-link's images are link.exe's byte for byte against the build's
libraries (with and without /DEBUG, after #248), but not yet against
compact ones: one ICF leader among copies in a synthesized member differs
(TODO.md).

What compact libraries could do next (docs/turbonop-link-incremental.md,
"With turbonop-lib": an index member of work done at archive time) is
measured now. In clang's /DEBUG link the `/Yu` objects' records are
hashed for the merge in 16.6 CPU-seconds (about 0.5 s on every core;
`with_shared_prefix`: 5.1 s finding the records' type indices, 3 to 4 s
hashing, 3.9 s binning), and the types are the link's critical path: the
write waits 0.4 s for them. Each record's merge hash (its kind and bytes,
its indices replaced by their targets' hashes) depends only on its
object and its precompiled header, so turbonop-lib could store it per
member. That would save turbonop-link up to about 0.4 to 0.5 s of 6.4 s
(6 to 8%), and the CPU to other work. Names' hashes for resolve are
already found in parallel, so an index of them would save little.
It was built and measured on 2026-12-06, and shelved: see "Tried, and
not kept" (a type index member).

## Where the working set goes

Measured on 2026-12-06 (clang's /Z7 /DEBUG link against compact
libraries; a build recording every allocation of 1 MiB or more, with its
stack, and those live at the highest point; not merged):

- At its highest the link has 4.6 GB live: 2.5 GB in allocations under
  1 MiB, and the largest of the rest the merge's emitted records
  (0.43 GB), the image (0.17 GB), the modules' type lookups, the debug
  sections relocated, the precompiled headers' hashes and the module
  streams (about 0.15 GB each).
- Its private memory is 7.2 to 7.8 GB: about 3 GB is memory freed but
  kept. turbonop-link tells mimalloc never to return it
  (`turbonop_global_alloc::for_batch_work`), and each parallel step's
  threads have heaps of their own.
- Returning it costs more than it saves: with mimalloc's purge delay at
  its default (10 ms) the peak working set is 10.94 GB against 12.71, but
  the link takes 7.61 s against 5.90; at 0, 10.12 GB and 8.82 s (medians
  of five).
- The PDB merge's per-record state: 59.6 million input records, 7.8
  million kept. Its bins' hashes are freed shard by shard as they're
  numbered (#258: 13.34 GB to 12.57).

## What it took

- **A work queue that shuffled instead of working** (#167). The type
  merge's reachability walk took 16.6 s for 7 million visits.
  `turbonop_par::traverse` let a thread take half the queue (930,000
  roots), and each visit then handed all but 128 of them back under the
  lock. A thread now takes at most 128: the walk takes 0.45 s.
- **Type servers read at once, in place** (#168, #171). The 308 compile
  PDBs used to be read whole, one after another, and every record was
  copied. Each type stream was also gathered into one buffer, because a
  compile PDB's 4 KB blocks are scattered: 5.9 GB copied. Now the PDBs are
  read in parallel, mapped, and each record is read where it lies. Only
  records that cross into a non-adjacent block are copied.
- **The merge's memory** (#170, #172). The merge used to keep 64 bytes per
  input record, then looked each hash up again at random across 64 shard
  tables. Now the flags are kept apart from the hashes, each bin holds its
  entries' hashes in order, each shard records the slot each entry found,
  and there are 256 shards. Peak memory fell from 29 GB to 12.5 GB.
- **Roots claimed in parallel** (#174). 29.4 million references, mostly
  duplicates, used to be gathered and claimed on one thread.
- **Output written on every core** (#169). The image and the PDB are
  written through mapped views of a new file, then renamed into place.
- **The allocator keeps freed memory** (#173). mimalloc otherwise returns
  freed memory to Windows after 10 ms, and the next allocation faults it
  back in (below).
- **Exiting before the teardown** (#175). The link runs in a worker
  process, and turbonop-link exits as soon as the worker has written the files
  and said so. The 3.2 s Windows takes to reclaim the worker's memory and
  mappings, on one kernel thread, no longer counts.

- **The PDB's globals flattened** (#184). A module's globals were a
  `Vec<u8>` each: 3.56 million allocations, then a serial `retain` and
  frees. Each module's are now one buffer of whole records. 7.77 s to
  7.13 s.
- **No sort in the merge's order step** (#184). One type server's winners,
  sorted on one thread, held up the rest. They are now placed by record
  index (#184), and each source numbers its own winners at once (atomics,
  no serial scatter; #185). 7.13 s to 6.91 s.
- **Type servers' records packed** (#185). Each record was a 24-byte `Cow`,
  then a 16-byte slice: 4.2 GB to touch for 106 million records. Now each
  is a 4-byte offset into the PDB's file (or into a buffer of the few that
  cross blocks). Type sources 1.10 s to 0.97 s; 6.85 s.
- **The PDB's big streams written in pieces** (#186). The type and id
  records were copied behind their 56-byte headers, and the globals' records
  into one buffer, before the MSF copied them all again. `msf::write` now
  takes each stream as pieces. 6.85 s to 6.65 s.
- **The PDB written straight into the output** (#187). The 1 GB file was
  built in memory, then copied into the output's mapping. Now `msf::Plan`
  says where each block goes, and each view of the output is filled from
  the streams directly. The GUID is hashed from the views. 6.65 s to
  6.57 s; the warm relink 5.0 s to 4.8 s.
- **Outputs written over in place** (#185). Writing a new 1 GB file takes
  its pages from the standby list, and 27 threads then wait on its lock
  (`MiLockStandbyLookasidePage`, 80% of the samples): 0.95 s in the warm
  server. An output that is there already is now written over, its cached
  pages reused: 0.30 s. If another process has it open, a new file is
  written and renamed into place, as before.

## What was learned

- **Page faults are Windows' scalability limit.** Touching a fresh page,
  or a mapped file's page, updates the process's working set under one
  lock (`MiAddWorkingSetEntries`, `MiAllocateWsle`, `MiUserFault`). In a
  large link that is a fifth to a third of all CPU time. Several threads
  allocating at once can be slower than one thread. Finishing the module
  streams in parallel was slower than doing it serially, and so was
  building the definition map in 64 shards. Measure before parallelizing
  anything that allocates.

  So: touch less memory, reuse what has been touched, and keep the big
  structures compact. Large pages would help, but they need the
  lock-memory privilege, which accounts don't have by default (mimalloc:
  error 1300).
- **Process exit costs seconds** for a process with tens of GB, all of it
  on one thread.
- **How Windows faults pages in, measured** (`mmap`'s `faults` example,
  4 GB, 1.05 million faults each way, on the benchmark machine):
  - Our own fresh memory: 0.36 s sequential on one thread, **0.07 s**
    with 32 threads each touching its own slice. Random order is 3–7 times
    slower (1.23 s, and 0.49 s on 32 threads). Touching it in slices first,
    then writing it at random, takes 0.09 s in all.
  - A mapped file already in the cache: 1.29 s on one thread, 0.47 s on 32
    (about 8.5 GB/s at best), about the same in random order.
  - Batching doesn't help: `VirtualLock` (2–3.4 s) and
    `PrefetchVirtualMemory` (0.86 s) still fault each page and cost more.
    Reading with `ReadFile` instead of mapping is slower too (2.9 GB/s on
    32 threads, even into memory touched first): the cache manager's copy
    doesn't scale.

  In clang's link the faults are 31% of the CPU (38,000 of 120,000
  samples). 43% of those are reading the type servers' records (mapped
  file pages) and 31% are copies (relocated sections from mapped objects,
  and the outputs). First touches of our own memory are about 1%. So the
  order of touching our own memory matters little here. Mapped inputs are
  the cost: touch fewer of their pages, or keep them (the warm server).
  `hotcallers` with `CALLERS=KiPageFault` shows who faults.
- **New file pages cost more than reused ones.** With memory full of the
  file cache, a new page is taken from the standby list under one lock. A
  benchmark that deletes its outputs before each link frees pages and
  hides this. Builds don't delete their outputs, so benchmark that way too
  (`bench.ps1 -Keep`).
- **Load balance by measurement too.** Taking the dearest modules and
  sources first (`par::map_costed`) was 0.3–0.4 s slower than taking them
  in order as threads finish.
- **Measure, don't guess.** Every guess about the walk was wrong (a
  quadratic loop, then dropping maps). The traces were right.
  `trace-analysis`'s `hotcallers` (inverted CPU stacks, kernel symbols
  fetched, a time window) and `busy` (busy processors over time) are what
  found these.

## Tried, and not kept

- **An object's type records packed** (2026-12-06, /DEBUG, branch
  `merge-packed`, not merged): each record kept as its offset in its
  section (4 bytes) rather than a slice (16), all 59.6 million of clang's
  /Z7 link packed, the PDB the same. Not smaller and not faster (peak
  working set 12.76 GB against 12.67, 6.06 s against 5.76, medians of
  five): packing took 0.2 s on the types' path, and the memory the slices
  freed was only taken again by what came after (mimalloc keeps what's
  freed: see "Where the working set goes").

- **A type index member in compact libraries** (2026-12-06, /DEBUG;
  branch `types-index`, not merged). turbonop-lib wrote `tnop-types.obj`
  into each folded library: every member's type records hashed as the
  merge hashes them, keyed by a hash of the section's bytes. No symbol
  names the member and its one section is `LNK_REMOVE`, so link.exe and
  lld-link ignore it, even under `/WHOLEARCHIVE`. The section began with
  a magic and two versions, one for the layout and one for the merge's
  hashes, so a tool that knows neither ignores it. turbonop-link read
  the table at its front, and each used entry's hashes from the file.
  Correct: the image and PDB were main's byte for byte, and every
  precompiled header (99) and user (2,796) took its hashes from it. Not
  faster: 5.86 s against main's 5.88 s (medians of five), the users'
  hashing 45 ms of wall time. Since #243 a header's work is done once
  for all its users, which left little of the 16.6 CPU-seconds above.
  The libraries were 6.4% larger (6.40 to 6.81 GiB). The first version
  read the hashes through the library's mapping, and the link's working
  set grew 0.2 GB; reading them from the file kept it flat.

- **Fewer or more warm threads** (2026-12-05, /DEBUG): the threads that
  touch and hash type sections during resolve, 4, 8 or 16: medians of
  6.75, 6.75 and 6.76 s (four runs each). Kept at 8.

- **Finding the type sections' records during resolve** (2026-12-05,
  /DEBUG): the warm threads split each `.debug$T` into records as its
  object loaded, and the type sources took them (269 ms of finding
  records off the types' path). The same PDB, but no faster (6.55 s
  against 6.60 s, medians of four, ±0.25 s): resolve slowed by about as
  much as the types gained, its page faults and the records' contending.

- **Parsing the next library's members ahead of its walk** (2026-12-05,
  without /DEBUG): the walk of a library waits for members to be parsed,
  0.23 s in all, 0.15 s of it for each walk's first member (276 walks).
  Parsing the 8 members the next library's walk would likely start with,
  on helpers with nothing else to do, cut the first members' wait to
  0.07 s but not the total: the wait moved to later members. The walk
  waits on chains (a member's undefined symbols lead to the next member,
  known only once it's parsed), each link a parse of about 0.7 ms, mostly
  page faults. Fewer threads don't help either (8 as fast as 32).

- **Finishing the module streams in parallel:** slower (14.00 s against
  13.56 s), page faults again. Tried again on 2026-12-04: still 0.23 s
  slower.
- **The dearest modules and sources first** (`par::map_costed`): 0.3–0.4 s
  slower.
- **The definitions map in 64 parts:** slower than one thread.
- **A larger minimum working set** (`SetProcessWorkingSetSize`, tried from
  outside): no change; the trimming isn't what costs.
- **Pre-sized bins in the merge's hashing:** no change.
- **Reading type servers ahead, as resolve loads the objects naming them:**
  slower (8.22 s against 7.92 s). It adds page faults to resolve, which
  already spends most of its time faulting: the cores aren't the limit, the
  faults are.

## Next

### The warm server: the design

**Output is a full link's because the server runs the full link.** The
server's first version runs exactly the full link's code. Only where the
inputs come from changes: they come from its memory, parsed and hashed
already, instead of the disk. It doesn't change what a link does with
them, so a warm link can't differ from a cold one. The test suite runs
every link both ways and compares them byte for byte.

Most of a large full link is page faults, reads, parsing and the type
servers' hashing. In clang's link the pipeline's own work after those is
a few seconds. Deeper incremental work comes after that, one stage at a
time, each checked against the cold link: re-resolving only what changed,
and renumbering only the types that moved.

**Holding no locks between links.** A compiler that rewrites an object
fails while another process has it mapped. So the server keeps copies,
or what it derived from them, and closes every handle when a link ends.
It holds:
- objects' and libraries' bytes, parsed, keyed by path, size and last
  write time;
- the type servers' records' hashes, and the records the merge kept.

An input whose size or time changed is read again; the rest are trusted.
For clang this is about 15 GB, so the server takes a memory cap and evicts
what was least recently used. A link whose inputs were evicted is a cold
link, nothing worse.

**The client is turbonop-link itself,** as with the worker today:
- it passes its command line, working directory and environment (`LIB`,
  `LINK`, `_LINK_`) to the user's server, starting one if there is none;
- it relays the output line by line and exits with the server's code;
- with no server reachable, it links in its own process.

The server runs several links at once (a build links in parallel), sharing
its caches. It ends after a while without links.

**Steps,** each a PR, each measured on clang's relink against link.exe's
5.15 s:
1. The transport: the client, the server and the fallback, with no caches.
   A server's link is a cold link.
2. The inputs' bytes and their parsing, cached.
3. The type servers' hashes, cached.
4. Then whatever the traces show: resolve and layout incremental, and the
   PDB's unchanged module streams reused.

**Where it was (steps 1–3; removed with the rename to turbonop-link, as
turbonop-link reads no environment variables of its own).**
- The client finds the server through `%LOCALAPPDATA%\turbonop-link\server`
  (port, token, process). It talks TCP on 127.0.0.1 and checks the token.
  Without a server it starts one and links in its own process.
- The server keeps inputs' bytes (not yet their parsing), keyed by path,
  size and last write time. It closes every file. It also keeps each type
  server's records hashed (`merge::Prehashed`) for as long as its bytes
  are the same.
- Links run one at a time: the working directory is the process's. The
  variables a link reads come from its request (`crate::env`); its output
  goes back to the client as it comes.
- The server starts through PowerShell's `Start-Process`. A process spawned
  directly inherits its client's inheritable handles, among them the pipes
  a build tool reads the client's output from. The tool then waits on them
  until the server exits.
- A job object that kills its processes when it closes (an ssh session's,
  perhaps buck2's) kills the server too. The next link then starts another.

clang, warm (the third link on one server): **6.5–6.8 s, byte-identical
to the cold link** (image and PDB). Cold is 8.0 s; link.exe's incremental
relink is 5.15 s. Inside the server's link, resolve takes 0.7 s, layout
1.2 s, and write and PDB 3.9 s. Keeping inputs' bytes saved about 1 s, and
keeping the type servers hashed 0.4 s more. The PDB's tail after the type
merge is now the critical path: the merge's reach and emit, `/names`, the
globals' table and the stream assembly. That is the next work, and it
helps full links as much.

Open questions:
- How to authenticate the client to the server. Rust's standard library
  has no Windows named pipes, and local TCP needs a token only the user can
  read.
- buck2's job objects, and how its persistent workers fit.

These are ordered by what the traces show.

- **Inputs' page faults.** The first 1.8 s keep about 5 of 32 threads busy,
  mostly in the kernel, faulting in the mapped objects (4.6 GB) and
  building their page tables (`MiResolvePageTablePage`).
- **The library search.** Each loaded member's symbols are added on one
  thread: about 8 million symbols from 4,190 members, 0.4 s.
- **The PDB's serial tail.** About 1 s on one thread: the globals' hash
  table (0.9 s), `/names`, and the stream assembly.
- **The merge's hashing** (0.95 s) **and reading the type servers** (1.1 s,
  two `Msf::read` calls per record).
- **A Dev Drive.** One is set up on the benchmark machine (`X:`, ReFS). The
  build should be timed there too, against NTFS.
- **The warm server,** after the full link. The worker split is its first
  piece: a process that holds the link's state, and a client that passes
  its output on. Open questions:
  - **Inputs kept mapped lock them against rewriting.** The worker holds
    them mapped through its teardown, and a warm server would hold them
    for as long as it lives. The server will need to read inputs into its
    own memory, or map them in a way that lets compilers replace them.
  - **buck2:** persistent workers, and the job objects that may kill a
    started server.
- **LTCG overlap:** native objects, the PDB's types and the libraries,
  while `CodeGen6` runs.
