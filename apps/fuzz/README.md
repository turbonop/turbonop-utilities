# turbonop-fuzz

Hexcavator's fuzzer: every parser and every `hexcavator` command, on mutated
inputs, looking for denial of service: panics, stack overflows, hangs, and
runaway allocation. (Rust rules out memory unsafety; these it doesn't.)
It is in-house and runs on stable Rust, with no dependencies.

    cargo run --profile fuzz -p turbonop-fuzz -- list
    cargo run --profile fuzz -p turbonop-fuzz -- selftest
    cargo run --profile fuzz -p turbonop-fuzz -- run all -seconds 600
    cargo run --profile fuzz -p turbonop-fuzz -- replay pdb fuzz-findings/pdb-0123456789abcdef.bin
    cargo run --profile fuzz -p turbonop-fuzz -- minimize pdb fuzz-findings/pdb-0123456789abcdef.bin

Run it from the repository: its seeds are the files under `testdata`, each
seeding the targets that read its kind (PE images, COFF objects, archives,
ELF, Mach-O, WebAssembly, LLVM bitcode, PDBs, text), and the module
definitions under `tools/coff/archives/def`; its findings go to
`fuzz-findings/`.

## Findings, fixed

`minimize` shrinks a finding that panics (in this process, under the cap):
spans of bytes removed, ever smaller, then zeroed, while it panics in the
same place with the same message (its digits aside), into `<file>.min`.
Each fixed finding goes under `testdata/fuzz/<target>/`, shrunk where it
panicked; the `regressions` test replays every one, as `replay` does
(capped and timed), and fails if one does again. They seed the fuzzer
too.

## How it works

A supervisor runs each target's inputs in a child process, in batches
(`-batch`), on several workers (`-jobs`). The child writes each input to a
file before it runs it, so that whatever happens, the supervisor has the
input:

- a **panic** or a **stack overflow** kills the child;
- an input that runs longer than `-timeout` seconds (default 20) is
  killed;
- a counting global allocator aborts the child when the live heap passes
  512 MB plus 64 times the input's size.

Each finding is saved as `fuzz-findings/<target>-<hash>.bin`, with a
`.txt` that says what happened. `replay` runs it again in a supervised
child (capped, and timed out after a minute); `replay-here` runs it in
this process, still under the cap, to debug. **Never run `hexcavator` itself on
a finding**: one, run unguarded, once grew to 71 GB.

`selftest` checks the supervisor catches each kind of failure, with a
target that fails on purpose.

## The same inputs each time

A batch's mutations come from the run's seed and the batch's number. A
run prints its seed (one of its own, unless `-seed` gives one), so that
it can be run again; and blind, with a seed and a count of batches for
each target (`-batches`, rather than `-seconds`), it tries the same
inputs every time:

    cargo run --profile fuzz -p turbonop-fuzz -- run all -seed 1 -batches 3 -batch 500

CI's `fuzz-smoke` runs so, so that it fails only on what a change does
(to the code, or to the seeds under `testdata`), never on a bug it
happened upon this time; the nightly run, guided, with a seed of its own,
looks further.

## Coverage

Built with coverage, the fuzzer is guided: a child reads LLVM's profiling
counters (`-C instrument-coverage`; SanitizerCoverage doesn't work with
COFF on stable Rust) after each input, and keeps inputs that reach a
counter value it hasn't seen (by AFL's buckets) in its pool and in
`fuzz-corpus/<target>/`, which later runs start from.

    set RUSTFLAGS=-C instrument-coverage
    cargo build --profile fuzz -p turbonop-fuzz --features coverage --target-dir target/fuzz-cov
    target\fuzz-cov\fuzz\turbonop-fuzz run all -seconds 3600

Without it, mutation is blind (but much faster per input).

## Targets

| Target | What runs |
|---|---|
| `pe` | `hexcavator dump /all /nopdb`, `size` by sections, `info`, `batch`, `security`, `resources`, `signature`, `deps`, `symbolize` |
| `coff`, `archive` | `dump /all`, `size` by sections, symbols, members |
| `program`, `pe-program`, `pdb-program` | a small program's image (or its PDB, the image whole) damaged, and every analysis of it: `recommend`, `relocations`, `vtables`, `refs`, `why`, `about`, `data`, `types`, `symbols`, `budget`, `diff`... |
| `serve`, `mcp` | `hexcavator serve` and `hexcavator mcp`, in this process: the input is lines of requests. Each must be answered once, in the protocol's form, without a panic (the server catches one and answers it: a finding here). The seeds ask for every command with each option its help lists, and for every tool of `tools/list` with each argument. Requests name small fixtures by marks (`@shop.exe`); one that names any other file there is, a device or a share, or asks for a file to be written, isn't sent, and there are no symbol servers |
| `elf`, `macho`, `wasm` | `size` by every data source, `-disassemble` (text and JSON) |
| `link` | turbonop-link: the object or library linked twice, plain and with debug information, a map and `/GUARD:CF` (`/FORCE`, so that undefined symbols don't end it); `/GL` objects aren't (the back end is Microsoft's) |
| `link-options` | turbonop-link's command line, response files' words and environment, read into its configuration; nothing is linked |
| `link-def` | turbonop-link: a small DLL linked with the module-definition file, its import library and export object written |
| `link-directives` | turbonop-link: an object with the directives (`.drectve`) linked beside a small program's |
| `link-relink` | turbonop-link: a small program relinked, one object changed, from an `.ilk` and a PDB with a few words of each changed. Where a patch relink patches from damaged state, it must end in an image or an error (that the image is right isn't checked). Not on Linux: the state isn't taken for an image whose times aren't its own |
| `llvm-bitcode` | LLVM bitcode and other bitstreams (diagnostics, remarks): the dump, every module, function body, and symbol table, and bitcode embedded in objects and archives |
| `msdelta` | Windows' binary deltas (`PA30`) and compressed manifests (`DCM`), applied to a small source and to none |
| `java` | Java class files: the constant pool and its lookups, every attribute, descriptors and signatures, bytecode, javap's text; `info` |
| `zip` | ZIP archives and JARs: entries, extra fields, data descriptors, inflated data, manifests, multi-release layout, every class; `info` |
| `android` | APKs, app bundles, AARs, WARs, EARs, JMODs, and JARs: compiled XML and resource tables (as they are, and damaged after they are inflated), signing blocks, every byte one part's, every method; `info`, `size`, `symbols` |
| `clr` | .NET assemblies and portable PDBs: every table, heap, name, signature, method body and its IL, custom attribute, resource, and PDB record; ReadyToRun images' native methods, import cells, fixups, and bounds; `info` |
| `dex` | Android DEX files (and 041 containers): every id, class, code item and its instructions (as dexdump renders them), payload, debug information, annotation and encoded value, hidden-API flag, call site, method handle, class size; `info` |
| `pdb` | `pdb -all`, `types`, and every `DebugInfo` query: symbols, lines, inline sites, annotations, classes, variables, layouts, values |
| `etl` | the ETL reader: buffers, records, extended data, LZ77 decompression, the timestamp merge |
| `etl-import` | importing ETL into the trace model: kernel event decoding, stack matching |
| `hxtrace` | trace index files |
| `stacktags` | stack tag XML (WPA's format) and folding rules |
| `manifest` | instrumentation manifests (`WEVT_TEMPLATE`) and payloads decoded by them |
| `text` | link maps and linker logs |
| `demangle` | the MSVC, Itanium, and Rust demanglers |
| `saved-graph` | a saved graph of dependencies (`deps --save`): shown as text, JSON, and CSV, and compared |
| `search-order` | a search order's text (`deps --order`), written and read again |
| `x86` | the decoder and formatter in 16-, 32-, and 64-bit modes |
| `arm64` | the decoder, formatter, and explainer |
| `arm32-encode` | the A32 and T32 encoders: every instruction that decodes (T32 in the IT blocks the bytes have) encodes back to its bytes, and canonically to bytes that decode to itself; moved, unresolved, and edited machine instructions don't panic |
| `eh-encode` | C++ EH and SEH tables (an FH3 `FuncInfo` and records, an FH4 `FuncInfo4` and each FH4 table, a scope table at every byte of the first 16 KB, and every function's tables a PE image's `.pdata` reaches, read whole): each that decodes encodes back to its bytes; the bytes as code ranges, a rebuilt IP-to-state map gives each its state, and as scopes' pieces, a rebuilt scope table puts each in its scope |
| `tablegen-encode` | the RISC-V, LoongArch, PowerPC, MIPS, and microMIPS encoders: every instruction that decodes encodes back to its bytes; machine instructions built from the bytes don't panic, and decode back where they encode |
| `wasm-encode` | the WebAssembly encoder: the bytes as a function's code, every instruction that decodes encodes back to its bytes (each LEB128 at its width), elsewhere and unresolved without panicking; built again from its operands, canonical (no longer), the same operands, and its encoding choices give its bytes again |
| `msil-encode` | the MSIL encoder: the bytes as a method's code, every instruction that decodes encodes back to its bytes (a `switch`'s table too), elsewhere and unresolved without panicking; built again from its operand, the same machine instruction |
| `unwind-encode` | x64 `UNWIND_INFO` and ARM64 `.xdata` (at every word of the first 64 KB, and every record a PE image's `.pdata` names) and ARM64 packed unwind data (every word): each that decodes encodes back to its bytes; with its epilogs moved, or packed data as `.xdata`, it encodes and decodes to itself, or is refused |
| `query` | the query language's parser |
| `sourcemap` | source maps (JSON) |
| `coff-model` | the COFF object model (each member of an archive too): written back unchanged, the same bytes; as a skeleton, the same; laid out afresh, read back the same and written the same again; to the other header and back, the fresh layout's bytes; import objects read, written, and read back the same |
| `pe-model` | the editable PE image (`turbonop_pe_image::model`): written back unchanged, the same bytes; laid out afresh, read back, written the same again, and laid out again unchanged |
| `image-raise` | x64 PE images raised into `turbonop-raise`'s module, from a PDB made of the image (each section a contribution, each base relocation an `ADDR64` FIXUP record): never a panic; one that raises, lowered, or refused with a reason |
| `image-infer` | x64 and ARM64 PE images raised without a FIXUP stream or a PDB (tier C: references inferred from the image, unprovable data pinned): never a panic; one that raises, lowered, or refused with a reason |
| `raise` | COFF objects (each member of an archive too) raised into `turbonop-raise`'s module: never a panic; one that raises, lowered, the same bytes |
| `codeview-rebuild` | each `.debug$S` of a COFF object (each member of an archive too) rebuilt by `turbonop_codeview::rebuild` over its functions' code: in place, and permuted by seeded random maps with bytes inserted; it must not panic, and what it rebuilds must read again |
| `elf-model` | the ELF object model: written back unchanged, the same bytes, as parts too; relocations decoded and encoded again, the same; laid out afresh, read back the same, written the same again |
| `macho-model` | the Mach-O object model (each object of a universal file): written back unchanged, the same; laid out afresh, read back the same, written the same again; given LLVM's addresses, written and read |
| `object-view` | the common object view of a file read in place and of its model, which must say the same (sections, contents, symbols, relocations, groups); `AnyObject::parse_any`, `AnyModel` |
| `images` | PE, ELF, and Mach-O images and WebAssembly modules by their own readers (not `hexcavator`): every table read on demand |
| `archive-write` | the archive writers: an archive taken apart and written again by each Unix archiver and Microsoft's, read back the same; archives built from the input as a recipe (members, fields, symbols) in every dialect and by each tool's conventions (thin, with and without an index), read back to the same members and index |
| `moduledef` | `.def` files by `lib.exe`'s grammar and `llvm-lib`'s; the import libraries each tool makes of them, read back (each import object the definition's import, the index what the members define); the export file |
