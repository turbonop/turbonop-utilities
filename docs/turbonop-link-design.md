# turbonop-link: design

How the linker is built, and why. The plan for its next shape is
[turbonop-link-architecture.md](turbonop-link-architecture.md).

The ideas come from mold (MIT, Rui Ueyama) and wild (MIT or Apache-2.0, the
Wild Linker contributors), both linkers in Rust for ELF; credit is given where
an idea is taken, and any ported code keeps its notice. wild has an early COFF
back end (x64, no imports, base relocations, `.pdata`, exports, or PDB yet);
turbonop-link is its own, on this repository's crates (PE, COFF, archives,
CodeView, PDB, `/GL` objects).

- **Inputs are mapped, never copied** (`turbonop_mmap`); small files may be
  read instead, if mapping them costs more (to measure).
- **Libraries are read by their index.** A Microsoft library's second linker
  member indexes every symbol by member; turbonop-link parses a member only
  when the link needs one of its symbols. (Neither mold nor wild uses the
  index: they parse every member. Import libraries such as `kernel32.lib` hold
  thousands of members, of which a program uses few.)
- **Determinism from order, not from scheduling.** Each loaded file gets its
  place in command-line order (mold's priorities, wild's contiguous ID ranges);
  every choice (which definition, which COMDAT copy, the order of sections) is
  the lowest place among the candidates, which is the same whatever the threads
  did. Output never depends on a hash's seed or a map's order.
- **Symbols are interned in two phases** (mold's `SymbolTable::gather`, wild's
  buckets): each thread hashes its files' names once and bins them by shard;
  then each shard is filled by one thread, with no locks.
- **Resolution by rank:** a definition's rank (strong, weak external, common,
  lazy in a library) and its file's place, compared as one number; the least
  wins (mold's `rank << 32 | priority`). COMDAT selection
  (`IMAGE_COMDAT_SELECT_*`) is done the same way, per COMDAT.
- **The output is sized first, then written by every core at once into disjoint
  parts of one buffer** (mold's `split_ranges`, wild's
  `split_output_by_group`): `split_at_mut` gives each input section its own
  `&mut [u8]`; relocations are applied in place. No `unsafe`. Whether the
  buffer is a mapped file or memory written with positioned writes is measured
  per volume (NTFS, ReFS, Dev Drive).
- **The PDB is written alongside the image** (mold's `Background`), its types
  merged in parallel (hashes in parallel, then one deterministic pass that
  assigns type indices: lld's GHASH).
- **No time spent tearing down:** inputs and tables are dropped by the
  process's exit, not freed one by one.
- **mimalloc**, as every program here.

## The pipeline (x64, no LTCG)

1. Read the command line; read `.def`, `/ORDER`, `/NATVIS` files.
2. Map the inputs (in parallel); identify each (object, `/bigobj`, `/GL`
   object, import object, library, `.res`).
3. Parse the objects (in parallel): sections, symbols, directives. Directives
   add libraries, exports, alternate names, and more, in object order.
4. Resolve symbols: intern, then rank. Undefined symbols that a library's index
   defines load that member (in parallel, a wave at a time, until nothing new
   is needed), in `link.exe`'s order: the libraries searched in command-line
   order, then default libraries; a symbol from the first library (in that
   order) that defines it.
5. COMDAT selection; `/ALTERNATENAME` and weak externals; commons.
6. `/OPT:REF` (a parallel mark from the entry point, exports, `/INCLUDE`s, and
   what's always kept); `/OPT:ICF` (iterated hashes of COMDAT functions and
   their references, as mold's ICF).
7. Synthesized sections: imports (`.idata`: directories, lookup tables, names,
   the IAT; thunks for functions), delay-load imports, exports (`.edata`), base
   relocations (`.reloc`), resources (`.rsrc`), the load configuration's tables
   (`/GUARD:CF`'s, `/GUARD:EHCONT`'s), the debug directory, `.pdata` sorted.
8. Layout: sections by name, `$` suffixes sorted (`.CRT$XCA` before
   `.CRT$XCU`), `/MERGE`s, `/SECTION` attributes, `/ORDER`; addresses.
9. Write: headers, then every input section copied and relocated, every
   synthesized one built, in parallel; the PDB in parallel with all of it.
