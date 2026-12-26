# .NET metadata fixtures

`tools/clr/build.cmd` builds these with the .NET SDK's C# compiler against
the .NET 8 reference assemblies (deterministically, from R:, so the paths
they record are `R:\...`):

- `Sample.dll` (`Sample.cs`): a library with a little of everything the
  metadata can hold: namespaces, nested and generic types and methods
  (with constraints), interfaces (with static abstract and default
  members), explicit overrides, properties, indexers, events, enums of
  several underlying types, explicit layouts and field offsets, fields
  with initial data (FieldRVA), constants and default parameter values,
  custom attributes with every kind of argument (enums, types, boxed
  values, arrays, named fields and properties), declarative security,
  P/Invoke (ImplMap, ModuleRef), marshalling descriptors, fixed buffers,
  function pointers, `in`/`out`/`ref` and `ref` returns, volatile fields
  (modreq), multi-dimensional and jagged arrays, `__arglist` (vararg
  call sites, a sentinel), `TypedReference`, pinned locals, iterators,
  async methods, lambdas, `stackalloc`, `switch`, try/catch/filter/
  finally, records, a type forwarder, user strings with escapes. It's
  public-signed with `tools/clr/sample.pub` (a public key only: the
  strong-name signature's space is there, zeroed), has
  `Sample.Extra.netmodule` added (File and ExportedType rows), two
  embedded resources (`Sample.Strings.resources`, which
  `tools/clr/ResGen.cs` writes with one value of each type
  ResourceWriter stores natively, and `notes.txt`), and a linked one
  (`linked.txt`).
- `Sample.pdb`: its portable PDB.
- `Sample.Extra.netmodule` (`Extra.cs`): a module without a manifest.
- `Debugging.dll` and `Debugging.pdb` (`Debugging.cs`, `Debugging.Linked.cs`):
  a program, not optimized, whose portable PDB has all that one can have:
  the text of one of its sources, a source link (to nowhere) for both,
  constants of every type, imports of every kind that C# writes, state
  machines, closures, and locals of `dynamic` and tuple types.
- `Windows/Debugging.dll` and `.pdb`: the same program, whose PDB is a
  Windows one (`/debug:full`), which has its lines and locals too.
- `Mixed.exe` and `.pdb` (`Mixed.cpp`): a C++/CLI program, native code and IL
  together, each calling the other: a managed class, native functions, and
  native classes with virtual functions compiled to IL, which native code
  calls through thunks. `tools/clr/mixed.cmd` builds it, with Visual C++.
- `Legacy.dll` (`Legacy.vb`): a Visual Basic library, whose PDB is in it, with
  a default namespace, imports of the project's, and one of an XML namespace.
- `Hello.exe` (`Hello.cs`): a 32-bit program (PE32, `32BITREQUIRED`, an
  entry point).
- `ReadyToRun.dll` (`ReadyToRun.cs`): a program with native code beside its
  IL. `tools/clr/readytorun.py` adds it, machine code written by hand and
  the tables that a ReadyToRun image (version 9.1) says what it is by, laid
  out as .NET's "ReadyToRun File Format" documents them: two instantiations
  of a generic method, a `finally` that is a function of its own, import
  cells, fixups, and the IL each piece of code is of. Nothing runs it (its
  garbage collection information is a placeholder).
- `crossgen/*.dll`: `ReadyToRun.cs` again, compiled ahead of time by .NET's
  own compiler (crossgen2 10.0.15) for x64, x86, and Arm64 Windows, x64 and
  Arm Linux, and Arm64 macOS; and `crossgen/composite`, a composite image of
  it and `Extra.cs`. The `.map` files are what the compiler says it put
  where, which `crates/formats/clr/tests/it/crossgen.rs` compares.
  `tools/clr/crossgen.cmd` builds them, given the compiler: it is a NuGet
  package of Microsoft's, and not in this repository.
- `aot/`: `Ahead.cs`, a program compiled ahead of time without its IL (Native
  AOT) for x64 Windows by .NET's own compiler (ILC 9.0.23) and link.exe, and
  its PDB. `tools/clr/ahead.cmd` builds them, given the compiler: it is a
  NuGet package of Microsoft's, and not in this repository.
  `crates/formats/native-aot/tests/it` compares what the image's own tables
  say with what the PDB does.
- `crossgen/handlers`: `Handlers.cs`, exception handlers of each kind, compiled
  by the same.
- `Trim.dll` (`Trim.cs`): a program of which some is used and some isn't, by
  its names; and `Trim.ran.txt`, which of its methods the runtime ran, as
  `tools/clr/Ran.cs` lists them. `crossgen/Trim.dll` is it compiled ahead of
  time for x64 Windows, and `.map` its compiler's map. `crates/analysis/references/tests/trimming.rs`
  compares both with what `recommend` says nothing uses.
- `TrimKinds.dll` (`TrimKinds.cs`), `TrimReflection.dll` (`TrimReflection.cs`):
  two more such programs, and what of them ran: more of what C# has, and
  what finds members by reflection.
- `illink/`: what Microsoft's trimmer (ILLink 11.0.0) leaves of those three.
  `tools/clr/illink.cmd` makes them, given the trimmer: it is a NuGet package
  of Microsoft's, and not in this repository. The same test compares them.
- `Case.dll` (`Case.cs`): names that differ only in case.
- `bundle/`: .NET applications in one file each (what `dotnet publish
  /p:PublishSingleFile=true` makes): as .NET 6 and later have it (`app.exe`),
  with its files compressed, as .NET 5 and .NET Core 3 had it, in a Linux
  program, and in a macOS one. `tools/clr/bundle.py` builds them, with the
  .NET SDK's own bundler, around hosts and libraries of ours
  (`testdata/deps/dotnet`'s); none runs. The
  `.txt` files are what the bundler says it put where, which
  `crates/formats/clr/tests/it/bundle.rs` compares.
- `oracle/ClrDump.dll` (`tools/clr/ClrDump.cs`): the oracle, which
  dumps a file's metadata as System.Reflection.Metadata reads it
  (method bodies decoded with System.Reflection.Emit's opcodes,
  `.resources` entries with ResourceReader). It targets .NET 8 and rolls
  forward to any newer runtime; the tests run it on the machine's
  framework assemblies when there's a `dotnet`.
- `*.dump.txt`: the oracle's dump of each fixture, which
  `crates/explore/dump/tests/it/dotnet.rs` reproduces from turbonop-clr (and
  its IL from turbonop-msil) line for line; `opcodes.txt`, Reflection.Emit's
  CIL opcode table, which `crates/isa/msil/tests/it/reflection.rs` checks.

`tools/clr/NativeEntries.cs` isn't a fixture but another oracle, run by
hand: it runs some of the framework, and prints the entry point of each
method whose native code the runtime took from an image (its
`R2RGetEntryPoint` event), to compare with what turbonop-clr reads of the
same images. `tools/clr/compare_entries.py` compares them.
