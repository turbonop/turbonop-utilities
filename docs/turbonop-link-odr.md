# turbonop-link: ODR checking

**Status: design, for review.** Nothing here is implemented yet.

turbonop-link should find violations of C++'s one-definition rule that
matter: a type, function or variable defined differently in two
translation units of one image. It should report them as few, precise
findings, not the hundreds of benign differences link.exe's `/ODR`
reports.

## What link.exe does (14.52, measured)

`/ODR`, with `/DEBUG`, compares the **types** of the objects' debug
information by name. Each named type whose records differ between modules
is one finding: the type's name, then each module (and the header and line
its `LF_UDT_SRC_LINE` gives), and a summary warning at the end, `LINK :
warning LNK4262: 13 disagreements between types`. The link isn't affected.
`/ODRIGNORESAMESIZE` leaves out a type whose definitions have the same size.

On a three-object test program (with `struct S { int a; int b; }` in two
files and `struct S { int a; char c; long long b; }` in a third), link.exe
reports `S` correctly. It also reports **12 types from the CRT and the
Windows SDK themselves**: `_LARGE_INTEGER`, `_PEB`, `_TEB`,
`_EXCEPTION_RECORD`, `_IMAGE_SECTION_HEADER`, `_TP_CALLBACK_ENVIRON_V3`,
`__crt_unique_heap_ptr<char,...>`, `ISA_AVAILABILITY`, `CsFrame` and more.
This is the noise:

- **One header, two views.** `_LARGE_INTEGER` comes from the same
  `winnt.h` line in `ehhelpers.obj` and `gs_support.obj`. One is compiled
  as C++, the other as C. A C++ view of a struct has a method list,
  implicit members and a different `LF_FIELDLIST`; the layout is the same.
- **Internal against public headers.** The UCRT sees `_PEB` and `_TEB`
  through `pebteb.h` (the whole structure), and the VC runtime through
  `winternl.h` (a partial one with reserved arrays). These are different
  definitions, but the program never uses them as one type. Every use is
  within one runtime library.
- **Two library builds.** `ISA_AVAILABILITY` comes from two copies of
  `isa_availability.h`, the UCRT's and the VC runtime's, enumerators added
  in one.
- **Anonymous types.** Unnamed unions and structs get `<unnamed-tag>`
  names that differ between compilers and modes, so the containing types
  compare unequal.

link.exe compares **no code and no data**. Two different bodies of an
`inline` function (`inline int f(int x) { return x + 1; }` against
`x * 2`) go unreported, and the link silently picks one COMDAT. That is
the most dangerous ODR violation, because the program then behaves as
neither translation unit was written.

## What turbonop-link will check

1. **Code.** COMDATs of one name with selection `ANY` (inline functions,
   template instances) whose code differs after normalization. The
   normalization: relocations compared by the name they refer to, and
   locals (`$SG` strings, `static` helpers) by their content, as
   turbonop-lib's `--report odr` already does (crates/link/fold, "units").
   This is the check link.exe lacks, and it costs little: the linker
   already has every candidate COMDAT mapped, and ICF hashes the same bytes.
2. **Data.** COMDAT and `selectany` variables of one name with different
   sizes or initial contents (after the same normalization).
3. **Types.** Named types (structs, classes, unions, enums) whose
   **layout** differs:
   - its size;
   - each data member's offset and type, the type compared by layout,
     recursively;
   - base classes and their offsets;
   - the vtable's shape (its slot count);
   - an enum's enumerators and values.
   Method lists, member names, static members, nested typedefs and
   attributes don't count. Two views of one layout are one definition.

Each finding is tied to **who uses it**. A type is a finding only when two
definitions meet: some code that uses one definition can see a value of
the other, which is approximated as two modules with different definitions
in the same image whose functions refer to each other's symbols, or share
a COMDAT or global of the type. A definition used only inside one runtime
library (the UCRT's `_PEB`) never meets the VC runtime's.

## Environments and noise

Each object has an **environment**: its compiler and version (`S_COMPILE3`,
`@comp.id`), its language (C or C++), its flags (`/Od` or `/O2`, `/GS`,
`/arch`, `/RTC`, from `S_ENVBLOCK` and `@feat.00`), and the library it came
from. Findings are grouped by environment:

- **A finding within one environment** (two of the user's own `.cpp`
  files, both `/O2`): reported. This is a real ODR violation.
- **A finding across environments** (an inline function in a `/Od` object
  and a `/O2` one): code differs by optimization, so code findings are
  reported only when the environments match, or when the sizes or the
  functions called differ enough that optimization can't explain them (an
  option). Type findings are reported in either case, because layout
  doesn't depend on optimization.
- **A finding only within prebuilt libraries** (the CRT, the SDK's
  import libraries, other vendors' `.lib`s): not the user's to fix, so it
  is off by default and listed with an option.

## Reporting

Findings use link.exe's message style. Each is one warning (number to be
chosen from unused LNK4xxx space, never one link.exe uses for something
else), with the details on the following lines. Definitions are grouped:
each distinct definition is listed once, with how many modules have it and
up to three of them; the rest are counted.

```
LINK : warning LNK4xxx: 'f' (inline function) has 2 definitions:
  4 bytes in o1.obj, o3.obj (o1.cpp line 2)
  6 bytes in o2.obj (o2.cpp line 2)
LINK : warning LNK4xxx: 'S' (struct) has 2 layouts:
  8 bytes { int a @0; int b @4 } in o1.obj, o3.obj (o1.cpp line 1)
  16 bytes { int a @0; char c @4; long long b @8 } in o2.obj (o2.cpp line 1)
```

The summary at the end keeps link.exe's number: `LNK4262: n disagreements
between types`, plus one line counting code and data findings.

The options:

- `/ODR` turns the checks on, as link.exe's does.
- `/ODRIGNORESAMESIZE` keeps link.exe's meaning.
- `/TURBONOP:odr=all` shows the findings off by default (libraries,
  across environments).
- `/TURBONOP:odr=json:<file>` writes the findings for tools.

`/WX` and `/IGNORE` apply to the warning number as to any other.

## Cost

The check runs alongside the link and never delays the image:

- **Code and data:** a hash of each COMDAT candidate's normalized bytes,
  made on all cores while symbols resolve (the COMDATs are already
  grouped by name there). Only names with more than one hash are compared
  in full.
- **Types:** the PDB merge already reads every type record and hashes it.
  A second, layout-only hash per named type (size, member offsets, member
  types' layout hashes) is computed in the same pass, in parallel. Only
  names with more than one layout hash become findings. The source lines
  come from `LF_UDT_SRC_LINE`, already read for the IPI.
- **Without `/DEBUG`** there are no types, so code and data are checked
  only. link.exe checks nothing then.

The target is under 3% of the link's time on a large program (the user's
12,349-module program and Rust's largest links), measured on the
ThreadRipper.

## Testing

- **Fixtures:** small C, C++ and C/C++ mixed programs for each kind
  (inline bodies, layouts, enums, vtables, C and C++ views, `/Od` against
  `/O2`, a library-only finding), each with its expected report.
- **Against link.exe:** every type finding link.exe reports is either
  reported or explained by a rule above (in a test that names it).
- **No false positives on the corpus:** the CRT alone, LLVM's build, and
  the user's large program report nothing default-on that isn't a real
  violation, with each finding checked by hand at first.

## Open questions for review

1. The warning numbers: one per kind (code, data, type), or one for all?
2. Should code findings within one environment be errors under
   `/ODR:STRICT`, a form link.exe doesn't have?
3. The "definitions meet" approximation for types: is "the modules
   reference each other's symbols" good enough, or should it be tighter?
   For example, it could require a function of one definition to take,
   return or store a value of the type that the other module's code also
   touches.
