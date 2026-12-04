# turbonop-lib's verification test inputs

Built by `tools/turbonop-lib/verify/build.cmd` with MSVC (x64, `/Brepro`) and
lld-link, from the sources beside it:

- `verify.lib`: a.obj, b.obj, and c.obj (`/O1 /Gy /Z7 /guard:cf`), each
  holding copies of shared.h's COMDATs (inline functions, templates,
  vftables, a `selectany` variable, a string literal); a.obj has a dynamic
  initializer; gl.obj is `/GL`; and the import objects of imports.def.
  `turbonop-verify`'s `library` tests rewrite its members as folds would.
- `broken.lib`: the same, compiled with `/DBROKEN`: `shared_add` has other
  bytes.
- Programs of main.cpp and loadcfg.c (no C runtime, `/guard:cf`, its own
  initializers, an import from kernel32, an export) linked with verify.lib:
  `link-1` and `link-2` (link.exe, twice), `link-order` (`/ORDER`, so other
  addresses), `link-broken` (against broken.lib), `lld-1`, `lld-order`, and
  `lld-ghash` (`/DEBUG:GHASH`). Each is an `.exe` and its `.pdb`, for the
  `image` and `pdb` tests.
- `equiv/`, built by `tools/turbonop-lib/equiv/build.cmd`: a Debug program
  (`cl /Od /Z7 /RTC1 /EHsc /MDd`; switch tables, inline thread_locals, a
  lambda, exceptions, RTTI, two functions of the same code) linked by
  link.exe and lld-link against a library (`*-original`) and against it
  folded by turbonop-lib (`*-folded`); and by link.exe against the folded
  library broken by `breakfold.py` (`link-broken`: one of classify's
  constants; `link-retarget`: a relocation of shared_all sent to a
  function of the same code). `image::tests::equiv` changes the folded
  programs as faults could and checks that compare-images catches each.
- `preserve/preserve.lib`, built by `tools/turbonop-lib/preserve/build.cmd`:
  six cl objects (`/Od /Z7 /Gy`) archived by lib.exe, the first, which
  the index names for every shared COMDAT name, with a dynamic
  initializer; see that directory's `run.py`.
- `defaults/`, built by `tools/turbonop-lib/defaults/build.sh` (g++ and
  clang++ in Linux; GNU ar and ranlib 2.46) and `build.cmd` (cl 14.52,
  clang-cl and clang++ of LLVM 24; lib.exe 14.52 `/Brepro`, llvm-lib,
  llvm-ar, llvm-ranlib, llvm-libtool-darwin): objects of
  `tools/turbonop-lib/defaults`' sources for COFF (`coff/`), ELF (`elf/`),
  and Mach-O (`macho/`), and the archives the real tools made of them, by
  the commands of `archives.txt`. `defaults.rs` (the defaults test) makes
  each again with turbonop-lib, without options, and compares the bytes.
- `winrt/winrt.lib`, built by `tools/turbonop-lib/winrt/run.py --testdata`:
  lib.exe's library (14.52, `/Brepro`) of two of windows-rs's C++/WinRT
  interop clients (`strings` and `class`, their `test` renamed for the
  fixture) and its harness's `main`, compiled by cl 14.52 (`/Od /Z7
  /std:c++20 /EHsc /permissive- /W4 /WX`) against cppwinrt's projections;
  each member holds its own copies of C++/WinRT's inline functions and
  types. The `lib` personality's `winrt` tests take its members out,
  archive them again (lib.exe's bytes, without options; compacted, folded
  and verified), and resolve programs against both libraries with
  turbonop-link's resolver. windows-rs is MIT-licensed
  (`winrt/LICENSE-windows-rs`).
- `funclets/`, built by `tools/turbonop-lib/winrt/funclets/run.cmd`: a program
  (cl 14.52 `/Od /Z7 /EHsc /MD`; link.exe `/ALIGN:0x40000`) whose library's
  two members both hold a class's two constructors, each with an
  exception funclet of one name in the PDB, linked against lib.exe's
  library (`lib`) and against it compacted (`fold`, where the funclets
  moved into turbonop-lib's synthesized member). `image::tests::funclets`.
