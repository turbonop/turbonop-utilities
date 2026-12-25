# Questions about loaders

What `hexcavator deps` needs to know of each system's loader and couldn't
learn from its documentation or from programs of our own. All are answered;
a new one is written here, and until it is answered `deps` says "not known"
where the answer matters.

`deps` predicts, from the files alone, which libraries a program's loader
finds, from where, and whether the program starts.

## Answered

1 to 9 are macOS's: by a clean-room researcher, from what Apple publishes of
its loader and kernel, with another reviewing what was passed on (2026-12-25).
None was tried on a Mac. They are macOS 26.5's, and hold back to 13.0 unless
they say otherwise.

1. **arm64 and arm64e.** An arm64e process loads only arm64e images, of the
   ABI that has a version, which is 0. An arm64 process takes the arm64e image
   of a universal file if it has one, else the arm64 one. (Some of Apple's own
   programs, which load others' code, take arm64 images and then don't
   authenticate pointers.)
2. **`minos`** refuses no library. The platform does: a library must be for
   the process's (macOS's do for Mac Catalyst and iOS programs too).
3. **Library validation of a program signed ad hoc** with the hardened
   runtime: it loads only Apple's own libraries. (By Apple's engineers in its
   forums; how the policy decides isn't published.)
4. **The fallback directories** are looked in for what an image names if that
   image was built with an SDK before macOS 14.0 (iOS, tvOS, and Mac Catalyst
   17.0, watchOS 10.0, visionOS 2.0). Which they are is by the program's
   platform. macOS: `/usr/local/lib` and `/usr/lib`; for frameworks,
   `/Library/Frameworks` and `/System/Library/Frameworks`. iOS, tvOS, and
   watchOS: the same without `/Library/Frameworks`. Mac Catalyst and
   simulators: `/usr/local/lib` and `/System/Library/Frameworks`. DriverKit:
   none. A `DYLD_FALLBACK_` variable takes the place of its list.
5. **`MH_ALLOW_STACK_EXECUTION`** does nothing: no stack is executable.
6. **A weakly linked library that is there but lacks one of its own**: the
   program doesn't start.
7. **`@loader_path` and `@executable_path`** are the directory of the file
   itself, symbolic links followed. An image built with an SDK before macOS
   13.0 in a framework's `Versions/A` finds its libraries from the framework's
   top directory too.
8. **Compatibility versions** refuse no library, from macOS 12 on.
9. **`LC_DYLD_ENVIRONMENT`** counts, where the program's signature allows it
   (Apple doesn't publish when). What the environment lists comes first, then
   what the program does. Each name is looked for in `DYLD_FRAMEWORK_PATH` if
   it is a framework's (`X.framework/.../X`), else in `DYLD_LIBRARY_PATH`;
   then the newer library that `DYLD_VERSIONED_LIBRARY_PATH` or
   `DYLD_VERSIONED_FRAMEWORK_PATH` has for exactly that name, which ends the
   search; then where it says, or in the run paths; then in the fallback
   directories. `DYLD_IMAGE_SUFFIX` has each place looked in for the name with
   the suffix first, and run paths all with it, then all without.
10 to 16 are Linux's and Android's: by another clean-room researcher, from the
sources of glibc 2.44, Linux 7.4, musl 1.2.6, and Android 17's linker, with a
reviewer likewise (2026-12-25). None was tried.

10. **Guarded control stacks and branch targets (ARM64).** An unmarked library
    is loaded, at startup and later. Branch targets are module by module, so
    it runs without; glibc from 2.43 on refuses it if told to
    (`glibc.cpu.aarch64_bti=1`). Guarded control stacks are off unless asked
    for (`glibc.cpu.aarch64_gcs`): 1 refuses an unmarked module, 2 leaves them
    off for the whole process, 3 turns them on all the same. musl does
    neither; Android's linker does branch targets alone.
11. **RISC-V's marks**: no released loader acts on them, nor does Linux, which
    from 7.0 on gives a process either when it asks.
12. **Another floating-point ABI.** glibc on ARM refuses the library, by the
    header's flags of the EABI's version 5, and the search ends. On RISC-V it
    passes it over, by the header's flags. On MIPS it passes over one of
    another ABI, or other NaNs, or `EF_MIPS_FP64`; and refuses one whose
    `PT_MIPS_ABIFLAGS` can't run with those of all loaded before it (an error
    from 2.44 on, passed over before). musl and Android's linker don't look.
13. **No `PT_GNU_STACK`.** A program's stack is executable then on x86, 32-bit
    ARM, 32-bit PowerPC, MIPS processors without RIXI, Alpha, C-SKY, m68k,
    MicroBlaze, OpenRISC, PA-RISC, SuperH, SPARC, and Xtensa; not on x86-64,
    ARM64, 64-bit PowerPC, RISC-V, s390, LoongArch, ARC, Hexagon, and Nios II.
    A library without one asks glibc for an executable stack on Alpha, ARM,
    PA-RISC, m68k, MicroBlaze, MIPS, OpenRISC, 32-bit PowerPC, s390, SuperH,
    SPARC, x86, and x86-64, and on the others doesn't. musl and Android's
    linker look at no library's.
14. **Shadow stacks of a statically linked program**: it asks Linux itself.
    glibc's startup code does (2.39 on, if built with `--enable-cet`) for a
    program that is marked, when told to by
    `GLIBC_TUNABLES=glibc.cpu.hwcaps=SHSTK`. musl and Android never do.
15. **`$PLATFORM`** is what Linux calls the processor (`AT_PLATFORM`):
    `aarch64`, `v7l` and its like on ARM, `loongarch`, `z16` and its like on
    s390x, `power9` and its like on PowerPC. On x86-64 glibc has its own:
    `haswell` or `xeon_phi` for some of Intel's, else `x86_64`. On RISC-V, ARC,
    C-SKY, Hexagon, m68k, MicroBlaze, Nios II, OpenRISC, SPARC, and Xtensa
    there is none, and a directory that has it is left out. musl takes only
    `$ORIGIN`, and ignores a whole run path that has another; Android's linker
    leaves `$PLATFORM` as it is.
16. **Android's linker** looks in the namespace of the file that needs the
    library: among those loaded (by `DT_SONAME`), in `LD_LIBRARY_PATH`, in that
    file's `DT_RUNPATH` (`DT_RPATH` counts for nothing), and in the namespace's
    directories. The first file that is there is the one, or there is none
    in that namespace. Then come the namespaces it is linked to that share the
    name. An isolated one takes only what is in its directories or in those
    permitted. A program's namespaces are by where it is, in
    `/linkerconfig/ld.config.txt`, which a device makes as it starts (Android
    11 on), or `/system/etc/ld.config*.txt`. It refuses text relocations (in
    32-bit code of applications made for API level 22 or less only from Android
    17 on), a file without section headers, and, for applications made for
    level 26 or more, a segment both written and run. On a device of 16 KiB
    pages it refuses segments aligned to less, unless told not to.

17. **Without a publisher policy**, the highest version with the same major
    and minor version is chosen, if it isn't lower than the one asked for:
    so for each of 118 assemblies installed on Windows 11 24H2 that has none
    (`CreateActCtx`, asked). Those that are there but aren't of the type
    `win32`, parts of Windows, are never found (450 asked, with a type and without).
18. **A program's manifest is its resource 1**, and no other: with 2 alone it
    has none, and one beside the program counts. A DLL's is 2, and no other.
    A private assembly's DLL's is its first, by any ID. Of several languages
    the neutral one counts, or else the first. (Small programs, Windows 11
    24H2.)
19. **System directories on ARM64 Windows**: `System32` for ARM64, ARM64EC,
    and ARM64X programs, and for x64 ones: each file there serves both.
    `SysWOW64` for x86 ones. `GetSystemWow64Directory2` names `SysArm32` for
    32-bit Arm's, but 25H2 has no such directory. (A program of each kind,
    Windows 11 25H2.)
20. **Shadow stacks (CET) on ARM64 Windows** are off, for its own programs
    and for the x64 ones it runs: one linked with `/CETCOMPAT` has none
    there (its shadow stack pointer is 0, and the process has no such
    policy), and has them on x64 systems. (A program of ours, Windows 11
    25H2, Windows Server 2022 and 2025; and as the maintainer believed.)
21. **ARM64 Windows runs** ARM64, ARM64EC, ARM64X, x64, and x86 programs, and
    not 32-bit Arm's. (The same.) By Microsoft's documentation x64 ones run
    from Windows 11 on, and 32-bit Arm's until its 24H2.
22. **Extensions of the API set schema**: a registered one is loaded and
    counts as the system's own sets do. One that isn't registered doesn't:
    its names are searched for as others are, and the forwarding DLL is
    loaded from `System32` or the program's directory. (The maintainer,
    2026-12-23.)
23. **`WinSxS`'s compressed manifests**: worked out by experiment, and read
    by `turbonop-msdelta`, whose documentation describes the format.
24. **What an assembly is asked for by** (found with 17 and 18): its type is
    the same (`win32` in `WinSxS`; any, or none, of a private one); its
    processor is the same, `*` being the process's, and none
    given matching only one that has none; all four parts of its version;
    its key's token. Without a language or with `neutral`, one without a
    language; with a language, one of exactly that, which if private is in
    the directory of its name; with `*`, the user's, or what that is a
    variety of (`en` for `en-US`), or else one without. An ARM64 system has
    its assemblies as `arm64` alone, and gives them to who asks for `amd64`.
25. **A driver's libraries** are found in `System32\drivers` and `System32`:
    the 229 drivers running on a Windows 11 24H2 system import from there
    alone, and Microsoft's documentation has drivers' libraries in the first.
    Whether the driver's own directory is searched isn't known. Twelve of
    them import an optional API set (`ext-`) that has no host there.
26. **A control panel item's manifest** is its resource 123, for the program
    that opens it. (Microsoft's documentation; `mmsys.cpl` needs it.)
