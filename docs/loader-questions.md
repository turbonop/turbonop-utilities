# Questions about loaders

What `hexcavator deps` needs to know of each system's loader and couldn't
learn from its documentation or, so far, from programs of our own. Until a
question is answered, `deps` says "not known" where the answer matters.

`deps` predicts, from the files alone, which libraries a program's loader
finds, from where, and whether the program starts.

## For the clean-room researcher

Please answer from the projects' sources, in words: what the loader does,
from which version on, and under which conditions. No source code, no names
of internal functions or variables, and no paraphrase that follows the code
line by line. If the answer differs by version or by architecture, say how.
"It isn't settled in the source" is an answer too.

### macOS (dyld, and the kernel where it decides)

1. Does an arm64e process load a library that has only an arm64 image, and
   an arm64 process one that has only an arm64e image?
2. Is a library refused if the oldest macOS it says it supports
   (`LC_BUILD_VERSION`'s `minos`) is newer than the system?
3. Does library validation apply to a program that is signed ad hoc with
   the hardened runtime? Which libraries may it load?
4. The fallback directories (`DYLD_FALLBACK_LIBRARY_PATH`'s defaults) differ
   for programs from before fall 2023. How is that decided: by the SDK the
   program was built with, its `minos`, or something else, and which value?
5. Does a program's `MH_ALLOW_STACK_EXECUTION` flag do anything on x86-64
   and on arm64?
6. A library that is linked weakly is there, but one that it needs itself
   (not weakly) is missing. Does the program start, as if the first were
   missing?
7. Are `@loader_path` and `@executable_path` the directory of the path the
   file was opened by, or of the file after symbolic links are followed?
8. Does today's dyld refuse a library whose compatibility version is older
   than the one the program recorded? If only sometimes, when?
9. Does an `LC_DYLD_ENVIRONMENT` in the program count in the search for
   libraries? Which variables may it set, and does the environment's own
   setting win over it?

### Linux (glibc, the kernel, musl, and Android's linker)

10. On ARM64 hardware that has them, what do guarded control stacks (GCS)
    and branch target identification (BTI) do when a library isn't marked
    for them: one loaded at startup, and one loaded later by `dlopen`?
11. RISC-V's shadow stacks and landing pads: which loaders act on a file's
    marks for them, from which version, and what do they do with an unmarked
    library?
12. Is a library with another floating-point ABI than the program's refused
    on ARM, MIPS, and RISC-V? By which field or note, and is it an error or
    is the file passed over in the search?
13. Without a `PT_GNU_STACK` segment, is the stack executable on machines
    other than x86? On which?
14. Can a statically linked program turn shadow stacks (SHSTK) on for
    itself, and what asks for it?
15. What does `$PLATFORM` become in a library's path on each machine?
16. What are the rules of Android's linker: the order of its search, its
    namespaces, and what it does differently by the program's target API
    level?

## Answered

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
