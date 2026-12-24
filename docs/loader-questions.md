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

## Windows: to find by experiment

There is no source to ask. Each is to be settled with small programs and
DLLs of our own.

17. Without a publisher policy, is the highest version of an assembly with
    the same major and minor version always chosen?
18. An executable has manifests with both resource IDs 1 and 2. Which
    counts?
19. Which system directories do ARM32, ARM64EC, and ARM64X processes use?
21. Which machines' programs does each version of ARM64 Windows run?

23. `WinSxS` holds manifests and policies in a compressed form (`DCM`,
    `PA30`) that isn't documented. To be worked out clean-room: from the
    files themselves, and from what the system's own delta functions return
    for them; never by disassembling or decompiling those functions.

## Answered

20. **Shadow stacks (CET) on ARM64 Windows**: believed to be off, for
    ARM64's own programs (Windows doesn't require the Armv9.4 extension that
    adds guarded control stacks) and for emulated x64 ones (the emulator
    isn't believed to support CET). (The maintainer, 2026-12-23.)
22. **Extensions of the API set schema**: a registered one is loaded and
    counts as the system's own sets do. One that isn't registered doesn't:
    its names are searched for as others are, and the forwarding DLL is
    loaded from `System32` or the program's directory. (The maintainer,
    2026-12-23.)
