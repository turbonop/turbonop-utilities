// A module's exports, for what nothing imports (see build-exports.cmd):
// with -DLIBRARY, library.wasm, whose exports are used, unused, and through
// a table; else importer.wasm, which imports one of them.

#define EXPORT(name) __attribute__((export_name(name)))
#define NOINLINE __attribute__((noinline))

#if defined(LIBRARY)

int state = 3;

// Of both exports.
NOINLINE int shared(int n) { return n * state + 1; }

// Of the unused ones alone, one through the other.
NOINLINE int deepest(int n) { return n / 7 + state; }
NOINLINE int helper(int n) { return deepest(n) * deepest(n + 1) - 11; }

// Called through a table, by whoever has it.
static int indirect(int n) { return n ^ 0x55; }
int (*volatile hook)(int) = indirect;

EXPORT("used") int used(int n) { return shared(n) + 2; }
EXPORT("unused") int unused(int n) { return shared(n) + helper(n); }
EXPORT("another_unused") int another_unused(int n) { return helper(n) + hook(n); }

// The host's, by convention.
EXPORT("_initialize") void initialize(void) { state = 5; }

#else

__attribute__((import_module("library"), import_name("used"))) int used(int);

EXPORT("run") int run(int n) { return used(n) + 1; }

#endif
