// A program whose PDB is stripped (/PDBSTRIPPED): it has a type, an inlined
// function, source lines, and an annotation, and its PDB records none.
#include <intrin.h>

struct Pair {
    char tag;
    int value;
};

volatile int out;

__forceinline void add(const Pair& p) {
    out = out + p.value * 3;
}

extern "C" int start() {
    __annotation(L"stripped", L"start");
    Pair p = {'a', out};
    add(p);
    add(Pair{'b', p.value + 1});
    return p.tag;
}
