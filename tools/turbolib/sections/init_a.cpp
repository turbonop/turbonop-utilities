// Initializers in .myinit$m: an inline variable's alone (a COMDAT entry, so
// the object has no initializer of its own outside COMDATs).
#pragma init_seg(".myinit$m")
#include "sections.h"

inline Logger shared_init("shared (inline, first a)");

int use_init_a(int x) {
    Shape s;
    return square(x) + twice(x) + area_of(s);
}
