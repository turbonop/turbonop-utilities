// Initializers in .myinit$m: its own global's (outside COMDATs: the object
// has side effects) and the inline variable's.
#pragma init_seg(".myinit$m")
#include "sections.h"

static Logger here("init_b");
inline Logger shared_init("shared (inline, first a)");

int use_init_b(int x) {
    Shape s;
    return square(x) * twice(x) + area_of(s);
}
