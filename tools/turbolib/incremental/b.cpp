// A library object (a precompiled-header user). EXTRA_B changes its own
// function's body (an edit of a /Yu member that changes nothing else).
#include "shared.h"

#ifdef EXTRA_B
int b_value() { return use_shared(2) + Square(3).area() + 1; }
#else
int b_value() { return use_shared(2) + Square(3).area(); }
#endif
