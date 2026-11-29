// A member with some of shared.h's inline functions, which calls its
// initializer member's function (so that the two load together).
#include "shared.h"

int mark2();  // in i2.cpp, which has the initializer

int f2(int x) { return g_all(x) + g_1234(x) + g_123(x) + g_12(x) + mark2(); }
