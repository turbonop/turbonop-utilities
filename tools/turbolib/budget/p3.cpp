// A member with some of shared.h's inline functions, which calls its
// initializer member's function (so that the two load together).
#include "shared.h"

int mark3();  // in i3.cpp, which has the initializer

int f3(int x) { return g_all(x) + g_1234(x) + g_123(x) + g_345(x) + mark3(); }
