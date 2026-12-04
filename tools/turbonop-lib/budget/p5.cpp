// A member with some of shared.h's inline functions, which calls its
// initializer member's function (so that the two load together).
#include "shared.h"

int mark5();  // in i5.cpp, which has the initializer

int f5(int x) { return g_all(x) + g_345(x) + g_45(x) + mark5(); }
