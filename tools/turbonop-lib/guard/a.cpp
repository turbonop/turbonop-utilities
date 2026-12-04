#include "guard.h"

#ifdef LARGE
unsigned a(unsigned x) { return large_one(x) + 1; }
#else
int a(int x) { return small_one(x) + 1; }
#endif
