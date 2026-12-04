#include "guard.h"

#ifdef LARGE
unsigned b(unsigned x) { return large_one(x) + 2; }
#else
int b(int x) { return small_one(x) + 2; }
#endif
