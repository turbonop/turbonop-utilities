// A merged synthesized member of S1 and S2: f1 and k, and an anchor.
#include "merge.h"
extern "C" int anchor_k = 0;
int xk_use(int x) { return f1(x) + k(x); }
