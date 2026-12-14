// A merged synthesized member of S1 and S3: f1 and m, and an anchor.
#include "merge.h"
extern "C" int anchor_m = 0;
int xm_use(int x) { return f1(x) + m(x); }
