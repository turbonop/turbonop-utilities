#include "merge.h"
#ifdef ANCHOR
// As a giver of a merged synthesized member: a reference to its anchor.
extern "C" int ANCHOR;
int fa(int x) { return f1(x) + (&ANCHOR == nullptr); }
#else
int fa(int x) { return f1(x); }
#endif
