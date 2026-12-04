// p2.cpp's initializer, apart: a member with side effects defines none
// of the inline functions (its first definer would keep a group from
// folding under --pull=preserve), and it loads exactly when p2 does.
#include <cstdio>

static int init = std::printf("init p2\n");

int mark2() { return init > 0 ? 0 : 1; }
