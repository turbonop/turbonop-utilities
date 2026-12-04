// p5.cpp's initializer, apart: a member with side effects defines none
// of the inline functions (its first definer would keep a group from
// folding under --pull=preserve), and it loads exactly when p5 does.
#include <cstdio>

static int init = std::printf("init p5\n");

int mark5() { return init > 0 ? 0 : 1; }
