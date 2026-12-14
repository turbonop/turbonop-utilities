// A member with an initializer that has a copy of every shared COMDAT.
#include "rt.h"
static Note n("a_init");
int a_entry() { return use_all(); }
