// Another member with an initializer and a copy of every shared COMDAT.
#include "rt.h"
static Note n("c_init");
int c_entry() { return use_all(); }
