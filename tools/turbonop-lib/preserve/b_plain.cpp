// A member without initializers that has a copy of every shared COMDAT,
// and refers to d_ref's function.
#include "rt.h"
int d_strong();
int b_entry() { return use_all() + d_strong(); }
