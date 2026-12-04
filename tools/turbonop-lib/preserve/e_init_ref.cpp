// A member with an initializer that refers to Box<int>::get without a copy
// of its own.
#include "rt.h"
extern template struct Box<int>;
static Note n("e_init_ref");
int e_entry() { return Box<int>::get(5); }
