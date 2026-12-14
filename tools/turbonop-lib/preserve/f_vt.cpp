// A member without initializers that constructs a V (V's vftable, its
// functions, and make_v) and nothing else shared.
#include "rt.h"
int f_entry() {
    V* v = make_v();
    int r = v->f();
    delete v;
    return r;
}
