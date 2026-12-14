// A second object: the same inline functions and constants, and more of its
// own.
#include "shared.h"

double half = 0.5;

extern "C" int more(int n) {
    Square<3> three;
    const Shape* volatile shape = &three;
    half *= n;
    return shared_count(n) + shape->area() + chosen[n & 3] + static_cast<int>(half);
}

extern "C" int plain(int n) { return n + 40; }
extern "C" int forty = 40;
