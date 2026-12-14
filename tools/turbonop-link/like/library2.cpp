// A static library's member the first needs.
#include "shared.h"
int library_data[5] = {1, 1, 2, 3, 5};
extern "C" int library_next(int n) { return library_data[n & 3] + shared_count(1); }
