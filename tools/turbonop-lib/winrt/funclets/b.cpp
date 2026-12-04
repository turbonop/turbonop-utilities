#include "shared.h"
size_t fb() { Box x("c"); Box y("d", 2); return x.b.size() + y.a.size(); }
