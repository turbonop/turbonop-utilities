#include "shared.h"
size_t fa() { Box x("a"); Box y("b", 1); return x.a.size() + y.b.size(); }
