// External PCH B, built and used with /Yl- (its users don't name its
// symbol): shared.h and a little else. Its users (xb1.cpp, xb2.cpp) share
// heavy.h's records.
#pragma once
#include "shared.h"
struct ConfigB {
  long long id;
  geo::Box<int> box;
  long long mixed() const { return id ^ box.get(); }
};
