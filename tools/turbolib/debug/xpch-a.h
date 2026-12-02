// External PCH A (/Yc, its symbol named by its users): shared.h and a
// little more. Its users (xa1.cpp to xa3.cpp) share heavy.h's records.
#pragma once
#include "shared.h"
struct ConfigA {
  int level;
  geo::Point origin;
  int scaled() const { return level * origin.sum(); }
};
