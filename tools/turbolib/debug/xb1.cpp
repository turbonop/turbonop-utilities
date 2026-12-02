#include "xpch-b.h"
#include "heavy.h"
long long use_xb1(int v) {
  ConfigB c{v, {v + 1}};
  return heavy::total(v) + twice(v) + c.mixed();
}
