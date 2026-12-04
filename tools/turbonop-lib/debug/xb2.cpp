#include "xpch-b.h"
#include "heavy.h"
long long use_xb2(int v) {
  ConfigB c{v, {v + 2}};
  return heavy::total(v) + twice(v) + c.mixed();
}
