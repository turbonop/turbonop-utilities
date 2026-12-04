#include "xpch-a.h"
#include "heavy.h"
int use_xa2(int v) {
  ConfigA c{v, {v, 2}};
  return heavy::total(v) + helper(v) + c.scaled() + 2;
}
