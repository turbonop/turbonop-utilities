#include "xpch-a.h"
#include "heavy.h"
int use_xa3(int v) {
  ConfigA c{v, {v, 3}};
  return heavy::total(v) + helper(v) + c.scaled() + 3;
}
