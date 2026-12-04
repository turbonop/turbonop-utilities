#include "xpch-a.h"
#include "heavy.h"
int use_xa1(int v) {
  ConfigA c{v, {v, 1}};
  return heavy::total(v) + helper(v) + c.scaled() + 1;
}
