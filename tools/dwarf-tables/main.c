// SPDX-License-Identifier: Apache-2.0
#include "settings.h"
#define ONLY_HERE 1
#undef SAME

struct counts {
  int seen;
  int kept;
};

extern int kept_of(const struct counts *c);

struct counts totals = {ONLY_HERE, LIMIT};

static __attribute__((noinline)) int scaled(int x) { return SCALED(x); }

#ifdef LATER
int added(int x) { return x ^ 5; }
#endif

int run(int x) { return scaled(x) + kept_of(&totals); }
