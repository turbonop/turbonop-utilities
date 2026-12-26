// SPDX-License-Identifier: Apache-2.0
#include "settings.h"

struct counts {
  int seen;
  int kept;
};

int kept_of(const struct counts *c) { return c->kept < LIMIT ? c->kept : LIMIT; }
