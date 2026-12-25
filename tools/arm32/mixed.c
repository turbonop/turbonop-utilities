// SPDX-License-Identifier: Apache-2.0
// tools/alike's program, for 32-bit ARM, some of its functions T32 and the
// rest A32 (tools/arm32/build_mixed.py). Nothing runs it.

#define T32 __attribute__((target("thumb")))

T32 int leaf(int x);
T32 int counted(void);
T32 int greets(void);
T32 int tail(int x);
T32 int switches(int which);

#include "../alike/alike.c"
