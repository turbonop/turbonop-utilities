// SPDX-License-Identifier: Apache-2.0
// Thread-local variables, defined and not, with a value and without, seen
// from other objects and not; and functions that refer to each. Built as an
// object of every format by build.py; nothing runs it.

#define APART __attribute__((noinline, used))

_Thread_local int started = 7;
_Thread_local int zeroed;
static _Thread_local int hidden[4] = {1, 2, 3, 4};
extern _Thread_local int elsewhere;
int ordinary = 5;

APART int reads_started(void) { return started; }
APART void writes_zeroed(int x) { zeroed = x; }
APART int *takes_hidden(int i) { return &hidden[i]; }
APART int reads_elsewhere(void) { return elsewhere; }
APART int reads_ordinary(void) { return ordinary; }
