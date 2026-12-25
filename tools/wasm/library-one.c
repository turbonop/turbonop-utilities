// SPDX-License-Identifier: Apache-2.0
// An object of a static library, which refers to the other's function and
// datum. Built by build-library.py.
int two(int x);
extern int shared;

static int own = 3;
int (*volatile pointer)(int) = two;

int one(int x) { return two(x) + shared + own; }
