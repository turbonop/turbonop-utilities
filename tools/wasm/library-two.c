// SPDX-License-Identifier: Apache-2.0
// The other object of the static library: see library-one.c.
int shared = 5;

int two(int x) { return x * 2 + shared; }
