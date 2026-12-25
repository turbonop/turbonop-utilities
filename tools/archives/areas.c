// SPDX-License-Identifier: Apache-2.0
// Of libshapes.a: code, a function only it sees, and a constant.

static const int weights[6] = {3, 5, 8, 13, 21, 34};

__attribute__((noinline)) static int weighted(int side, int which) {
  return side * weights[(unsigned)which % 6] + which;
}

int area_of_square(int side) { return weighted(side, side) * side; }

int area_of_ring(int outer, int inner) {
  int sum = 0;
  for (int i = inner; i < outer; i++) sum += weighted(i, outer - i) ^ i;
  return sum;
}
