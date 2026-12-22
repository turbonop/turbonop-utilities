// SPDX-License-Identifier: Apache-2.0
#include "shop.h"

namespace shop {

#define ROW(n) n * 7 + 1, n * 7 + 2, n * 7 + 3, n * 7 + 4, n * 7 + 5, n * 7 + 6, n * 7 + 7, n * 7 + 8
#define ROWS(n) ROW(n), ROW(n + 1), ROW(n + 2), ROW(n + 3), ROW(n + 4), ROW(n + 5), ROW(n + 6), ROW(n + 7)
// The bytes of shop.cpp's price_table, again.
extern const int price_table_again[256] = {ROWS(0), ROWS(8), ROWS(16), ROWS(24)};

int Square::area() const { return clamp(side, 1, 100) * clamp(side, 2, 50); }
int Square::sides() const { return 4; }
int Circle::area() const { return radius * radius * 3 + price_table_again[radius & 255]; }
int Circle::discount() const { return radius > 9 ? 2 : 1; }

// A switch dense enough for a jump table.
KEEP NOINLINE int describe(int kind, int n) {
  switch (kind) {
  case 0: return n * 3;
  case 1: return n - 17;
  case 2: return n / 5;
  case 3: return n ^ 0x55;
  case 4: return n << 3;
  case 5: return measure(Square(n));
  case 6: return n % 9;
  case 7: return ~n;
  }
  return 0;
}

} // namespace shop
