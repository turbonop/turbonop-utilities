// SPDX-License-Identifier: Apache-2.0
#include "shop.h"

namespace shop {

// Read-only data, 1,024 bytes; shapes.cpp has the same bytes again.
#define ROW(n) n * 7 + 1, n * 7 + 2, n * 7 + 3, n * 7 + 4, n * 7 + 5, n * 7 + 6, n * 7 + 7, n * 7 + 8
#define ROWS(n) ROW(n), ROW(n + 1), ROW(n + 2), ROW(n + 3), ROW(n + 4), ROW(n + 5), ROW(n + 6), ROW(n + 7)
extern const int price_table[256] = {ROWS(0), ROWS(8), ROWS(16), ROWS(24)};

// Data that is written, and data that starts as zeros.
int stock[64] = {10, 20, 30, 40};
char scratch[SCRATCH_SIZE];

const char *greeting = "welcome to the shop";

// A constructor that runs before main.
struct Register {
  NOINLINE explicit Register(int seed) : value(seed * stock[1]) {}
  int value;
};
volatile int seed = 3;
Register register_one(seed);

NOINLINE int total(const Order &order) {
  int n = clamp(order.count, 1, 200);
  int sum = (int)order.price * n + (order.gift ? 5 : 0);
  for (int i = 0; i < n; i++)
    sum += price_table[(i + order.number) & 255];
  return sum;
}

NOINLINE int measure(const Shape &shape) { return shape.area() * shape.sides(); }

NOINLINE int charge(const Priced &priced) { return priced.price() - priced.discount(); }

// A function that nothing calls.
KEEP NOINLINE int forgotten(int a) {
  int sum = a;
  for (int i = 0; i < 64; i++)
    sum = sum * 31 + stock[i];
  return sum;
}

// Called through a table of pointers.
NOINLINE int add(int a, int b) { return a + b; }
NOINLINE int subtract(int a, int b) { return a - b; }
int (*const operations[])(int, int) = {add, subtract};
int (*const volatile *chosen)(int, int) = operations;

#ifdef V2
NOINLINE int refund(int amount) {
  int sum = 0;
  for (int i = 0; i < amount; i++)
    sum -= stock[i & 63] * price_table[i & 255];
  return sum;
}
#endif

} // namespace shop

extern "C" NOINLINE int run(int argument) {
  using namespace shop;
  Order order = {true, argument, 2.5, false, 7};
  Square square(argument);
  Circle circle(argument);
  static const int ints[] = {3, 9, 4};
  static const double doubles[] = {3.5, 9.25, 4.0};
  int sum = total(order) + measure(square) + measure(circle) + charge(circle);
  sum += largest(ints, clamp(argument, 1, 3)) + (int)largest(doubles, 3);
  sum += chosen[argument & 1](sum, register_one.value);
  for (int i = 0; i < 16; i++)
    scratch[(sum + i) & 1023] += greeting[i];
#ifdef V2
  sum += refund(argument);
#endif
  return sum + scratch[5];
}

extern "C" int start(void) { return run(shop::stock[2]); }

// What the compiler calls by name, with no C library to have it.
extern "C" void *memset(void *p, int c, decltype(sizeof 0) n) {
  volatile char *q = (volatile char *)p;
  while (n--)
    *q++ = (char)c;
  return p;
}
extern "C" int atexit(void (*)(void)) { return 0; }
extern "C" void __cxa_pure_virtual(void) {}
extern "C" int _purecall(void) { return 0; }
#ifdef _WIN32
extern "C" int _fltused = 0;
#endif
