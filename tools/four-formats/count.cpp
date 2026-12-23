// SPDX-License-Identifier: Apache-2.0
#include "waste.h"

namespace waste {

class Counter : public Visitor {
public:
  int enter(int n) override { return depth += n; }
  int finish() const override { return depth; }
};

// Not print.cpp's class of this name.
namespace {
class Quiet : public Visitor {
public:
  int finish() const override { return 1; }
};
} // namespace

NOINLINE int finish(const Visitor &visitor) { return visitor.finish(); }

NOINLINE int walk(Visitor &visitor, int n) {
  return visitor.leave(visitor.skip(visitor.enter(n)));
}

NOINLINE int count(int n) {
  static const int ints[24] = {3, 9, 4, 3};
  static const unsigned unsigneds[24] = {3, 9, 4, 3};
  Counter counter;
  Quiet quiet;
  visits[n & 15]++;
  return walk(counter, n) + finish(counter) + finish(quiet) + primes[n & 31] +
         matches(ints, n) + matches(unsigneds, (unsigned)n);
}

} // namespace waste

extern "C" NOINLINE int run(int argument) {
  return waste::count(argument) + waste::print(argument);
}

extern "C" void start() {
  volatile int argument = 1;
  argument = run(argument);
  for (;;)
    ;
}

// What the compiler calls by name, with no C library to have it.
extern "C" void __cxa_pure_virtual(void) {}
extern "C" int _purecall(void) { return 0; }
