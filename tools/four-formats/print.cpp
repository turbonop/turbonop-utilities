// SPDX-License-Identifier: Apache-2.0
#include "waste.h"

namespace waste {

class Printer : public Visitor {
public:
  int leave(int n) override { return depth -= n; }
  int finish() const override { return depth * 2; }
};

class Console : public Sink {
public:
  int put(int n) override { return written += n; }
};

// Not count.cpp's class of this name.
namespace {
class Quiet : public Visitor {
public:
  int finish() const override { return 2; }
};
} // namespace

NOINLINE int put(Sink &sink, int n) { return sink.put(n); }

NOINLINE int print(int n) {
  static const Kind kinds[24] = {Kind::Prime, Kind::Even, Kind::Odd};
  Printer printer;
  Quiet quiet;
  Console console;
  visits[n & 15]++;
  return walk(printer, n) + finish(printer) + finish(quiet) + put(console, n) +
         primes[(n + 1) & 31] + matches(kinds, (Kind)n);
}

} // namespace waste
