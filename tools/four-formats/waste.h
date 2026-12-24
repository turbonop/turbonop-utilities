// SPDX-License-Identifier: Apache-2.0
// What the findings are of: a program of two files (count.cpp, print.cpp)
// that both include this header. Beside each thing is what it wastes;
// tests/it/four_formats.rs says it again, for every format.
#pragma once

#define NOINLINE __attribute__((noinline))
#define KEEP __attribute__((used))

namespace waste {

// Duplicate data: each file has its own copy, of 32 * 4 = 128 bytes, and
// one is needed.
KEEP static const int primes[32] = {
    2,  3,  5,  7,  11, 13, 17, 19,  23,  29,  31,  37,  41,  43,  47,  53,
    59, 61, 67, 71, 73, 79, 83, 89,  97,  101, 103, 107, 109, 113, 127, 131};

// Not duplicate data: each file's copy is its own, for it is written.
KEEP static int visits[16] = {1};

// A hierarchy no one file sees the whole of.
class Visitor {
public:
  // Counter overrides it, in count.cpp.
  virtual int enter(int n) { return n; }
  // Printer overrides it, in print.cpp.
  virtual int leave(int n) { return n + 1; }
  // Wasted: nothing overrides it.
  virtual int skip(int n) const { return n + 2; }
  // Pure, and all four classes derived from this one have one.
  virtual int finish() const = 0;
  int depth = 0;
};

// Wasted: its one function is pure, and only Console has one.
class Sink {
public:
  virtual int put(int n) = 0;
  int written = 0;
};

// A template of which each instantiation has the same code: count.cpp has
// two, and print.cpp a third.
template <typename T> NOINLINE int matches(const T *values, T wanted) {
  int found = 0;
  for (int i = 0; i < 24; i++)
    if (values[i] == wanted)
      found += i * 3 + 1;
  return found;
}

enum class Kind : int { Odd, Even, Prime };

int count(int n);
int print(int n);
int finish(const Visitor &visitor);
int walk(Visitor &visitor, int n);
int put(Sink &sink, int n);

} // namespace waste
