// SPDX-License-Identifier: Apache-2.0
// Functions in pieces: what compilers name, split, and copy. See build.sh.

extern "C" void abort();
extern "C" int printf(const char *, ...);

#define NEVER __builtin_expect
#define SEPARATE __attribute__((noinline))

namespace pieces {

struct Failure {
  int code;
};

template <class T> struct Table {
  T *slots = nullptr;
  unsigned long count = 0;
  SEPARATE T &grow(unsigned long to);
  // Inlined into two units.
  T sum() const {
    T total = 0;
    for (unsigned long i = 0; i < count; ++i)
      total += slots[i] * slots[i];
    return total;
  }
};

template <class T> T &Table<T>::grow(unsigned long to) {
  if (NEVER(to < count, 0)) {
    printf("%lu\n", to);
    throw Failure{1};
  }
  count = to + slots[to % 7];
  return slots[to % 5];
}

// A variable of a header's: each unit has a copy of it, and of the code that
// makes it, of which the linker keeps one.
struct Counter {
  int count;
  SEPARATE explicit Counter(int from) : count(from * 5) { report_count(this); }
  static void report_count(Counter *);
};
SEPARATE int first_count();
inline Counter counter(first_count());

#ifndef OTHER

int first_count() { return printf("first\n"); }
SEPARATE void Counter::report_count(Counter *c) { printf("%d\n", c->count); }

// A template function, whose symbol's name starts with what it returns.
template <class T> SEPARATE long scaled(T by) { return long(by * 3) + 1; }

// The same code as each other: a linker may fold them.
SEPARATE int first(int a) { return a * 77 + a / 5; }
SEPARATE int second(int a) { return a * 77 + a / 5; }

SEPARATE void report(int level, const char *format, ...) {
  if (level > 3)
    printf("%s", format);
}

SEPARATE int run(Table<int> &table, int count, bool twice) {
  // A lambda, with a part that seldom runs.
  auto step = [&table, count](bool more) SEPARATE {
    if (NEVER(count == 1234, 0)) {
      report(4, "never", count);
      abort();
    }
    return more ? table.grow(count) * 3 : count - table.count;
  };
  try {
    return step(twice) + step(!twice) + first(count) + second(count) +
           scaled(count) + scaled(2.5 * count) + table.sum();
  } catch (const Failure &failure) {
    // Reached only by the exception table.
    report(failure.code, "failed", count);
    return -1;
  }
}

// All its code is of a function inlined into it, but the last of it.
inline int squared(int a) { return a * a; }
SEPARATE int opens(int a) { return squared(a) - 7; }

#endif

} // namespace pieces

#ifdef OTHER
extern "C" int other(pieces::Table<int> *table) { return table->sum(); }
#else
extern "C" int other(pieces::Table<int> *table);
extern "C" __attribute__((visibility("default"))) int
entry(pieces::Table<int> *table, int count) {
  return pieces::run(*table, count, count > 2) + other(table) +
         pieces::opens(count);
}
#endif
