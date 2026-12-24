// SPDX-License-Identifier: Apache-2.0
// One program, built for every instruction set (tools/alike/build.py), whose
// functions refer to the same things in each: calls, a tail call, an
// imported function, data by address and by value, a constant too long for
// an instruction, a table of functions, a switch. Hexcavator's analyses are
// to say the same of all of them. Nothing runs it.

#define APART __attribute__((noinline, used))
#define KEPT __attribute__((used))

// (Imported: from a library the script makes.)
extern int outside(const char *text, unsigned long size);
extern int elsewhere;

typedef int (*Action)(int);

KEPT int counter = 1;
KEPT int array[64] = {1, 2, 3};
KEPT const char greeting[] = "greetings from every instruction set";
KEPT const char farewell[] = "farewell to every instruction set";
KEPT static struct {
  int first;
  int second;
  int third;
  int rest[29];
} record = {1, 2, 3, {4}};

APART int leaf(int x) { return x * 3 + 1; }

APART int doubled(int x) {
  int y = leaf(x);
  return leaf(y) + y;
}

APART int tripled(int x) { return leaf(x ^ 0x12345678) - 0x7654321; }

// By value, and by address.
APART int counted(void) { return ++counter; }
APART int *element(int i) { return &array[i]; }
APART int recorded(void) { return record.second * record.third; }

// An import, given the address of a constant.
APART int greets(void) { return outside(greeting, sizeof greeting) + 1; }
APART int leaves(int x) {
  if (x)
    return outside(farewell, sizeof farewell) + elsewhere;
  return counted() + 1;
}

// A tail call.
APART int tail(int x) { return tripled(x + 1); }

// A table of functions: data that points to code.
KEPT const Action actions[] = {leaf, doubled, tripled};
APART int acts(int which, int x) { return actions[which](x) + 1; }

// A function's address.
KEPT Action chosen;
APART void chooses(void) { chosen = tail; }

// A jump table.
APART int switches(int which) {
  switch (which) {
  case 0:
    return doubled(which + 5);
  case 1:
    return counted() - 3;
  case 2:
    return greets() ^ 77;
  case 3:
    return leaves(which) * 9;
  case 4:
    return tail(which) + 1000;
  case 5:
    return recorded() | 0x100;
  case 6:
    return *element(which) + 11;
  case 7:
    return acts(1, which) / 7;
  default:
    return 12;
  }
}

#if defined(CHANGED)
// (Another build: everything after this has moved, and nothing else has
// changed.)
KEPT const char inserted_text[] = "moves the constants";
KEPT int inserted_data[33] = {4};
APART int inserted(int x) {
  for (int i = 0; i < 33; i++)
    x += inserted_data[i] * inserted_text[i & 15];
  return x;
}
#endif

APART void _start(void) {
  chooses();
  for (;;)
    counter += switches(counter);
}
