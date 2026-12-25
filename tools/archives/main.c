// SPDX-License-Identifier: Apache-2.0
// A program that uses two archives (areas.c, ledger.c; words.c): what
// remains of each in it is to be found by comparing them. It never runs.

int area_of_square(int side);
int area_of_ring(int outer, int inner);
int ledger_total(void);
void ledger_add(int amount);
unsigned words_hash(const char *text);
extern int words_limit;

__attribute__((noinline)) static int scaled(int x) { return x * 37 + words_limit; }

// (Defined in ledger.c too, and either copy may be kept.)
__attribute__((weak, noinline)) int shared_by_all(int x) { return x * x * 31 + 7; }

int run(int argument) {
  ledger_add(area_of_square(argument));
  ledger_add(area_of_ring(argument, argument / 2));
  return scaled(ledger_total()) + (int)words_hash("archives") + shared_by_all(argument);
}
