// SPDX-License-Identifier: Apache-2.0
// Of libshapes.a: data with values and without, and a function that main.c
// defines too (weak).

int ledger_first[4] = {1000, 2000, 3000, 4000};
int ledger_entries[32];
static int count;

__attribute__((weak, noinline)) int shared_by_all(int x) { return x * x * 31 + 7; }

void ledger_add(int amount) {
  if (count >= 32) return;
  ledger_entries[count] = amount + ledger_first[count & 3];
  count++;
}

int ledger_total(void) {
  int sum = shared_by_all(count);
  for (int i = 0; i < count; i++) sum += ledger_entries[i];
  return sum;
}
