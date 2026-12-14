// Runs the program's own tables (see sections.h) and prints what they did:
// the initializers in the order they ran, and the registry sorted.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sections.h"

#pragma section(".myinit$a", read)
#pragma section(".myinit$z", read)
#pragma section(".myreg$a", read)
#pragma section(".myreg$z", read)
__declspec(allocate(".myinit$a")) const entry init_first = nullptr;
__declspec(allocate(".myinit$z")) const entry init_last = nullptr;
__declspec(allocate(".myreg$a")) const entry reg_first = nullptr;
__declspec(allocate(".myreg$z")) const entry reg_last = nullptr;

static const char* inits[64];
static int init_count;
static const char* items[64];
static int item_count;

void log_init(const char* what) { inits[init_count++] = what; }
void add_item(const char* name) { items[item_count++] = name; }

int use_init_a(int);
int use_init_b(int);
int use_reg_a(int);
int use_reg_b(int);

static void run(const entry* first, const entry* last) {
    // (The linker may pad between the pieces with zeros.)
    for (const entry* e = first + 1; e < last; ++e) {
        if (*e) {
            (*e)();
        }
    }
}

static int by_name(const void* a, const void* b) {
    return strcmp(*(const char* const*)a, *(const char* const*)b);
}

int main() {
    run(&init_first, &init_last);
    run(&reg_first, &reg_last);
    qsort(items, item_count, sizeof items[0], by_name);
    for (int i = 0; i < init_count; ++i) {
        printf("init %d: %s\n", i, inits[i]);
    }
    for (int i = 0; i < item_count; ++i) {
        printf("item: %s\n", items[i]);
    }
    printf("values: %d %d %d %d\n", use_init_a(3), use_init_b(4), use_reg_a(5), use_reg_b(6));
    return 0;
}
