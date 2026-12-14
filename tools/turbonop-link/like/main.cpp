// The program: imports, virtual tables, thread-local data, initializers in
// grouped sections, writable, constant, and cleared data.
#include "shared.h"

__declspec(thread) int per_thread = 7;
int cleared[300];
int counted = 1;
static const char* const names[] = {"one", "two", "three", "two"};

typedef int(__cdecl* Initializer)();
#pragma section(".CRT$XIA", read)
#pragma section(".CRT$XIC", read)
#pragma section(".CRT$XIZ", read)
extern "C" __declspec(allocate(".CRT$XIA")) const Initializer first_initializer = nullptr;
extern "C" __declspec(allocate(".CRT$XIZ")) const Initializer last_initializer = nullptr;
static int begin() { return ++counted; }
extern "C" __declspec(allocate(".CRT$XIC")) const Initializer begin_initializer = begin;

// (Two functions of the same code, and two with a pointer taken.)
__declspec(noinline) int same_one(int n) { return n * 31 + cleared[n & 7]; }
__declspec(noinline) int same_two(int n) { return n * 31 + cleared[n & 7]; }
static int (*volatile chosen_one)(int) = same_one;
static int (*volatile chosen_two)(int) = same_two;

// (Nothing calls it.)
int unused(int n) { return same_one(n) + same_two(n); }

extern "C" int entry() {
    for (const Initializer* i = &first_initializer; i != &last_initializer; ++i)
        if (*i) counted += (*i)();
    Square<3> three;
    Square<5> five;
    const Shape* volatile shapes[] = {&three, &five};
    int sum = per_thread + shared_count(2);
    for (int i = 0; i < 2; ++i) sum += shapes[i]->area() + shapes[i]->sides();
    for (int i = 0; i < 4; ++i) host_say(names[(i + sum) & 3]);
    cleared[sum & 255] = host_add(sum, host_level) + chosen[sum & 3];
    return chosen_one(sum) + chosen_two(1) + more(sum) + from_library(sum);
}
