// The size guard's ELF fixtures (see build.sh): a small inline function,
// whose synthesized member costs more than the copy it saves, and a large
// one, whose copies are worth folding.
#pragma once

inline int small_one(int x) { return x * 3 + 1; }

#define STEP(n) x = x * (n) + (x >> 3) ^ (n);
#define STEPS(n) STEP(n) STEP(n + 1) STEP(n + 2) STEP(n + 3) STEP(n + 4) STEP(n + 5) STEP(n + 6) STEP(n + 7)

__attribute__((noinline)) inline unsigned large_one(unsigned x) {
    STEPS(1) STEPS(11) STEPS(21) STEPS(31) STEPS(41) STEPS(51) STEPS(61) STEPS(71)
    STEPS(81) STEPS(91) STEPS(101) STEPS(111) STEPS(121) STEPS(131) STEPS(141) STEPS(151)
    return x;
}
