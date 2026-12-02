// Approach B's fixture: what a synthesized member holding two giver sets'
// COMDATs does to links that load it through one set's members.
//
// f1 is held by a.cpp and b.cpp (set S1), k by c.cpp and d.cpp (S2), and m
// by g.cpp and h.cpp (S3). k calls helper (e.cpp, which has an
// initializer); m calls missing_fn, which nothing defines (a program that
// never loads g or h links without it).
#pragma once
#include <cstdio>

struct Init {
    explicit Init(const char* name) { std::printf("init %s\n", name); }
};

int helper(int);
int missing_fn(int);

inline int f1(int x) { return x * 3 + 1; }
inline int k(int x) { return helper(x) + 1; }
inline int m(int x) { return missing_fn(x) + 2; }
