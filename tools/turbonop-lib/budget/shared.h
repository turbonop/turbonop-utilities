// Inline functions held by nested sets of members (p1.cpp to p5.cpp), so
// that a budget of synthesized members folds some of them partially.
#pragma once
#include <cstdio>


#define BODY(k)                                \
    int s = k;                                 \
    for (int i = 0; i < x; ++i)                \
        s = s * 31 + i * (k + 1) + (s >> 3);   \
    return s;

inline int g_all(int x) { BODY(1) }   // p1 p2 p3 p4 p5
inline int g_1234(int x) { BODY(2) }  // p1 p2 p3 p4
inline int g_123(int x) { BODY(3) }   // p1 p2 p3
inline int g_12(int x) { BODY(4) }    // p1 p2
inline int g_345(int x) { BODY(5) }   // p3 p4 p5
inline int g_45(int x) { BODY(6) }    // p4 p5
