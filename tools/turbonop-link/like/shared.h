// What the like test's sources share: inline functions, a template, a class
// with a virtual table, and data that every object using them holds a copy of.
#pragma once

extern "C" {
__declspec(dllimport) int host_add(int a, int b);
__declspec(dllimport) void host_say(const char* text);
__declspec(dllimport) extern int host_level;
__declspec(dllimport) int late_once(int n);
__declspec(dllimport) int late_twice(int n);
int from_library(int n);
int more(int n);
}

struct Shape {
    virtual int area() const = 0;
    virtual int sides() const { return 4; }
};

template <int N>
struct Square : Shape {
    int area() const override { return N * N; }
};

inline int shared_count(int n) {
    static int calls;
    return calls += n;
}

__declspec(selectany) extern const int chosen[4] = {2, 3, 5, 7};
