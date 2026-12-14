// SPDX-License-Identifier: Apache-2.0
// turbonop-shuffle's C++ test program: exceptions thrown and caught through
// several frames, destructors run by unwinding, a rethrow, a try inside a
// catch, switches with jump tables, loops and recursion. It prints the
// same lines every run; shuffled, it must print them again.

#include <cstdio>
#include <stdexcept>
#include <string>

static unsigned g_trace = 0;

static void trace(unsigned v) { g_trace = g_trace * 31 + v; }

struct Guard {
    unsigned id;
    explicit Guard(unsigned i) : id(i) { trace(100 + i); }
    ~Guard() { trace(200 + id); }
};

struct Failure {
    int depth;
    int code;
};

__declspec(noinline) int classify(int v) {
    switch (v % 11) {
    case 0: return v * 3;
    case 1: return v + 7;
    case 2: return v ^ 0x55;
    case 3: return v - 9;
    case 4: return v * v % 97;
    case 5: return v / 3;
    case 6: return v << 2;
    case 7: return v | 0x100;
    case 8: return ~v & 0xFFFF;
    case 9: return v + 1000;
    default: return -v;
    }
}

__declspec(noinline) int descend(int depth, int fail_at) {
    Guard g(static_cast<unsigned>(depth));
    int sum = 0;
    for (int i = 0; i < depth; ++i) {
        sum += classify(i + depth);
        if (sum % 7 == 3)
            sum += 1;
    }
    if (depth == fail_at) {
        if (depth % 2 == 0)
            throw Failure{depth, sum};
        throw std::runtime_error("odd " + std::to_string(depth));
    }
    if (depth == 0)
        return sum;
    return sum + descend(depth - 1, fail_at);
}

__declspec(noinline) int rethrow_through(int depth, int fail_at) {
    Guard g(50);
    try {
        return descend(depth, fail_at);
    } catch (const Failure& f) {
        trace(300 + static_cast<unsigned>(f.depth));
        throw;
    }
}

__declspec(noinline) int nested_in_catch(int n) {
    int result = 0;
    try {
        descend(n, n - 1);
    } catch (...) {
        result += 1;
        try {
            Guard g(77);
            throw std::logic_error("inner");
        } catch (const std::logic_error& e) {
            result += static_cast<int>(std::string(e.what()).size());
        }
        result += 100;
    }
    return result;
}

__declspec(noinline) long long fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

int main() {
    long long total = 0;
    for (int fail_at = -1; fail_at < 12; ++fail_at) {
        try {
            total += rethrow_through(10, fail_at);
            std::printf("depth %d: no throw, total %lld\n", fail_at, total);
        } catch (const Failure& f) {
            std::printf("depth %d: Failure at %d code %d\n", fail_at, f.depth, f.code);
            total += f.code;
        } catch (const std::exception& e) {
            std::printf("depth %d: %s\n", fail_at, e.what());
            total += 1;
        }
    }
    std::printf("nested %d\n", nested_in_catch(6));
    long long classified = 0;
    for (int i = 0; i < 1000; ++i)
        classified += classify(i);
    std::printf("classified %lld fib %lld total %lld trace %08x\n", classified, fib(24), total,
                g_trace);
    return 0;
}
