/* SPDX-License-Identifier: Apache-2.0
 * turbonop-shuffle's SEH test program: faults recovered by __except,
 * __finally blocks run normally and by unwinding, a goto out of a nested
 * __try (a local unwind: only the inner __finally runs, and the outer
 * one only when its own __try ends), a switch with a jump table, loops
 * and recursion. It prints the same lines every run; shuffled, it must
 * print them again. */

#include <stdio.h>
#include <windows.h>

static char g_log[256];
static int g_at;

static void note(char c) {
    if (g_at < (int)sizeof(g_log) - 1)
        g_log[g_at++] = c;
}

static int filter(unsigned code, int expected) {
    note('f');
    return code == (unsigned)expected ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

__declspec(noinline) int fault(volatile int* p, int n) {
    int r = 0;
    for (int i = 0; i < n; ++i)
        r += i * 3;
    if (n > 5)
        *p = r; /* faults: p is null */
    return r;
}

__declspec(noinline) int recover(int n) {
    int r = -1;
    __try {
        note('a');
        r = fault(0, n);
        note('b');
    } __except (filter(GetExceptionCode(), EXCEPTION_ACCESS_VIOLATION)) {
        note('x');
        r = 1000 + n;
    }
    return r;
}

__declspec(noinline) int finally_by_unwind(int n) {
    int r = 0;
    __try {
        __try {
            note('1');
            r = fault(0, n);
            note('2');
        } __finally {
            note(AbnormalTermination() ? 'U' : 'N');
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        note('e');
        r = -n;
    }
    return r;
}

/* The goto leaves the inner __try (its __finally runs at once) and lands
 * in the outer __try, whose __finally must run only once, at its end. */
__declspec(noinline) int goto_out(int n) {
    int r = 0;
    __try {
        note('(');
        for (int i = 0; i < n; ++i) {
            if (i % 3 == 1)
                r += i;
            else
                r -= 1;
        }
        __try {
            note('[');
            if (n > 2)
                goto out;
            note('-');
        } __finally {
            note(']');
        }
        note('?');
        r *= 2;
    out:
        note('o');
        for (int i = 0; i < n; ++i)
            r += (i & 1) ? i : -i;
    } __finally {
        note(')');
    }
    return r;
}

__declspec(noinline) int jump_table(int v) {
    switch (v % 9) {
    case 0: return v + 3;
    case 1: return v * 5;
    case 2: return v - 17;
    case 3: return v ^ 0x3C;
    case 4: return v / 2;
    case 5: return v * v % 101;
    case 6: return v << 1;
    case 7: return -v;
    default: return v | 0x80;
    }
}

__declspec(noinline) int depth_fault(int depth) {
    if (depth == 0) {
        volatile int* p = 0;
        return *p;
    }
    return depth + depth_fault(depth - 1);
}

int main(void) {
    int total = 0;
    for (int n = 3; n < 9; ++n)
        total += recover(n);
    printf("recover %d\n", total);
    for (int n = 4; n < 8; ++n)
        total += finally_by_unwind(n);
    printf("finally %d\n", total);
    for (int n = 1; n < 6; ++n)
        total += goto_out(n);
    printf("goto %d\n", total);
    int jt = 0;
    for (int i = 0; i < 500; ++i)
        jt += jump_table(i);
    printf("jump table %d\n", jt);
    __try {
        total += depth_fault(12);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        note('d');
        total += 7;
    }
    g_log[g_at] = 0;
    printf("total %d log %s\n", total, g_log);
    return 0;
}
