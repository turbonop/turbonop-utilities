// SPDX-License-Identifier: Apache-2.0
// A program whose PDB carries link.exe's /DEBUGTYPE:FIXUP stream, for
// raising images (docs/raising-images.md): what the stream must cover is
// here at least once. A switch with a jump table; a vtable; function
// pointers in data (taken addresses, for /guard:cf); string literals; C++
// EH and SEH; thread_local; a static initializer; imports, and a
// delay-loaded import (user32.dll). It is built, never run, by the tests.

#include <windows.h>

#include <cstdio>
#include <stdexcept>

static thread_local int tls_counter = 7;

struct Shape {
    virtual ~Shape() = default;
    virtual double area() const = 0;
    virtual const char *name() const { return "shape"; }
};

struct Square : Shape {
    double side;
    explicit Square(double s) : side(s) {}
    double area() const override { return side * side; }
    const char *name() const override { return "square"; }
};

struct Circle : Shape {
    double radius;
    explicit Circle(double r) : radius(r) {}
    double area() const override { return 3.14159 * radius * radius; }
};

__declspec(noinline) int classify(int value) {
    switch (value) {
    case 0: return 11;
    case 1: return 23;
    case 2: return 37;
    case 3: return 41;
    case 4: return 59;
    case 5: return 61;
    case 6: return 73;
    case 7: return 89;
    default: return -1;
    }
}

static int twice(int x) { return 2 * x; }
static int thrice(int x) { return 3 * x; }
static int (*const operations[])(int) = {twice, thrice, classify};

struct Registered {
    int value;
    Registered() : value(classify(tls_counter)) {}
};
static Registered registered;

__declspec(noinline) int may_throw(int x) {
    if (x > 100) {
        throw std::runtime_error("too big");
    }
    return x + 1;
}

__declspec(noinline) int guarded(int *p) {
    __try {
        return *p;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER
                                                                  : EXCEPTION_CONTINUE_SEARCH) {
        return -1;
    }
}

int main(int argc, char **) {
    Square square(2.0);
    Circle circle(1.0);
    Shape *shapes[] = {&square, &circle};
    double total = 0;
    for (Shape *s : shapes) {
        total += s->area();
        std::printf("%s\n", s->name());
    }
    int sum = 0;
    for (auto op : operations) {
        sum += op(argc);
    }
    try {
        sum += may_throw(argc * 1000);
    } catch (const std::exception &e) {
        std::printf("caught %s\n", e.what());
    }
    sum += guarded(argc > 5 ? nullptr : &argc);
    ++tls_counter;
    if (argc > 9) {
        MessageBeep(MB_OK);
    }
    std::printf("%f %d %d %lu\n", total, sum, registered.value + tls_counter, GetTickCount());
    return 0;
}
