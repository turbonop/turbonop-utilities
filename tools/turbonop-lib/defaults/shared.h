// What every object of the defaults fixture shares: inline functions (24
// of them with jump tables, enough that folding their copies saves more
// than min-saving's 4096 bytes), a template, classes with vtables, an
// inline variable, a string literal, and a function-local static, each a
// COMDAT (a group, or a weak definition) that every object using it holds
// a copy of, with the types they name. Folding would change these
// libraries; with no options turbonop-lib must not. No headers: every target
// compiles it as it is.
#pragma once

#ifdef _MSC_VER
#define SHARED_NOINLINE __declspec(noinline)
#else
#define SHARED_NOINLINE __attribute__((noinline))
#endif

inline int shared_add(int a, int b) { return a * 3 + b; }

template <class T> T twice(T v) { return v + v; }

struct Shape {
    virtual ~Shape() {}
    virtual int area() const { return 0; }
    virtual int sides() const { return 0; }
};
struct Square : Shape {
    int side;
    explicit Square(int s) : side(s) {}
    int area() const override { return side * side; }
    int sides() const override { return 4; }
};
struct Triangle : Shape {
    int base, height;
    Triangle(int b, int h) : base(b), height(h) {}
    int area() const override { return base * height / 2; }
    int sides() const override { return 3; }
};

struct Record {
    int id;
    long long total;
    const char* name;
    Record* next;
    unsigned char flags[12];
};

inline int shared_counter = 7;

inline const char* greeting() { return "hello from a shared inline function"; }

inline int counted() {
    static int calls = shared_counter;
    return ++calls;
}

#define SHARED_FN(n)                                                      \
    SHARED_NOINLINE inline int shared_fn_##n(int v, Record* r) {          \
        switch (v & 7) {                                                  \
        case 0: return v * (n + 3) + r->id;                               \
        case 1: return (v ^ (n * 77)) - (int)r->total;                    \
        case 2: return v + r->flags[n % 12] * (n + 1);                    \
        case 3: return (v << (n % 5)) - n;                                \
        case 4: return r->next ? r->next->id + n : v - n * 9;             \
        case 5: return (v * v + n) / (n + 2);                             \
        case 6: return r->name ? r->name[n % 4] + v : n;                  \
        default: return v % (n + 7) + shared_add(v, n);                   \
        }                                                                 \
    }

#define SHARED_FN8(n) SHARED_FN(n##0) SHARED_FN(n##1) SHARED_FN(n##2) SHARED_FN(n##3) \
    SHARED_FN(n##4) SHARED_FN(n##5) SHARED_FN(n##6) SHARED_FN(n##7)
SHARED_FN8(1) SHARED_FN8(2) SHARED_FN8(3)

#define SHARED_CALL(n) + shared_fn_##n(v, r)
#define SHARED_CALL8(n) SHARED_CALL(n##0) SHARED_CALL(n##1) SHARED_CALL(n##2) \
    SHARED_CALL(n##3) SHARED_CALL(n##4) SHARED_CALL(n##5) SHARED_CALL(n##6) SHARED_CALL(n##7)

SHARED_NOINLINE inline int shared_all(int v, Record* r) {
    return 0 SHARED_CALL8(1) SHARED_CALL8(2) SHARED_CALL8(3);
}

inline int switch_on(int v) {
    switch (v) {
    case 0: return shared_add(v, 1);
    case 1: return v * 7;
    case 2: return v ^ 0x55;
    case 3: return v - 9;
    case 4: return v + 12;
    case 5: return v << 2;
    default: return -1;
    }
}

int a_value(int x);
int b_value(int x);
int c_value(int x);
