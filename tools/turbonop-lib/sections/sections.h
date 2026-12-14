// A program's own tables in sections of its own, as large programs have
// them: an initializer vector (.myinit$a to .myinit$z: main runs its entries
// in order, as the C runtime runs .CRT$XC*'s) and a registry (.myreg$a to
// .myreg$z: main runs its entries, then sorts what they registered, so their
// order doesn't matter). Each translation unit puts its dynamic initializers
// in one of them with #pragma init_seg: a global's entry in a section that
// isn't a COMDAT, an inline variable's in a COMDAT associative to the
// variable's (each object has a copy; the linker keeps one).
#pragma once

typedef void(__cdecl* entry)(void);

// What the initializers ran, in order.
void log_init(const char* what);
// What the registry's entries registered.
void add_item(const char* name);

struct Logger {
    explicit Logger(const char* what) { log_init(what); }
};
struct Registrar {
    explicit Registrar(const char* name) { add_item(name); }
};

// COMDATs every object has a copy of, which fold.
inline int square(int x) { return x * x + 1; }
template <class T> T twice(T x) { return x + x + 3; }
struct Shape {
    virtual ~Shape() = default;
    virtual int area() const { return 7; }
};
inline int area_of(const Shape& s) { return s.area() + square(2); }
