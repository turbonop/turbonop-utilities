// What the members of tools/turbonop-lib/preserve's library share: COMDATs
// that each member using them has a copy of, so that turbonop-lib folds them,
// and that a program can reach only through the library.
#pragma once

// Records that an initializer (or a function's static) ran; the program
// prints the record.
void note(const char* what);

struct Note {
    explicit Note(const char* what) { note(what); }
};

// A template's function (defined outside the class, so not inline: an
// `extern template` user refers to it without a copy of its own, which
// cl makes of an inline one even so).
template <class T>
struct Box {
    static int get(T x);
};
template <class T>
int Box<T>::get(T x) {
    return static_cast<int>(x) * 3 + 1;
}

// An inline function with a dynamically initialized static: a guard
// variable and the static, COMDATs of their own.
inline int& counter() {
    static int c = (note("counter's static"), 7);
    return c;
}

// A template's static data member, constant-initialized (a data COMDAT).
template <class T>
struct Holder {
    static T value;
};
template <class T>
T Holder<T>::value = T(5);

// A template's static data member, dynamically initialized: its
// initializer's entry is in a COMDAT with it (never folded), and runs
// where the copy the linker keeps is.
template <class T>
struct Lazy {
    static int value;
};
template <class T>
int Lazy<T>::value = (note("Lazy<int>::value"), 9);

// A class whose virtual functions are inline: its vftable is a COMDAT in
// every object that constructs one.
struct V {
    virtual int f() { return 11; }
    virtual ~V() {}
};
inline V* make_v() { return new V; }

inline int use_all() {
    V* v = make_v();
    int r = Box<int>::get(1) + counter() + Holder<int>::value + Lazy<int>::value + v->f();
    delete v;
    return r;
}
