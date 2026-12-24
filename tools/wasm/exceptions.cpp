// Functions that handle exceptions, for what that costs (see
// build-exceptions.cmd): `guarded` runs a destructor if what it calls
// throws, `caught` catches, `needless` guards against what can't throw, and
// `plain` does neither. What the C++ library has of it is imported.

struct Guard {
    int *held;
    explicit Guard(int *what) : held(what) { *held += 1; }
    ~Guard();
};

int depth = 0;

__attribute__((noinline)) Guard::~Guard() { *held -= 1; }

// (Whether it throws isn't said by its declaration.)
__attribute__((noinline)) int checked(int n) {
    if (n < 0)
        throw n;
    return n + depth;
}

// (Weak: the compiler can't take it to be what runs, so not that it throws
// nothing; the linked module shows it.)
__attribute__((noinline, weak)) int harmless(int n) { return n * 3 + depth; }

__attribute__((noinline)) int guarded(int n) {
    Guard guard(&depth);
    return checked(n) + checked(n + 1);
}

__attribute__((noinline)) int caught(int n) {
    try {
        return checked(n);
    } catch (int value) {
        return value - 1;
    } catch (...) {
        return depth;
    }
}

__attribute__((noinline)) int needless(int n) {
    Guard guard(&depth);
    return harmless(n);
}

__attribute__((noinline)) int plain(int n) { return harmless(n) + 1; }

extern "C" __attribute__((export_name("run"))) int run(int n) {
    return guarded(n) + caught(n) + needless(n) + plain(n);
}
