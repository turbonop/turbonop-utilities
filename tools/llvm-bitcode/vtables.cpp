// Virtual calls, one with a constant argument, for whole-program
// devirtualization (see build.cmd): a summary lists them by vtable type.

struct Base { virtual int a(int); virtual int b(int); virtual ~Base(); };
int Base::a(int x) { return x; }
int calls(Base *p, int n) { return p->a(7) + p->b(n); }
