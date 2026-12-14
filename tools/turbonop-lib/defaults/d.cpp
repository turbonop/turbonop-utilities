// clang-cl's member: its own COMDATs (clang-cl's copies of shared.h's
// would differ from cl's, which keeps --pull=preserve from folding any).
template <class T> struct Box {
    T value;
    explicit Box(T v) : value(v) {}
    virtual ~Box() {}
    virtual T get() const { return value; }
};

inline const char* d_name() { return "d, compiled by clang-cl"; }

int d_value(int x) {
    Box<int>* b = new Box<int>(x);
    int v = b->get() + d_name()[x & 7];
    delete b;
    return v;
}
