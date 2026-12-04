// clang-cl's second member: d.cpp's Box<int> again, so that its vector
// deleting destructor (`??_E`, a weak alias of `??_G`) is an alias in
// several members, which lib.exe's index sends to the last of them.
template <class T> struct Box {
    T value;
    explicit Box(T v) : value(v) {}
    virtual ~Box() {}
    virtual T get() const { return value; }
};

int e_value(int x) {
    Box<int>* b = new Box<int>(x + 1);
    int v = b->get();
    delete b;
    return v;
}
