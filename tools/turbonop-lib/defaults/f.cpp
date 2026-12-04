// clang-cl's third member: d.cpp's Box<int> again, so that its vector
// deleting destructor (`??_E`, a weak alias of `??_G`) is an alias in
// several members, which lib.exe's index sends to the last of them.
template <class T> struct Box {
    T value;
    explicit Box(T v) : value(v) {}
    virtual ~Box() {}
    virtual T get() const { return value; }
};

int f_value(int x) {
    Box<int>* b = new Box<int>(x + 2);
    int v = b->get();
    delete b;
    return v;
}
