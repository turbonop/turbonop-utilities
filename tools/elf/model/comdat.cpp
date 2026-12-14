// The ELF object model's golden fixtures (tools/elf/model.sh): COMDAT
// groups, as C++ inline functions, templates, and guarded statics make
// them. Freestanding (no headers).

inline int twice(int x) { return 2 * x; }

template <typename T> struct Box {
  T value;
  T get() const { return value; }
  static int count;
};
template <typename T> int Box<T>::count = 1;

inline int &counter() {
  static int c = twice(3);
  return c;
}

struct Base {
  virtual ~Base() {}
  virtual int f() { return 1; }
};
struct Derived : Base {
  int f() override { return twice(Box<int>{4}.get()) + Box<long>::count; }
};

int use(Base *b) { return b->f() + counter() + Box<char>{'a'}.get(); }
Derived instance;
