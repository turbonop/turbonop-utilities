// Classes with the Itanium C++ ABI's virtual function tables and type
// information: for `hexcavator vtables` of images that keep no symbols.
//
// Freestanding, so that one source links in every format: runtime.cpp
// stands for the C++ runtime.

namespace demo {

struct Shape {
    virtual int area() const = 0;
    virtual int sides() const { return 0; }
};

struct Square : Shape {
    int edge = 3;
    int area() const override { return edge * edge; }
    int sides() const override { return 4; }
};

struct Named {
    virtual const char *name() const { return "unnamed"; }
    virtual int length() const { return 7; }
};

// Two tables: its own (and Square's), and the one for Named.
struct Badge : Square, Named {
    int number = 12;
    int area() const override { return edge * number; }
    const char *name() const override { return "badge"; }
};

}  // namespace demo

volatile int chosen = 1;

extern "C" int start() {
    demo::Square square;
    demo::Badge badge;
    demo::Named named;
    const demo::Shape *volatile shape = &square;
    const demo::Named *volatile label = &named;
    if (chosen) {
        shape = &badge;
        label = &badge;
    }
    int total = shape->area();
    total += shape->sides();
    total += label->name()[0];
    return total + label->length();
}
