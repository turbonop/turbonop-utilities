#include "shared.h"

static Shape* make(int x) {
    if (x > 9) return new Triangle(x, 2);
    return x ? new Square(x) : new Shape;
}

int c_value(int x) {
    Shape* s = make(x);
    Record next = {1, 2, "n", nullptr, {3}};
    Record r = {x, 7, "c", &next, {4}};
    int v = s->area() + s->sides() + twice(1.5) + switch_on(x & 7) + *greeting() + shared_all(x, &r);
    delete s;
    return v;
}
