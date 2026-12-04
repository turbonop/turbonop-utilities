#include "shared.h"

int b_value(int x) {
    Triangle t(twice(x), x);
    Record r = {x, 5, greeting(), nullptr, {2}};
    return t.area() - shared_counter + (greeting()[x & 7] == 'l') + counted() + shared_all(x, &r);
}
