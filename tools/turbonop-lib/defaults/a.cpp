#include "shared.h"

int a_value(int x) {
    Square s(x);
    Record r = {x, 3, "a", nullptr, {1}};
    return shared_add(x, twice(x)) + s.area() + switch_on(x) + counted() + shared_all(x, &r);
}
