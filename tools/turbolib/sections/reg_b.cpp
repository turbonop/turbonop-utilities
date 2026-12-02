#pragma init_seg(".myreg$m")
#include "sections.h"

static Registrar mine("reg_b");
inline Registrar shared_item("shared item (inline)");

int use_reg_b(int x) {
    Shape s;
    return square(x) + twice(x) * 2 + area_of(s);
}
