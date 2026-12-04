// Registry entries in .myreg$m: its own and an inline variable's (whose
// copies fold, declared data: main sorts what they register).
#pragma init_seg(".myreg$m")
#include "sections.h"

static Registrar mine("reg_a");
inline Registrar shared_item("shared item (inline)");

int use_reg_a(int x) {
    Shape s;
    return square(x) - twice(x) + area_of(s);
}
