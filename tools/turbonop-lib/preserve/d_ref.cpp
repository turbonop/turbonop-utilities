// A member without initializers that refers to Box<int>::get without a
// copy of its own (`extern template`): a strong reference to a folded name
// from a member that a link loads after the members that gave it up.
#include "rt.h"
extern template struct Box<int>;
int d_strong() { return Box<int>::get(4); }
