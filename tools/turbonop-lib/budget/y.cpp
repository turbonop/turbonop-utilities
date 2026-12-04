// A member of a second library that refers to g_123 without defining it:
// a link that reaches it after loading p4 alone must still load g_123's
// first definer (p1) from the first library, as without folding.
int g_123(int x);

int fy(int x) { return g_123(x) + 7; }
