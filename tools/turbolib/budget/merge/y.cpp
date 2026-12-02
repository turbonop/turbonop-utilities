// A member of a second library that refers to k without defining it.
int k(int x);
int fy(int x) { return k(x) + 5; }
