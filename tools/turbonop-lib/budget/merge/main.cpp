// WHICH 1: fa alone; 2: fa, then fy from the second library.
#include <cstdio>
int fa(int);
int fy(int);
int main() {
#if WHICH == 1
    std::printf("%d\n", fa(5));
#else
    std::printf("%d\n", fa(5) + fy(5));
#endif
    return 0;
}
