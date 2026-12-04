// WHICH names what the program calls: 1 to 5 (f1 to f5 alone), 6 (f4 and
// then fy, from the second library), 7 (all of f1 to f5).
#include <cstdio>
int f1(int);
int f2(int);
int f3(int);
int f4(int);
int f5(int);
int fy(int);

int main() {
    int r = 0;
#if WHICH == 1
    r = f1(5);
#elif WHICH == 2
    r = f2(5);
#elif WHICH == 3
    r = f3(5);
#elif WHICH == 4
    r = f4(5);
#elif WHICH == 5
    r = f5(5);
#elif WHICH == 6
    r = f4(5) + fy(5);
#else
    r = f1(5) + f2(5) + f3(5) + f4(5) + f5(5);
#endif
    std::printf("%d\n", r);
    return 0;
}
