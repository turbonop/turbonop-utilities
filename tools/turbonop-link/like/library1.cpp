// A static library's member, which calls into the next.
extern "C" int library_next(int n);
extern "C" int from_library(int n) { return library_next(n) * 3; }
