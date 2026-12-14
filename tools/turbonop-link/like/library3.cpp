// A static library's member nothing needs (but /WHOLEARCHIVE or /INCLUDE).
extern "C" int library_unneeded = 12;
extern "C" int library_extra(int n) { return n - library_unneeded; }
