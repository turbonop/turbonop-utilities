// A function that copies into a buffer on its stack, for the fixtures of
// what an image shows of its mitigations (see build.cmd): with -DCHECKED,
// as _FORTIFY_SOURCE has it call the C library's checked memcpy; with -DOWN,
// with its own canary routine, as a static program has its C library's.

typedef __SIZE_TYPE__ size_t;

#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

#if defined(OWN)
size_t __stack_chk_guard = 0x2b5f3a1c;
__attribute__((noreturn, noinline)) void __stack_chk_fail(void) {
    __builtin_trap();
}
static void copy_bytes(volatile char *to, const char *from, size_t n) {
    for (size_t i = 0; i < n; i++)
        to[i] = from[i];
}
#elif defined(CHECKED)
#define copy_bytes(to, from, n) __builtin___memcpy_chk(to, from, n, sizeof(to))
#else
#define copy_bytes(to, from, n) __builtin_memcpy(to, from, n)
#endif

static const char words[] = "data of its own";
int counter = 5;

EXPORT int copied(const char *from, size_t n) {
    char buffer[64];
    copy_bytes(buffer, from, n);
    counter++;
    return buffer[n / 2] + words[n % sizeof(words)];
}
