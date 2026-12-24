/* The sample application's native library: no C library, no JNI headers. */
static int factor = 3;
const char banner[] = "the sample application's native library";

static __attribute__((noinline)) int times(int a, int b)
{
    return a * b;
}

__attribute__((visibility("default")))
int Java_org_turbonop_sample_Main_triple(void* environment, void* type, int value)
{
    (void)environment;
    (void)type;
    return times(value, factor) + (banner[0] - 't');
}
