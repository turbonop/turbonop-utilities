// What `hexcavator deps --run`'s tests run (tools/deps/run.py builds it): a
// program that a library is linked with (`linked`), and that loads others by
// name as it runs, in each way that running it shows. It writes nothing, shows
// nothing, and ends by itself, with status 3, unless its last argument says
// otherwise: `wait`, never; `crash`, by a write to address 0.

#if defined(_WIN32)
typedef void *Handle;
#define API(result) __declspec(dllimport) result __stdcall
API(Handle) LoadLibraryA(const char *);
API(void *) GetProcAddress(Handle, const char *);
API(const char *) GetCommandLineA(void);
API(void) Sleep(unsigned long);
API(__declspec(noreturn) void) ExitProcess(unsigned);
#define LIBRARY(name) name ".dll"
#define OPEN(name) LoadLibraryA(name)
#define LOOK_UP(library, name) GetProcAddress(library, name)
#define EXPORT __declspec(dllexport)
#define IMPORT __declspec(dllimport)
#define PAUSE() Sleep(20)
#define EXIT(status) ExitProcess(status)
#else
typedef void *Handle;
Handle dlopen(const char *, int);
void *dlsym(Handle, const char *);
int usleep(unsigned);
__attribute__((noreturn)) void _exit(int);
#define LIBRARY(name) "lib" name ".so"
#define OPEN(name) dlopen(name, 2)
#define LOOK_UP(library, name) dlsym(library, name)
#define EXPORT __attribute__((visibility("default")))
#define IMPORT
#define PAUSE() usleep(20000)
#define EXIT(status) _exit(status)
#endif

#if defined(LINKED)
EXPORT int linked_value(void) { return 1; }

#elif defined(PLUGIN)
// Loads one more library, whose name nothing in the file has.
EXPORT int plugin_start(void) {
  // (Each character one more than it is.)
  static const volatile char kept[] = {HIDDEN};
  char name[sizeof kept];
  for (unsigned i = 0; i < sizeof kept; i++)
    name[i] = (char)(kept[i] - 1);
  return OPEN(name) != 0;
}

#elif defined(COMPUTED)
EXPORT int computed_value(void) { return 1; }

#elif defined(REFUSES)
// (Windows alone lets an initializer refuse.)
int __stdcall refuse(void *module, unsigned long reason, void *reserved) { return 0; }

#else
IMPORT int linked_value(void);
volatile int sink;

static char last_of(const char *text) {
  char last = 0;
  for (; *text; text++)
    if (*text != ' ' && *text != '"')
      last = *text;
  return last;
}

static void run(char last) {
  if (last == 'h') // crash
    *(volatile int *)0 = 1;
  sink = linked_value() - 1;
  Handle plugin = OPEN(LIBRARY("plugin"));
  int (*start)(void) = (int (*)(void))LOOK_UP(plugin, "plugin_start");
  if (start)
    start();
  LOOK_UP(plugin, "plugin_absent");
  OPEN(LIBRARY("absent"));
#if defined(_WIN32)
  OPEN(LIBRARY("refuses"));
#endif
  // (Never: the file says that it may be, and running it, that it isn't.)
  if (sink)
    OPEN(LIBRARY("unused"));
  while (last == 't') // wait
    PAUSE();
  EXIT(3);
}

#if defined(_WIN32)
void _start(void) { run(last_of(GetCommandLineA())); }
#else
__attribute__((used)) void begin(long *stack) {
  const char *text = ((const char **)(stack + 1))[stack[0] - 1];
  run(stack[0] > 1 ? last_of(text) : 0);
}
#if defined(__x86_64__)
__asm(".globl _start\n_start: mov %rsp, %rdi\n and $-16, %rsp\n call begin\n");
#elif defined(__aarch64__)
__asm(".globl _start\n_start: mov x0, sp\n bl begin\n");
#endif
#endif
#endif
