// A program that loads libraries, and looks symbols up, by name as it runs,
// in each way `hexcavator deps --dynamic` tells apart (tools/deps/dynamic.py
// builds it for every platform). Nothing runs it.

#if defined(_WIN32)
typedef void *Handle;
typedef unsigned long Flags;
#define API(result) __declspec(dllimport) result __stdcall
API(Handle) LoadLibraryA(const char *);
API(Handle) LoadLibraryW(const unsigned short *);
API(Handle) LoadLibraryExA(const char *, Handle, Flags);
API(Handle) GetModuleHandleA(const char *);
API(void *) GetProcAddress(Handle, const char *);
#define LIBRARY(name) name ".dll"
#define OPEN(name) LoadLibraryA(name)
#define OPEN_WITH(name, flags) LoadLibraryExA(name, 0, flags)
#define FLAGS 0x800 // LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOOK_UP(library, name) GetProcAddress(library, name)
#else
typedef void *Handle;
typedef int Flags;
Handle dlopen(const char *, int);
void *dlsym(Handle, const char *);
#if defined(__APPLE__)
#define LIBRARY(name) "@rpath/lib" name ".dylib"
#elif defined(__wasm__)
#define LIBRARY(name) "lib" name ".wasm"
#else
#define LIBRARY(name) "lib" name ".so"
#endif
#define OPEN(name) dlopen(name, 2)
#define OPEN_WITH(name, flags) dlopen(name, flags)
#define FLAGS 1 // RTLD_LAZY
#define LOOK_UP(library, name) dlsym(library, name)
#endif

#define APART __attribute__((noinline))

volatile int sink;
Handle volatile kept;
void outside(void);

// A constant, and a symbol of what it loads.
APART void *fixed(void) {
  Handle library = OPEN(LIBRARY("plugin"));
  if (!library)
    return 0;
  return LOOK_UP(library, "plugin_start");
}

APART Handle flagged(void) { return OPEN_WITH(LIBRARY("flagged"), FLAGS); }

// Through a function of its own.
APART static Handle open_named(const char *name, Flags flags) {
  sink++;
  return OPEN_WITH(name, flags);
}

APART Handle passed(void) {
  Handle one = open_named(LIBRARY("passed"), FLAGS);
  outside();
  return one;
}

APART Handle passed_too(int more) {
  return open_named(LIBRARY("passed_too"), more ? FLAGS : 0);
}

// One of two.
APART Handle either(int which) {
  return OPEN(which ? LIBRARY("first") : LIBRARY("second"));
}

// One of a table's.
static const char *const names[] = {LIBRARY("table1"), LIBRARY("table2"),
                                    LIBRARY("table3")};
APART void tabled(int count) {
  for (int i = 0; i < count; i++)
    kept = OPEN(names[i]);
}

// Computed: not known. (What it is made from isn't a library's name.)
APART Handle computed(int number) {
  char name[16] = "computed-?";
  name[9] = (char)('0' + number);
  outside();
  return OPEN(name);
}

// A buffer that something else may write.
char written[32] = LIBRARY("written");
APART Handle changed(void) { return OPEN(written); }

// The program itself.
APART void *itself(void) {
#if defined(_WIN32)
  return LOOK_UP(GetModuleHandleA(0), (const char *)7);
#else
  return LOOK_UP(0, "anywhere");
#endif
}

#if defined(_WIN32)
APART Handle wide(void) { return LoadLibraryW(L"wide"); }
APART Handle there(void) { return GetModuleHandleA("there.dll"); }
#endif

#if defined(__APPLE__)
const void *NSAddImage(const char *, unsigned);
APART const void *added(void) {
  return NSAddImage("/usr/lib/libadded.dylib", 0);
}
#endif

APART void outside(void) { sink++; }

void _start(void) {
  fixed();
  flagged();
  passed();
  passed_too(sink);
  either(sink);
  tabled(sink & 3);
  computed(sink);
  changed();
  itself();
#if defined(_WIN32)
  wide();
  there();
#endif
#if defined(__APPLE__)
  added();
#endif
  for (;;)
    sink++;
}
