/* The ELF object model's golden fixtures (tools/elf/model.sh): what C
   compilers put in an object, built for every machine the model reads.
   Freestanding (no headers), so every target compiles it alike. */

extern int external_data;
extern int external_function(const char *, int);

int initialized = 3;                 /* .data */
int zeroed;                          /* .bss, or common with -fcommon */
const int constant[4] = {1, 2, 3, 4}; /* .rodata */
static int file_local = 5;
_Thread_local int per_thread = 7;    /* .tdata */
_Thread_local int per_thread_zero;   /* .tbss */
__attribute__((visibility("hidden"))) int hidden_symbol = 9;
__attribute__((section(".custom_data"))) int in_custom_section = 11;
__attribute__((weak)) int weak_data = 13;

static const char *names[] = {"alpha", "beta", "gamma", "delta", "epsilon"};

__attribute__((weak)) int weak_function(int x) { return x + 1; }

static int helper(int x) { return x * 3 + file_local; }

/* A jump table, and data pointing at code and strings. */
int pick(int i) {
  switch (i) {
  case 0: return helper(i) + names[0][0];
  case 1: return external_function(names[1], i);
  case 2: return external_data + per_thread;
  case 3: return weak_function(i) + per_thread_zero;
  case 4: return constant[i & 3] + hidden_symbol;
  case 5: return in_custom_section + weak_data;
  case 6: return zeroed++;
  default: return external_function(names[i % 5], initialized);
  }
}

int (*const table[])(int) = {pick, weak_function, helper};

int alias_target(void) { return initialized; }
int alias(void) __attribute__((alias("alias_target")));

__attribute__((constructor)) static void startup(void) { file_local++; }
