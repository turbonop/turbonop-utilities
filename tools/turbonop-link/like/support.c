// What the C runtime's startup objects would give: the thread-local
// directory, the load configuration, and the guard's pointers. Our own, with
// the names the linker looks for.
#include <stddef.h>

#ifdef _WIN64
typedef unsigned long long word;
#else
typedef unsigned long word;
#endif

int _fltused = 0x9875;
int _purecall(void) { return 0; }
unsigned long _tls_index;

#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
#pragma section(".CRT$XLA", read)
#pragma section(".CRT$XLZ", read)
#pragma section(".rdata$T", read)
__declspec(allocate(".tls")) char _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;
__declspec(allocate(".CRT$XLA")) void* callbacks_start = 0;
__declspec(allocate(".CRT$XLZ")) void* callbacks_end = 0;

struct tls_directory {
    const void* start;
    const void* end;
    const void* index;
    const void* callbacks;
    unsigned long zeros;
    unsigned long characteristics;
};
extern __declspec(allocate(".rdata$T")) const struct tls_directory _tls_used = {
    &_tls_start, &_tls_end, &_tls_index, &callbacks_start + 1, 0, 0};

extern void* __guard_fids_table[];
extern void* __guard_fids_count[];
extern void* __guard_flags[];
extern void* __guard_iat_table[];
extern void* __guard_iat_count[];
extern void* __guard_longjmp_table[];
extern void* __guard_longjmp_count[];
extern void* __guard_eh_cont_table[];
extern void* __guard_eh_cont_count[];
#ifdef _M_IX86
extern void* __safe_se_handler_table[];
extern void* __safe_se_handler_count[];
#endif

static void nothing(void) {}
void (*const __guard_check_icall_fptr)(void) = nothing;
void (*const __guard_dispatch_icall_fptr)(void) = nothing;
word __security_cookie = 0xBB40E64E;

// IMAGE_LOAD_CONFIG_DIRECTORY, the whole of it.
struct load_configuration {
    unsigned long size;
    unsigned long time;
    unsigned short major, minor;
    unsigned long clear, set, timeout;
    word decommit_block, decommit_total, lock_prefixes, maximum_allocation, virtual_threshold;
#ifdef _WIN64
    word affinity;
    unsigned long heap_flags;
#else
    unsigned long heap_flags;
    word affinity;
#endif
    unsigned short service_pack, dependent_flags;
    word edit_list;
    const void* cookie;
    const void* handlers;
    const void* handler_count;
    const void* check_pointer;
    const void* dispatch_pointer;
    const void* functions;
    const void* function_count;
    const void* guard_flags;
#ifndef _WIN64
    unsigned short integrity_flags, catalog;
#endif
    unsigned long catalog_offset, integrity_reserved;
    const void* address_taken;
    const void* address_taken_count;
    const void* long_jumps;
    const void* long_jump_count;
    word dynamic_relocations, hybrid_metadata, failure, failure_pointer;
    unsigned long dynamic_relocations_offset;
    unsigned short dynamic_relocations_section, reserved2;
    word verify_stack;
    unsigned long hot_patch, reserved3;
    word enclave, volatile_metadata;
    const void* continuations;
    const void* continuation_count;
    word extended[4], memcpy_pointer;
};
// (The guard's flags fill 32 bits; on 64-bit machines two reserved shorts
// come after, part of the pointer here: the linker's value is 32 bits wide.)
const struct load_configuration _load_config_used = {
    sizeof(struct load_configuration),
    0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0,
    0, 0,
    0, 0,
    0,
    &__security_cookie,
#ifdef _M_IX86
    __safe_se_handler_table, __safe_se_handler_count,
#else
    0, 0,
#endif
    &__guard_check_icall_fptr, &__guard_dispatch_icall_fptr,
    __guard_fids_table, __guard_fids_count, __guard_flags,
#ifndef _WIN64
    0, 0,
#endif
    0, 0,
    __guard_iat_table, __guard_iat_count, __guard_longjmp_table, __guard_longjmp_count,
    0, 0, 0, 0,
    0, 0, 0,
    0, 0, 0,
    0, 0,
    __guard_eh_cont_table, __guard_eh_cont_count,
};
