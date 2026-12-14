// SPDX-License-Identifier: Apache-2.0
// A DLL whose PDB carries the /DEBUGTYPE:FIXUP stream, for raising images
// (docs/raising-images.md): what a DLL adds to fixup.cpp's program is here
// at least once. Exports by name and by ordinal only, a forwarder, and
// data; resources (a version and a string table); a jump table; function
// pointers in data; C++ EH; TLS. It is built, never run, by the tests.

#include <windows.h>

#include <stdexcept>

static thread_local int tls_value = 3;

extern "C" __declspec(dllexport) int exported_data[4] = {1, 2, 3, 4};

static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int mul(int a, int b) { return a * b; }
static int (*const table[])(int, int) = {add, sub, mul};

extern "C" __declspec(dllexport) __declspec(noinline) int apply(int op, int a, int b) {
    switch (op) {
    case 0: return table[0](a, b);
    case 1: return table[1](a, b);
    case 2: return table[2](a, b);
    case 3: return a << b;
    case 4: return a >> b;
    case 5: return a ^ b;
    case 6: return a | b;
    default: return tls_value;
    }
}

extern "C" __declspec(dllexport) int checked(int x) {
    try {
        if (x < 0) {
            throw std::invalid_argument("negative");
        }
        return apply(x % 8, x, 2);
    } catch (const std::exception &) {
        return -1;
    }
}

extern "C" int by_ordinal(int x) { return x * 7 + exported_data[x & 3]; }

extern "C" __declspec(dllexport) int load_string(unsigned id, wchar_t *out, int size) {
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCWSTR>(&load_string), &self);
    return LoadStringW(self, id, out, size);
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        tls_value += 1;
    }
    return TRUE;
}
