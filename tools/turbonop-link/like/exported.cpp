// Exports from source, for the DLLs.
#include "shared.h"

extern "C" __declspec(dllexport) int exported_level = 3;
extern "C" __declspec(dllexport) int exported_add(int a, int b) { return host_add(a, b) + exported_level; }
