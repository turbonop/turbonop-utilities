// A caller of a DLL that can be loaded late, and a stand-in for the function
// that loads one (delayimp.lib's, which isn't ours to copy here).
#include "shared.h"

extern "C" int more(int n) { return late_once(n) + late_twice(n); }
extern "C" void* __stdcall __delayLoadHelper2(const void*, void**) { return nullptr; }
