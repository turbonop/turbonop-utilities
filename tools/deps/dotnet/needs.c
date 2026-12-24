/* The same, that needs another library. */
__declspec(dllimport) int inner(void);
__declspec(dllexport) int ansiA(void) { return inner(); }
__declspec(dllexport) int wideW(void) { return 2; }
