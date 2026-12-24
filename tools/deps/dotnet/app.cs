// A program: a type of another assembly, and native functions by every kind
// of name.
using System.Runtime.InteropServices;
#if CORE
[assembly: System.Runtime.Versioning.TargetFramework(".NETCoreApp,Version=v8.0")]
#endif
class App
{
    // Its strings ANSI: `ansi`, then `ansiA`.
    [DllImport("nat")] static extern int ansi();
    // UTF-16: `wideW`, then `wide`.
    [DllImport("nat", CharSet = CharSet.Unicode)] static extern int wide();
    // As written: there is only `wideW`.
    [DllImport("nat", CharSet = CharSet.Unicode, ExactSpelling = true, EntryPoint = "wide")] static extern int exact();
    [DllImport("nat", EntryPoint = "#1")] static extern int ordinal();
    [DllImport("nat", EntryPoint = "nothing")] static extern int nothing();
    // A name with a period: as it is, then with .dll.
    [DllImport("nat.x", EntryPoint = "ansiA")] static extern int dotted();
    // Only the system's directory, and those the runtime searches.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("onlysystem", EntryPoint = "ansiA")] static extern int system();

    static int Main() { return Lib.Value() + wide() + ansi() + exact() + ordinal() + nothing() + dotted() + system(); }
}
