// The assembly the programs refer to.
[assembly: System.Reflection.AssemblyVersion(Number.Version)]
public class Lib
{
    [System.Runtime.InteropServices.DllImport("nat", EntryPoint = "ansiA")] static extern int native();
    public static int Value() { return native(); }
}
#if !OLD
public class Newer { }
#endif
