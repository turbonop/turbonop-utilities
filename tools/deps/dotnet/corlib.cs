// The few basic types a C# program needs, for stand-ins of the runtime's own
// library (System.Private.CoreLib, mscorlib) with nothing of the real ones.
namespace System
{
    public class Object { }
    public struct Void { }
    public class ValueType { }
    public class Enum : ValueType { }
    public struct Int32 { }
    public struct UInt32 { }
    public struct Boolean { }
    public class String { }
    public class Array { }
    public class Attribute { }
    public class AttributeUsageAttribute : Attribute { public AttributeUsageAttribute(AttributeTargets on) { } public bool AllowMultiple { get { return true; } set { } } }
    public enum AttributeTargets { All = 0x7FFF }
    public class Delegate { }
    public class MulticastDelegate : Delegate { }
    public class Exception { }
    public struct IntPtr { }
}
namespace System.Reflection
{
    public class AssemblyVersionAttribute : Attribute { public AssemblyVersionAttribute(string version) { } }
}
namespace System.Runtime.CompilerServices
{
    public class RuntimeCompatibilityAttribute : Attribute { public bool WrapNonExceptionThrows { get { return true; } set { } } }
    public class CompilationRelaxationsAttribute : Attribute { public CompilationRelaxationsAttribute(int relaxations) { } }
    public class RefSafetyRulesAttribute : Attribute { public RefSafetyRulesAttribute(int version) { } }
    [AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
    public class TypeForwardedToAttribute : Attribute { public TypeForwardedToAttribute(Type to) { } }
}
namespace System { public class Type { } public struct RuntimeTypeHandle { } }
namespace System.Runtime.Versioning
{
    public class TargetFrameworkAttribute : Attribute { public TargetFrameworkAttribute(string name) { } }
}
namespace System.Runtime.InteropServices
{
    public enum CharSet { None = 1, Ansi = 2, Unicode = 3, Auto = 4 }
    public class DllImportAttribute : Attribute
    {
        public DllImportAttribute(string library) { }
        public string EntryPoint;
        public CharSet CharSet;
        public bool ExactSpelling;
    }
    public enum DllImportSearchPath { AssemblyDirectory = 2, System32 = 0x800 }
    public class DefaultDllImportSearchPathsAttribute : Attribute { public DefaultDllImportSearchPathsAttribute(DllImportSearchPath paths) { } }
}
namespace System.Diagnostics
{
    public class DebuggableAttribute : Attribute
    {
        public enum DebuggingModes { None = 0 }
        public DebuggableAttribute(DebuggingModes modes) { }
    }
}
