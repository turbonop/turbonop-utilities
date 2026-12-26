// A program that gives its types to reflection through its own generic types
// and methods, and to native code; and more kinds of overriding. As
// TrimKinds.cs.
#pragma warning disable CS0067, CS0169, CS0649 // (What is never used, or set.)
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

// Reflection through a method of the program's own.
class ByWrapper { public ByWrapper() { } public int Shown => 1; public int Hidden() => 2; }
class ByWrapper2 { public int Shown => 1; public int Hidden() => 2; }
class ByGenericType { public int Shown => 1; public int Hidden() => 2; }
class ByNested { public int Shown => 1; public int Hidden() => 2; }
class Annotated { public int Shown => 1; public int Hidden() => 2; }
class AnnotatedField { public int Shown => 1; public int Hidden() => 2; }
class NotAnnotated { public int Shown => 1; public int Hidden() => 2; }

static class Wrap
{
    [UnconditionalSuppressMessage("", "IL2090")]
    public static string Props<T>() => string.Join(",", typeof(T).GetProperties().Select(p => p.Name));
    public static string Through<T>() => Props<T>();
    public static string OfList<T>() => Props<List<T>>();
    public static T Plain<T>(T x) => x;
}
class Teller<T>
{
    [UnconditionalSuppressMessage("", "IL2090")]
    public string Tell() => typeof(T).GetProperties().Length.ToString();
    public T Value;
}
class Holder<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] T> { public int Count => typeof(T).GetProperties().Length; }

static class Fields
{
    [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)]
    public static Type Kept;
}

// Interfaces called directly, through the class only.
interface IDirect { int One(); int Two(); }
class Direct : IDirect { public int One() => 1; public int Two() => 2; }
abstract class Abstract { public abstract int Must(); public virtual int May() => 1; }
class NotMade : Abstract { public override int Must() => 3; public override int May() => 4; public static int Static() => 5; }
class BaseUsedDirectly { public virtual int V() => 1; public virtual int W() => 1; }
class DerivedUsedDirectly : BaseUsedDirectly { public override int V() => base.V() + 1; public override int W() => 2; }
sealed class Sealed2 : BaseUsedDirectly { public new int V() => 9; }

[StructLayout(LayoutKind.Sequential)]
class Marshaled { public int A; public override string ToString() => "m" + A; }
[StructLayout(LayoutKind.Sequential)]
class MarshaledOut { public int A; public override string ToString() => "m" + A; }
static class NativeUse
{
    [DllImport("kernel32")] public static extern void GetSystemTime([Out] Marshaled m);
    [DllImport("kernel32")] public static extern MarshaledOut Lost();
    public delegate int Callback(int x);
    [DllImport("kernel32")] public static extern int Call(Callback c);
}
class Accessed { Accessed() { } int secret = 4; int Secret() => secret; public override string ToString() => "accessed"; }
static class Accessors
{
    [UnsafeAccessor(UnsafeAccessorKind.Constructor)] public static extern Accessed Make();
    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "Secret")] public static extern int Secret(Accessed a);
}

struct WithInterface : IDirect { public int One() => 1; public int Two() => 2; public override string ToString() => "s"; }
struct NeverBoxed { public int X; public override string ToString() => "nb"; public int Go() => X; }

class Indexed { public int this[int i] { get => i; set { } } public int Auto { get; private set; } = 3; }
delegate int Unary(int x);
delegate int UnusedDelegate(int x);
enum UnusedEnum { A }
class Constants { public const int K = 5; public static readonly int R = Environment.ProcessId; public static int NotRead = Side(); static int Side() => 1; }
class Generic1<T> { public virtual void M<U>(U u) { } public static int Shared; public void Unused(T t) { } }
class Generic2 : Generic1<int> { public override void M<U>(U u) => Console.WriteLine(typeof(U).Name); }

interface IDefault { int A() => B(); int B() => 1; int C() => 3; }
interface IDefault2 : IDefault { int IDefault.B() => 2; }
class UsesDefault : IDefault2 { }
class Comparable : IComparable<Comparable> { public int V; public int CompareTo(Comparable o) => V - o.V; }
class Eq { public int V; public override bool Equals(object o) => o is Eq e && e.V == V; public override int GetHashCode() => V; }
class Conv { public static explicit operator int(Conv c) => 3; public static implicit operator Conv(int c) => new Conv(); }
class Outer3 { class PrivateUnused { public void X() { } } public class In { public static int Y() => 1; } }
class WithStaticEvent { public static event Action E; public static event Action F; public static void Fire() => E?.Invoke(); }

static class Entry
{
    static int Use(BaseUsedDirectly b) => b.W();
    static int UseA(Abstract b) => b is NotMade ? b.Must() + b.May() : 0;
    static int Main()
    {
        Console.WriteLine(Wrap.Props<ByWrapper>() + Wrap.Through<ByWrapper2>() + new Teller<ByGenericType>().Tell() + Wrap.OfList<ByNested>());
        Console.WriteLine(new Holder<Annotated>().Count);
        Fields.Kept = typeof(AnnotatedField);
        Console.WriteLine(Fields.Kept.GetProperties().Length);
        Console.WriteLine(Wrap.Plain(new NotAnnotated()) != null);
        Console.WriteLine(new Direct().One());
        Console.WriteLine(NotMade.Static() + UseA(null));
        Console.WriteLine(new DerivedUsedDirectly().V() + Use(new DerivedUsedDirectly()) + new Sealed2().V());
        var m = new Marshaled(); NativeUse.GetSystemTime(m); Console.WriteLine(m.ToString().Length > 0);
        if (args1 > 5) { Console.WriteLine(NativeUse.Lost()); NativeUse.Call(x => x); }
        Console.WriteLine(Accessors.Make().ToString() + Accessors.Secret(Accessors.Make()));
        IDirect d = new WithInterface(); Console.WriteLine(d.One());
        Console.WriteLine(new NeverBoxed { X = 1 }.Go());
        Console.WriteLine(new Indexed()[3] + new Indexed().Auto);
        Unary u = x => x + 1; Console.WriteLine(u(3));
        Console.WriteLine(Constants.K + (Constants.R != 0 ? 1 : 0));
        Generic1<int> g = new Generic2(); g.M("x"); Generic1<string>.Shared++;
        IDefault de = new UsesDefault(); Console.WriteLine(de.A());
        var l = new List<Comparable> { new Comparable { V = 2 }, new Comparable { V = 1 } }; l.Sort(); Console.WriteLine(l[0].V);
        Console.WriteLine(new HashSet<Eq> { new Eq(), new Eq() }.Count);
        Console.WriteLine((int)(Conv)3 + Outer3.In.Y());
        WithStaticEvent.E += () => Console.WriteLine("e"); WithStaticEvent.Fire();
        return 0;
    }
    static int args1 = Environment.GetCommandLineArgs().Length;
}
