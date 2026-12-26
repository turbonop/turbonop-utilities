// A program with more of what C# has than Trim.cs: records, visitors, default
// interface methods, types that are asked for and never made, and so on; of
// which some isn't used. turbonop-references' tests/trimming.rs compares what
// is said of it with what ran, and with what Microsoft's trimmer leaves.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

public record Person(string Name, int Age)
{
    public string Shout() => Name.ToUpperInvariant();
    public string Whisper() => Name.ToLowerInvariant();
}

public record struct Pair(int A, int B);

public enum Level { Low, High }

public struct Money : IEquatable<Money>, IComparable<Money>, IFormattable
{
    public int Cents;
    public bool Equals(Money other) => Cents == other.Cents;
    public override bool Equals(object o) => o is Money m && Equals(m);
    public override int GetHashCode() => Cents;
    public int CompareTo(Money other) => Cents.CompareTo(other.Cents);
    public static Money operator +(Money a, Money b) => new Money { Cents = a.Cents + b.Cents };
    public static Money operator -(Money a, Money b) => new Money { Cents = a.Cents - b.Cents };
    public static implicit operator int(Money m) => m.Cents;
    public string ToString(string format, IFormatProvider p) => Cents.ToString(format, p);
    public override string ToString() => "$" + Cents;
}

// Never made: only asked for.
public class NeverMade
{
    public virtual int Compute() => 12;
    public int Direct() => Compute() + 1;
    public override string ToString() => "never";
}

public class DerivedNeverMade : NeverMade
{
    public override int Compute() => 13;
}

// Its static member is used: its instance ones not.
public class OnlyStatic
{
    public static int Count = 3;
    public static int Next() => ++Count;
    public virtual int Instance() => 5;
    public override string ToString() => "static";
    ~OnlyStatic() { Count--; }
}

public class Finalized : IDisposable
{
    ~Finalized() { Dispose(false); }
    public void Dispose() { Dispose(true); GC.SuppressFinalize(this); }
    protected virtual void Dispose(bool disposing) { }
}

public interface IAnimal { string Sound(); string Name { get; } int Legs => 4; }
public class Dog : IAnimal { public string Sound() => "woof"; public string Name => "dog"; public string Fetch() => "stick"; }
public class Cat : IAnimal { public string Sound() => "meow"; public string Name => "cat"; public int Legs => 3; }
public class Bird : IAnimal { public string Sound() => "tweet"; public string Name => "bird"; public int Legs => 2; }

public abstract class Node
{
    public abstract T Accept<T>(INodeVisitor<T> visitor);
}
public class Leaf : Node { public int Value; public override T Accept<T>(INodeVisitor<T> v) => v.VisitLeaf(this); }
public class Branch : Node { public Node Left, Right; public override T Accept<T>(INodeVisitor<T> v) => v.VisitBranch(this); }
public interface INodeVisitor<T> { T VisitLeaf(Leaf leaf); T VisitBranch(Branch branch); }
public class Summer : INodeVisitor<int>
{
    public int VisitLeaf(Leaf leaf) => leaf.Value;
    public int VisitBranch(Branch b) => b.Left.Accept(this) + b.Right.Accept(this);
}
public class Printer : INodeVisitor<string>
{
    public string VisitLeaf(Leaf leaf) => leaf.Value.ToString();
    public string VisitBranch(Branch b) => "(" + b.Left.Accept(this) + " " + b.Right.Accept(this) + ")";
}

public class Kept { public Kept() { } public int One() => 1; int Two() => 2; public int Field = 9; }
public class KeptMethods { public KeptMethods() { } public int One() => 1; int Two() => 2; }

public static class Reflecting
{
    public static object Make([DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] Type t)
        => Activator.CreateInstance(t);
    public static int Methods<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicMethods)] T>()
        => typeof(T).GetMethods().Length;
    public static T New<T>() where T : new() => new T();
}

public class MadeByNew { public MadeByNew() { } public MadeByNew(int x) { } public override string ToString() => "new"; }
public class OnlyTypeOf { public int Something() => 3; public override string ToString() => "typeof"; }

public class Buttons
{
    public event EventHandler Clicked;
    public event EventHandler Closed { add { Count++; } remove { Count--; } }
    public int Count;
    public int Width { get; set; }
    public int Height { get => Count; set => Count = value; }
    public void Raise() => Clicked?.Invoke(this, EventArgs.Empty);
}

[AttributeUsage(AttributeTargets.Class)]
public class NoteAttribute : Attribute
{
    public NoteAttribute(string text) { Text = text; }
    public NoteAttribute(int number) { Number = number; }
    public string Text { get; }
    public int Number { get; }
    public bool Loud { get; set; }
}
[Note("hello", Loud = true)]
public class Noted { public int X() => 1; }

public class MyError : Exception
{
    public MyError() { }
    public MyError(string m) : base(m) { }
    public MyError(string m, Exception inner) : base(m, inner) { }
    public override string Message => "mine: " + base.Message;
}
public class OtherError : Exception { public override string Message => "other"; }

public class Bag<T> : IEnumerable<T>
{
    readonly List<T> items = new();
    public void Add(T item) => items.Add(item);
    public void Remove(T item) => items.Remove(item);
    public IEnumerator<T> GetEnumerator() => items.GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    public T this[int i] { get => items[i]; set => items[i] = value; }
    public class Cursor { public int At; public int Move() => ++At; }
}

public static unsafe class Native
{
    [DllImport("kernel32")] public static extern int GetTickCount();
    [DllImport("kernel32")] static extern int GetLastError();
    [UnmanagedCallersOnly] public static int Callback(int x) => x + 1;
    public static int Through() { delegate* unmanaged<int, int> f = &Callback; return f(3); }
    public static int Managed(int x) => x * 2;
    public static int ThroughManaged() { delegate*<int, int> f = &Managed; return f(3); }
}

[ComImport, Guid("00000000-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IComThing { void First(); void Second(); }

public static class Extensions
{
    public static int Double(this int x) => x * 2;
    public static int Triple(this int x) => x * 3;
}

public static class Lazy1
{
    public static readonly object Never = new Hidden();
    public static int Used() => 4;
    class Hidden { public override string ToString() => "hidden"; }
}
public static class Eager
{
    public static readonly object Always;
    static Eager() { Always = new Shown(); }
    public static int Used() => 4;
    class Shown { public override string ToString() => "shown"; }
}

public class Base1 { public virtual object Clone() => new Base1(); public virtual int Old() => 1; }
public class Derived1 : Base1 { public override Derived1 Clone() => new Derived1(); public new int Old() => 2; }

public static class Entry
{
    [ModuleInitializer] internal static void Init() { Started = true; }
    static bool Started;
    static int Fib(int n) { return n < 2 ? n : Local(n - 1) + Local(n - 2); static int Local(int k) => Fib(k); }
    static int DeadBranch() { if (AppContext.TryGetSwitch("no", out bool b) && b) return OnlyInBranch(); return 0; }
    static int OnlyInBranch() => 77;
    static string Pick(string s) => s switch { "a" => "1", "b" => "2", "c" => "3", "d" => "4", "e" => "5", "f" => "6", "g" => "7", _ => "?" };
    static object Asked(object o) => o is NeverMade n ? n.Direct() : (object)(o as DerivedNeverMade);
    static int Unused1() => 3;
    static T Generic<T>(T x) where T : IAnimal => x;
    static async Task<int> Later(int x) { await Task.Yield(); return x; }
    static async Task<int> NeverLater(int x) { await Task.Yield(); return x; }

    static int Main()
    {
        var p = new Person("Ann", 3);
        Console.WriteLine(p.Shout() + (p with { Age = 4 }).Age);
        Console.WriteLine(new Pair(1, 2) == new Pair(1, 2));
        Money m = new Money { Cents = 5 } + new Money { Cents = 6 };
        Console.WriteLine((int)m);
        Console.WriteLine(new[] { m, m }.Max().Cents);
        Console.WriteLine(Asked(null));
        Console.WriteLine(OnlyStatic.Next());
        using (new Finalized()) { }
        IAnimal a = new Dog();
        Console.WriteLine(a.Sound() + a.Legs);
        Console.WriteLine(Generic(new Cat()).Name);
        Node tree = new Branch { Left = new Leaf { Value = 1 }, Right = new Leaf { Value = 2 } };
        Console.WriteLine(tree.Accept(new Summer()));
        Console.WriteLine(Reflecting.Make(typeof(Kept)) != null);
        Console.WriteLine(Reflecting.Methods<KeptMethods>());
        Console.WriteLine(Reflecting.New<MadeByNew>());
        Console.WriteLine(typeof(OnlyTypeOf).Name);
        var b = new Buttons { Width = 3 };
        b.Clicked += (s, e) => Console.WriteLine("clicked");
        b.Raise();
        Console.WriteLine(new Noted().X());
        try { throw new MyError("x"); } catch (OtherError) { } catch (MyError e) { Console.WriteLine(e.Message); }
        var bag = new Bag<int> { 1, 2 };
        Console.WriteLine(bag.Sum() + bag[0]);
        Console.WriteLine(Native.GetTickCount() != 0);
        Console.WriteLine(Native.Through() + Native.ThroughManaged());
        Console.WriteLine(3.Double());
        Console.WriteLine(Lazy1.Used() + Eager.Used());
        Console.WriteLine(new Derived1().Clone() != null);
        Console.WriteLine(Fib(5) + DeadBranch() + Pick("c") + Started + Later(3).Result);
        return 0;
    }
}
