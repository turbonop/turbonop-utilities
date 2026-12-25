// A program, of which some is used and some isn't: what nothing uses has
// `Unused` in its name (or in its type's), but for the methods with a comment
// that says so, and nothing else has.
// (turbonop-references' tests/trimming.rs. `Ran.cs` says which of its methods
// ran, by the runtime.)
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;

[assembly: Described(typeof(NamedByTheAssembly))]

interface IShape
{
    double Area();
    double Unused() => 0;
    string Label() => "shape " + Area();
}

abstract class Shape : IShape
{
    public abstract double Area();
    public virtual string Name() => "shape";
    public virtual int UnusedVirtual() => 1;
    public override string ToString() => Name() + " of " + Area();
}

sealed class Circle(double radius) : Shape
{
    public override double Area() => Math.PI * radius * radius;
    public override string Name() => "circle";
    public override int UnusedVirtual() => UnusedHelper() + 2;
    static int UnusedHelper() => 40;
}

sealed class UnusedSquare(double side) : Shape
{
    public override double Area() => side * side;
    public override string Name() => "square";
    public sealed class Nested
    {
        public static int Value() => 7;
    }
}

// Generic virtual methods, by an instantiation's types.
abstract class Visitor<T>
{
    public abstract T Visit(int value, T other);
    public T VisitTwice(int value, T other) => Visit(value, Visit(value, other));
}

sealed class Adder : Visitor<long>
{
    public override long Visit(int value, long other) => value + other;
}

// Another assembly's interface, whose methods it calls.
sealed class ByLength : IComparer<string>
{
    public int Compare(string x, string y) => x.Length - y.Length;
    public int UnusedCompare(string x, string y) => y.Length - x.Length;
}

// Explicitly implemented, and through a generic interface of its own.
interface ISource<out T>
{
    T Next();
    T UnusedPeek();
}

sealed class Numbers : ISource<int>, IDisposable
{
    int at;
    int ISource<int>.Next() => ++at;
    int ISource<int>.UnusedPeek() => at + 1;
    void IDisposable.Dispose() => at = 0;
}

// An interface's static method, which one that isn't virtual implements.
interface IParsed<T> where T : IParsed<T>
{
    static abstract T Parse(string text);
    static abstract T UnusedParse(int number);
}

[Serializable]
sealed class Word : IParsed<Word>, ISource<string>
{
    string text;
    static Word IParsed<Word>.Parse(string text) => new Word { text = text };
    static Word IParsed<Word>.UnusedParse(int number) => new Word { text = number.ToString() };
    string ISource<string>.Next() => text;
    string ISource<string>.UnusedPeek() => text + "?";
}

// Shown by a debugger.
[System.Diagnostics.DebuggerDisplay("{Shown,nq}")]
sealed class Displayed
{
    string Shown => "shown";
    public int Value => 5;
}

// Found by reflection.
sealed class Plugin
{
    public Plugin() => Console.WriteLine("made by its Type");
    public string Run() => "ran";
}

static class ByName
{
    public static string FoundByItsName() => "found";
}

static class Depended
{
    public static int Target() => 3;
}

[AttributeUsage(AttributeTargets.Assembly | AttributeTargets.Class)]
sealed class DescribedAttribute(Type by) : Attribute
{
    public Type By => by;
}

sealed class NamedByTheAssembly
{
    public override string ToString() => "named by an attribute";
}

[AttributeUsage(AttributeTargets.All)]
sealed class UnusedAttribute : Attribute
{
    public string Text { get; set; } = "nothing has it";
}

static class Initialized
{
    public static readonly int[] Table = { 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5 };
    public static readonly string Early = MadeEarly();
    static string MadeEarly() => "early";
}

static class UnusedTables
{
    public static int Sum()
    {
        // (Its data is in the assembly, for nothing.)
        ReadOnlySpan<int> primes = new[] { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 };
        int sum = 0;
        foreach (int p in primes) sum += p;
        return sum;
    }
}

static class Factory
{
    public static T Make<T>() where T : new() => new T();
    public static T Parse<T>(string text) where T : IParsed<T> => T.Parse(text);
}

sealed class Made
{
    readonly string text;
    public Made() => text = "made";
    // (Not used.)
    public Made(string unused) => text = unused;
    public string Text => text;
}

static class Program
{
    // (No one removes from it.)
    static event Action<string> Changed;
    static int UnusedProperty => 12;

    [DynamicDependency("Target", typeof(Depended))]
    static async Task<int> Main()
    {
        IShape shape = new Circle(2);
        Console.WriteLine(shape.Label() + shape);
        Console.WriteLine(new Adder().VisitTwice(3, 4));
        var names = new List<string> { "three", "a", "of" };
        names.Sort(new ByLength());
        Console.WriteLine(string.Join(' ', names.Where(n => n.Length > 1)));
        using (var numbers = new Numbers())
        {
            Console.WriteLine(((ISource<int>)numbers).Next());
        }
        object plugin = Activator.CreateInstance(typeof(Plugin));
        Console.WriteLine(typeof(Plugin).GetMethod("Run").Invoke(plugin, null));
        var found = Assembly.GetExecutingAssembly().GetType("ByName").GetMethod("FoundByItsName");
        Console.WriteLine(found.Invoke(null, null));
        Console.WriteLine(Initialized.Table.Sum() + Initialized.Early);
        Console.WriteLine(Factory.Make<Made>().Text);
        ISource<string> word = Factory.Parse<Word>("word");
        Console.WriteLine(word.Next() + new Displayed().Value);
        Changed += text => Console.WriteLine(text);
        Changed("changed");
        await Task.Delay(1);
        foreach (int n in Count(3)) Console.WriteLine(n);
        return 0;
    }

    static IEnumerable<int> Count(int to)
    {
        for (int i = 0; i < to; i++) yield return i;
    }

    static IEnumerable<int> UnusedCount(int to)
    {
        for (int i = 0; i < to; i++) yield return i * 2;
    }
}
