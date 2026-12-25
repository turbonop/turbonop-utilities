// A program compiled ahead of time to native code (Native AOT): a few types of
// each kind, whose names testdata/clr/aot's images must give, with a PDB and
// without one.
using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;

namespace Shapes
{
    public interface IShape
    {
        double Area();
        string Name { get; }
    }

    public abstract class Shape : IShape
    {
        public static int Made;
        protected Shape() => Made++;
        public abstract double Area();
        public virtual string Name => "shape";
        public override string ToString() => Name + " of " + (int)Area();
    }

    public sealed class Circle(double radius) : Shape
    {
        public override double Area() => Math.PI * radius * radius;
        public override string Name => "circle";
    }

    public class Rectangle(double width, double height) : Shape
    {
        public override double Area() => width * height;
        public override string Name => "rectangle";

        public sealed class Square(double side) : Rectangle(side, side)
        {
            public override string Name => "square";
        }
    }

    public enum Color : byte { Red, Green = 5, Blue }

    public struct Point
    {
        public int X, Y;
        public readonly int Sum() => X + Y;
    }
}

namespace Containers
{
    public class Stack<T>
    {
        T[] items = new T[4];
        int count;

        [MethodImpl(MethodImplOptions.NoInlining)]
        public void Push(T item)
        {
            if (count == items.Length) Array.Resize(ref items, count * 2);
            items[count++] = item;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        public T Pop() => count > 0 ? items[--count] : throw new InvalidOperationException("empty");
    }

    public static class Algorithms
    {
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static T Largest<T>(T[] of) where T : IComparable<T>
        {
            T largest = of[0];
            foreach (T item in of)
                if (item.CompareTo(largest) > 0) largest = item;
            return largest;
        }
    }
}

static class Program
{
    static readonly int[] Table = { 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3 };
    static readonly Dictionary<string, int> Counts = new() { ["one"] = 1, ["two"] = 2 };
    [ThreadStatic] static int perThread;

    [DllImport("kernel32", ExactSpelling = true)]
    static extern int GetCurrentProcessId();

    [UnmanagedCallersOnly(EntryPoint = "ahead_exported")]
    public static int Exported(int value) => value + 1;

    [MethodImpl(MethodImplOptions.NoInlining)]
    static int Caught(string text)
    {
        try
        {
            return int.Parse(text);
        }
        catch (FormatException)
        {
            return -1;
        }
        finally
        {
            perThread++;
        }
    }

    static int Main(string[] arguments)
    {
        Shapes.IShape[] shapes = { new Shapes.Circle(2), new Shapes.Rectangle(2, 3), new Shapes.Rectangle.Square(4) };
        foreach (var shape in shapes) Console.WriteLine(shape);
        var numbers = new Containers.Stack<int>();
        var texts = new Containers.Stack<string>();
        for (int i = 0; i < 6; i++) { numbers.Push(i); texts.Push(shapes[i % 3].Name); }
        Console.WriteLine(numbers.Pop() + texts.Pop());
        Console.WriteLine(Containers.Algorithms.Largest(Table) + Containers.Algorithms.Largest(new[] { "a", "c", "b" }));
        Console.WriteLine(Shapes.Color.Green);
        Console.WriteLine(new Shapes.Point { X = 1, Y = 2 }.Sum() + Counts["two"] + Caught("12") + Caught("x"));
        Func<int, int> add = x => x + arguments.Length;
        Console.WriteLine(add(Shapes.Shape.Made) + perThread);
        var thread = new Thread(() => Console.WriteLine(GetCurrentProcessId() != 0));
        thread.Start();
        thread.Join();
        return 0;
    }
}
