// A program whose methods readytorun.py gives native code: a call, a
// generic method's instantiations, and a handler that is a function of its
// own.
using System;

namespace Compiled
{
    public static class Program
    {
        public static int Add(int a, int b)
        {
            return a + b;
        }

        public static int Twice(int a)
        {
            return Add(a, a);
        }

        public static T Same<T>(T value)
        {
            return value;
        }

        public static int Guarded(int a)
        {
            try
            {
                return Twice(a);
            }
            finally
            {
                Console.WriteLine("done");
            }
        }

        // (Left to the runtime's compiler.)
        public static int Interpreted(int a)
        {
            return Same(a) + Same("x").Length;
        }

        public static void Main()
        {
            Console.WriteLine(Guarded(Interpreted(20)));
        }
    }
}
