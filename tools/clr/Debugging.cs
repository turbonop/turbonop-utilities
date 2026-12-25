// What a portable PDB says besides source lines: this file's own text (it is
// embedded), constants of every type, imports of every kind, state machines,
// locals whose types metadata has no word for, and where Debugging.Linked.cs
// is on the Web.
extern alias core;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using static System.Math;
using Pair = System.Collections.Generic.KeyValuePair<int, string>;
using Text = System.Text;

namespace Debugging
{
    using CoreType = core::System.Type;
    using core::System.Globalization;

    public enum Shade : byte { Dark = 1, Light = 200 }

    public static partial class Program
    {
        public static int Constants(int n)
        {
            const bool yes = true;
            const char letter = '\u20ac';
            const sbyte tiny = -5;
            const byte small = 250;
            const short brief = -30000;
            const ushort word = 60000;
            const int count = -123456789;
            const uint size = 4000000000;
            const long big = -1234567890123456789;
            const ulong huge = 18000000000000000000;
            const float half = 0.5f;
            const double third = -2.25;
            const string text = "constant \"text\"\n";
            const string none = null;
            const object nothing = null;
            const decimal money = -12345.678m;
            const Shade shade = Shade.Light;
            const CoreType type = null;
            if (n > 0)
            {
                const int inner = 7;
                n += inner;
            }
            return unchecked(n + (yes ? letter : tiny) + small + brief + word + count + (int)size + (int)big
                + (int)huge + (int)half + (int)third + text.Length + (none == null ? 1 : 0)
                + (nothing == null ? 1 : 0) + (int)money + (int)shade + (type == null ? 1 : 0));
        }

        // A dynamic local, and one whose tuple's elements have names.
        public static string Unspoken(object o)
        {
            dynamic late = o;
            List<dynamic> lates = new List<dynamic> { late };
            (int count, string name) named = (Max(1, 2), "two");
            var text = new Text.StringBuilder(named.name).Append(named.count);
            return text.ToString() + lates.Count + new Pair(1, "x").Value
                + CultureInfo.InvariantCulture.Name;
        }

        // Its locals are its state machine's fields: `total` over all of it,
        // `each` in the loop alone.
        public static async Task<int> SumAsync(IEnumerable<Task<int>> tasks)
        {
            int total = 0;
            foreach (var task in tasks)
            {
                int each = await task;
                await Task.Yield();
                total += each;
            }
            return total;
        }

        public static IEnumerable<string> Words(string text)
        {
            foreach (string word in text.Split(' '))
            {
                yield return word;
            }
        }

        // Closures: lambdas in a class of their own, by scope.
        public static Func<int, int> Adder(int n)
        {
            int twice = 2 * n;
            Func<int, int> add = x => x + twice;
            return y => add(y) + Triple(n);
        }

        // (An `async void`: what it throws, nothing awaits.)
        public static async void Forget() { await Task.Delay(1); }

        public static void Main() => Console.WriteLine(Constants(1) + Unspoken(null));
    }

    public sealed class Money(decimal amount)
    {
        public decimal Amount => amount;
    }
}
