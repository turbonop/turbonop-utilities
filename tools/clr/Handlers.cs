// SPDX-License-Identifier: Apache-2.0
// Exception handlers of each kind, for what native code compiled ahead of time
// says of its own.
using System;

namespace Handlers
{
    public sealed class Refused : Exception { }

    public static class Program
    {
        public static int Caught(string text)
        {
            try
            {
                return int.Parse(text);
            }
            catch (FormatException)
            {
                return -1;
            }
            catch (Refused)
            {
                return -2;
            }
        }

        public static int Filtered(string text, int unless)
        {
            try
            {
                return int.Parse(text);
            }
            catch (Exception e) when (e.HResult != unless)
            {
                return -3;
            }
        }

        public static int Finished(string text)
        {
            try
            {
                return int.Parse(text);
            }
            finally
            {
                Console.WriteLine(text);
            }
        }

        public static int Nested(string text)
        {
            try
            {
                return Finished(text) + text.Length;
            }
            catch (Refused)
            {
                try
                {
                    return int.Parse(text + "0");
                }
                finally
                {
                    Console.WriteLine("nested");
                }
            }
        }

        public static void Main()
        {
            Console.WriteLine(Caught("1") + Filtered("2", 3) + Nested("4"));
        }
    }
}
