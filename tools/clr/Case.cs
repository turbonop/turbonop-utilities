// SPDX-License-Identifier: Apache-2.0
// Names that differ only in case, which .NET tells apart (and which
// obfuscators give): types, namespaces, methods, and fields.

namespace Names
{
    public static class Shape
    {
        public static int Area(int side) => side * side;
        public static int AREA(int side) => side * side * 6;
    }

    public static class SHAPE
    {
        static readonly int[] table = [3, 1, 4, 1, 5, 9, 2, 6];
        public static int Area(int side) => table[side & 7] * side;
    }
}

namespace NAMES
{
    public static class Shape
    {
        public static int Area(int side) => side + side + 2;
    }
}
