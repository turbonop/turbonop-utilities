"""Gives an IL program native code, as .NET's ahead-of-time compiler does.

    python readytorun.py il/ReadyToRun.dll ReadyToRun.dll

Writes a ReadyToRun image, version 9.1, for x64 Windows: the IL assembly's
own bytes (built from ReadyToRun.cs), then machine code written by hand
below, and the tables that say what it is, laid out as "ReadyToRun File
Format" (dotnet/runtime's docs/design/coreclr/botr/readytorun-format.md)
documents them. It is a fixture for what reads such images: nothing runs it,
and its garbage collection information is only a placeholder.
"""

import struct
import sys

HEADERS = 0x400  # Room for three more sections' headers.
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x2000

# Rows of the IL assembly's MethodDef and other tables (as ClrDump has them).
ADD, TWICE, SAME, GUARDED = 1, 2, 3, 4
CONSOLE_WRITE_LINE = 5  # MemberRef
CONSOLE = 7  # TypeRef
DONE = 1  # In #US.


def align(n, to):
    return (n + to - 1) // to * to


# ------------------------------------------------------------- encodings


def unsigned(value):
    """NativePrimitiveEncoder's: the low bits say how many bytes follow."""
    if value < 1 << 7:
        return struct.pack("<B", value << 1)
    if value < 1 << 14:
        return struct.pack("<H", value << 2 | 1)
    if value < 1 << 21:
        return struct.pack("<I", value << 3 | 3)[:3]
    if value < 1 << 28:
        return struct.pack("<I", value << 4 | 7)
    return b"\x0f" + struct.pack("<I", value)


def compressed(value):
    """ECMA-335's compressed integer (II.23.2)."""
    if value < 0x80:
        return bytes([value])
    if value < 0x4000:
        return struct.pack(">H", 0x8000 | value)
    return struct.pack(">I", 0xC0000000 | value)


def nibbles(values):
    """NibbleWriter's: three bits a nibble, the highest first."""
    out = []
    for value in values:
        digits = [value & 7]
        value >>= 3
        while value:
            digits.append(value & 7 | 8)
            value >>= 3
        out += reversed(digits)
    out += [0] * (len(out) % 2)
    return bytes(low | high << 4 for low, high in zip(out[::2], out[1::2]))


def sparse_array(elements):
    """NativeArray: `elements`, their bytes by index."""

    def tree(chosen, bit):
        if bit == 0:
            return chosen[0][1]
        low = [e for e in chosen if not e[0] & bit]
        high = [e for e in chosen if e[0] & bit]
        left = tree(low, bit >> 1) if low else b""
        right = tree(high, bit >> 1) if high else b""
        flags = (1 if low else 0) | (2 if high else 0)
        for width in range(1, 6):
            node = unsigned((width + len(left)) << 2 | flags if high else flags)
            if len(node) == width:
                return node + left + right
        raise AssertionError

    count = max(elements) + 1
    blocks = []
    for first in range(0, count, 16):
        blocks.append([(i, e) for i, e in sorted(elements.items()) if first <= i < first + 16])
    index, data = b"", b""
    for block in blocks:
        index += bytes([len(blocks) + len(data)])
        data += tree(block, 8) if block else unsigned(16 << 2)
    assert len(blocks) + len(data) < 256
    return unsigned(count << 2) + index + data


def hash_table(entries):
    """NativeHashtable, of one bucket."""
    places = b""
    data = b"".join(entries)
    size = 2 * len(entries)
    at = 0
    for i, entry in enumerate(entries):
        # From where the distance itself is.
        distance = size - (2 * i + 1) + at
        places += bytes([i, distance << 1])
        at += len(entry)
    return bytes([0, 2, 2 + size]) + places + data


# ------------------------------------------------------------ the program

I4, STRING, CANON = 0x08, 0x0E, 0x3E
CELL_CONSOLE, CELL_ADD, CELL_TWICE, CELL_WRITE_LINE, CELL_DONE = range(5)

# Its import sections' cells: a section's type, and each cell's signature.
CELLS = [
    (0, [bytes([0x10, 0x12]) + compressed(CONSOLE << 2 | 1)]),
    (2, [bytes([0x14]) + compressed(ADD), bytes([0x14]) + compressed(TWICE), bytes([0x15]) + compressed(CONSOLE_WRITE_LINE)]),
    (3, [bytes([0x1B]) + compressed(DONE)]),
]

SMALL_FRAME = bytes.fromhex("01 04 01 00 04 42 00 00")  # sub rsp, 28h
NO_FRAME = bytes.fromhex("01 00 00 00")
GC_INFO = bytes.fromhex("02 00 00 00")

# Its functions: code (a number is a cell it refers to), unwind information.
FUNCTIONS = [
    # Add: lea eax, [rcx+rdx]; ret
    (["8D 04 11 C3"], NO_FRAME),
    # Twice: sub rsp, 28h; mov edx, ecx; call [Add]; nop; add rsp, 28h; ret
    (["48 83 EC 28 8B D1 FF 15", CELL_ADD, "90 48 83 C4 28 C3"], SMALL_FRAME),
    # Guarded: sub rsp, 28h; call [Twice]; mov [rsp+24h], eax;
    # call its finally; nop; mov eax, [rsp+24h]; add rsp, 28h; ret
    (["48 83 EC 28 FF 15", CELL_TWICE, "89 44 24 24 E8 0D 00 00 00 90 8B 44 24 24 48 83 C4 28 C3"], SMALL_FRAME),
    # Its finally: sub rsp, 28h; mov rcx, [Done]; mov rcx, [rcx];
    # call [Console.WriteLine]; nop; add rsp, 28h; ret
    (["48 83 EC 28 48 8B 0D", CELL_DONE, "48 8B 09 FF 15", CELL_WRITE_LINE, "90 48 83 C4 28 C3"], SMALL_FRAME),
    # Same<int>: mov eax, ecx; ret
    (["8B C1 C3"], NO_FRAME),
    # Same<__Canon>: mov rax, rdx; ret
    (["48 8B C2 C3"], NO_FRAME),
]
F_ADD, F_TWICE, F_GUARDED, F_FINALLY, F_SAME_INT, F_SAME_CANON = range(6)

# What each method's native code is of: (native offset, IL offset + 3; 0 the
# epilog, 1 the prolog, 2 no IL; kind).
BOUNDS = {
    F_ADD: [(0, 3, 0), (3, 0, 0)],
    F_TWICE: [(0, 1, 0), (4, 3, 0), (12, 3, 16), (13, 0, 0)],
    F_GUARDED: [(0, 1, 0), (4, 3, 0), (10, 4, 16), (14, 4, 0), (20, 0, 0)],
}


class Section:
    """A section's bytes as they are laid out, from `rva`."""

    def __init__(self, rva):
        self.rva = rva
        self.data = b""

    def add(self, data, alignment=4):
        self.data = self.data.ljust(align(len(self.data), alignment), b"\0")
        rva = self.rva + len(self.data)
        self.data += data
        return rva


def tables(rdata, data, code_rva):
    """Lays out what the code needs: the sections' list, and the functions."""
    lists = [(100, rdata.add(b"readytorun.py\0"), 14)]
    # The cells, and their signatures.
    cells, imports = [], b""
    for kind, signatures in CELLS:
        places = [rdata.add(s, 1) for s in signatures]
        array = rdata.add(struct.pack(f"<{len(places)}I", *places))
        rva = data.add(bytes(8 * len(places)), 8)
        cells += [rva + 8 * i for i in range(len(places))]
        flags = 1 if kind == 0 else 0
        imports += struct.pack("<IIHBBII", rva, 8 * len(places), flags, kind, 8, array, 0)
    lists.append((101, rdata.add(imports), len(imports)))
    # The code, and each function's unwind information.
    code, runtime_functions, starts, sizes = b"", b"", [], []
    for parts, unwind in FUNCTIONS:
        code = code.ljust(align(len(code), 16), b"\xcc")
        start = code_rva + len(code)
        for part in parts:
            if isinstance(part, str):
                code += bytes.fromhex(part)
            else:
                code += struct.pack("<i", cells[part] - (code_rva + len(code) + 4))
        starts.append(start)
        sizes.append(code_rva + len(code) - start)
        info = rdata.add(unwind + (b"" if len(starts) - 1 == F_FINALLY else GC_INFO))
        runtime_functions += struct.pack("<III", start, code_rva + len(code), info)
    rva = rdata.add(runtime_functions)
    lists.append((102, rva, len(runtime_functions)))
    functions = (rva, len(runtime_functions))
    # Methods by row; Guarded's string is made before it first runs.
    fixups = nibbles([0, 0, 0, 2, 0, 0, 0])
    methods = {
        ADD - 1: unsigned(F_ADD << 1),
        TWICE - 1: unsigned(F_TWICE << 1),
        GUARDED - 1: unsigned(F_GUARDED << 2 | 1) + fixups,
    }
    table = sparse_array(methods)
    lists.append((103, rdata.add(table), len(table)))
    # The finally, by the function it guards.
    handler = starts[F_FINALLY] - starts[F_GUARDED]
    clause = struct.pack("<IIIIII", 2, 4, 10, handler, handler + sizes[F_FINALLY], 0)
    clauses = rdata.add(clause)
    table = struct.pack("<IIII", starts[F_GUARDED], clauses, 0xFFFFFFFF, clauses + len(clause))
    lists.append((104, rdata.add(table), len(table)))
    bounds = {}
    for function, entries in BOUNDS.items():
        values, last = [len(entries)], 0
        for native, il, kind in entries:
            values += [native - last, il, kind]
            last = native
        packed = nibbles(values)
        bounds[function] = unsigned(0) + nibbles([len(packed), 0]) + packed
    table = sparse_array(bounds)
    lists.append((105, rdata.add(table), len(table)))
    same = bytes([4]) + compressed(SAME) + compressed(1)
    table = hash_table([same + bytes([I4]) + unsigned(F_SAME_INT << 1), same + bytes([CANON]) + unsigned(F_SAME_CANON << 1)])
    lists.append((109, rdata.add(table), len(table)))
    header = struct.pack("<IHHII", 0x00525452, 9, 1, 1, len(lists))
    header += b"".join(struct.pack("<III", *entry) for entry in lists)
    return code, (rdata.add(header), len(header)), functions


def main(source, target):
    pe = bytearray(open(source, "rb").read())
    coff = struct.unpack_from("<I", pe, 0x3C)[0] + 4
    optional = coff + 20
    machine, count = struct.unpack_from("<HH", pe, coff)
    assert machine == 0x8664 and struct.unpack_from("<H", pe, optional)[0] == 0x20B
    first = optional + struct.unpack_from("<H", pe, coff + 16)[0]
    old = struct.unpack_from("<I", pe, optional + 60)[0]
    # Longer headers: what the sections have is further on.
    pe[old:old] = bytes(HEADERS - old)
    struct.pack_into("<I", pe, optional + 60, HEADERS)
    end = 0
    for at in range(first, first + 40 * count, 40):
        size, rva, raw_size, raw = struct.unpack_from("<IIII", pe, at + 8)
        struct.pack_into("<I", pe, at + 20, raw + HEADERS - old)
        end = max(end, align(rva + size, SECTION_ALIGNMENT))
        if rva <= struct.unpack_from("<I", pe, optional + 112 + 14 * 8)[0] < rva + size:
            cli = struct.unpack_from("<I", pe, optional + 112 + 14 * 8)[0] - rva + raw + HEADERS - old
    code_rva = end
    rdata, data = Section(end + SECTION_ALIGNMENT), Section(end + 2 * SECTION_ALIGNMENT)
    code, header, functions = tables(rdata, data, code_rva)
    for name, rva, contents, flags in [
        (b".managed", code_rva, code, 0x60000020),
        (b".rdata", rdata.rva, rdata.data, 0x40000040),
        (b".data", data.rva, data.data, 0xC0000040),
    ]:
        at = first + 40 * count
        raw = align(len(pe), FILE_ALIGNMENT)
        pe += bytes(raw - len(pe)) + contents
        pe += bytes(align(len(pe), FILE_ALIGNMENT) - len(pe))
        struct.pack_into("<8sIIIIIIHHI", pe, at, name, len(contents), rva, len(pe) - raw, raw, 0, 0, 0, 0, flags)
        count += 1
    struct.pack_into("<H", pe, coff + 2, count)
    struct.pack_into("<I", pe, optional + 56, align(data.rva + len(data.data), SECTION_ALIGNMENT))
    struct.pack_into("<II", pe, optional + 112 + 3 * 8, *functions)
    # The CLI header: not IL alone, and where the native header is.
    struct.pack_into("<I", pe, cli + 16, struct.unpack_from("<I", pe, cli + 16)[0] & ~1 | 4)
    struct.pack_into("<II", pe, cli + 64, *header)
    open(target, "wb").write(pe)


main(*sys.argv[1:])
