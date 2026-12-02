"""An archive with one member's bytes replaced by another archive's copy
of the same-named member (its original object), every other member, the
order and the index kept: the offsets in the linker members fixed.

    python splice.py IN.lib FROM.lib MEMBER OUT.lib
"""
import struct, sys

def walk(data):
    pos, ln, out = 8, b"", []
    while pos + 60 <= len(data):
        raw = data[pos:pos + 16].decode("latin-1").rstrip()
        size = int(data[pos + 48:pos + 58].decode().strip())
        body = pos + 60
        name = raw
        if raw == "//":
            ln = data[body:body + size]
        elif raw.startswith("/") and raw[1:].isdigit():
            o = int(raw[1:]); name = ln[o:ln.find(b"\0", o)].decode("latin-1")
        out.append((pos, name, size))
        pos = body + size + (size & 1)
    return out

src, frm, member, dst = sys.argv[1:5]
data = open(src, "rb").read()
fdata = open(frm, "rb").read()
base = lambda n: n.rstrip("/").replace("/", "\\").rsplit("\\", 1)[-1]
new = next(fdata[p + 60:p + 60 + s] for p, n, s in walk(fdata) if base(n) == member)
ents = walk(data)
hits = [(p, n, s) for p, n, s in ents if base(n) == member]
assert len(hits) == 1, hits
hp, hn, hs = hits[0]
delta = (len(new) + (len(new) & 1)) - (hs + (hs & 1))
fix = lambda off: off + delta if off > hp else off
out = bytearray(data[:hp])
hdr = bytearray(data[hp:hp + 60])
hdr[48:58] = str(len(new)).ljust(10).encode()
out += hdr + new + (b"\n" if len(new) & 1 else b"")
out += data[hp + 60 + hs + (hs & 1):]
# The linker members (before the member, so at the same positions).
linkers = [(p, s) for p, n, s in ents if n == "/"]
p, s = linkers[0]
b = p + 60
count = struct.unpack_from(">I", out, b)[0]
for i in range(count):
    o = struct.unpack_from(">I", out, b + 4 + 4 * i)[0]
    struct.pack_into(">I", out, b + 4 + 4 * i, fix(o))
if len(linkers) > 1:
    p, s = linkers[1]
    b = p + 60
    m = struct.unpack_from("<I", out, b)[0]
    for i in range(m):
        o = struct.unpack_from("<I", out, b + 4 + 4 * i)[0]
        struct.pack_into("<I", out, b + 4 + 4 * i, fix(o))
assert all(p < hp for p, _ in linkers)
open(dst, "wb").write(out)
print(f"{member}: {hs} -> {len(new)} bytes, delta {delta}")
