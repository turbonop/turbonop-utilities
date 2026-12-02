"""Members of two archives that differ: name, stamp, size, bytes."""
import hashlib, struct, sys
def members(path):
    data = open(path, "rb").read()
    pos, ln, out = 8, b"", {}
    while pos + 60 <= len(data):
        name = data[pos:pos + 16].decode("latin-1").rstrip()
        size = int(data[pos + 48:pos + 58].decode().strip())
        body = pos + 60
        if name == "//":
            ln = data[body:body + size]
        elif name.startswith("/") and name[1:].isdigit():
            o = int(name[1:]); name = ln[o:ln.find(b"\0", o)].decode("latin-1")
        if name not in ("/", "//", "/<ECSYMBOLS>/"):
            b = data[body:body + size]
            stamp = struct.unpack_from("<I", b, 8 if b[2:4] == b"\xff\xff" else 4)[0]
            key = name; k = 2
            while key in out: key = f"{name}#{k}"; k += 1
            out[key] = (stamp, size, hashlib.sha1(b).hexdigest()[:10])
        pos = body + size + (size & 1)
    return out
a, b = members(sys.argv[1]), members(sys.argv[2])
diff = [n for n in sorted(set(a) | set(b)) if a.get(n) != b.get(n)]
print(f"{len(a)} and {len(b)} members, {len(diff)} differ")
for n in diff[:40]:
    print(f"  {n[-70:]}: {a.get(n)} -> {b.get(n)}")
