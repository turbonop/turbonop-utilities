"""Makes testdata/msdelta: texts of our own, and the deltas Windows makes of
them (CreateDeltaB, msdelta.dll, as Microsoft documents it).

    python tools/msdelta/fixtures.py

Each case is <name>.source (none: from nothing), <name>.target, and
<name>.delta. Every byte of the texts is made here."""
import ctypes
import os
import random
from ctypes import wintypes

OUT = os.path.join(os.path.dirname(__file__), "..", "..", "testdata", "msdelta")
IGNORE_FILE_SIZE_LIMIT = 0x20000


class Input(ctypes.Structure):
    _fields_ = [("start", ctypes.c_void_p), ("size", ctypes.c_size_t), ("editable", wintypes.BOOL)]


class Output(ctypes.Structure):
    _fields_ = [("start", ctypes.c_void_p), ("size", ctypes.c_size_t)]


def create(source, target, hash_algorithm=0):
    dll = ctypes.WinDLL("msdelta.dll", use_last_error=True)
    dll.CreateDeltaB.argtypes = [ctypes.c_int64] * 3 + [Input] * 5 + [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Output)]
    dll.DeltaFree.argtypes = [ctypes.c_void_p]
    kept = [ctypes.create_string_buffer(b, len(b)) if b else None for b in (source, target)]
    inputs = [Input(ctypes.cast(k, ctypes.c_void_p) if k else None, len(b), False) for k, b in zip(kept, (source, target))]
    none = Input(None, 0, False)
    out = Output()
    time = ctypes.c_uint64(0)
    if not dll.CreateDeltaB(1, IGNORE_FILE_SIZE_LIMIT, 0, *inputs, none, none, none, ctypes.byref(time), hash_algorithm, ctypes.byref(out)):
        raise ctypes.WinError(ctypes.get_last_error())
    data = ctypes.string_at(out.start, out.size)
    dll.DeltaFree(out.start)
    return data


def manifest(name, files):
    lines = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
             '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">',
             f'  <assemblyIdentity type="win32" name="{name}" version="1.0.7.0" processorArchitecture="amd64"/>']
    lines += [f'  <file name="{f}"/>' for f in files] + ["</assembly>", ""]
    return "\r\n".join(lines).encode()


def main():
    rnd = random.Random(20261224)
    words = [bytes(rnd.choices(b"etaoinshrdlu <>/=", k=rnd.randrange(3, 24))) for _ in range(300)]
    prose = lambda n: b"".join(rnd.choices(words, k=n))
    few = lambda low, count, n: bytes(rnd.choices(range(low, low + count), k=n))
    base = manifest("base", ["one.dll", "two.dll"]) + prose(500)
    far = rnd.randbytes(70000)
    cases = {
        "empty": (b"", b""),
        "byte": (b"", b"\x03"),
        "runs": (b"", b"a" * 3 + b"b" * 11 + b"c" * 263 + b"d" * 264 + b"e" * 1033 + b"f" * 70000),
        "text": (b"", prose(60)),
        "same": (base, base),
        "manifest": (base, manifest("asm", ["asm.dll", "two.dll"])),
        "codes": (b"", prose(2000)),
        "shifts": (far, b"".join(far[a:a + 60] + few(0, 256, 5) for a in (0, 300, 9000, 61, 700, 60000, 30000, 1000, 69000))),
        "tables": (base, few(0, 16, 24000) + prose(1500) + few(200, 8, 12000) + b"z" * 9000 + base[100:4000] + few(0, 256, 6000)),
        "hashed": (base, manifest("hashed", [])),
    }
    os.makedirs(OUT, exist_ok=True)
    for name, (source, target) in cases.items():
        parts = {"target": target, "delta": create(source, target, 0x8003 if name == "hashed" else 0)}
        if source:
            parts["source"] = source
        for kind, data in parts.items():
            with open(os.path.join(OUT, f"{name}.{kind}"), "wb") as f:
                f.write(data)
        print(name, len(source), len(target), len(parts["delta"]))


if __name__ == "__main__":
    main()
