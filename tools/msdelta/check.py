"""Compares turbonop-msdelta with Windows on every compressed manifest of this
system's WinSxS: what the example `manifests` prints, and what ApplyDeltaB
makes.

    python tools/msdelta/check.py <base manifest> <the example's output>

(Prints counts. The base manifest: resource 614 of the servicing stack's
wcp.dll.)"""
import ctypes
import os
import sys
import zlib
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes

from fixtures import Input, Output

MANIFESTS = os.path.join(os.environ["SystemRoot"], "WinSxS", "Manifests")
DLL = ctypes.WinDLL("msdelta.dll", use_last_error=True)
DLL.ApplyDeltaB.argtypes = [ctypes.c_int64, Input, Input, ctypes.POINTER(Output)]
DLL.DeltaFree.argtypes = [ctypes.c_void_p]


def given(data):
    kept = ctypes.create_string_buffer(data, len(data))
    return Input(ctypes.cast(kept, ctypes.c_void_p), len(data), False), kept


def expected(name, base):
    with open(os.path.join(MANIFESTS, name), "rb") as f:
        data = f.read()
    if data[:8] != b"DCM\x01PA30":
        return None
    delta, kept = given(data[4:])
    out = Output()
    if not DLL.ApplyDeltaB(0, base, delta, ctypes.byref(out)):
        return f"error {ctypes.get_last_error()}"
    made = ctypes.string_at(out.start, out.size)
    DLL.DeltaFree(out.start)
    return f"{len(made)} {zlib.crc32(made):08x}"


def main():
    with open(sys.argv[1], "rb") as f:
        base, kept = given(f.read())
    with open(sys.argv[2], encoding="utf-8") as f:
        ours = dict(line.rstrip("\n").split(" ", 1) for line in f)
    names = os.listdir(MANIFESTS)
    with ThreadPoolExecutor() as pool:
        theirs = {n: e for n, e in zip(names, pool.map(lambda n: expected(n, base), names)) if e}
    same = sum(ours.get(n) == e for n, e in theirs.items())
    print(f"{len(theirs)} compressed manifests; the same: {same}; ours alone: {len(ours.keys() - theirs.keys())}")
    for name, e in [(n, e) for n, e in theirs.items() if ours.get(n) != e][:5]:
        print(f"  {name}: Windows {e}, ours {ours.get(name)}")


if __name__ == "__main__":
    main()
