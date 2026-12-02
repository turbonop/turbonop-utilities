"""Initialization order: a program linked against lib.exe's libraries and
against turbolib's, in full (/INCREMENTAL:NO), /OPT:REF and /OPT:NOREF,
with link.exe and lld-link. Compared:

- the C runtime's tables of initializers, terminators and TLS callbacks
  (.CRT$XC*, .CRT$XI*, .CRT$XP*, .CRT$XT*, .CRT$XL*): each entry, between
  the runtime's markers (__xc_a/__xc_z, __xi_a/__xi_z, __xp_a/__xp_z,
  __xt_a/__xt_z, __xl_a/__xl_z), named by the symbol at its address (the
  map file's publics and statics): the same names, in the same order;
- (link.exe) the original members loaded, in /VERBOSE's order ("Loaded
  ..."), turbolib's own members left out: the same list.

    python initorder.py A_DIR B_DIR RSP [--lld LLD_LINK]

RSP is the program's response file (campaign.py's, its inputs relative to
each build directory); outputs go to a directory of their own.
"""
import argparse
import os
import re
import shlex
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "proof"))
import proof  # noqa: E402

TABLES = ("xc", "xi", "xp", "xt", "xl")


def symbols_by_address(mapfile):
    """{address: [names]} of the map file's publics and statics."""
    out = {}
    for line in open(mapfile, errors="replace"):
        m = re.match(r"\s*\w{4}:\w{8}\s+(\S+)\s+([0-9a-fA-F]{16})\s", line)
        if m:
            out.setdefault(int(m.group(2), 16), []).append(m.group(1))
    return out


def tables(exe, mapfile):
    by_address = symbols_by_address(mapfile)
    marker = {n: a for a, names in by_address.items() for n in names}
    pe = open(exe, "rb").read()
    e = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, e + 6)[0]
    opt = struct.unpack_from("<H", pe, e + 20)[0]
    base = struct.unpack_from("<Q", pe, e + 24 + 24)[0]

    def read(va, n):
        rva = va - base
        for i in range(nsec):
            h = e + 24 + opt + 40 * i
            vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", pe, h + 8)
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return pe[raw + rva - vaddr: raw + rva - vaddr + n]
        return b""
    out = {}
    for t in TABLES:
        a, z = marker.get(f"__{t}_a"), marker.get(f"__{t}_z")
        if a is None or z is None:
            out[t] = None
            continue
        data = read(a, z - a)
        entries = []
        for k in range(0, len(data) - 7, 8):
            p = struct.unpack_from("<Q", data, k)[0]
            if p == 0:
                continue
            entries.append(",".join(sorted(by_address.get(p, [f"?{p:#x}"]))))
        out[t] = entries
    return out


def loaded(text):
    return [m.group(1) for m in re.finditer(r"Loaded (\S+\.lib\(\S+\))", text)
            if "turbolib" not in m.group(1)]


def link(build, rsp_text, out_dir, linker, opt, env):
    words = [w for w in shlex.split(rsp_text, posix=False)
             if not re.match(r"(?i)[/-](out|pdb|implib|incremental|ilk|map|verbose|time)", w)]
    os.makedirs(out_dir, exist_ok=True)
    exe = os.path.join(out_dir, "p.exe")
    args = words + ["/INCREMENTAL:NO", f"/OPT:{opt}", f"/OUT:{exe}",
                    f"/PDB:{os.path.join(out_dir, 'p.pdb')}",
                    f"/IMPLIB:{os.path.join(out_dir, 'p.lib')}",
                    f"/MAP:{os.path.join(out_dir, 'p.map')}"]
    if linker == "link.exe":
        args.append("/VERBOSE")
    rsp = os.path.join(out_dir, "p.rsp")
    with open(rsp, "w") as f:
        f.write(" ".join(args) + "\n")
    tool = proof.tool("link", env) if linker == "link.exe" else linker
    r = subprocess.run([tool, "@" + rsp], cwd=build, env=env, capture_output=True, text=True,
                       errors="replace")
    if r.returncode:
        raise SystemExit(f"{linker} in {build}: {r.stdout[-800:]}{r.stderr[-800:]}")
    return exe, os.path.join(out_dir, "p.map"), r.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("rsp")
    ap.add_argument("--out", required=True)
    ap.add_argument("--lld")
    a = ap.parse_args()
    env = proof.vs_env()
    failed = 0
    for linker in ["link.exe"] + ([a.lld] if a.lld else []):
        for opt in ("REF", "NOREF"):
            got = {}
            for side, build in (("A", a.a), ("B", a.b)):
                rsp_text = open(os.path.join(build, a.rsp)).read()
                d = os.path.join(a.out, f"{os.path.basename(linker)}-{opt}-{side}")
                exe, mapfile, text = link(build, rsp_text, d, linker, opt, env)
                got[side] = (tables(exe, mapfile), loaded(text))
            (ta, la), (tb, lb) = got["A"], got["B"]
            for t in TABLES:
                same = ta[t] == tb[t]
                failed += not same
                n = len(ta[t]) if ta[t] is not None else "no table"
                print(f"{'ok ' if same else 'BAD'} {os.path.basename(linker)} /OPT:{opt} "
                      f".CRT$X{t[1].upper()}*: {n} entries, the same order: {same}", flush=True)
                if not same and ta[t] is not None and tb[t] is not None:
                    k = next((i for i, (x, y) in enumerate(zip(ta[t], tb[t])) if x != y),
                             min(len(ta[t]), len(tb[t])))
                    print(f"     first difference at {k}: {ta[t][k:k + 2]} against "
                          f"{tb[t][k:k + 2]}")
            if linker == "link.exe":
                same = la == lb
                failed += not same
                print(f"{'ok ' if same else 'BAD'} link.exe /OPT:{opt} members loaded: "
                      f"{len(la)} and {len(lb)}, the same order: {same}", flush=True)
                if not same:
                    k = next((i for i, (x, y) in enumerate(zip(la, lb)) if x != y),
                             min(len(la), len(lb)))
                    print(f"     first difference at {k}: {la[k:k + 3]} against {lb[k:k + 3]}")
    print("all the same" if not failed else f"{failed} differ")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
