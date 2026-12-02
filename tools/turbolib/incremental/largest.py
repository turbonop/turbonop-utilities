"""Option 2's proofs on synthetic objects: a member that gave a COMDAT up
keeps a one-byte copy of it, selection largest, and the synthesized member
holds the whole copy, largest too (docs/turbolib.md, "Incremental
linking"). Against lib.exe's library of the same copies, linked the same
way, for each linker, load order, library order, /OPT, and kind:

- with identical copies in another library (or none), the copy the image
  keeps is lib.exe's, byte for byte, and its associative section is the
  whole copy's (the one-byte copies have none);
- the one-byte copy is never in the image: X's bytes, the map file's
  contributing member, and the PDB's section contribution for X's address
  (its size);
- no warning under /WX;
- with a different copy of X in another library (an ODR violation), which
  copy each keeps: reported, not required to match.

l.lib, lib.exe's: p, q, r, each a whole copy A of X (any), with an
associative section. Option 2's: p, q, r a one-byte copy of X (largest)
and a reference to the anchor; s the whole copy A (largest), its
associative section, and the anchor. (The first definer, p, gives its copy
up as the others do: the index still names it, its one-byte copy being a
definition.) o.lib: o, a copy of X (any): A, or B bigger or smaller, each
with its own associative section.

    python largest.py [--quick]
"""
import os
import re
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import probes  # noqa: E402
from probes import Obj, CODE, DATA, ANY, ASSOCIATIVE, REL32, EXTERNAL, main_obj  # noqa: E402

LLVM_BIN = os.environ.get("LLVM_BIN", r"Z:\jm\dev\llvm-project\build-release\bin")
WORK = os.path.join(probes.fixture.ROOT, "target", "fixtures", "turbolib-largest",
                    f"{os.environ.get('LAYOUT', 'largest')}-size{os.environ.get('STUB_SIZE', '1')}"
                    f"-align{os.environ.get('STUB_ALIGN', '')}")
X, A = b"probe_X", b"__turbolib$anchor$probe"
LARGEST = 6
COPIES = {"A": b"AAAA" * 8, "B bigger": b"BBBB" * 16, "B smaller": b"bbbb" * 2}
TAGS = {b"AAAA": "A", b"BBBB": "B bigger", b"bbbb": "B smaller"}


def obj(stamp, own, copy, selection, anchored=False, absolute=False, kind="data"):
    """A member: X's copy (`copy`: bytes, a whole copy with an associative
    section of the copy's first four bytes, or b"\\xCC" alone), its own
    function referring to X, the anchor's reference or definition."""
    o = Obj(stamp)
    if anchored:
        o.undefined(A)
    if copy == "common":
        # X a common symbol: undefined, its value a size (1).
        o.symbol(X, 1, 0, EXTERNAL, 0 if kind == "data" else 0x20)
    elif copy is not None:
        ch = DATA if kind == "data" else CODE
        if len(copy) <= 1 and os.environ.get("STUB_ALIGN") == "1":
            # A small copy aligned to 1 byte (not the kind's 4 or 16).
            ch = (ch & ~0x00F00000) | 0x00100000
        n = o.section(b".data" if kind == "data" else b".text$mn", ch, copy, selection=selection)
        o.symbol(X, 0, n, EXTERNAL, 0 if kind == "data" else 0x20)
        if len(copy) > 1:
            o.section(b".xdata", probes.RDATA, b"ASC:" + copy[:4] * 3, selection=ASSOCIATIVE,
                      associate=n)
    if absolute:
        o.absolute(A, 0)
    if own:
        t = o.section(b".text", CODE, b"\x48\x8D\x05\0\0\0\0\x31\xC0\xC3",
                      relocations=[(3, X, REL32)])
        o.symbol(own, 0, t, EXTERNAL, 0x20)
    return o


def image_facts(d, exe, mapfile):
    """X's copy in the image (by its bytes), the member the map file names
    for it, the associative sections the image holds, and the PDB's
    contribution at X's address (its size)."""
    text = open(os.path.join(d, mapfile), errors="replace").read()
    m = re.search(r"\s(\w{4}):(\w{8})\s+probe_X\s+(\w{16})\s+(?:f\s+)?(?:i\s+)?(\S+)", text)
    if not m:
        return None
    va, module = int(m.group(3), 16), m.group(4)
    pe = open(os.path.join(d, exe), "rb").read()
    e = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, e + 6)[0]
    opt = struct.unpack_from("<H", pe, e + 20)[0]
    base = struct.unpack_from("<Q", pe, e + 24 + 24)[0]
    rva = va - base
    copy = None
    for i in range(nsec):
        h = e + 24 + opt + 40 * i
        vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", pe, h + 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            b = pe[raw + rva - vaddr: raw + rva - vaddr + 4]
            copy = TAGS.get(b, "ONE-BYTE COPY " + b.hex())
    assoc = sorted({TAGS.get(pe[i + 4:i + 8], "?") for i in
                    (k.start() for k in re.finditer(re.escape(b"ASC:"), pe))})
    return copy, module, assoc, rva


def pdb_facts(d, pdb, rva):
    """From the PDB: the size of the section contribution at `rva`, and how
    many COMDAT contributions of at most 1 byte the image holds (a giver's
    small copy, left in the image beside the whole one)."""
    r = subprocess.run([os.path.join(LLVM_BIN, "llvm-pdbutil.exe"), "dump", "--section-contribs",
                        "--section-headers", os.path.join(d, pdb)],
                       capture_output=True, text=True, errors="replace")
    heads = {}
    for m in re.finditer(r"SECTION HEADER #(\d+)(.*?)(?=SECTION HEADER|\Z)", r.stdout, re.S):
        v = re.search(r"(\w+) virtual address", m.group(2))
        if v:
            heads[int(m.group(1))] = int(v.group(1), 16)
    size_at, small = None, 0
    for m in re.finditer(r"SC\[[^\]]*\]\s*\| mod = \d+, (\d{4}):(\d+), size = (-?\d+)[^\n]*\n"
                         r"([^\n]*)", r.stdout):
        sec, off, size = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if sec in heads and heads[sec] + off == rva:
            size_at = size
        if 0 <= size <= 1 and "LNK_COMDAT" in m.group(4):
            small += 1
    return size_at, small


def build(d, layout, other, kind):
    if layout == "lib.exe":
        l = {n: obj(s, f"own_{n[0]}".encode(), COPIES["A"], ANY, kind=kind)
             for n, s in (("p.obj", 10), ("q.obj", 20), ("r.obj", 30))}
    elif os.environ.get("LAYOUT") == "commons":
        # The givers keep X as a common symbol; the synthesized member's
        # whole copy is any, as the originals were.
        l = {n: obj(s, f"own_{n[0]}".encode(), "common", None, anchored=True, kind=kind)
             for n, s in (("p.obj", 10), ("q.obj", 20), ("r.obj", 30))}
        l["s.obj"] = obj(40, None, COPIES["A"], ANY, absolute=True, kind=kind)
    else:
        # The givers' small copy: one byte, or none (STUB_SIZE=0).
        stub = b"" if os.environ.get("STUB_SIZE") == "0" else b"\xCC"
        l = {n: obj(s, f"own_{n[0]}".encode(), stub, LARGEST, anchored=True, kind=kind)
             for n, s in (("p.obj", 10), ("q.obj", 20), ("r.obj", 30))}
        l["s.obj"] = obj(40, None, COPIES["A"], LARGEST, absolute=True, kind=kind)
    o = {"o.obj": obj(70, b"own_o", COPIES[other] if other != "none" else None, ANY, kind=kind)}
    for n, x in {**l, **o}.items():
        open(os.path.join(d, n), "wb").write(x.bytes())
    for lib, objs in (("l.lib", l), ("o.lib", o)):
        out = os.path.join(d, lib)
        if os.path.exists(out):
            os.remove(out)
        subprocess.run(["lib", "/nologo", f"/OUT:{lib}"] + list(objs), cwd=d, env=ENV,
                       check=True, capture_output=True, shell=True)


def link(d, linker, main_order, lib_order, opt):
    refs = [f"own_{c}".encode() for c in main_order]
    open(os.path.join(d, "main.obj"), "wb").write(main_obj(refs, []).bytes())
    libs = ["l.lib", "o.lib"] if lib_order == "l first" else ["o.lib", "l.lib"]
    common = ["/nologo", "/DEBUG", "/WX", f"/OPT:{opt}", "/NODEFAULTLIB", "/ENTRY:main",
              "/SUBSYSTEM:CONSOLE", "/MAP:p.map", "/OUT:p.exe", "/PDB:p.pdb", "main.obj"] + libs
    if linker == "lld-link":
        args = [os.path.join(LLVM_BIN, "lld-link.exe")] + common
    else:
        args = ["link", "/INCREMENTAL" if linker == "link.exe /INCREMENTAL" else "/INCREMENTAL:NO"] \
            + common
    for f in ("p.exe", "p.pdb", "p.ilk", "p.map"):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    r = subprocess.run(args, cwd=d, env=ENV, capture_output=True, text=True, errors="replace",
                       shell=linker != "lld-link")
    said = [l.strip() for l in (r.stdout + r.stderr).splitlines()
            if "warning" in l.lower() or "error" in l.lower()]
    if r.returncode:
        return {"failed": said[:3]}
    facts = image_facts(d, "p.exe", "p.map")
    if not facts:
        return {"failed": ["no probe_X in the map"]}
    copy, module, assoc, rva = facts
    return {"copy": copy, "module": module, "assoc": assoc,
            "pdb": pdb_facts(d, "p.pdb", rva), "said": said}


def main():
    quick = "--quick" in sys.argv
    linkers = ["link.exe", "link.exe /INCREMENTAL", "lld-link"]
    orders = ["pqro", "qpro", "rqpo", "opqr", "oqpr", "qo", "o", "p", "q"]
    tally = {"identical runs": 0, "identical same copy": 0, "one-byte kept": 0, "warnings": 0,
             "associative not the winner's": 0, "pdb size wrong": 0, "failed": 0,
             "small copies left in the image (links)": 0,
             "differing runs": 0, "differing same copy": 0}
    for kind in (["code"] if quick else ["data", "code"]):
        for other in ("A", "none", "B bigger", "B smaller"):
            for linker in linkers:
                for main_order in orders:
                    for lib_order in ("l first", "o first"):
                        for opt in ("REF", "NOREF"):
                            row = []
                            for layout in ("lib.exe", "option 2"):
                                d = os.path.join(WORK, layout.replace(" ", ""))
                                os.makedirs(d, exist_ok=True)
                                build(d, layout, other, kind)
                                row.append(link(d, linker, main_order, lib_order, opt))
                            base, got = row
                            tag = f"{kind} o:{other} {linker} {main_order} {lib_order} {opt}"
                            if "failed" in got or "failed" in base:
                                tally["failed"] += 1
                                print("FAILED", tag, base.get("failed"), got.get("failed"))
                                continue
                            bad = []
                            if got["copy"].startswith("ONE-BYTE") or "p.obj" in got["module"] \
                                    or "q.obj" in got["module"] or "r.obj" in got["module"]:
                                tally["one-byte kept"] += 1
                                bad.append("one-byte copy kept")
                            if got["said"]:
                                tally["warnings"] += 1
                                bad.append(f"said {got['said'][:2]}")
                            if got["assoc"] != [got["copy"]]:
                                tally["associative not the winner's"] += 1
                                bad.append(f"associative {got['assoc']}")
                            size = len(COPIES.get(got["copy"], b""))
                            pdb_size, small = got["pdb"]
                            if pdb_size is None or pdb_size < size:
                                tally["pdb size wrong"] += 1
                                bad.append(f"pdb size {pdb_size}")
                            if small:
                                tally["small copies left in the image (links)"] += 1
                                bad.append(f"{small} small copies in the image")
                            if other in ("A", "none"):
                                tally["identical runs"] += 1
                                same = got["copy"] == base["copy"] and got["assoc"] == base["assoc"]
                                tally["identical same copy"] += same
                                if not same:
                                    bad.append(f"kept {got['copy']} against {base['copy']}")
                            else:
                                tally["differing runs"] += 1
                                tally["differing same copy"] += got["copy"] == base["copy"]
                            print(f"{'BAD ' if bad else 'ok  '}{tag}: lib.exe {base['copy']} "
                                  f"({base['module']}), option 2 {got['copy']} ({got['module']}, "
                                  f"pdb {got['pdb'][0]}) {' '.join(bad)}", flush=True)
    print(tally)


if __name__ == "__main__":
    ENV = probes.fixture.vs_env(probes.fixture.vs_path(), "amd64")
    main()
