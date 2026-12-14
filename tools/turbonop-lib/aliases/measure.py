"""Measures which member an archive's index names for a name that several
members define as a weak alias (a weak external with
IMAGE_WEAK_EXTERN_SEARCH_ALIAS, as clang-cl writes `??_E` vector deleting
destructors), with lib.exe and llvm-lib.

    python measure.py [--lib LIB.EXE] [--llvm-lib LLVM-LIB.EXE] [--work DIR]

Each case is a list of members, in the order the archive holds them, each
defining the name `A` one way, for a machine (x64 unless named:
`alias:arm64`):

- `alias`: a weak external of A, search ALIAS, whose default is `G`, an
  undefined name every member refers to (as clang-cl's `??_E` aliases
  all name `??_G`); `alias-own`: the default is the member's own `T<k>`
  (lib.exe refuses two such, LNK1227); `alias2`: the alias, then a plain
  undefined record of A (as turbonop-lib's givers have a moved name);
  `undef-alias`: the plain record first;
- `strong`: an external definition; `comdat`: one in a COMDAT (ANY);
- `common`: a common symbol of 4 bytes;
- `weakdef`, `weakval`, `weakabs`: weak externals (search ALIAS) in a
  section, undefined with a value, and absolute;
- `nolib`, `lib`: weak externals with search NOLIBRARY and LIBRARY;
- `none`: not at all.

Every member defines its own `T<k>`. The objects are made here (one
.text section of `ret`). Both tools write their command line's objects
last first, so they are given to lib.exe in reverse (llvm-lib in order:
its archive is printed). Prints, for each case and tool, the members the
index (each linker member, and `/<ECSYMBOLS>/`) names for A, by place in
the archive. Run from a Visual Studio x64 prompt (lib.exe on PATH).
"""
import argparse
import os
import shutil
import struct
import subprocess
import tempfile

MACHINES = {"x64": 0x8664, "x86": 0x14C, "arm64": 0xAA64, "arm64ec": 0xA641}


def coff(machine, k, kind, own=False):
    """An object defining T<k>, and A as `kind`."""
    m = MACHINES[machine]
    text = b"\xc3\x00\x00\x00" if machine in ("x64", "x86") else b"\xc0\x03\x5f\xd6"
    prefix = "_" if machine == "x86" else ""
    strings = bytearray(b"\0\0\0\0")
    symbols = []

    def name(n):
        b = n.encode()
        if len(b) <= 8:
            return b.ljust(8, b"\0")
        off = len(strings)
        strings.extend(b + b"\0")
        return b"\0\0\0\0" + struct.pack("<I", off)

    def sym(n, value, section, storage, aux=b""):
        symbols.append(struct.pack("<8sIhHBB", name(n), value, section, 0, storage,
                                   len(aux) // 18) + aux)

    # 0: .text's section symbol and its aux record.
    sym(".text", 0, 1, 3, struct.pack("<IHHIHBB", len(text), 0, 0, 0, 0, 2 if kind == "comdat" else 0, 0).ljust(18, b"\0"))
    sym(f"{prefix}T{k}", 0, 1, 2)
    # The aliases' default: G, which each member refers to (as clang-cl's
    # `??_E` aliases all name `??_G`), or (`-own`) the member's own T<k>.
    if own:
        tag = 2
    else:
        tag = 3
        sym(f"{prefix}G", 0, 0, 2)
    if kind in ("alias", "nolib", "lib", "alias2", "undef-alias"):
        search = {"nolib": 1, "lib": 2}.get(kind, 3)
        if kind == "undef-alias":
            sym(f"{prefix}A", 0, 0, 2)
        sym(f"{prefix}A", 0, 0, 105, struct.pack("<II", tag, search).ljust(18, b"\0"))
        if kind == "alias2":
            # As turbonop-lib's givers have a moved name: the alias, then a
            # plain undefined record of the name.
            sym(f"{prefix}A", 0, 0, 2)
    elif kind in ("strong", "comdat"):
        sym(f"{prefix}A", 0, 1, 2)
    elif kind in ("weakdef", "weakval", "weakabs"):
        value, section = {"weakdef": (0, 1), "weakval": (4, 0), "weakabs": (0, -1)}[kind]
        sym(f"{prefix}A", value, section, 105, struct.pack("<II", tag, 3).ljust(18, b"\0"))
    elif kind == "common":
        sym(f"{prefix}A", 4, 0, 2)
    elif kind != "none":
        raise SystemExit(f"unknown kind {kind}")
    table = b"".join(symbols)
    count = len(table) // 18
    struct.pack_into("<I", strings, 0, len(strings))
    header_size = 20 + 40
    text_at = header_size
    symtab_at = text_at + len(text)
    header = struct.pack("<HHIIIHH", m, 1, 0, symtab_at, count, 0, 0)
    section = struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(text), text_at, 0, 0, 0, 0,
                          0x60501020 if kind == "comdat" else 0x60500020)
    return header + section + text + table + bytes(strings)


def members_of(data):
    """(name, header offset) of each file member, and the index tables:
    {table: [(symbol, member header offset)]}."""
    assert data[:8] == b"!<arch>\n"
    at, files, tables, longnames, linker = 8, [], {}, b"", 0
    while at + 60 <= len(data):
        h = data[at:at + 60]
        raw = h[:16].decode().rstrip()
        size = int(h[48:58].decode().strip())
        body = data[at + 60:at + 60 + size]
        if raw == "/":
            linker += 1
            if linker == 1:
                n = struct.unpack_from(">I", body)[0]
                offs = struct.unpack_from(f">{n}I", body, 4)
                names = body[4 + 4 * n:].split(b"\0")[:n]
                tables["first"] = list(zip(names, offs))
            else:
                mcount = struct.unpack_from("<I", body)[0]
                moffs = struct.unpack_from(f"<{mcount}I", body, 4)
                p = 4 + 4 * mcount
                n = struct.unpack_from("<I", body, p)[0]
                idx = struct.unpack_from(f"<{n}H", body, p + 4)
                names = body[p + 4 + 2 * n:].split(b"\0")[:n]
                tables["second"] = [(nm, moffs[i - 1]) for nm, i in zip(names, idx)]
        elif raw == "/<ECSYMBOLS>/":
            n = struct.unpack_from("<I", body)[0]
            idx = struct.unpack_from(f"<{n}H", body, 4)
            names = body[4 + 2 * n:].split(b"\0")[:n]
            tables["ec"] = [(nm, i) for nm, i in zip(names, idx)]
        elif raw == "//":
            longnames = body
        else:
            if raw.startswith("/") and raw[1:].isdigit():
                o = int(raw[1:])
                nm = longnames[o:longnames.index(b"\n", o)].rstrip(b"/").decode()
            else:
                nm = raw.rstrip("/")
            files.append((nm, at))
        at += 60 + size + (size & 1)
    return files, tables


CASES = [
    ["alias-own", "alias-own"],
    ["alias", "alias"],
    ["alias", "alias", "alias"],
    ["alias", "none", "alias", "none"],
    ["strong", "alias"],
    ["alias", "strong"],
    ["alias", "strong", "alias"],
    ["strong", "alias", "alias"],
    ["alias", "alias", "strong"],
    ["strong", "strong"],
    ["alias", "common"],
    ["common", "alias"],
    ["common", "alias", "common"],
    ["alias", "comdat"],
    ["alias2", "comdat"],
    ["comdat", "alias"],
    ["alias", "comdat", "alias"],
    ["alias2", "strong"],
    ["alias2", "alias"],
    ["alias", "alias2"],
    ["alias2", "alias2"],
    ["undef-alias", "strong"],
    ["alias2", "common"],
    ["weakdef", "weakdef"],
    ["weakdef", "alias"],
    ["alias", "weakdef"],
    ["weakdef", "strong"],
    ["strong", "weakdef"],
    ["common", "weakdef"],
    ["weakval", "strong"],
    ["weakval", "alias"],
    ["alias", "weakval"],
    ["weakval", "common"],
    ["common", "weakval"],
    ["weakabs", "strong"],
    ["alias", "weakabs"],
    ["nolib", "nolib"],
    ["lib", "lib"],
    ["alias", "nolib", "alias"],
    ["alias:x64", "alias:arm64"],
    ["alias:arm64", "alias:x64"],
    ["alias:arm64", "alias:arm64"],
    ["alias:arm64ec", "alias:arm64ec"],
    ["alias:arm64ec", "alias:x64", "alias:arm64ec"],
    ["alias:x64", "alias:arm64ec", "alias:arm64"],
    ["alias:x86", "alias:x86", "alias:x86"],
    ["strong:x86", "alias:x86"],
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", default="lib")
    ap.add_argument("--llvm-lib")
    ap.add_argument("--work")
    a = ap.parse_args()
    work = a.work or tempfile.mkdtemp(prefix="aliases-")
    os.makedirs(work, exist_ok=True)
    tools = {"lib.exe": a.lib}
    if a.llvm_lib:
        tools["llvm-lib"] = a.llvm_lib
    for c, case in enumerate(CASES):
        d = os.path.join(work, f"case{c}")
        os.makedirs(d, exist_ok=True)
        names = []
        for k, spec in enumerate(case):
            kind, _, machine = spec.partition(":")
            own = kind.endswith("-own")
            kind = kind.removesuffix("-own")
            n = f"m{k}.obj"
            with open(os.path.join(d, n), "wb") as f:
                f.write(coff(machine or "x64", k, kind, own))
            names.append(n)
        machines = {s.partition(":")[2] or "x64" for s in case}
        line = []
        for tool, exe in tools.items():
            objs = names[::-1] if tool == "lib.exe" else names
            extra = []
            if "arm64ec" in machines or {"arm64", "x64"} <= machines:
                extra = ["/machine:arm64x"] if "arm64" in machines else ["/machine:arm64ec"]
            repro = ["/Brepro"] if tool == "lib.exe" else []
            p = subprocess.run([exe, "/nologo", "/out:out.lib"] + repro + extra + objs,
                               cwd=d, capture_output=True, text=True, timeout=120)
            if p.returncode != 0:
                line.append(f"{tool}: fails ({p.returncode}) {(p.stdout + p.stderr).strip()[:160]}")
                continue
            with open(os.path.join(d, "out.lib"), "rb") as f:
                files, tables = members_of(f.read())
            place = {off: i for i, (_, off) in enumerate(files)}
            order = [n for n, _ in files]
            got = []
            for t in ("first", "second", "ec"):
                if t not in tables:
                    continue
                if t == "ec":
                    hits = [i - 1 for nm, i in tables[t] if nm.lstrip(b"_") == b"A"]
                else:
                    hits = [place[o] for nm, o in tables[t] if nm.lstrip(b"_") == b"A"]
                got.append(f"{t}={hits}")
            line.append(f"{tool}: archive {order}; A -> {' '.join(got)}"
                        + (f" [{(p.stdout + p.stderr).strip()[:120]}]" if (p.stdout + p.stderr).strip() else ""))
        print(f"{case}:\n  " + "\n  ".join(line))
    if not a.work:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
