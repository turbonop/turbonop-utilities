"""How often `previous` would fold a library afresh because every giver of
one of its synthesized members was recompiled at once, over a window of
LLVM's history; and what grouping rules would avoid it, at what saving.

    python orphans.py LIBDIR DEPS SRC REV COUNT

LIBDIR: turbolib's libraries (folded afresh), DEPS: `ninja -t deps` of
the build, SRC: the LLVM checkout (git), REV and COUNT: the window (the
first-parent commits before REV, inclusive).
"""
import collections
import os
import re
import subprocess
import sys

libdir, deps_path, src, rev, count = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])


def members(path):
    data = open(path, "rb").read()
    out, longn, pos = [], b"", 8
    while pos + 60 <= len(data):
        name = data[pos:pos + 16].decode("latin-1").rstrip()
        size = int(data[pos + 48:pos + 58])
        body = data[pos + 60:pos + 60 + size]
        if name == "//":
            longn = body
        elif name.startswith("/") and name[1:].strip().isdigit():
            o = int(name[1:])
            out.append((longn[o:longn.index(b"\0", o)].decode("latin-1"), body))
        elif name not in ("/", "//"):
            out.append((name.rstrip("/"), body))
        pos += 60 + size + (size & 1)
    return out


def undefined_and_defined(b):
    """The external names a COFF object refers to without defining, and
    those it defines (regular objects; big ones by their header)."""
    import struct
    machine, nsec = struct.unpack_from("<HH", b, 0)
    if machine == 0 and nsec == 0xFFFF:
        symptr, nsym = struct.unpack_from("<II", b, 48)
        size = 20
        sec_of = lambda s: struct.unpack_from("<i", b, s + 12)[0]
        cls_of = lambda s: b[s + 18]
        aux_of = lambda s: b[s + 19]
    else:
        symptr, nsym = struct.unpack_from("<II", b, 8)
        size = 18
        sec_of = lambda s: struct.unpack_from("<h", b, s + 12)[0]
        cls_of = lambda s: b[s + 16]
        aux_of = lambda s: b[s + 17]
    strtab = symptr + nsym * size
    und, dfn = set(), set()
    i = 0
    while i < nsym:
        s = symptr + i * size
        raw = b[s:s + 8]
        if raw[:4] == b"\0\0\0\0":
            o = struct.unpack_from("<I", raw, 4)[0]
            name = b[strtab + o:b.index(b"\0", strtab + o)]
        else:
            name = raw.rstrip(b"\0")
        if cls_of(s) == 2:
            (dfn if sec_of(s) != 0 else und).add(name)
        i += 1 + aux_of(s)
    return und, dfn


def norm(p):
    return p.replace("\\", "/").lower()


def source_of(obj):
    o = norm(obj)
    m = re.match(r"(.*)/cmakefiles/[^/]+\.dir/(.*)\.obj$", o)
    return f"llvm/{m.group(1)}/{m.group(2)}" if m else None


# The build's dependencies: object -> files (repository paths).
deps = collections.defaultdict(set)
cur = None
for line in open(deps_path, encoding="utf-8", errors="replace"):
    if not line.startswith(" ") and ": #deps" in line:
        cur = norm(line.split(": #deps")[0])
    elif line.startswith("    ") and cur:
        d = norm(line.strip())
        if d.startswith("../src/"):
            deps[cur].add(d[len("../src/"):])

# Each library: its members, its synthesized members' givers and sizes.
groups = []  # (library, synthesized member, givers (object paths), size)
lib_pch = {}
for lib in sorted(os.listdir(libdir)):
    if not (lib.startswith("LLVM") and lib.endswith(".lib")):
        continue
    ms = members(os.path.join(libdir, lib))
    anchors = {}
    for name, body in ms:
        base = name.replace("\\", "/").split("/")[-1]
        if base.startswith("turbolib") and not base.startswith(("turbolib-types", "turbolib-state")):
            try:
                _, dfn = undefined_and_defined(body)
            except Exception:
                continue
            for n in dfn:
                if n.startswith(b"__turbolib$anchor$"):
                    anchors[n] = (base, len(body))
        if "cmake_pch" in base and lib not in lib_pch:
            lib_pch[lib] = norm(name)
    givers = collections.defaultdict(list)
    for name, body in ms:
        base = name.replace("\\", "/").split("/")[-1]
        if base.startswith("turbolib") or "cmake_pch" in base:
            continue
        try:
            und, _ = undefined_and_defined(body)
        except Exception:
            continue
        for n in und:
            if n in anchors:
                givers[n].append(norm(name))
    for a, (base, size) in anchors.items():
        groups.append((lib, base, givers.get(a, []), size))

# Each object's files: its own dependencies and its library's PCH's.
def pch_deps(lib):
    p = lib_pch.get(lib)
    if not p:
        return set()
    key = p
    for k in deps:
        if k.endswith(p.split(":/")[-1].lstrip("/")) or k == p:
            return deps[k]
    m = re.search(r"(lib/.*cmake_pch\.cxx\.obj)", p.replace("/./", "/"))
    return deps.get(m.group(1), set()) if m else set()


files_of = {}
for lib, base, gs, size in groups:
    extra = pch_deps(lib)
    for g in gs:
        if g not in files_of:
            s = source_of(g)
            files_of[g] = deps.get(g, set()) | extra | ({s} if s else set())

# The window's commits and the files each changed.
log = subprocess.run(["git", "-C", src, "log", "--first-parent", "--name-only",
                      "--format=@%H", f"-n{count}", rev], capture_output=True, text=True,
                     errors="replace").stdout
commits = []
for chunk in log.split("@")[1:]:
    lines = chunk.strip().splitlines()
    commits.append((lines[0], {norm(l) for l in lines[1:] if l.strip()}))

# For each commit: the groups every giver of which is recompiled.
orphaned = collections.Counter()
events = collections.Counter()  # library -> commits that orphan one of its groups
touched_commits = 0
for h, changed in commits:
    hit_libs = set()
    for i, (lib, base, gs, size) in enumerate(groups):
        if gs and all(files_of[g] & changed for g in gs):
            orphaned[i] += 1
            hit_libs.add(lib)
    if hit_libs:
        touched_commits += 1
    for lib in hit_libs:
        events[lib] += 1

saving = lambda i: groups[i][3] * max(len(groups[i][2]) - 1, 0)
total = sum(saving(i) for i in range(len(groups)))
print(f"{len(groups)} synthesized members, estimated saving {total >> 20} MiB; "
      f"{len(commits)} commits, {touched_commits} orphan at least one (a fresh fold)")
print("libraries by commits that orphan one of their members:")
for lib, n in events.most_common(12):
    print(f"   {lib:32} {n}")


def evaluate(name, drop):
    kept = [i for i in range(len(groups)) if not drop(i)]
    lost = sum(saving(i) for i in range(len(groups)) if drop(i))
    hits = 0
    for h, changed in commits:
        if any(groups[i][2] and all(files_of[g] & changed for g in groups[i][2]) for i in kept):
            hits += 1
    print(f"{name:44} commits orphaning: {hits:4} of {len(commits)}; "
          f"saving lost {lost >> 20} MiB of {total >> 20} ({100 * lost / max(total, 1):.1f}%)")


def dirs(gs):
    return {g.rsplit("/", 1)[0] for g in gs}


evaluate("as made (no rule)", lambda i: False)
for k in (2, 3, 4, 6, 8):
    evaluate(f"givers >= {k}", lambda i, k=k: len(groups[i][2]) < k)
evaluate("givers in >= 2 directories", lambda i: len(dirs(groups[i][2])) < 2)
evaluate("oracle: never orphaned in the window", lambda i: orphaned[i] > 0)

# Per orphaning commit: how many of the libraries' objects it recompiles
# (link.exe links opt in full anyway past about 30.5% of its 1,426
# modules: "too many modules have changed").
lib_objects = {o for o in deps if "/cmakefiles/llvm" in o and o.endswith(".obj")
               and "cmake_pch" not in o}
all_files = {}
for o in lib_objects:
    s = source_of(o)
    all_files[o] = deps.get(o, set()) | ({s} if s else set())
pch_all = set()
for lib in lib_pch:
    pch_all |= pch_deps(lib)
print(f"\norphaning commits: objects recompiled (of {len(lib_objects)}), A in full anyway past 435")
free = costly = 0
for h, changed in commits:
    hit = [i for i in range(len(groups))
           if groups[i][2] and all(files_of[g] & changed for g in groups[i][2])]
    if not hit:
        continue
    n = sum(1 for o in lib_objects if all_files[o] & changed or (pch_all & changed))
    full = n > 435
    free += full
    costly += not full
    libs = sorted({groups[i][0] for i in hit})
    print(f"   {h[:12]} recompiles {n:5}{' (A in full too)' if full else ''}; orphans {len(hit)} in {', '.join(l[4:-4] for l in libs)[:90]}")
print(f"orphaning commits where A links in full anyway: {free}; where A relinks incrementally: {costly}")

# The rules again, counting only the commits where A relinks incrementally
# (the ones a fresh fold costs).
narrow = []
for h, changed in commits:
    n = sum(1 for o in lib_objects if all_files[o] & changed or (pch_all & changed))
    if n <= 435:
        narrow.append((h, changed))
lib_size = collections.Counter(lib for lib, _, _, _ in groups)
members_in = {}
for lib in os.listdir(libdir):
    if lib.startswith("LLVM") and lib.endswith(".lib"):
        members_in[lib] = sum(1 for n, _ in members(os.path.join(libdir, lib))
                              if n.endswith(".obj") and not n.replace("\\", "/").split("/")[-1].startswith("turbolib"))


def evaluate_narrow(name, drop):
    kept = [i for i in range(len(groups)) if not drop(i)]
    lost = sum(saving(i) for i in range(len(groups)) if drop(i))
    hits = sum(1 for h, changed in narrow
               if any(groups[i][2] and all(files_of[g] & changed for g in groups[i][2]) for i in kept))
    print(f"{name:52} costly commits: {hits:3} of {len(narrow)}; saving lost {100 * lost / max(total, 1):5.1f}%")


print(f"\nrules over the {len(narrow)} commits where A relinks incrementally:")
evaluate_narrow("as made", lambda i: False)
for k in (3, 4, 5, 6, 8, 12, 16):
    evaluate_narrow(f"givers >= {k}", lambda i, k=k: len(groups[i][2]) < k)
for f in (5, 10, 20, 30):
    evaluate_narrow(f"givers >= {f}% of the library's members",
                    lambda i, f=f: len(groups[i][2]) * 100 < f * members_in.get(groups[i][0], 1))
for k, f in ((3, 5), (4, 10), (3, 10)):
    evaluate_narrow(f"givers >= {k} and >= {f}%",
                    lambda i, k=k, f=f: len(groups[i][2]) < k or len(groups[i][2]) * 100 < f * members_in.get(groups[i][0], 1))
