"""Which library members a link loads, compared between two links of the
same program: one against lib.exe's libraries, one against turbonop-lib's
(folded) libraries of the same inputs. Under --pull=preserve turbonop-lib keeps
the archive index, so the two must load the same members in the same
order; under --pull=relaxed a synthesized member takes the index entries
of the names it holds, and a member a link loaded only for such a name no
longer loads (with it, its initializers). This measures what changes.

    python loads.py compare <a.log> <b.log> [--json FILE]
    python loads.py link <a lib dir> <b lib dir> <out dir> [--cwd DIR]
                    [--linker link|lld-link] [--fast] -- <link command...>
    python loads.py ninja <build dir> <a lib dir> <b lib dir> <out dir>
                    [-j N] [--fast] [--linker link|lld-link]
                    [--json FILE] (--all | <target>...)
    python loads.py fold <source lib dir> <out dir> --turbonop-lib EXE [-j N]
                    [--threads N] -- <turbonop-lib option>...

`compare` reads two /VERBOSE logs of one link (link.exe's `/VERBOSE`, or
lld-link's `/verbose`: its "Loaded <lib>(<member>) for <symbol>" lines) and
compares the original library members each loaded, by library file name
(any directory) and member name, leaving out turbonop-lib's synthesized members
(`turbonop-lib<n>-<tag>.obj`, `turbonop-lib-types-<hash>.obj`, and, of libraries
folded before 2026-11-28, `turbonop-lib<n>.obj`):

- the set: each member one link loads and the other doesn't, with why the
  link that loads it does (link.exe: the symbol it was found for and the
  inputs that referred to it; lld-link: the symbol);
- the order: which determines the order of C++ dynamic initializers across
  members. The members both load are compared in the order each loaded
  them; those outside the longest common subsequence are listed as moved.

It exits with 1 if the links differ.

`link` runs one link both ways, with /VERBOSE (link.exe) or /verbose
(lld-link): the command (words, or one @response file) as the build ran it,
in --cwd (default: here). Each argument naming a .lib that <a lib dir> has
(by file name, the build's own path or any other) names <a lib dir>'s copy
in the first link and <b lib dir>'s in the second; /OUT, /PDB, /IMPLIB, and
/ILK go to <out dir>/a and <out dir>/b, and /MANIFESTFILE too. --fast links
with /DEBUG:NONE, /INCREMENTAL:NO, and /OPT:NOREF,NOICF, in place of the
command's own: which members load doesn't depend on them (symbol
resolution comes first), and without them a Debug clang's link and its
/VERBOSE log (400 MB, most of it what /OPT:REF discarded) are a fraction.
Then `compare`.

`ninja` takes the links of a CMake Ninja build: each target's link command
from build.ninja and its rule (link.exe, or lld-link, as the build has it;
--linker overrides), its response file's contents included, run in the
build directory, -j N at a time (default 4). It writes each link's logs to
<out dir>/<target>/, and prints a line per program: identical, or what
differs and why; --json writes all of it. --all takes every executable and
DLL the build links.

`fold` makes folded copies of every library under <source lib dir> (the
same relative paths, in <out dir>) with turbonop-lib's `lib` personality
(`turbonop-lib lib /OUT:<copy> <library> /TURBONOP:<option>...`), -j N at a
time (default 4), each with --threads threads (default 4), at below-normal
priority, and writes each one's output (its stats) beside its copy
(`<name>.lib.txt`). A library whose fold fails is reported and its copy
left out.

Every link and fold has a timeout (--timeout, seconds; default 3600).
"""
import argparse
import concurrent.futures
import difflib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

TIMEOUT = 3600
# turbonop-lib's synthesized members: `turbonop-lib<n>-<tag>.obj` (and, folded
# before 2026-11-28, `turbonop-lib<n>.obj`), and precompiled-types members.
SYNTHESIZED = re.compile(r"^turbonop-lib(\d+(-[0-9A-Za-z_$]+)?|-types-[0-9a-f]+)\.obj$", re.I)


def is_synthesized(member):
    return bool(SYNTHESIZED.match(os.path.basename(member.replace("\\", "/"))))


# ---------------------------------------------------------------- logs


class Load:
    """One member a link loaded: its library (file name, lowercase), its
    name (as the archive has it), and why: the symbol it was found for and
    what referred to it."""

    def __init__(self, library, member, symbol, referrers):
        self.library = library
        self.member = member
        self.symbol = symbol
        self.referrers = referrers

    @property
    def key(self):
        return (self.library, self.member.lower())

    def __str__(self):
        return f"{self.library}({self.member})"

    def why(self):
        refs = ", ".join(self.referrers[:3]) + (", ..." if len(self.referrers) > 3 else "")
        out = f"for {self.symbol}" if self.symbol else "(why not logged)"
        return out + (f", referred to by {refs}" if refs else "")


LOADED = re.compile(r"^\s*Loaded (.+?)\((.+)\)\s*$")
# lld-link /verbose: "lld-link: Loaded lib.lib(member.obj) for symbol".
LLD_LOADED = re.compile(r"^(?:\S*lld-link(?:\.exe)?: )?Loaded (.+?)\((.+?)\) for (.+)$")
FOUND = re.compile(r'^\s*Found (?:"[^"]*" \((.+)\)|(\S.*))\s*$')
REFERENCED = re.compile(r"^\s*Referenced in (.+?)\s*$")


def library_name(path):
    return os.path.basename(path.replace("\\", "/")).lower()


def read_log(path):
    """The members a /VERBOSE log says its link loaded, in order (each
    once: its first load)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    loads, seen = [], set()
    symbol, referrers = None, []
    for line in lines:
        # (link.exe's "Loaded" lines are indented and say nothing more.)
        m = LLD_LOADED.match(line)
        if m:
            load = Load(library_name(m.group(1)), m.group(2), m.group(3).strip(), [])
        else:
            m = FOUND.match(line)
            if m:
                symbol, referrers = (m.group(1) or m.group(2)).strip(), []
                continue
            m = REFERENCED.match(line)
            if m:
                referrers.append(m.group(1))
                continue
            m = LOADED.match(line)
            if not m:
                continue
            load = Load(library_name(m.group(1)), m.group(2), symbol, list(referrers))
        if load.key not in seen:
            seen.add(load.key)
            loads.append(load)
    return loads


def compare_loads(a, b):
    """What differs between two links' loads (lists of Load): a dict."""
    a = [x for x in a if not is_synthesized(x.member)]
    b = [x for x in b if not is_synthesized(x.member)]
    ka = {x.key: x for x in a}
    kb = {x.key: x for x in b}
    only_a = [x for x in a if x.key not in kb]
    only_b = [x for x in b if x.key not in ka]
    order_a = [x.key for x in a if x.key in kb]
    order_b = [x.key for x in b if x.key in ka]
    moved = []
    if order_a != order_b:
        sm = difflib.SequenceMatcher(None, order_a, order_b, autojunk=False)
        common = set()
        for block in sm.get_matching_blocks():
            common.update(order_a[block.a:block.a + block.size])
        moved = [ka[k] for k in order_a if k not in common]
    return {
        # (A /VERBOSE log of a link that searched libraries lists what it
        # loaded; one that lists nothing isn't one.)
        "logged": bool(a or b),
        "a": len(a),
        "b": len(b),
        "only_a": [{"member": str(x), "why": x.why()} for x in only_a],
        "only_b": [{"member": str(x), "why": x.why()} for x in only_b],
        "same_order": order_a == order_b,
        "moved": [{"member": str(x), "a_place": order_a.index(x.key),
                   "b_place": order_b.index(x.key)} for x in moved],
        "identical": bool(a or b) and not only_a and not only_b and order_a == order_b,
    }


def describe(result):
    """Lines describing a comparison."""
    if not result["logged"]:
        return ["neither log lists a member loaded (not /VERBOSE logs, or the links failed)"]
    if result["identical"]:
        return [f"identical: the same {result['a']} original members, in the same order"]
    out = [f"differ: {result['a']} original members loaded in a, {result['b']} in b; "
           f"{len(result['only_a'])} only in a, {len(result['only_b'])} only in b; "
           f"order {'the same' if result['same_order'] else 'differs'}"
           + (f" ({len(result['moved'])} moved)" if result["moved"] else "")]
    for x in result["only_a"]:
        out.append(f"  only in a: {x['member']}: {x['why']}")
    for x in result["only_b"]:
        out.append(f"  only in b: {x['member']}: {x['why']}")
    for x in result["moved"]:
        out.append(f"  moved: {x['member']}: place {x['a_place']} in a, {x['b_place']} in b")
    return out


# ---------------------------------------------------------------- links


def response_words(text):
    """A response file's words, as link.exe splits them (whitespace, with
    double quotes grouping)."""
    return [w.replace('"', "") for w in re.findall(r'(?:[^\s"]+|"[^"]*")+', text)]


def expand(words, cwd):
    out = []
    for w in words:
        if w.startswith("@") and os.path.isfile(os.path.join(cwd, w[1:])):
            with open(os.path.join(cwd, w[1:]), encoding="utf-8", errors="replace") as f:
                out.extend(expand(response_words(f.read()), cwd))
        else:
            out.append(w)
    return out


def library_index(directory):
    """The .lib files under `directory`, by file name (lowercase)."""
    index = {}
    for root, _, files in os.walk(directory):
        for f in files:
            if f.lower().endswith(".lib"):
                name = f.lower()
                if name in index:
                    raise SystemExit(f"{directory}: two libraries named {f}")
                index[name] = os.path.join(root, f)
    return index


OUTPUT_OPTIONS = ("out", "pdb", "implib", "ilk", "manifestfile", "pdbaltpath", "map")


def rewrite(words, libs, out_dir, fast, verbose_flag):
    """The link's words with `libs`' libraries, outputs in `out_dir`, and
    /VERBOSE."""
    out = []
    for w in words:
        lower = w.lower()
        option = re.match(r"^[/-]([a-z]+)(?::(.*))?$", w, re.I)
        if option and option.group(1).lower() in OUTPUT_OPTIONS and option.group(2):
            name = option.group(1)
            out.append(f"/{name}:{os.path.join(out_dir, os.path.basename(option.group(2)))}")
            continue
        if fast and option and option.group(1).lower() == "debug":
            continue
        if fast and option and option.group(1).lower() in ("incremental", "opt"):
            continue
        if option and option.group(1).lower() == "verbose":
            continue
        if lower.endswith(".lib") and not option and library_name(w) in libs:
            out.append(libs[library_name(w)])
            continue
        out.append(w)
    if fast:
        out += ["/DEBUG:NONE", "/INCREMENTAL:NO", "/OPT:NOREF", "/OPT:NOICF"]
    out.append(verbose_flag)
    return out


def run_link(linker, words, cwd, log, timeout):
    """Runs a link (through a response file, for long command lines) and
    writes its output to `log`; its exit code."""
    rsp = log + ".rsp"
    with open(rsp, "w", encoding="utf-8") as f:
        f.write("\n".join(f'"{w}"' if " " in w else w for w in words))
    with open(log, "w", encoding="utf-8", errors="replace") as f:
        try:
            p = subprocess.run([linker, f"@{rsp}"], cwd=cwd, stdout=f, stderr=subprocess.STDOUT,
                               timeout=timeout, creationflags=below_normal())
            return p.returncode
        except subprocess.TimeoutExpired:
            f.write(f"\nloads.py: timed out after {timeout} s\n")
            return -1


def below_normal():
    return getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0) | getattr(
        subprocess, "CREATE_NO_WINDOW", 0)


def link_both(linker, words, cwd, a_libs, b_libs, out_dir, fast, timeout):
    """Links `words` against both sets of libraries; the comparison."""
    lld = "lld" in os.path.basename(linker).lower()
    # (Not /VERBOSE:LIB, which lists the libraries searched alone, without
    # what each search found and loaded.)
    verbose = "/verbose" if lld else "/VERBOSE"
    result = {}
    loads = []
    for side, libs in (("a", a_libs), ("b", b_libs)):
        d = os.path.join(out_dir, side)
        os.makedirs(d, exist_ok=True)
        log = os.path.join(d, "link.log")
        code = run_link(linker, rewrite(words, libs, d, fast, verbose), cwd, log, timeout)
        result[f"{side}_exit"] = code
        loads.append(read_log(log))
    result.update(compare_loads(*loads))
    if result["a_exit"] != 0 or result["b_exit"] != 0:
        result["identical"] = False
    return result


# ---------------------------------------------------------------- ninja


def ninja_links(build_dir):
    """Each link's (target, linker, words) in build.ninja (with rules.ninja):
    the executables and DLLs, CMake's way (`cmake -E vs_link_exe` or
    `vs_link_dll` ... `-- <linker> ...`)."""
    def text(name):
        with open(os.path.join(build_dir, name), encoding="utf-8", errors="replace") as f:
            return f.read()
    rules = {}
    for path in ("CMakeFiles/rules.ninja",):
        cur = None
        for line in text(path).splitlines():
            if line.startswith("rule "):
                cur = line[5:].strip()
                rules[cur] = {}
            elif cur and line.startswith("  ") and " = " in line:
                k, _, v = line.strip().partition(" = ")
                rules[cur][k] = v
            elif not line.strip():
                cur = None
    links = {}
    lines = text("build.ninja").replace("$\n", "").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        m = re.match(r"^build (\S+): (\S+) (.*)$", line)
        if not m or "_LINKER__" not in m.group(2):
            continue
        target, rule, rest = m.group(1).replace("$:", ":"), m.group(2), m.group(3)
        if not target.lower().endswith((".exe", ".dll")):
            continue
        ins = rest.split(" | ")[0].split(" || ")[0].split()
        variables = {"in": " ".join(ins), "in_newline": "\n".join(ins)}
        while i < len(lines) and lines[i].startswith("  "):
            k, _, v = lines[i].strip().partition(" = ")
            variables[k] = v
            i += 1
        r = rules.get(rule, {})
        command = r.get("command", "")
        if "-- " not in command:
            continue
        command = command.split("-- ", 1)[1]
        command = re.sub(r"&&.*$", "", command).strip().rstrip('"')
        rsp = r.get("rspfile_content")

        def subst(s):
            return re.sub(r"\$(\w+)", lambda x: variables.get(x.group(1), ""), s)
        words = shlex.split(subst(command).replace("\\", "\\\\"), posix=True)
        words = [w for w in words if w]
        if rsp is not None:
            body = response_words(subst(rsp))
            words = [w2 for w in words for w2 in (body if w.startswith("@") else [w])]
        links[target.replace("\\", "/")] = (words[0], words[1:])
    return links


def cmd_ninja(a):
    build = os.path.abspath(a.build)
    links = ninja_links(build)
    targets = sorted(links) if a.all else [t.replace("\\", "/") for t in a.targets]
    a_libs, b_libs = library_index(a.a_libs), library_index(a.b_libs)
    os.makedirs(a.out, exist_ok=True)
    results = {}

    def one(t):
        if t not in links:
            return t, {"error": "no such link in build.ninja", "identical": False}
        linker, words = links[t]
        if a.linker:
            linker = shutil.which(a.linker) or a.linker
        d = os.path.join(os.path.abspath(a.out), re.sub(r"[\\/:]", "_", t))
        return t, link_both(linker, words, build, a_libs, b_libs, d, a.fast, a.timeout)

    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        for t, r in pool.map(one, targets):
            results[t] = r
            if "error" in r:
                print(f"{t}: {r['error']}", flush=True)
                continue
            exits = "" if r["a_exit"] == 0 and r["b_exit"] == 0 else \
                f" (link exit codes {r['a_exit']}, {r['b_exit']})"
            lines = describe(r)
            print(f"{t}: {lines[0]}{exits}", flush=True)
            for line in lines[1:]:
                print(f"{t}: {line}", flush=True)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1)
    differ = [t for t, r in results.items() if not r.get("identical")]
    print(f"{len(results) - len(differ)} of {len(results)} programs identical")
    return 1 if differ else 0


def cmd_link(a):
    words = expand(a.command, a.cwd)
    linker = words[0] if words and words[0].lower().endswith(".exe") else (a.linker or "link.exe")
    if words and words[0].lower().endswith(".exe"):
        words = words[1:]
    if a.linker:
        linker = a.linker
    linker = shutil.which(linker) or linker
    r = link_both(linker, words, os.path.abspath(a.cwd), library_index(a.a_libs),
                  library_index(a.b_libs), os.path.abspath(a.out), a.fast, a.timeout)
    for line in describe(r):
        print(line)
    return 0 if r["identical"] else 1


def cmd_compare(a):
    r = compare_loads(read_log(a.a), read_log(a.b))
    for line in describe(r):
        print(line)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(r, f, indent=1)
    return 0 if r["identical"] else 1


# ---------------------------------------------------------------- fold


def cmd_fold(a):
    src, dst = os.path.abspath(a.source), os.path.abspath(a.out)
    libs = []
    for root, _, files in os.walk(src):
        libs += [os.path.join(root, f) for f in files if f.lower().endswith(".lib")]
    libs.sort(key=lambda p: -os.path.getsize(p))
    options = [f"/TURBONOP:{o}" for o in a.options] + [f"/TURBONOP:threads={a.threads}"]

    def one(lib):
        out = os.path.join(dst, os.path.relpath(lib, src))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        args = [a.turbonop_lib, "lib", "/nologo", f"/OUT:{out}", lib] + options
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=a.timeout,
                               creationflags=below_normal())
            text, code = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            text, code = f"timed out after {a.timeout} s", -1
        with open(out + ".txt", "w", encoding="utf-8") as f:
            f.write(text)
        if code != 0 and os.path.exists(out):
            os.remove(out)
        return lib, code, text

    failed = 0
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        for lib, code, text in pool.map(one, libs):
            if code != 0:
                failed += 1
                print(f"{lib}: exit {code}: {text.strip().splitlines()[-1:] or ''}", flush=True)
            elif "warning" in text:
                print(f"{lib}: {[l for l in text.splitlines() if 'warning' in l][:1]}", flush=True)
    print(f"{len(libs) - failed} of {len(libs)} libraries folded into {dst}")
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command_name", required=True)
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--json")
    c.set_defaults(func=cmd_compare)
    lk = sub.add_parser("link")
    lk.add_argument("a_libs")
    lk.add_argument("b_libs")
    lk.add_argument("out")
    lk.add_argument("--cwd", default=".")
    lk.add_argument("--linker")
    lk.add_argument("--fast", action="store_true")
    lk.add_argument("--timeout", type=int, default=TIMEOUT)
    lk.add_argument("command", nargs=argparse.REMAINDER)
    lk.set_defaults(func=cmd_link)
    n = sub.add_parser("ninja")
    n.add_argument("build")
    n.add_argument("a_libs")
    n.add_argument("b_libs")
    n.add_argument("out")
    n.add_argument("-j", "--jobs", type=int, default=4)
    n.add_argument("--fast", action="store_true")
    n.add_argument("--linker")
    n.add_argument("--json")
    n.add_argument("--all", action="store_true")
    n.add_argument("--timeout", type=int, default=TIMEOUT)
    n.add_argument("targets", nargs="*")
    n.set_defaults(func=cmd_ninja)
    f = sub.add_parser("fold")
    f.add_argument("source")
    f.add_argument("out")
    f.add_argument("--turbonop-lib", required=True)
    f.add_argument("-j", "--jobs", type=int, default=4)
    f.add_argument("--threads", type=int, default=4)
    f.add_argument("--timeout", type=int, default=TIMEOUT)
    f.add_argument("options", nargs="*")
    f.set_defaults(func=cmd_fold)
    a = ap.parse_args()
    if getattr(a, "command", None) and a.command[:1] == ["--"]:
        a.command = a.command[1:]
    sys.exit(a.func(a))


if __name__ == "__main__":
    main()
