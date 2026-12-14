#!/usr/bin/env python3
"""Clean-room evidence for docs/clean-room/ar-commands.md.

Runs every experiment cited by the specification (experiment IDs "E-...")
against GNU ar/ranlib 2.46 and llvm-ar/llvm-ranlib (LLVM 24), and checks
stdout, stderr, exit status and resulting files against the values the
specification states.  Exits non-zero on any mismatch.

Run inside WSL (Ubuntu 26.04):

    python3 command_experiments.py [--llvm-bin DIR] [--gnu-ar PATH] [--gnu-ranlib PATH]
                                   [-k SUBSTRING] [-v]

--gnu-ar and --gnu-ranlib (and --llvm-bin's llvm-ar) can name another
implementation to run the same experiments against (compare.py does).

Only the binaries are observed; no tool source is consulted.  Each
experiment works in a fresh directory below a temporary directory that
this script creates and removes.
"""

import argparse
import calendar
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

# --------------------------------------------------------------------------
# Tool locations and invocation
# --------------------------------------------------------------------------

GNU_AR = shutil.which("ar") or "/usr/bin/ar"
GNU_RANLIB = shutil.which("ranlib") or "/usr/bin/ranlib"
GCC = shutil.which("gcc") or "/usr/bin/gcc"
NM = shutil.which("nm") or "/usr/bin/nm"
LLVM_BIN = os.path.expanduser("~/tlcorpus/build-release/bin")

# argv[0] used for each tool.  Both tool families print argv[0] verbatim as
# the program-name prefix of their diagnostics (E-NAME-*).
ARGV0 = {"gnu-ar": "ar", "gnu-ranlib": "ranlib",
         "llvm-ar": "llvm-ar", "llvm-ranlib": "llvm-ranlib"}


def executable(tool):
    if tool == "gnu-ar":
        return GNU_AR
    if tool == "gnu-ranlib":
        return GNU_RANLIB
    # llvm-ranlib is the llvm-ar binary started under a name containing
    # "ranlib" (llvm-ar.cpp: llvm_ar_main).
    return os.path.join(LLVM_BIN, "llvm-ar")


BASE_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC",
            "HOME": os.environ.get("HOME", "/tmp")}

UID = os.getuid()
GID = os.getgid()

# --------------------------------------------------------------------------
# The real tools' texts (cited by the specification). GNU's are GPL-licensed
# text, so they're identified by the SHA-256 of what the tool printed, never
# held here; LLVM's (Apache-2.0 with LLVM exception) are quoted.
# --------------------------------------------------------------------------

import hashlib

# GNU ar's and ranlib's help (without the "Report bugs" line) and version
# texts, by program name as given (argv[0]).
GNU_TEXT_SHA256 = {
    ("ar-help", "ar"): "190d43873fa6e77a1fa6bf116fe129795fe438de6bb92b38ebcc7e858e6415ac",
    ("ar-help", "/usr/bin/ar"): "205ad8d8d1ed5064430c1651df46df1d779dceef27ad13ec9e2f526374ed4cc2",
    ("ranlib-help", "ranlib"): "207b972f55937324a4cb6c72b1927b0304c113d6def73a4375f93914b9a65671",
    ("ar-version", "ar"): "43f5d0d9d22ba26ea2f3bf7843526d9397252213091aed88da1d21894008536e",
    ("ranlib-version", "ranlib"): "0042fe86c94a733de9160925b6753855cf244855e0831d9be978e68ef287e7f0",
}

GNU_REPORT_BUGS = "Report bugs to <https://sourceware.org/bugzilla/>\n"


class Text:
    """An expected text: literal strings and named texts in a row, matched
    in order. A named text (kind, prog) is GNU's, by hash, or with
    --turbonop-lib, turbonop-lib's own, which begins with the prefix
    turbonop_lib_prefix(kind, prog) and ends with a newline (turbonop-lib's tests
    check its exact texts)."""

    def __init__(self, parts):
        self.parts = parts

    def __add__(self, other):
        return Text(self.parts + (other.parts if isinstance(other, Text) else [other]))

    def __radd__(self, other):
        return Text([other] + self.parts)

    def matches(self, text):
        return self._match(self.parts, text)

    def _match(self, parts, text):
        if not parts:
            return text == ""
        first, rest = parts[0], parts[1:]
        if isinstance(first, str):
            return text.startswith(first) and self._match(rest, text[len(first):])
        # A named text: try each end that leaves the rest matching.
        for end in range(len(text), 0, -1):
            if text[end - 1] == "\n" and named_matches(first, text[:end]) and self._match(rest, text[end:]):
                return True
        return False

    def __repr__(self):
        return f"Text({self.parts!r})"


def turbonop_lib_prefix(kind, prog):
    return {
        "ar-help": f"Usage: {prog} [-]<operation>[modifiers] ",
        "ranlib-help": f"Usage: {prog} [options] archive...\n",
        "llvm-ar-help": f"Usage: {prog} [options] [-]<operation>[modifiers] ",
        "llvm-ranlib-help": f"Usage: {prog} [options] archive...\n",
    }[kind]


def named_matches(named, text):
    kind, prog = named
    if TURBONOP_LIB:
        return text.startswith(turbonop_lib_prefix(kind, prog))
    return hashlib.sha256(text.encode()).hexdigest() == GNU_TEXT_SHA256[(kind, prog)]


def report_bugs():
    """The line after GNU's help: GNU's, or with --turbonop-lib, turbonop-lib's,
    naming its issues."""
    if TURBONOP_LIB:
        return "Report bugs to <https://github.com/turbonop/turbonop-utilities/issues>\n"
    return GNU_REPORT_BUGS


def gnu_usage(p="ar"):
    """GNU ar's help, which its usage errors print too (H-G1)."""
    return Text([("ar-help", p)])


def gnu_ranlib_usage(p="ranlib"):
    """GNU ranlib's help (H-G2)."""
    return Text([("ranlib-help", p)])


LLVM_VERSION = ("LLVM (http://llvm.org/):\n"
                "  LLVM version 24.0.0git\n"
                "  Optimized build.\n")


class Hashed:
    """An expected text known by its SHA-256."""

    def __init__(self, sha256):
        self.sha256 = sha256

    def matches(self, text):
        return hashlib.sha256(text.encode()).hexdigest() == self.sha256

    def __repr__(self):
        return f"Hashed({self.sha256[:12]}...)"


def version(tool):
    """What `tool` (gnu-ar, gnu-ranlib, llvm-ar, llvm-ranlib) prints for its
    version: the real tool's text (H-G3, H-L3), or with --turbonop-lib,
    turbonop-lib's own banner, which it prints in their place."""
    if TURBONOP_LIB:
        what = "an archive indexer" if tool.endswith("ranlib") else "an archiver"
        name = {"gnu-ar": "GNU ar", "gnu-ranlib": "GNU ranlib"}.get(tool, tool)
        return Regex(r"turbonop-lib [0-9][0-9A-Za-z.+-]* \(TurboNOP\), "
                     + what + " compatible with " + name + r"\n")
    if tool.startswith("gnu-"):
        return Hashed(GNU_TEXT_SHA256[(tool[4:] + "-version", tool[4:])])
    return LLVM_VERSION

LLVM_AR_HELP = """\
OVERVIEW: LLVM Archiver

USAGE: {s} [options] [-]<operation>[modifiers] [relpos] [count] <archive> [files]
       {s} -M [< mri-script]

OPTIONS:
  --format              - archive format to create
    =default            -   default
    =gnu                -   gnu
    =darwin             -   darwin
    =bsd                -   bsd
    =bigarchive         -   big archive (AIX OS)
    =zos                -   zos archive (z/OS OS)
    =coff               -   coff
  --plugin=<string>     - ignored for compatibility
  -h --help             - display this help and exit
  --output              - the directory to extract archive members to
  --rsp-quoting         - quoting style for response files
    =posix              -   posix
    =windows            -   windows
  --thin                - create a thin archive
  --version             - print the version and exit
  -X{{32|64|32_64|any}}   - object mode (only for AIX OS)
  @<file>               - read options from <file>

OPERATIONS:
  d - delete [files] from the archive
  m - move [files] in the archive
  p - print contents of [files] found in the archive
  q - quick append [files] to the archive
  r - replace or insert [files] into the archive
  s - act as ranlib
  t - display list of files in archive
  x - extract [files] from the archive

MODIFIERS:
  [a] - put [files] after [relpos]
  [b] - put [files] before [relpos] (same as [i])
  [c] - do not warn if archive had to be created
  [D] - use zero for timestamps and uids/gids (default)
  [h] - display this help and exit
  [i] - put [files] before [relpos] (same as [b])
  [l] - ignored for compatibility
  [L] - add archive's contents
  [N] - use instance [count] of name
  [o] - preserve original dates
  [O] - display member offsets
  [P] - use full names when matching (implied for thin archives)
  [s] - create an archive index (cf. ranlib)
  [S] - do not build a symbol table
  [T] - deprecated, use --thin instead
  [u] - update only [files] newer than archive contents
  [U] - use actual timestamps and uids/gids
  [v] - be verbose about actions taken
  [V] - display the version and exit
"""

LLVM_RANLIB_HELP = """\
OVERVIEW: LLVM ranlib

Generate an index for archives

USAGE: {s} archive...

OPTIONS:
  -h --help             - Display available options
  -V --version          - Display the version of this program
  -D                    - Use zero for timestamps and uids/gids (default)
  -U                    - Use actual timestamps and uids/gids
  -X{{32|64|32_64|any}}   - Specify which archive symbol tables should be generated if they do not already exist (AIX OS only)
"""


def llvm_help(s="llvm-ar"):
    """llvm-ar's help (H-L1), or with --turbonop-lib, turbonop-lib's."""
    if TURBONOP_LIB:
        return Text([("llvm-ar-help", s)])
    return LLVM_AR_HELP.format(s=s)


def llvm_ranlib_help(s="llvm-ranlib"):
    """llvm-ranlib's help (H-L2), or with --turbonop-lib, turbonop-lib's."""
    if TURBONOP_LIB:
        return Text([("llvm-ranlib-help", s)])
    return LLVM_RANLIB_HELP.format(s=s)


# --------------------------------------------------------------------------
# Harness
# --------------------------------------------------------------------------

class Regex:
    """Expected value matched with re.fullmatch (DOTALL)."""

    def __init__(self, pattern):
        self.pattern = pattern

    def matches(self, text):
        return re.fullmatch(self.pattern, text, re.DOTALL) is not None

    def __repr__(self):
        return f"Regex({self.pattern!r})"


ANY = Regex(".*")

FAILURES = []
RESULTS = {}
VERBOSE = False
TURBONOP_LIB = False


class Mismatch(Exception):
    pass


# --------------------------------------------------------------------------
# turbonop-lib's wording of GNU's diagnostics. turbonop-lib's GNU personalities
# behave as GNU's tools do (statuses, streams, when they print) but word
# their messages as llvm-ar does (its format "PROG: error: MSG" and
# "PROG: warning: MSG", in an MRI script "PROG: error: script line N: MSG",
# and its phrases where it has them; docs/clean-room/ar-commands.md, 3.1).
# ours() maps what the real tools print to what turbonop-lib prints.
# --------------------------------------------------------------------------

# The strerror texts turbonop-lib prints (run::io_text).
STRERRORS = ("Operation not permitted|No such file or directory|Input/output error|"
             "Permission denied|Device or resource busy|File exists|Invalid cross-device link|"
             "Not a directory|Is a directory|Invalid argument|Too many open files|Text file busy|"
             "File too large|No space left on device|Read-only file system|File name too long|"
             "Too many levels of symbolic links")


def _ours_line(s, tool, prog, rc, line):
    """One line (without its newline) of a GNU tool's output, as turbonop-lib
    prints it: `prog` is argv[0], `rc` the exit status, `line` the MRI
    script line of the command the line's error is from (None outside a
    script)."""
    P = re.escape(prog)
    where = f"script line {line}: " if line is not None else ""
    ranlib = tool == "gnu-ranlib"

    def err(msg, who=prog):
        return f"{who}: error: {where}{msg}"

    def warn(msg, who=prog):
        return f"{who}: warning: {msg}"

    # GNU ranlib carries on after options it ignores: warnings.
    option = warn if ranlib else err

    def m(pattern):
        return re.fullmatch(pattern, s)

    # Standard output's.
    if g := m(r"Syntax error in archive script, line (\d+)"):
        return f"script line {g[1]}: syntax error"
    if g := m(r"Current open archive is (.*)"):
        return f"open archive: {g[1]}"
    if g := m(r"No member named `(.*)'"):
        return f"'{g[1]}' was not found"
    # Options (the name before a bad key letter is the argument before it).
    if g := m(r"(.*?): invalid option -- '(.)'"):
        return option(f"unknown option {g[2]}", g[1])
    if g := m(P + r": unrecognized option '(.*)'"):
        return option(f"unknown option {g[1]}")
    if g := m(P + r": option '--(.*)' requires an argument"):
        return option(f"--{g[1]} requires an argument")
    if g := m(P + r": option '--(.*)' doesn't allow an argument"):
        return option(f"--{g[1]} takes no value")
    if g := m(P + r": option requires an argument -- '(.)'"):
        return option(f"expected text for '{g[1]}' modifier")
    if g := m(P + r": option '--(.*)' is ambiguous; possibilities:((?: '--[^']*')+)"):
        names = ", ".join(re.findall(r"'(--[^']*)'", g[2]))
        return option(f"ambiguous option --{g[1]}: could be {names}")
    fixed = {
        "no operation specified": err("you must specify at least one of the operations"),
        "two different operation options specified": err("only one operation may be specified"),
        "`u' is only meaningful with the `r' option.":
            err("the 'u' modifier is only applicable to the 'r' operation"),
        "`N' is only meaningful with the `x' and `d' options.":
            err("the 'N' modifier can only be specified with the 'x' or 'd' operations"),
        "Value for `N' must be positive.": err("value for [count] must be positive"),
        "`u' modifier ignored since `D' is the default (see `U')":
            warn("the 'u' modifier has no effect with 'D', the default (see 'U')"),
        "`u' is not meaningful with the `D' option - replacement will always happen.":
            warn("the 'u' modifier has no effect with 'D': every file replaces its member"),
        "`x' cannot be used on thin archives.": err("extracting from a thin archive is not supported"),
        "error: @-file refers to a directory": err("a response file is a directory"),
        "error: too many @-files encountered": err("too many response files"),
        "no open output archive": err("no output archive has been opened"),
    }
    if s.startswith(prog + ": ") and s[len(prog) + 2:] in fixed:
        return fixed[s[len(prog) + 2:]]
    # Operations.
    if g := m(P + r": (.*): invalid bfd target"):
        return err(f"{g[1]}: unknown target")
    if g := m(P + r": '(.*)': No such file"):
        return err(f"unable to open '{g[1]}': No such file or directory")
    if g := m(P + r": (.*): no archive map to update"):
        return err(f"{g[1]}: no symbol index to update")
    if g := m(P + r": (.*): file format not recognized"):
        return err(f"{g[1]}: The file was not recognized as a valid object file")
    if g := m(P + r": Cannot convert existing thin library (.*) to normal format"):
        return err(f"cannot convert the thin archive {g[1]} to a regular one")
    if g := m(P + r": Cannot convert existing library (.*) to thin format"):
        return err(f"cannot convert the regular archive {g[1]} to a thin one")
    if g := m(r"no entry (.*) in archive"):
        return warn(f"'{g[1]}' was not found")
    if g := m(P + r": no entry (.*) in archive (.*)!"):
        return err(f"'{g[1]}' was not found in {g[2]}")
    if g := m(P + r": creating (.*)"):
        return warn(f"creating {g[1]}")
    # MRI scripts'.
    if g := m(P + r": Can't open input archive (.*)"):
        return err(f"could not open library {g[1]}")
    if g := m(P + r": can't open file (.*)"):
        return err(f"could not open {g[1]}")
    if g := m(P + r": can't find module file (.*)"):
        return err(f"'{g[1]}' was not found")
    if line is not None and (g := m(P + r": (.*): No such file or directory")):
        return err(f"could not open library {g[1]}: No such file or directory")
    # An archive that isn't there (status 9).
    if rc == 9 and (g := m(P + r": (.*): No such file or directory")):
        return err(f"unable to load '{g[1]}': No such file or directory")
    # Any other error: the prefix (an unprefixed one gets it too).
    if g := m(P + r": (?!error: |warning: )(.*)"):
        return err(g[1])
    if not s.startswith(prog + ": ") and (g := m(r"(.+): (" + STRERRORS + ")")):
        return err(f"{g[1]}: {g[2]}")
    return s


def ours(text, tool="gnu-ar", prog=None, rc=None, line=None):
    """What turbonop-lib prints where GNU's `tool` (gnu-ar or gnu-ranlib, run
    as `prog`, exiting with `rc`) prints `text`; `line` is the MRI script
    line its errors are from. A Text's literal strings are mapped, its
    named texts kept; other expectations (Regex, Hashed, None) are kept."""
    prog = prog or ARGV0[tool]
    if isinstance(text, Text):
        return Text([ours(p, tool, prog, rc, line) if isinstance(p, str) else p for p in text.parts])
    if not isinstance(text, str):
        return text
    return "\n".join(_ours_line(l, tool, prog, rc, line) if l else l for l in text.split("\n"))


def expected(text, tool, prog=None, rc=None, line=None):
    """`text`, a GNU tool's output as measured; with --turbonop-lib, turbonop-lib's
    for it (ours())."""
    if TURBONOP_LIB and tool.startswith("gnu-"):
        return ours(text, tool, prog, rc, line)
    return text


def _cmp(what, expected, actual, ctx):
    if expected is None:
        return
    ok = expected.matches(actual) if hasattr(expected, "matches") else expected == actual
    if not ok:
        if isinstance(expected, str) and isinstance(actual, str) and max(len(expected), len(actual)) > 300:
            i = next((k for k in range(min(len(expected), len(actual))) if expected[k] != actual[k]),
                     min(len(expected), len(actual)))
            raise Mismatch(f"{ctx}: {what} mismatch at offset {i}\n"
                           f"    expected: ...{expected[max(0, i - 60):i + 60]!r}\n"
                           f"    actual:   ...{actual[max(0, i - 60):i + 60]!r}")
        raise Mismatch(f"{ctx}: {what} mismatch\n    expected: {expected!r}\n    actual:   {actual!r}")


class Exp:
    def __init__(self, root, eid):
        self.eid = eid
        self.dir = os.path.join(root, eid)
        os.makedirs(self.dir)

    # -- files --------------------------------------------------------------
    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, data, mode=None, mtime=None):
        p = self.path(name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if isinstance(data, str):
            data = data.encode()
        with open(p, "wb") as f:
            f.write(data)
        if mode is not None:
            os.chmod(p, mode)
        if mtime is not None:
            os.utime(p, (mtime, mtime))
        return p

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def exists(self, name):
        return os.path.lexists(self.path(name))

    def listdir(self, sub="."):
        return sorted(os.listdir(self.path(sub)))

    # -- running ------------------------------------------------------------
    def run(self, tool, args, stdin=b"", env=None, unset=(), argv0=None, cwd=None):
        e = dict(BASE_ENV)
        if env:
            e.update(env)
        for k in unset:
            e.pop(k, None)
        if isinstance(stdin, str):
            stdin = stdin.encode()
        a0 = argv0 or ARGV0[tool]
        p = subprocess.run([a0] + list(args), executable=executable(tool),
                           input=stdin, capture_output=True, env=e,
                           cwd=os.path.join(self.dir, cwd) if cwd else self.dir)
        return (p.stdout.decode("utf-8", "surrogateescape"),
                p.stderr.decode("utf-8", "surrogateescape"), p.returncode)

    def check(self, tool, args, out="", err="", rc=0, **kw):
        o, e, c = self.run(tool, args, **kw)
        prog = kw.get("argv0") or ARGV0[tool]
        out = expected(out, tool, prog, rc)
        err = expected(err, tool, prog, rc)
        ctx = f"{self.eid} [{tool} {' '.join(map(str, args))}]"
        if VERBOSE:
            print(f"  {ctx}\n    rc={c} out={o!r}\n    err={e!r}")
        _cmp("stdout", out, o, ctx)
        _cmp("stderr", err, e, ctx)
        _cmp("exit status", rc, c, ctx)
        return o, e, c

    def eq(self, what, expected, actual):
        _cmp(what, expected, actual, self.eid)

    # -- helpers ------------------------------------------------------------
    def members(self, archive, tool="gnu-ar"):
        o, e, c = self.run(tool, ["t", archive])
        if c != 0:
            raise Mismatch(f"{self.eid}: cannot list {archive}: {e!r}")
        return o.split("\n")[:-1]

    def has_index(self, archive):
        p = subprocess.run([NM, "--print-armap", archive], capture_output=True,
                           cwd=self.dir, env=BASE_ENV)
        return b"Archive index:" in p.stdout

    def obj(self, name, src):
        c = self.write(name + ".c", src)
        subprocess.run([GCC, "-c", "-o", self.path(name), c], check=True, env=BASE_ENV)
        os.unlink(c)


EXPERIMENTS = []


def exp(eid, tools=("gnu", "llvm")):
    """Register an experiment.  The function receives (x, family) where
    family is 'gnu' or 'llvm', once for each family listed in tools."""
    def deco(fn):
        for fam in tools:
            EXPERIMENTS.append((f"{eid}" if len(tools) == 1 else f"{eid}/{fam}", fn, fam))
        return fn
    return deco


def AR(fam):
    return "gnu-ar" if fam == "gnu" else "llvm-ar"


def RL(fam):
    return "gnu-ranlib" if fam == "gnu" else "llvm-ranlib"


def gnu_err(msg, p="ar"):
    return f"{p}: {msg}\n"


def llvm_err(msg, p="llvm-ar"):
    return f"{p}: error: {msg}\n"


def llvm_warn(msg, p="llvm-ar"):
    return f"{p}: warning: {msg}\n"


def ts(s):
    """'YYYY-MM-DD HH:MM[:SS]' in UTC -> epoch seconds."""
    fmt = "%Y-%m-%d %H:%M:%S" if s.count(":") == 2 else "%Y-%m-%d %H:%M"
    return calendar.timegm(time.strptime(s, fmt))


def abc(x, fam, names="abc"):
    """Create one-line files a, b, c (content = name + newline) and an
    archive t.a holding them in that order."""
    for n in names:
        x.write(n, n + "\n")
    x.check(AR(fam), ["qc", "t.a"] + list(names))


def order(x, fam, archive="t.a"):
    return ",".join(x.members(archive, AR(fam)))


# ==========================================================================
# 1. Version, help, usage, program name
# ==========================================================================

@exp("E-VER")
def _(x, fam):
    if fam == "gnu":
        v = version("gnu-ar")
        x.check("gnu-ar", ["--version"], out=v)
        x.check("gnu-ar", ["-V"], out=v)
        x.check("gnu-ar", ["V"], out=v)
        x.check("gnu-ar", ["tV", "nonexistent.a"], out=v)
        v = version("gnu-ranlib")
        x.check("gnu-ranlib", ["--version"], out=v)
        x.check("gnu-ranlib", ["-v"], out=v)
        x.check("gnu-ranlib", ["-V"], out=v)
    else:
        v = version("llvm-ar")
        x.check("llvm-ar", ["--version"], out=v)
        x.check("llvm-ar", ["-V"], out=v)
        x.check("llvm-ar", ["V"], out=v)
        x.check("llvm-ar", ["tV", "nonexistent.a"], out=v)
        x.check("llvm-ar", ["t", "nonexistent.a", "--version"], out=v)
        v = version("llvm-ranlib")
        x.check("llvm-ranlib", ["--version"], out=v)
        x.check("llvm-ranlib", ["-V"], out=v)


@exp("E-HELP")
def _(x, fam):
    if fam == "gnu":
        x.check("gnu-ar", ["--help"], out=gnu_usage() + report_bugs())
        x.check("gnu-ar", ["-h"], out=gnu_usage() + report_bugs())
        x.check("gnu-ar", ["t", "x.a", "--help"], out=gnu_usage() + report_bugs())
        x.check("gnu-ranlib", ["--help"], out=gnu_ranlib_usage() + report_bugs())
        x.check("gnu-ranlib", ["-h"], out=gnu_ranlib_usage() + report_bugs())
        x.check("gnu-ranlib", ["-H"], out=gnu_ranlib_usage() + report_bugs())
    else:
        x.check("llvm-ar", ["--help"], out=llvm_help())
        x.check("llvm-ar", ["-h"], out=llvm_help())
        x.check("llvm-ar", ["h"], out=llvm_help())
        x.check("llvm-ar", ["t", "x.a", "-h"], out=llvm_help())
        x.check("llvm-ranlib", ["--help"], out=llvm_ranlib_help())
        x.check("llvm-ranlib", ["-h"], out=llvm_ranlib_help())
        x.check("llvm-ranlib", ["-hD"], out=llvm_ranlib_help())


@exp("E-NOARGS")
def _(x, fam):
    if fam == "gnu":
        x.check("gnu-ar", [], err=gnu_usage(), rc=1)
        x.check("gnu-ar", ["t"], err=gnu_usage(), rc=1)
        x.check("gnu-ar", ["-tv"], err=gnu_usage(), rc=1)
        x.check("gnu-ar", ["s"], err=gnu_usage(), rc=1)
        x.check("gnu-ranlib", [], err=gnu_ranlib_usage(), rc=1)
    else:
        x.check("llvm-ar", [], out=llvm_help(), err=llvm_err("an archive name must be specified"), rc=1)
        x.check("llvm-ar", ["t"], out=llvm_help(), err=llvm_err("an archive name must be specified"), rc=1)
        x.check("llvm-ranlib", [], out=llvm_ranlib_help(),
                err=llvm_err("an archive name must be specified", "llvm-ranlib"), rc=1)


@exp("E-NAME")
def _(x, fam):
    if fam == "gnu":
        x.check("gnu-ar", ["t", "nope.a"], err="ar: nope.a: No such file or directory\n", rc=9)
        x.check("gnu-ar", ["t", "nope.a"], argv0="/usr/bin/ar",
                err="/usr/bin/ar: nope.a: No such file or directory\n", rc=9)
        x.check("gnu-ar", ["z"], argv0="/usr/bin/ar",
                err="/usr/bin/ar: invalid option -- 'z'\n" + gnu_usage("/usr/bin/ar"), rc=1)
        # A GNU ar binary started under a name containing "ranlib" still acts as ar.
        x.check("gnu-ar", ["t", "nope.a"], argv0="./x-ranlib",
                err="./x-ranlib: nope.a: No such file or directory\n", rc=9)
        x.check("gnu-ranlib", ["nope.a"], argv0="/usr/bin/ranlib",
                err="/usr/bin/ranlib: 'nope.a': No such file\n", rc=1)
    else:
        x.check("llvm-ar", ["t", "nope.a"], argv0="/x/y/llvm-ar",
                err=llvm_err("unable to load 'nope.a': No such file or directory", "/x/y/llvm-ar"), rc=1)
        # Personality from argv[0] (llvm-ar.cpp: llvm_ar_main / Is()).
        x.check("llvm-ar", ["nope.a"], argv0="arm-none-eabi-ranlib-7",
                err=llvm_err("unable to load 'nope.a': No such file or directory", "arm-none-eabi-ranlib-7"), rc=1)
        x.check("llvm-ar", ["t", "nope.a"], argv0="my-AR",
                err=llvm_err("unable to load 'nope.a': No such file or directory", "my-AR"), rc=1)
        x.check("llvm-ar", ["t", "nope.a"], argv0="frob",
                err=llvm_err("not ranlib, ar, lib or dlltool", "frob"), rc=1)
        x.check("llvm-ar", ["t", "nope.a"], argv0="arx",
                err=llvm_err("not ranlib, ar, lib or dlltool", "arx"), rc=1)
        # Help text uses the stem of argv[0].
        x.check("llvm-ar", ["--help"], argv0="/x/y/llvm-ar.exe", out=llvm_help("llvm-ar"))


# ==========================================================================
# 2. Argument parsing
# ==========================================================================

@exp("E-DASH")
def _(x, fam):
    abc(x, fam, "ab")
    A = AR(fam)
    x.check(A, ["-t", "t.a"], out="a\nb\n")
    x.check(A, ["t", "t.a"], out="a\nb\n")
    x.check(A, ["t", "-v", "t.a"], out=Regex(r"rw-r--r-- 0/0 +2 .* a\nrw-r--r-- 0/0 +2 .* b\n"))
    x.check(A, ["t", "t.a", "-v"], out=Regex(r"rw-r--r-- .* a\nrw-r--r-- .* b\n"))
    x.check(A, ["t", "t.a", "a", "-v"], out=Regex(r"rw-r--r-- .* a\n"))
    x.check(A, ["-t", "-v", "t.a"], out=Regex(r"rw-r--r-- .* a\nrw-r--r-- .* b\n"))
    if fam == "gnu":
        x.check(A, ["--", "t", "t.a"], out="a\nb\n")
        x.check(A, ["t", "--", "t.a"], out="a\nb\n")
        x.check(A, ["t", "--", "-v"], err="ar: -v: No such file or directory\n", rc=9)
        x.check(A, ["tv-", "t.a"], out=Regex(r"rw-r--r-- .* a\nrw-r--r-- .* b\n"))
        x.check(A, ["-t-", "t.a"], err="ar: invalid option -- '-'\n" + gnu_usage(), rc=1)
        x.check(A, ["-t", "x", "t.a"], err="ar: x: No such file or directory\n", rc=9)
        x.check(A, ["t", "-t", "t.a"], err="ar: two different operation options specified\n", rc=1)
        x.check(A, ["t", "-x", "t.a"], err="ar: two different operation options specified\n", rc=1)
        x.check(A, ["rq", "t.a"], err="ar: two different operation options specified\n", rc=1)
        x.check(A, ["z", "t.a"], err="ar: invalid option -- 'z'\n" + gnu_usage(), rc=1)
        x.check(A, ["", "t.a"], err="ar: invalid option -- '.'\n" + gnu_usage(), rc=1)
        x.check(A, ["--bogus", "t", "t.a"], err="ar: unrecognized option '--bogus'\n" + gnu_usage(), rc=1)
        # getopt permutation: POSIXLY_CORRECT stops option scanning at the
        # first non-option.
        x.check(A, ["t", "t.a", "-v"], env={"POSIXLY_CORRECT": "1"}, out="",
                err="no entry -v in archive\n")
    else:
        H = llvm_help()
        x.check(A, ["--", "t", "t.a"], out=H, err=llvm_err("you must specify at least one of the operations"), rc=1)
        x.check(A, ["t", "--", "t.a"], out="a\nb\n")
        x.check(A, ["t", "--", "-v"], err=llvm_err("unable to load '-v': No such file or directory"), rc=1)
        x.check(A, ["tv-", "t.a"], out=H, err=llvm_err("unknown option -"), rc=1)
        x.check(A, ["-t-", "t.a"], out=H, err=llvm_err("unknown option -"), rc=1)
        x.check(A, ["-t", "x", "t.a"], err=llvm_err("unable to load 'x': No such file or directory"), rc=1)
        x.check(A, ["t", "-t", "t.a"], out=H, err=llvm_err("only one operation may be specified"), rc=1)
        x.check(A, ["rq", "t.a"], out=H, err=llvm_err("only one operation may be specified"), rc=1)
        x.check(A, ["z", "t.a"], out=H, err=llvm_err("unknown option z"), rc=1)
        x.check(A, ["", "t.a"], out=H, err=llvm_err("unknown option ."), rc=1)
        x.check(A, ["--bogus", "t", "t.a"], out=H, err=llvm_err("unknown option -"), rc=1)
        x.check(A, ["--target=elf64-x86-64", "t", "t.a"], out=H, err=llvm_err("unknown option -"), rc=1)
        # Options letters given with a dash accumulate into the same bundle.
        x.check(A, ["-t", "-v", "--", "t.a"], out=Regex(r"rw-r--r-- .* a\n.* b\n"))


@exp("E-LONGOPT")
def _(x, fam):
    abc(x, fam, "ab")
    A = AR(fam)
    x.check(A, ["--plugin", "nothing.so", "t", "t.a"], out="a\nb\n")
    x.check(A, ["--plugin=nothing.so", "t", "t.a"], out="a\nb\n")
    if fam == "gnu":
        x.check(A, ["--target=elf64-x86-64", "t", "t.a"], out="a\nb\n")
        x.check(A, ["--target", "elf64-x86-64", "t", "t.a"], out="a\nb\n")
        x.check(A, ["--target=bogus", "t", "t.a"], err="ar: t.a: invalid bfd target\n", rc=1)
        x.check(A, ["-X32_64", "t", "t.a"], err="ar: invalid option -- 'X'\n" + gnu_usage(), rc=1)
        x.check(A, ["--output", "od", "t", "t.a"], out="a\nb\n")
        x.check(A, ["--plu=nothing.so", "t", "t.a"], out="a\nb\n")
        x.check(A, ["--format=gnu", "t", "t.a"], err="ar: unrecognized option '--format=gnu'\n" + gnu_usage(), rc=1)
        x.check(A, ["--rsp-quoting=posix", "t", "t.a"],
                err="ar: unrecognized option '--rsp-quoting=posix'\n" + gnu_usage(), rc=1)
    else:
        H = llvm_help()
        x.check(A, ["--format=gnu", "t", "t.a"], out="a\nb\n")
        x.check(A, ["-format=gnu", "t", "t.a"], out=llvm_help(), err=llvm_err("unknown option f"), rc=1)
        x.check(A, ["--format", "gnu", "t", "t.a"], out="a\nb\n")
        x.check(A, ["--format=elf", "t", "t.a"], err=llvm_err("Invalid format elf"), rc=1)
        x.check(A, ["t", "t.a", "--format"], err=llvm_err("format requires an argument"), rc=1)
        x.check(A, ["--rsp-quoting=posix", "t", "t.a"], out="a\nb\n")
        x.check(A, ["--rsp-quoting=dos", "t", "t.a"], err=llvm_err("Invalid response file quoting style dos"), rc=1)
        x.check(A, ["-X32_64", "t", "t.a"], err=llvm_err("-X32_64 option not supported on non AIX OS"), rc=1)
        x.check(A, ["t", "t.a", "-Xany"], err=llvm_err("-Xany option not supported on non AIX OS"), rc=1)
        x.check(A, ["--output", "od", "t", "t.a"], out=H,
                err=llvm_err("--output is only applicable to the 'x' operation"), rc=1)
        x.check(A, ["--plu=nothing.so", "t", "t.a"], out=H, err=llvm_err("unknown option -"), rc=1)


@exp("E-KEY", tools=("gnu",))
def _(x, fam):
    """Arguments taken as the key until an operation is given (C105), and
    getopt's messages for long options and a missing `l` text (C106)."""
    abc(x, fam, "ab")
    U = gnu_usage()
    # A key without an operation: the next argument is key letters too,
    # and a bad letter is reported after the argument before it (a
    # dash-less key's letters count as separate dash options).
    x.check("gnu-ar", ["v", "t.a"], err="-v: invalid option -- '.'\n" + U, rc=1)
    x.check("gnu-ar", ["vv", "t.a"], err="-v: invalid option -- '.'\n" + U, rc=1)
    x.check("gnu-ar", ["-v", "t.a"], err="-v: invalid option -- '.'\n" + U, rc=1)
    x.check("gnu-ar", ["c", "t.a"], err="-c: invalid option -- '.'\n" + U, rc=1)
    x.check("gnu-ar", ["v", "x.y", "t.a"], err="-v: invalid option -- '.'\n" + U, rc=1)
    x.check("gnu-ar", ["v"], err=U, rc=1)
    x.check("gnu-ar", ["v", "t", "t.a"], out=Regex(r"rw-r--r-- 0/0 +2 .* a\nrw-r--r-- 0/0 +2 .* b\n"))
    x.check("gnu-ar", ["", "t", "t.a"], out="a\nb\n")
    x.check("gnu-ar", ["tt", "t.a"], err="ar: two different operation options specified\n", rc=1)
    # getopt's messages.
    x.check("gnu-ar", ["--t", "t.a"],
            err="ar: option '--t' is ambiguous; possibilities: '--target' '--thin'\n" + U, rc=1)
    x.check("gnu-ar", ["--thin=x", "t", "t.a"], err="ar: option '--thin' doesn't allow an argument\n" + U, rc=1)
    x.check("gnu-ar", ["t", "t.a", "--plugin"], err="ar: option '--plugin' requires an argument\n" + U, rc=1)
    x.check("gnu-ar", ["rcv", "t.a", "--record-libdeps"],
            err="ar: option '--record-libdeps' requires an argument\n" + U, rc=1)
    x.check("gnu-ar", ["-l"], err="ar: option requires an argument -- 'l'\n" + U, rc=1)
    # ranlib -t on an archive with an index: the bytes of `ranlib`'s.
    x.obj("f.o", "int f(void){return 1;}\n")
    x.check("gnu-ar", ["rc", "i.a", "f.o"])
    before = x.read("i.a")
    x.check("gnu-ranlib", ["-t", "i.a"])
    x.eq("ranlib -t (deterministic): same bytes", before, x.read("i.a"))


@exp("E-REPLACE-ONCE", tools=("gnu",))
def _(x, fam):
    """r matches a file only against the archive's members not replaced yet
    in the run (C107); members placed by a, b, i go right after or before
    the anchor as it stands (C108)."""
    for n in "abcd":
        x.write(n, n + "\n")
    x.write("sub/a", "S\n")
    x.write("sub/b", "B\n")

    def run(old, args):
        if x.exists("t.a"):
            os.unlink(x.path("t.a"))
        if old:
            x.check("gnu-ar", ["qc", "t.a"] + old)
        x.check("gnu-ar", args)
        return order(x, fam) + " | " + x.run("gnu-ar", ["p", "t.a"])[0].replace("\n", ",")
    x.eq("new archive, rc a sub/a", "a,a | a,S,", run([], ["rc", "t.a", "a", "sub/a"]))
    x.eq("old a, rc a sub/a", "a,a | a,S,", run(["a"], ["rc", "t.a", "a", "sub/a"]))
    x.eq("old a, rc sub/a a", "a,a | S,a,", run(["a"], ["rc", "t.a", "sub/a", "a"]))
    x.eq("old a,a, rc sub/a a", "a,a | S,a,", run(["a", "a"], ["rc", "t.a", "sub/a", "a"]))
    x.eq("old a, rc b sub/b", "a,b,b | a,b,B,", run(["a"], ["rc", "t.a", "b", "sub/b"]))
    x.eq("old b, rca b a sub/a", "b,a,a | b,S,a,", run(["b"], ["rca", "b", "t.a", "a", "sub/a"]))
    x.eq("old a,b, rca a c d", "a,d,c,b | a,d,c,b,", run(["a", "b"], ["rca", "a", "t.a", "c", "d"]))
    x.eq("old a,b, rcb b c d", "a,c,d,b | a,c,d,b,", run(["a", "b"], ["rcb", "b", "t.a", "c", "d"]))
    x.eq("old a,b, qca a c d", "a,d,c,b | a,d,c,b,", run(["a", "b"], ["qca", "a", "t.a", "c", "d"]))


@exp("E-LIBDEP-PLACE", tools=("gnu",))
def _(x, fam):
    """Where __.LIBDEP goes (C109): after the first file named, or in the
    place of one already there."""
    for n in "abcd":
        x.write(n, n + "\n")

    def run(old, args):
        if x.exists("t.a"):
            os.unlink(x.path("t.a"))
        if old:
            x.check("gnu-ar", ["qc", "t.a"] + old)
        x.check("gnu-ar", args)
        return order(x, fam)
    x.eq("rc a b c", "a,__.LIBDEP,b,c", run([], ["rc", "--record-libdeps", "-lx", "t.a", "a", "b", "c"]))
    x.eq("rc a", "a,__.LIBDEP", run([], ["rc", "--record-libdeps", "-lx", "t.a", "a"]))
    x.eq("old a,b, rc c", "a,b,c,__.LIBDEP", run(["a", "b"], ["rc", "--record-libdeps", "-lx", "t.a", "c"]))
    x.eq("old a,b, rc c d", "a,b,c,__.LIBDEP,d", run(["a", "b"], ["rc", "--record-libdeps", "-lx", "t.a", "c", "d"]))
    x.eq("qc a b c", "a,__.LIBDEP,b,c", run([], ["qc", "--record-libdeps", "-lx", "t.a", "a", "b", "c"]))
    x.eq("rcl a b c", "a,__.LIBDEP,b,c", run([], ["rcl", "-lx", "t.a", "a", "b", "c"]))
    run([], ["rc", "--record-libdeps", "-lx", "t.a", "a", "b", "c"])
    x.check("gnu-ar", ["rc", "--record-libdeps", "-ly", "t.a", "d"])
    x.eq("again: in its place", "a,__.LIBDEP,b,c,d", order(x, fam))
    x.check("gnu-ar", ["p", "t.a", "__.LIBDEP"], out="-ly\0")


@exp("E-COMBO")
def _(x, fam):
    abc(x, fam, "ab")
    A = AR(fam)
    if fam == "gnu":
        x.check(A, ["qu", "t.a", "a"], err="ar: `u' is only meaningful with the `r' option.\n", rc=1)
        x.check(A, ["xu", "t.a", "a"], err="ar: `u' is only meaningful with the `r' option.\n", rc=1)
        x.check(A, ["ru", "t.a", "a"], err="ar: `u' modifier ignored since `D' is the default (see `U')\n")
        x.check(A, ["tN", "1", "t.a", "a"], err="ar: `N' is only meaningful with the `x' and `d' options.\n", rc=1)
        x.check(A, ["xN", "t.a", "a"], err="ar: Value for `N' must be positive.\n", rc=1)
        x.check(A, ["xN", "0", "t.a", "a"], err="ar: Value for `N' must be positive.\n", rc=1)
        x.check(A, ["xN", "abc", "t.a", "a"], err="ar: Value for `N' must be positive.\n", rc=1)
        x.check(A, ["xN", "-1", "t.a", "a"], err="ar: invalid option -- '1'\n" + gnu_usage(), rc=1)
        x.check(A, ["xN", "1x", "t.a", "a"])
        x.check(A, ["to", "t.a", "a"], out="a\n")
        x.check(A, ["xO", "t.a", "a"])
        # relpos is consumed for a/b/i with any operation.
        x.check(A, ["ta", "t.a", "a"], err="ar: a: file format not recognized\n", rc=1)
        x.check(A, ["rab", "t.a", "a"], err="ar: a: file format not recognized\n", rc=1)
        x.check(A, ["ds", "t.a", "zz"])
        x.check(A, ["M", "t.a"], stdin="")
    else:
        H = llvm_help()
        x.check(A, ["qu", "t.a", "a"], out=H, err=llvm_err("the 'u' modifier is only applicable to the 'r' operation"), rc=1)
        x.check(A, ["xu", "t.a", "a"], out=H, err=llvm_err("the 'u' modifier is only applicable to the 'r' operation"), rc=1)
        x.check(A, ["ru", "t.a", "a"])
        x.check(A, ["tN", "1", "t.a", "a"], out=H,
                err=llvm_err("the 'N' modifier can only be specified with the 'x' or 'd' operations"), rc=1)
        x.check(A, ["xN", "t.a", "a"], out=H, err=llvm_err("value for [count] must be numeric, got: t.a"), rc=1)
        x.check(A, ["xN", "0", "t.a", "a"], out=H, err=llvm_err("value for [count] must be positive, got: 0"), rc=1)
        x.check(A, ["xN", "abc", "t.a", "a"], out=H, err=llvm_err("value for [count] must be numeric, got: abc"), rc=1)
        x.check(A, ["xN", "1x", "t.a", "a"], out=H, err=llvm_err("value for [count] must be numeric, got: 1x"), rc=1)
        x.check(A, ["xN"], out=H, err=llvm_err("expected [count] for 'N' modifier"), rc=1)
        x.check(A, ["to", "t.a", "a"], out=H, err=llvm_err("the 'o' modifier is only applicable to the 'x' operation"), rc=1)
        x.check(A, ["xO", "t.a", "a"])
        x.check(A, ["ta", "a", "t.a"], out=H,
                err=llvm_err("the 'a', 'b' and 'i' modifiers can only be specified with the 'm' or 'r' operations"), rc=1)
        x.check(A, ["qa", "a", "t.a"], out=H,
                err=llvm_err("the 'a', 'b' and 'i' modifiers can only be specified with the 'm' or 'r' operations"), rc=1)
        x.check(A, ["rab", "a", "b", "t.a"], out=H,
                err=llvm_err("you may only specify one of 'a', 'b', and 'i' modifiers"), rc=1)
        x.check(A, ["ra"], err=llvm_err("expected [relpos] for 'a', 'b', or 'i' modifier"), rc=1)
        x.check(A, ["tL", "t.a"], out=H, err=llvm_err("the 'L' modifier is only applicable to the 'q' operation"), rc=1)
        x.check(A, ["s", "t.a", "a"], out=H, err=llvm_err("the 's' operation takes only an archive as argument"), rc=1)
        x.check(A, ["M", "t.a"], out=H, err=llvm_err("unknown option M"), rc=1)
        x.check(A, ["rcf", "t.a", "a"], out=H, err=llvm_err("unknown option f"), rc=1)
        # 'l' is accepted and ignored; it takes no argument.
        x.check(A, ["rcl", "t.a", "a"])


# ==========================================================================
# 3. Operations
# ==========================================================================

@exp("E-CREATE")
def _(x, fam):
    A = AR(fam)
    x.write("a", "a\n")
    if fam == "gnu":
        x.check(A, ["r", "n1.a", "a"], err="ar: creating n1.a\n")
        x.check(A, ["rv", "n2.a", "a"], out="a - a\n", err="ar: creating n2.a\n")
        x.check(A, ["rc", "n3.a", "a"])
        x.check(A, ["q", "n4.a", "a"], err="ar: creating n4.a\n")
        x.check(A, ["d", "n5.a", "a"], err="ar: creating n5.a\n")
        x.eq("d creates archive", True, x.exists("n5.a"))
        x.check(A, ["m", "n6.a", "a"], err="ar: creating n6.a\nar: no entry a in archive n6.a!\n", rc=1)
        x.check(A, ["t", "n7.a"], err="ar: n7.a: No such file or directory\n", rc=9)
        x.check(A, ["x", "n7.a"], err="ar: n7.a: No such file or directory\n", rc=9)
        x.check(A, ["p", "n7.a", "a"], err="ar: n7.a: No such file or directory\n", rc=9)
        x.check(A, ["s", "n7.a"], err="ar: 'n7.a': No such file\n", rc=1)
        x.check(A, ["r", "nodir/x.a", "a"], err="ar: nodir/x.a: No such file or directory\n", rc=1)
    else:
        x.check(A, ["r", "n1.a", "a"], err=llvm_warn("creating n1.a"))
        x.check(A, ["rv", "n2.a", "a"], err=llvm_warn("creating n2.a"))
        x.check(A, ["rc", "n3.a", "a"])
        x.check(A, ["q", "n4.a", "a"], err=llvm_warn("creating n4.a"))
        for op in ("d", "m", "t", "x", "p", "s"):
            x.check(A, [op, "n7.a"], err=llvm_err("unable to load 'n7.a': No such file or directory"), rc=1)
        x.check(A, ["r", "nodir/x.a", "a"],
                err=llvm_warn("creating nodir/x.a") + llvm_err("nodir/x.a: No such file or directory"), rc=1)
    for n in ("n1.a", "n2.a", "n3.a", "n4.a"):
        x.eq(n, ["a"], x.members(n))


@exp("E-REPLACE")
def _(x, fam):
    A = AR(fam)
    gv = (fam == "gnu")
    abc(x, fam); x.write("d", "d\n")
    x.check(A, ["rv", "t.a", "b"], out="r - b\n" if gv else "")
    x.eq("order", "a,b,c", order(x, fam))
    x.eq("content", b"b\n", x.run(A, ["p", "t.a", "b"])[0].encode())
    x.check(A, ["rv", "t.a", "b", "d"], out="r - b\na - d\n" if gv else "")
    x.eq("order", "a,b,c,d", order(x, fam))


@exp("E-POSITION")
def _(x, fam):
    A = AR(fam)
    gv = (fam == "gnu")

    def fresh():
        for n in "abcde":
            x.write(n, n + "\n")
        if x.exists("t.a"):
            os.unlink(x.path("t.a"))
        x.check(A, ["qc", "t.a", "a", "b", "c"])

    fresh(); x.check(A, ["rva", "a", "t.a", "d"], out="a - d\n" if gv else "")
    x.eq("ra", "a,d,b,c", order(x, fam))
    fresh(); x.check(A, ["rvb", "a", "t.a", "d", "c"], out="a - d\nr - c\n" if gv else "")
    x.eq("rb moves replaced members too", "d,c,a,b", order(x, fam))
    fresh(); x.check(A, ["rvi", "c", "t.a", "b"], out="r - b\n" if gv else "")
    x.eq("ri", "a,b,c", order(x, fam))
    fresh(); x.check(A, ["rvi", "a", "t.a", "c"], out="r - c\n" if gv else "")
    x.eq("ri moves", "c,a,b", order(x, fam))
    fresh()
    if gv:
        x.check(A, ["rva", "zz", "t.a", "d"], out="a - d\n")
        x.eq("relpos not found -> end", "a,b,c,d", order(x, fam))
    else:
        x.check(A, ["rva", "zz", "t.a", "d"], err=llvm_err("insertion point not found"), rc=1)
        x.eq("unchanged", "a,b,c", order(x, fam))
    # Relpos naming a member that is itself being replaced.
    fresh(); x.check(A, ["rva", "b", "t.a", "b", "d"], out="r - b\na - d\n" if gv else "")
    x.eq("relpos=replaced", "a,b,d,c" if gv else "a,c,d,b", order(x, fam))


@exp("E-MOVE")
def _(x, fam):
    A = AR(fam)
    gv = (fam == "gnu")

    def fresh():
        if x.exists("t.a"):
            os.unlink(x.path("t.a"))
        abc(x, fam)

    fresh(); x.check(A, ["mv", "t.a", "a"], out="m - a\n" if gv else "")
    x.eq("m to end", "b,c,a", order(x, fam))
    fresh(); x.check(A, ["mva", "b", "t.a", "c", "a"], out="m - c\nm - a\n" if gv else "")
    x.eq("ma keeps archive order of moved", "b,a,c", order(x, fam))
    fresh(); x.check(A, ["mvb", "a", "t.a", "c"], out="m - c\n" if gv else "")
    x.eq("mb", "c,a,b", order(x, fam))
    fresh()
    if gv:
        x.check(A, ["mv", "t.a", "zz"], err="ar: no entry zz in archive t.a!\n", rc=1)
        x.check(A, ["mva", "zz", "t.a", "a"], out="m - a\n")
        x.eq("relpos not found -> end", "b,c,a", order(x, fam))
    else:
        x.check(A, ["mv", "t.a", "zz"], err=llvm_err("zz: No such file or directory"), rc=1)
        x.check(A, ["mva", "zz", "t.a", "a"], err=llvm_err("insertion point not found"), rc=1)
        x.eq("unchanged", "a,b,c", order(x, fam))
    fresh(); x.check(A, ["m", "t.a"])
    x.eq("m without names", "a,b,c", order(x, fam))


@exp("E-QUICK")
def _(x, fam):
    A = AR(fam)
    gv = (fam == "gnu")
    abc(x, fam); x.write("d", "d\n")
    x.check(A, ["qv", "t.a", "a", "d"], out="a - a\na - d\n" if gv else "")
    x.eq("q appends duplicates", "a,b,c,a,d", order(x, fam))
    os.unlink(x.path("t.a")); abc(x, fam)
    if gv:
        # Contrary to the manual, a/b/i do position members with q in 2.46.
        x.check(A, ["qva", "b", "t.a", "d"], out="a - d\n")
        x.eq("qa", "a,b,d,c", order(x, fam))
        os.unlink(x.path("t.a")); abc(x, fam)
        x.check(A, ["qsv", "t.a", "a", "d"], out="r - a\na - d\n")
        x.eq("qs == r", "a,b,c,d", order(x, fam))
    else:
        x.check(A, ["qsv", "t.a", "a", "d"])
        x.eq("qs is q", "a,b,c,a,d", order(x, fam))
    x.check(A, ["q", "t.a"])


@exp("E-DELETE")
def _(x, fam):
    A = AR(fam)
    gv = (fam == "gnu")
    abc(x, fam)
    x.check(A, ["q", "t.a", "a", "a"])
    x.check(A, ["dv", "t.a", "a"], out="d - a\n" if gv else "")
    x.eq("d removes first", "b,c,a,a", order(x, fam))
    x.check(A, ["dv", "t.a", "a", "a"], out="d - a\nd - a\n" if gv else "")
    x.eq("each name deletes one more", "b,c", order(x, fam))
    x.check(A, ["dv", "t.a", "zz"], out="No member named `zz'\n" if gv else "")
    x.check(A, ["d", "t.a", "zz"])
    x.check(A, ["dv", "t.a"])
    x.eq("unchanged", "b,c", order(x, fam))
    x.check(A, ["q", "t.a", "b"])
    x.check(A, ["dvN", "2", "t.a", "b"], out="d - b\n" if gv else "")
    x.eq("dN 2", "b,c", order(x, fam))
    x.check(A, ["q", "t.a", "b"])
    x.check(A, ["dN", "5", "t.a", "b"])
    x.eq("dN beyond", "b,c,b", order(x, fam))


@exp("E-PRINT")
def _(x, fam):
    A = AR(fam)
    abc(x, fam)
    x.check(A, ["p", "t.a"], out="a\nb\nc\n")
    if fam == "gnu":
        x.check(A, ["pv", "t.a", "a", "c"], out="\n<a>\n\na\n\n<c>\n\nc\n")
        x.check(A, ["p", "t.a", "c", "a"], out="c\na\n")
        x.check(A, ["p", "t.a", "zz", "b"], out="b\n", err="no entry zz in archive\n")
        x.check(A, ["p", "t.a", "b", "b"], out="b\n", err="no entry b in archive\n")
        x.write("b", "b2\n"); x.check(A, ["q", "t.a", "b"]); x.write("a", "a2\n"); x.check(A, ["q", "t.a", "a"])
        # Archive a,b,c,b,a: each name argument takes the next unused member
        # of that name; output follows the argument order.
        x.check(A, ["p", "t.a", "b", "b"], out="b\nb2\n")
        x.check(A, ["pv", "t.a", "b", "a", "b"], out="\n<b>\n\nb\n\n<a>\n\na\n\n<b>\n\nb2\n")
        x.check(A, ["t", "t.a", "b", "a", "b", "b"], out="b\na\nb\n", err="no entry b in archive\n")
    else:
        x.check(A, ["pv", "t.a", "a", "c"], out="Printing a\na\nPrinting c\nc\n")
        x.check(A, ["p", "t.a", "c", "a"], out="a\nc\n")
        x.check(A, ["p", "t.a", "zz", "b"], out="b\n", err=llvm_err("'zz' was not found"), rc=1)
        x.check(A, ["p", "t.a", "b", "b"], out="b\n", err=llvm_err("'b' was not found"), rc=1)


@exp("E-TABLE")
def _(x, fam):
    A = AR(fam)
    abc(x, fam)
    x.check(A, ["t", "t.a"], out="a\nb\nc\n")
    x.check(A, ["tO", "t.a"], out="a 0x44\nb 0x82\nc 0xc0\n")
    if fam == "gnu":
        x.check(A, ["t", "t.a", "c", "a"], out="c\na\n")
        x.check(A, ["t", "t.a", "c", "zz", "a"], out="c\na\n", err="no entry zz in archive\n")
        x.check(A, ["tv", "t.a", "c"], out="rw-r--r-- 0/0      2 Jan  1 00:00 1970 c\n")
    else:
        x.check(A, ["t", "t.a", "c", "a"], out="a\nc\n")
        x.check(A, ["t", "t.a", "c", "zz", "a"], out="a\nc\n", err=llvm_err("'zz' was not found"), rc=1)
        x.check(A, ["tv", "t.a", "c"], out="rw-r--r-- 0/0      2 Jan  1 00:00 1970 c\n")
    x.check(A, ["q", "t.a", "a"])
    if fam == "gnu":
        x.check(A, ["t", "t.a", "a"], out="a\n")
    else:
        x.check(A, ["t", "t.a", "a"], out="a\n")
        x.check(A, ["t", "t.a", "a", "a"], out="a\na\n")


@exp("E-TV-FORMAT")
def _(x, fam):
    A = AR(fam)
    x.write("big", b"\0" * 1234567, mode=0o644, mtime=ts("2026-07-04 12:34:56"))
    x.write("s", "x", mode=0o400, mtime=ts("2026-01-15 03:04:05"))
    x.write("m", "yy", mode=0o4751, mtime=ts("1999-12-31 23:59:59"))
    x.write("g", "q", mode=0o2644, mtime=ts("2026-11-01 05:00"))
    x.write("k", "z", mode=0o1777, mtime=ts("2026-03-08 07:00"))
    x.write("n", "z", mode=0o2754, mtime=ts("2026-03-08 07:00"))
    x.check(A, ["qcU", "u.a", "big", "s", "m", "g", "k", "n"])
    ug = f"{UID}/{GID}"
    if fam == "gnu":
        modes = ["rw-r--r--", "r--------", "rwsr-x--x", "rw-r-Sr--", "rwxrwxrwt", "rwxr-sr--"]
    else:
        modes = ["rw-r--r--", "r--------", "rwxr-x--x", "rw-r--r--", "rwxrwxrwx", "rwxr-xr--"]
    want = (f"{modes[0]} {ug} 1234567 Jul  4 12:34 2026 big\n"
            f"{modes[1]} {ug}      1 Jan 15 03:04 2026 s\n"
            f"{modes[2]} {ug}      2 Dec 31 23:59 1999 m\n"
            f"{modes[3]} {ug}      1 Nov  1 05:00 2026 g\n"
            f"{modes[4]} {ug}      1 Mar  8 07:00 2026 k\n"
            f"{modes[5]} {ug}      1 Mar  8 07:00 2026 n\n")
    # Listing by either tool of the same archive (written by this tool).
    x.check("gnu-ar", ["tv", "u.a"], out=Regex(r".*"))
    x.check(A, ["tv", "u.a"], out=want)
    x.check(A, ["tvO", "u.a", "s"], out=Regex(re.escape(f"{modes[1]} {ug}      1 Jan 15 03:04 2026 s 0x") +
                                              r"[0-9a-f]+\n"))


@exp("E-TV-MODES-GNU", tools=("gnu",))
def _(x, fam):
    # Mode letters for every permission/special bit combination, GNU ar.
    names = []
    for i, mode in enumerate([0o7777, 0o7400, 0o4400, 0o4500, 0o2400, 0o2410, 0o1400, 0o1401, 0o0777, 0o0400]):
        n = f"f{i}"
        x.write(n, "x", mtime=0 + 86400)
        os.chmod(x.path(n), mode)
        names.append(n)
    x.check("gnu-ar", ["qcU", "m.a"] + names)
    want = ["rwsrwsrwt", "r-S--S--T", "r-S------", "r-s------", "r----S---",
            "r----s---", "r-------T", "r-------t", "rwxrwxrwx", "r--------"]
    o, _, _ = x.check("gnu-ar", ["tv", "m.a"], out=ANY)
    x.eq("modes", want, [l.split()[0] for l in o.splitlines()])
    o, _, _ = x.check("llvm-ar", ["tv", "m.a"], out=ANY)
    x.eq("llvm modes of same archive",
         ["rwxrwxrwx", "r--------", "r--------", "r-x------", "r--------",
          "r----x---", "r--------", "r-------x", "rwxrwxrwx", "r--------"],
         [l.split()[0] for l in o.splitlines()])


@exp("E-EXTRACT")
def _(x, fam):
    A = AR(fam)
    x.write("a", "one\n", mtime=ts("2001-02-03 04:05:06"))
    x.write("b", "b\n", mode=0o751, mtime=ts("2001-02-03 04:05:06"))
    x.check(A, ["qcU", "t.a", "a", "b"])
    x.write("a", "two\n")
    x.check(A, ["qU", "t.a", "a"])
    os.unlink(x.path("a")); os.unlink(x.path("b"))
    before = time.time() - 2
    x.check(A, ["xv", "t.a"], out="x - a\nx - b\nx - a\n")
    x.eq("last duplicate wins", b"two\n", x.read("a"))
    x.eq("mode kept", 0o751, os.stat(x.path("b")).st_mode & 0o7777)
    x.eq("mtime = extraction time", True, os.stat(x.path("b")).st_mtime >= before)
    x.check(A, ["xvN", "1", "t.a", "a"], out="x - a\n")
    x.eq("N 1", b"one\n", x.read("a"))
    x.check(A, ["xN", "2", "t.a", "a"])
    x.eq("N 2", b"two\n", x.read("a"))
    x.check(A, ["xvo", "t.a", "b"], out="x - b\n")
    x.eq("o keeps date", ts("2001-02-03 04:05:06"), int(os.stat(x.path("b")).st_mtime))
    x.check(A, ["x", "t.a", "a"])
    x.eq("named: first match", b"one\n", x.read("a"))
    if fam == "gnu":
        x.check(A, ["xv", "t.a", "zz", "b"], out="x - b\n", err="no entry zz in archive\n")
        x.check(A, ["xv", "t.a", "a", "a", "a"], out="x - a\nx - a\n", err="no entry a in archive\n")
        x.eq("a a -> first then second", b"two\n", x.read("a"))
    else:
        x.check(A, ["xv", "t.a", "zz", "b"], out="x - b\n", err=llvm_err("'zz' was not found"), rc=1)
        x.check(A, ["x", "t.a", "a", "a"])
        x.eq("a a -> both instances, last written last", b"two\n", x.read("a"))


@exp("E-EXTRACT-OUTPUT")
def _(x, fam):
    A = AR(fam)
    x.write("a", "a\n")
    x.check(A, ["qc", "t.a", "a"])
    if fam == "gnu":
        x.check(A, ["x", "--output=od", "t.a"], err="od/a: No such file or directory\n", rc=1)
        os.mkdir(x.path("od"))
        x.check(A, ["xv", "--output=od", "t.a"], out="x - od/a\n")
        x.eq("extracted", b"a\n", x.read("od/a"))
    else:
        x.check(A, ["xv", "--output=od/deep", "t.a"], out="x - od/deep/a\n")
        x.eq("created dirs", b"a\n", x.read("od/deep/a"))
        x.write("file", "")
        x.check(A, ["x", "--output=file", "t.a"], err=llvm_err("'file' is not a directory"), rc=1)


@exp("E-WRITE-ERRORS")
def _(x, fam):
    A = AR(fam)
    x.write("a", "a\n")
    x.write("ro", "inarchive\n", mode=0o444)
    x.check(A, ["qc", "t.a", "a", "ro"])
    os.chmod(x.path("ro"), 0o644); x.write("ro", "existing\n"); os.chmod(x.path("ro"), 0o444)
    os.mkdir(x.path("rod")); os.chmod(x.path("rod"), 0o555)
    os.mkdir(x.path("sub"))
    x.write("unreadable", "u", mode=0o000)
    if fam == "gnu":
        x.check(A, ["x", "t.a", "ro"], err="ro: Permission denied\n", rc=1)
        x.eq("existing read-only file removed", False, x.exists("ro"))
        x.check(A, ["x", "--output=rod", "t.a", "a"], err="rod/a: Permission denied\n", rc=1)
        x.check(A, ["rc", "rod/new.a", "a"], err="ar: rod/new.a: Permission denied\n", rc=1)
        x.check(A, ["rc", "t.a", "sub"], err="ar: sub: file format not recognized\n", rc=1)
        x.check(A, ["rc", "t.a", "unreadable"], err="ar: unreadable: Permission denied\n", rc=1)
        x.check(A, ["rc", "new.a", "a", "missing"], err="ar: missing: No such file or directory\n", rc=1)
    else:
        x.check(A, ["x", "t.a", "ro"], err=llvm_err("ro: Permission denied"), rc=1)
        x.eq("existing read-only file kept", b"existing\n", x.read("ro"))
        x.check(A, ["x", "--output=rod", "t.a", "a"], err=llvm_err("a: Permission denied"), rc=1)
        x.check(A, ["rc", "rod/new.a", "a"], err=llvm_err("rod/new.a: Permission denied"), rc=1)
        x.check(A, ["rc", "t.a", "sub"], err=llvm_err("sub: Is a directory"), rc=1)
        x.check(A, ["rc", "t.a", "unreadable"], err=llvm_err("unreadable: Permission denied"), rc=1)
        x.check(A, ["rc", "new.a", "a", "missing"], err=llvm_err("missing: No such file or directory"), rc=1)
    x.eq("no partial archive", False, x.exists("new.a"))
    x.eq("archive unchanged", ["a", "ro"], x.members("t.a"))
    x.eq("no temp files left", ["a"] + (["ro"] if fam == "llvm" else []) + ["rod", "sub", "t.a", "unreadable"],
         x.listdir())
    os.chmod(x.path("rod"), 0o755)


@exp("E-NOT-ARCHIVE")
def _(x, fam):
    A = AR(fam)
    x.write("junk", "not an archive\n")
    x.write("empty", "")
    x.write("a", "a\n")
    for f in ("junk", "empty"):
        for args in (["t", f], ["r", f, "a"], ["x", f], ["d", f, "a"]):
            if fam == "gnu":
                x.check(A, args, err=f"ar: {f}: file format not recognized\n", rc=1)
            else:
                x.check(A, args, err=llvm_err(f"unable to load '{f}': file too small to be an archive"), rc=1)
    x.eq("unchanged", b"not an archive\n", x.read("junk"))
    x.write("big", "x" * 100)
    if fam == "gnu":
        x.check(A, ["t", "big"], err="ar: big: file format not recognized\n", rc=1)
    else:
        x.check(A, ["t", "big"], err=llvm_err("unable to load 'big': file too small to be an archive"), rc=1)


@exp("E-UPDATE")
def _(x, fam):
    A = AR(fam)
    gv = fam == "gnu"
    x.write("m", "v1\n", mtime=ts("2010-01-01 00:00"))
    x.check(A, ["rcU", "u.a", "m"])
    x.write("m", "v2\n", mtime=ts("2005-01-01 00:00"))
    x.check(A, ["ruvU", "u.a", "m"])
    x.eq("older file not inserted", "v1\n", x.run(A, ["p", "u.a"])[0])
    x.write("m", "v3\n", mtime=ts("2010-01-01 00:00"))
    x.check(A, ["ruvU", "u.a", "m"], out="" if gv else "")
    x.eq("same date: GNU keeps, LLVM replaces", "v1\n" if gv else "v3\n", x.run(A, ["p", "u.a"])[0])
    x.write("m", "v4\n", mtime=ts("2010-01-01 00:00:01"))
    x.check(A, ["ruvU", "u.a", "m"], out="r - m\n" if gv else "")
    x.eq("newer inserted", "v4\n", x.run(A, ["p", "u.a"])[0])
    x.write("n", "n\n", mtime=ts("2000-01-01 00:00"))
    x.check(A, ["ruvU", "u.a", "n"], out="a - n\n" if gv else "")
    x.eq("absent member added", ["m", "n"], x.members("u.a"))
    # Deterministic archive: member date 0, so any file is newer.
    x.write("d", "d1\n"); x.check(A, ["rc", "d.a", "d"])
    x.write("d", "d2\n", mtime=ts("1990-01-01 00:00"))
    if gv:
        x.check(A, ["ru", "d.a", "d"], err="ar: `u' modifier ignored since `D' is the default (see `U')\n")
    else:
        x.check(A, ["ru", "d.a", "d"])
    x.eq("replaced", "d2\n", x.run(A, ["p", "d.a"])[0])
    x.check(A, ["ruD", "d.a", "d"], err="ar: `u' is not meaningful with the `D' option - replacement will always happen.\n"
            if gv else "")


@exp("E-FULLPATH")
def _(x, fam):
    A = AR(fam)
    gv = fam == "gnu"
    x.write("sub/a", "S\n"); x.write("a", "T\n")
    x.write("sub/longer-name-than-15.o", "L\n")
    x.check(A, ["rcvP", "p.a", "sub/a", "a", "sub/longer-name-than-15.o"],
            out="a - sub/a\na - a\na - sub/longer-name-than-15.o\n" if gv else "")
    if gv:
        # A short path name is read back up to its first '/'.
        x.check(A, ["t", "p.a"], out="sub\na\nsub/longer-name-than-15.o\n")
        x.check(A, ["tP", "p.a", "sub/longer-name-than-15.o"], out="sub/longer-name-than-15.o\n")
        x.check(A, ["t", "p.a", "longer-name-than-15.o"], err="no entry longer-name-than-15.o in archive\n")
        x.check(A, ["t", "p.a", "sub/longer-name-than-15.o"], err="no entry sub/longer-name-than-15.o in archive\n")
        x.check(A, ["tP", "p.a", "longer-name-than-15.o"], err="no entry longer-name-than-15.o in archive\n")
        x.check(A, ["d", "p.a", "longer-name-than-15.o"])
        x.eq("d by base name does not match", 3, len(x.members("p.a")))
        x.check(A, ["rv", "p.a", "sub/a"], out="r - sub/a\n")
        # ... and rewriting without P drops the directory part of stored names.
        x.eq("r without P matches basename", "sub,a,longer-name-than-15.o", order(x, fam, "p.a"))
    else:
        # P affects matching only; regular archives store base names.
        x.check(A, ["t", "p.a"], out="a\na\nlonger-name-than-15.o\n")
        x.check(A, ["tP", "p.a", "sub/a"], err=llvm_err("'sub/a' was not found"), rc=1)
        x.check(A, ["t", "p.a", "sub/a"], out="a\n")
        x.check(A, ["rv", "p.a", "sub/a"])
        x.eq("replaced first a", "S\nT\nL\n", x.run(A, ["p", "p.a"])[0])


@exp("E-TRUNCATE")
def _(x, fam):
    A = AR(fam)
    x.write("abcdefghijklmnopqrst", "L\n")
    if fam == "gnu":
        x.check(A, ["rcf", "f.a", "abcdefghijklmnopqrst"])
        x.check(A, ["t", "f.a"], out="abcdefghijklmno\n")
        x.check(A, ["rc", "f.a", "abcdefghijklmnopqrst"])
        x.check(A, ["t", "f.a"], out="abcdefghijklmno\nabcdefghijklmnopqrst\n")
        x.write("abcdefghijklmnopqrst", "N\n")
        x.check(A, ["rcfv", "f.a", "abcdefghijklmnopqrst"], out="r - abcdefghijklmnopqrst\n")
        # f truncates every member name written, including untouched ones.
        x.check(A, ["t", "f.a"], out="abcdefghijklmno\nabcdefghijklmno\n")
        x.check(A, ["p", "f.a"], out="N\nL\n")
        x.check(A, ["rc", "f2.a", "abcdefghijklmnopqrst"])
        x.check(A, ["rcf", "f2.a", "abcdefghijklmnopqrst"])
        x.check(A, ["t", "f2.a"], out="abcdefghijklmno\n")
    else:
        x.check(A, ["rcf", "f.a", "abcdefghijklmnopqrst"], out=llvm_help(), err=llvm_err("unknown option f"), rc=1)


@exp("E-SYMTAB")
def _(x, fam):
    A, R = AR(fam), RL(fam)
    x.obj("f.o", "int f(void){return 1;}\n")
    x.obj("g.o", "int g(void){return 2;}\n")
    x.write("t.txt", "txt\n")
    x.check(A, ["rc", "a1.a", "f.o"]); x.eq("rc", True, x.has_index("a1.a"))
    x.check(A, ["rcS", "a2.a", "f.o"]); x.eq("rcS", False, x.has_index("a2.a"))
    x.check(A, ["q", "a2.a", "g.o"]); x.eq("q rebuilds", True, x.has_index("a2.a"))
    x.check(A, ["rcS", "a3.a", "f.o"]); x.check(A, ["s", "a3.a"]); x.eq("s", True, x.has_index("a3.a"))
    x.check(A, ["rcS", "a4.a", "f.o"]); x.check(R, ["a4.a"]); x.eq("ranlib", True, x.has_index("a4.a"))
    x.check(A, ["rc", "a5.a", "f.o"]); x.check(A, ["qS", "a5.a", "g.o"]); x.eq("qS drops", False, x.has_index("a5.a"))
    x.check(A, ["rc", "a6.a", "f.o"]); x.check(A, ["dS", "a6.a", "f.o"]); x.eq("dS", False, x.has_index("a6.a"))
    x.check(A, ["rc", "a7.a", "t.txt"]); x.eq("no symbols -> no index", False, x.has_index("a7.a"))
    x.check(A, ["rcsS", "a8.a", "f.o"]); x.eq("sS: last wins", False, x.has_index("a8.a"))
    x.check(A, ["rcSs", "a9.a", "f.o"]); x.eq("Ss: last wins", True, x.has_index("a9.a"))
    x.check(A, ["rcS", "b1.a", "f.o"]); x.check(A, ["t", "b1.a"], out="f.o\n")
    x.eq("t does not add", False, x.has_index("b1.a"))
    # GNU: t with s lists nothing and writes the index; LLVM lists, no index.
    x.check(A, ["ts", "b1.a"], out="" if fam == "gnu" else "f.o\n")
    x.eq("ts", fam == "gnu", x.has_index("b1.a"))
    x.check(A, ["rcS", "b2.a", "f.o"]); x.check(A, ["xs", "b2.a"])
    x.eq("xs extracts, no index", False, x.has_index("b2.a"))
    x.eq("xs extracted", True, x.exists("f.o"))
    if fam == "gnu":
        x.check(A, ["s", "a1.a", "f.o"])
    x.check(A, ["rcS", "b3.a", "f.o"])
    x.check(A, ["sv", "b3.a"])
    x.check(A, ["rcsv", "b4.a", "f.o"], out="a - f.o\n" if fam == "gnu" else "")


@exp("E-SYMTAB-DATE")
def _(x, fam):
    """The s operation rewrites an index that already exists (GNU) or leaves
    the archive untouched (LLVM)."""
    A = AR(fam)
    x.obj("f.o", "int f(void){return 1;}\n")
    x.check(A, ["rc", "a.a", "f.o"])
    os.utime(x.path("a.a"), (1000000000, 1000000000))
    x.check(A, ["s", "a.a"])
    touched = int(os.stat(x.path("a.a")).st_mtime) != 1000000000
    x.eq("archive rewritten by s when index exists", fam == "gnu", touched)


# ==========================================================================
# 4. Deterministic mode, environment
# ==========================================================================

@exp("E-DETERMINISTIC")
def _(x, fam):
    A = AR(fam)
    x.write("h", "hello\n", mode=0o640, mtime=ts("2001-01-01 00:00"))
    ug = f"{UID}/{GID}"
    for mods, want in (("", "rw-r--r-- 0/0      6 Jan  1 00:00 1970 h\n"),
                       ("D", "rw-r--r-- 0/0      6 Jan  1 00:00 1970 h\n"),
                       ("U", f"rw-r----- {ug}      6 Jan  1 00:00 2001 h\n"),
                       ("UD", "rw-r--r-- 0/0      6 Jan  1 00:00 1970 h\n"),
                       ("DU", f"rw-r----- {ug}      6 Jan  1 00:00 2001 h\n")):
        if x.exists("d.a"):
            os.unlink(x.path("d.a"))
        x.check(A, ["rc" + mods, "d.a", "h"])
        x.check(A, ["tv", "d.a"], out=want)
    # Existing members keep their recorded values when others change... in U
    x.check(A, ["rcU", "k.a", "h"])
    x.write("i", "i\n")
    x.check(A, ["rc", "k.a", "i"])
    o = x.run(A, ["tv", "k.a"])[0].splitlines()
    if fam == "gnu":
        x.eq("old member kept under D", f"rw-r----- {ug}      6 Jan  1 00:00 2001 h", o[0])
    else:
        x.eq("old member normalised under D", "rw-r--r-- 0/0      6 Jan  1 00:00 1970 h", o[0])


@exp("E-ENV")
def _(x, fam):
    A = AR(fam)
    x.write("h", "hello\n", mtime=ts("2001-01-01 00:00"))
    ug = f"{UID}/{GID}"
    base = f"rw-r--r-- {ug}      6 Jan  1 00:00 2001 h\n"
    for e in ({"ARFLAGS": "U"}, {"AR_FLAGS": "U"}, {"ZERO_AR_DATE": "1"}, {"POSIXLY_CORRECT": "1"}):
        if x.exists("e.a"):
            os.unlink(x.path("e.a"))
        x.check(A, ["rcU", "e.a", "h"], env=e)
        x.check(A, ["tv", "e.a"], out=base)
    for sde, gnu_date in (("1000000000", "Sep  9 01:46 2001"), ("900000000", "Jul  9 16:00 1998"),
                          ("0", "Jan  1 00:00 1970"), ("-5", "Dec 31 23:59 1969"),
                          ("abc", "Jan  1 00:00 1970"), ("", "Jan  1 00:00 1970"),
                          ("2000000000", "May 18 03:33 2033")):
        if x.exists("e.a"):
            os.unlink(x.path("e.a"))
        x.check(A, ["rcU", "e.a", "h"], env={"SOURCE_DATE_EPOCH": sde})
        want = f"rw-r--r-- {ug}      6 {gnu_date} h\n" if fam == "gnu" else base
        x.check(A, ["tv", "e.a"], out=want)
        if x.exists("e.a"):
            os.unlink(x.path("e.a"))
        x.check(A, ["rc", "e.a", "h"], env={"SOURCE_DATE_EPOCH": sde})
        x.check(A, ["tv", "e.a"], out="rw-r--r-- 0/0      6 Jan  1 00:00 1970 h\n")


@exp("E-MTIME-ZERO")
def _(x, fam):
    A = AR(fam)
    x.write("z", "z\n", mtime=0)
    x.write("one", "1\n", mtime=1)
    x.write("neg", "n\n", mtime=-100)
    now = int(time.time())
    x.check(A, ["rcU", "z.a", "z", "one"])
    o = x.run(A, ["tv", "z.a"])[0].splitlines()
    if fam == "gnu":
        # A file whose mtime is 0 is recorded with the current time.
        stamp = time.strftime("%b %e %H:%M %Y", time.gmtime(now))
        stamp2 = time.strftime("%b %e %H:%M %Y", time.gmtime(now + 60))
        x.eq("mtime 0 -> now", True, stamp in o[0] or stamp2 in o[0])
    else:
        x.eq("mtime 0 kept", f"rw-r--r-- {UID}/{GID}      2 Jan  1 00:00 1970 z", o[0])
    x.eq("mtime 1", f"rw-r--r-- {UID}/{GID}      2 Jan  1 00:00 1970 one", o[1])
    x.check(A, ["rcU", "n.a", "neg"])
    if fam == "gnu":
        x.check(A, ["tv", "n.a"], out=f"rw-r--r-- {UID}/{GID}      2 Dec 31 23:58 1969 neg\n")
    else:
        x.check(A, ["tv", "n.a"], out=Regex(r"rw-r--r-- \d+/\d+      2"),
                err=llvm_err("truncated or malformed archive (characters in LastModified field in archive "
                             "member header are not all decimal numbers: '-100' for the archive member "
                             "header at offset 8)"), rc=1)


# ==========================================================================
# 5. Time zones
# ==========================================================================

TZ_INSTANTS = [
    "2026-01-15 12:00", "2026-07-15 12:00",
    "2026-03-08 06:59", "2026-03-08 07:00", "2026-03-08 08:59", "2026-03-08 09:00",
    "2026-03-29 00:59", "2026-03-29 01:00",
    "2026-10-25 00:59", "2026-10-25 01:00",
    "2026-11-01 01:59", "2026-11-01 02:00", "2026-11-01 03:59", "2026-11-01 04:00",
    "2026-11-01 05:59", "2026-11-01 06:00",
    "2000-04-02 06:59", "2000-04-02 07:00", "2000-10-29 01:59", "2000-10-29 02:00",
    "2000-10-29 05:59", "2000-10-29 06:00",
    "2038-01-19 03:14", "2040-07-01 00:00",
]

# TZ value -> reference-model kind used by tz_expect() to compute the
# expected "%b %e %H:%M %Y" date of each instant above, per tool.
TZ_TABLE = {
    "UTC": None,  # identical to the UTC instant
    "": None,
    "garbage": None,
    "JST-9": "+9",
    "<+03>-3": "+3",
    "ABC+3:30": "-3:30",
    "CET-1CEST,M3.5.0,M10.5.0/3": "CET",
    "XYZ3ABC,M3.2.0,M11.1.0": "XYZR",
    "EST5EDT": "EST5EDT",
    "XYZ3ABC": "XYZ",
    ":America/New_York": "NY",
    "America/New_York": "NY",
}


def _fmt(epoch, offset_s):
    return time.strftime("%b %e %H:%M %Y", time.gmtime(epoch + offset_s))


def _posix_rule_offset(epoch, std, dst, start, end):
    """Offsets in seconds east of UTC; start/end = (month, week, wday, local_secs)."""
    y = time.gmtime(epoch).tm_year

    def nth(month, week, wday, secs, off):
        import datetime
        d = datetime.date(y, month, 1)
        shift = (wday - (d.isoweekday() % 7)) % 7
        day = 1 + shift + 7 * (week - 1)
        last = (datetime.date(y + (month == 12), month % 12 + 1, 1) - datetime.timedelta(days=1)).day
        while day > last:
            day -= 7
        return calendar.timegm((y, month, day, 0, 0, 0)) + secs - off
    s = nth(*start, std)
    e = nth(*end, dst)
    return dst if s <= epoch < e else std


def tz_expect(kind, epoch, family):
    """Reference model for TZ_TABLE kinds.  Rule-based kinds follow POSIX;
    rule-less kinds follow the measured glibc 2.43 behaviour (claims C-TZ-*)."""
    H = 3600
    if kind is None:
        return _fmt(epoch, 0)
    if kind == "+9":
        return _fmt(epoch, 9 * H)
    if kind == "+3":
        return _fmt(epoch, 3 * H)
    if kind == "-3:30":
        return _fmt(epoch, -(3 * H + 1800))
    if kind == "CET":
        return _fmt(epoch, _posix_rule_offset(epoch, H, 2 * H, (3, 5, 0, 2 * H), (10, 5, 0, 3 * H)))
    if kind == "XYZR":
        return _fmt(epoch, _posix_rule_offset(epoch, -3 * H, -2 * H, (3, 2, 0, 2 * H), (11, 1, 0, 2 * H)))
    y = time.gmtime(epoch).tm_year
    if kind == "NY":
        if y <= 2006:
            off = _posix_rule_offset(epoch, -5 * H, -4 * H, (4, 1, 0, 2 * H), (10, 5, 0, 2 * H))
        else:
            off = _posix_rule_offset(epoch, -5 * H, -4 * H, (3, 2, 0, 2 * H), (11, 1, 0, 2 * H))
        return _fmt(epoch, off)
    # Rule-less DST strings (claims C-TZ-5..C-TZ-7), measured on glibc 2.43
    # with posixrules -> America/New_York:
    #   * from 2038 on: America/New_York's own rule and offsets apply;
    #   * before: std/dst offsets of the TZ string (dst = std + 1 h);
    #     DST starts at NY_start + (std - NY_std), offsets east of UTC
    #     (07:00 UTC for EST5EDT, 09:00 UTC for XYZ3ABC in 2026);
    #     DST ends at NY_end (06:00 UTC) for GNU ar (localtime()) and at
    #     NY_end + dst (02:00 UTC for EST5EDT, 04:00 UTC for XYZ3ABC) for
    #     llvm-ar (localtime_r() without tzset()).
    if y >= 2038:
        return tz_expect("NY", epoch, family)
    std = -5 * H if kind == "EST5EDT" else -3 * H
    dst = std + H
    ny_start = {2000: ts("2000-04-02 07:00"), 2026: ts("2026-03-08 07:00")}[y]
    ny_end = {2000: ts("2000-10-29 06:00"), 2026: ts("2026-11-01 06:00")}[y]
    start = ny_start + (std - (-5 * H))
    end = ny_end if family == "gnu" else ny_end + dst
    return _fmt(epoch, dst if start <= epoch < end else std)


@exp("E-TZ")
def _(x, fam):
    A = AR(fam)
    names = []
    for i, s in enumerate(TZ_INSTANTS):
        n = f"t{i:02d}"
        x.write(n, "x", mtime=ts(s))
        names.append(n)
    x.check("gnu-ar", ["qcU", "z.a"] + names)
    for tz, kind in TZ_TABLE.items():
        o, _, _ = x.check(A, ["tv", "z.a"], env={"TZ": tz}, out=ANY)
        got = [" ".join(l.split()[3:7]) for l in o.splitlines()]
        want = [" ".join(tz_expect(kind, ts(s), fam).split()) for s in TZ_INSTANTS]
        if got != want:
            diffs = [(TZ_INSTANTS[i], want[i], got[i]) for i in range(len(want)) if want[i] != got[i]]
            raise Mismatch(f"{x.eid}: TZ={tz!r}: (instant, expected, actual): {diffs}")
    # TZ unset behaves like TZ=/etc/localtime (glibc manual).
    o1 = x.run(A, ["tv", "z.a"], unset=("TZ",))[0]
    o2 = x.run(A, ["tv", "z.a"], env={"TZ": "/etc/localtime"})[0]
    x.eq("unset == /etc/localtime", o2, o1)


LIBC_PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
int main(int argc, char **argv) {
  int mode = atoi(argv[1]);
  for (int i = 2; i < argc; i++) {
    time_t t = (time_t)atoll(argv[i]);
    struct tm s, *p = mode ? localtime_r(&t, &s) : localtime(&t);
    char b[64];
    strftime(b, sizeof b, "%b %e %H:%M %Y", p);
    puts(b);
  }
  return 0;
}
"""


@exp("E-TZ-LIBC")
def _(x, fam):
    """GNU ar's dates equal glibc localtime(); llvm-ar's equal localtime_r()
    without tzset() (the call llvm/lib/Support/Chrono.cpp makes)."""
    x.write("probe.c", LIBC_PROBE)
    subprocess.run([GCC, "-O1", "-o", x.path("probe"), x.path("probe.c")], check=True, env=BASE_ENV)
    names = []
    for i, s in enumerate(TZ_INSTANTS):
        n = f"t{i:02d}"
        x.write(n, "x", mtime=ts(s))
        names.append(n)
    x.check("gnu-ar", ["qcU", "z.a"] + names)
    for tz in TZ_TABLE:
        e = dict(BASE_ENV, TZ=tz)
        p = subprocess.run([x.path("probe"), "0" if fam == "gnu" else "1"] + [str(ts(s)) for s in TZ_INSTANTS],
                           capture_output=True, env=e, text=True)
        o, _, _ = x.check(AR(fam), ["tv", "z.a"], env={"TZ": tz}, out=ANY)
        got = [" ".join(l.split()[3:7]) for l in o.splitlines()]
        x.eq(f"TZ={tz!r}", [" ".join(l.split()) for l in p.stdout.splitlines()], got)


@exp("E-TZ-POSIXRULES", tools=("gnu",))
def _(x, fam):
    x.eq("posixrules link", "America/New_York", os.readlink("/usr/share/zoneinfo/posixrules"))
    x.eq("no EST5EDT zone file", False, os.path.exists("/usr/share/zoneinfo/EST5EDT"))


# ==========================================================================
# 6. Response files
# ==========================================================================

def rsp_names(x, fam, content, extra=(), files=()):
    """Write content to file 'rsp', create the listed member files, run
    'qc t.a @rsp extra...' and return (rc, member list, stderr)."""
    A = AR(fam)
    for f in files:
        x.write(f, "x")
    x.write("rsp", content)
    if x.exists("t.a"):
        os.unlink(x.path("t.a"))
    o, e, c = x.run(A, ["qc", "t.a", "@rsp"] + list(extra))
    m = x.members("t.a") if x.exists("t.a") else None
    for f in files:
        if x.exists(f):
            os.unlink(x.path(f))
    return c, m, e


RSP_CASES = [
    # (id, content, files to create, expected members GNU, expected members LLVM)
    ("plain", b"a b\n", ["a", "b"], ["a", "b"], ["a", "b"]),
    ("tabs-newlines", b"a\tb\n\nc", ["a", "b", "c"], ["a", "b", "c"], ["a", "b", "c"]),
    ("crlf", b"a\r\nb\r\n", ["a", "b"], ["a", "b"], ["a", "b"]),
    ("vt-ff", b"a\vb\fc", ["a", "b", "c", "a\vb\fc"], ["a", "b", "c"], ["a\vb\fc"]),
    ("dq", b'"a b"', ["a b"], ["a b"], ["a b"]),
    ("sq", b"'a b'", ["a b"], ["a b"], ["a b"]),
    ("sq-in-dq", b"\"a'b\"", ["a'b"], ["a'b"], ["a'b"]),
    ("dq-in-sq", b"'a\"b'", ['a"b'], ['a"b'], ['a"b']),
    ("bs-space", b"a\\ b", ["a b"], ["a b"], ["a b"]),
    ("bs-bs", b"a\\\\b", ["a\\b"], ["a\\b"], ["a\\b"]),
    ("bs-letter", b"a\\qb", ["aqb"], ["aqb"], ["aqb"]),
    ("bs-dq-in-dq", b'"a\\"b"', ['a"b'], ['a"b'], ['a"b']),
    ("bs-in-sq", b"'a\\qb'", ["aqb", "a\\qb"], ["a\\qb"], ["aqb"]),
    ("bs-newline-gnu", b"a\\\nb", ["ab"], ["ab"], None),
    ("bs-newline-llvm", b"a\\\nb", ["a\nb"], None, ["a\nb"]),
    ("adjacent-quotes", b'a"b c"d', ["ab cd"], ["ab cd"], ["ab cd"]),
    ("mixed-quotes", b"'a'\"b\"c", ["abc"], ["abc"], ["abc"]),
    ("hash-not-comment", b"#a b", ["#a", "b"], ["#a", "b"], ["#a", "b"]),
    ("trailing-bs", b"a\\", ["a", "a\\"], ["a"], ["a\\"]),
    ("utf8-bom", b"\xef\xbb\xbfa b", ["a", "b", "﻿a"], ["﻿a", "b"], ["a", "b"]),
    ("empty-file", b"", ["a"], [], []),
    ("only-space", b"  \n\t ", ["a"], [], []),
]


@exp("E-RSP-TOKENS")
def _(x, fam):
    for cid, content, files, g, l in RSP_CASES:
        if (g if fam == "gnu" else l) is None:
            continue
        c, m, e = rsp_names(x, fam, content, files=files, extra=["a"] if cid in ("empty-file", "only-space") else ())
        want = g if fam == "gnu" else l
        if cid in ("empty-file", "only-space"):
            want = ["a"]
        # (A member name may contain a newline; compare the joined listing.)
        if c != 0 or "\n".join(m) != "\n".join(want):
            raise Mismatch(f"{x.eid}: case {cid}: rc={c} members={m!r} expected {want!r} err={e!r}")


@exp("E-RSP-SPECIAL")
def _(x, fam):
    A = AR(fam)
    x.write("a", "x")
    # Empty quoted token -> an empty argument.
    c, m, e = rsp_names(x, fam, b'"" a')
    x.eq("empty arg rc", 1, c)
    x.eq("empty arg err", expected("ar: : No such file or directory\n", "gnu-ar", rc=1) if fam == "gnu"
         else llvm_err("No such file or directory"), e)
    # Unterminated quote runs to end of file.
    c, m, e = rsp_names(x, fam, b'"a b\n')
    x.eq("unterminated", expected("ar: a b\n: No such file or directory\n", "gnu-ar", rc=1) if fam == "gnu"
         else llvm_err("a b\n: No such file or directory"), e)
    # Response file supplying the operation.
    x.write("ops", "rc")
    x.check(A, ["@ops", "o.a", "a"])
    x.eq("ops from rsp", ["a"], x.members("o.a"))
    # '@' not at the start of an argument is literal.
    x.write("inner", "a")
    if fam == "gnu":
        x.check(A, ["qc", "t2.a", "x@inner"], err="ar: x@inner: No such file or directory\n", rc=1)
    else:
        x.check(A, ["qc", "t2.a", "x@inner"], err=llvm_err("x@inner: No such file or directory"), rc=1)
    # Absolute path.
    x.check(A, ["qc", "t3.a", "@" + x.path("inner")])
    x.eq("absolute", ["a"], x.members("t3.a"))


@exp("E-RSP-NEST")
def _(x, fam):
    A = AR(fam)
    for n in ("a", "b", "c", "d1/c"):
        x.write(n, "x")
    x.write("d1/outer", "b @inner")
    x.write("d1/inner", "d1/c")
    x.write("inner", "a")
    x.check(A, ["qc", "t.a", "@d1/outer"])
    x.eq("nested @file is relative to the cwd", ["b", "a"], x.members("t.a"))
    x.write("l1", "a @l2"); x.write("l2", "b @l1"); x.write("self", "a @self")
    if fam == "gnu":
        x.check(A, ["qc", "s.a", "@self"], err="ar: error: too many @-files encountered\n", rc=1)
        x.check(A, ["qc", "s.a", "@l1"], err="ar: error: too many @-files encountered\n", rc=1)
    else:
        x.check(A, ["qc", "s.a", "@self"],
                err=f"recursive expansion of: '{x.path('self')}'\n" +
                llvm_err("@self: No such file or directory"), rc=1)
        x.check(A, ["qc", "s.a", "@l1"],
                err=f"recursive expansion of: '{x.path('l1')}'\n" +
                llvm_err("@l1: No such file or directory"), rc=1)
    x.eq("nothing written", False, x.exists("s.a"))


@exp("E-RSP-LIMIT", tools=("gnu",))
def _(x, fam):
    x.write("a", "x")
    for i in range(1, 2001):
        x.write(f"s{i}", "a")
    x.check("gnu-ar", ["qc", "ok.a"] + [f"@s{i}" for i in range(1, 2000)])
    x.eq("1999 expansions", 1999, len(x.members("ok.a")))
    x.check("gnu-ar", ["qc", "bad.a"] + [f"@s{i}" for i in range(1, 2001)],
            err="ar: error: too many @-files encountered\n", rc=1)
    x.eq("nothing written", False, x.exists("bad.a"))
    # LLVM has no such limit.
    x.check("llvm-ar", ["qc", "llvm.a"] + [f"@s{i}" for i in range(1, 2001)])
    x.eq("llvm 2000", 2000, len(x.members("llvm.a")))


@exp("E-RSP-MISSING")
def _(x, fam):
    A = AR(fam)
    x.write("a", "x")
    os.mkdir(x.path("d1"))
    x.write("unread", "a", mode=0)
    if fam == "gnu":
        x.check(A, ["qc", "t.a", "@missing", "a"], err="ar: @missing: No such file or directory\n", rc=1)
        x.check(A, ["qc", "t.a", "@", "a"], err="ar: @: No such file or directory\n", rc=1)
        x.check(A, ["qc", "t.a", "@d1", "a"], err="ar: error: @-file refers to a directory\n", rc=1)
        x.check(A, ["qc", "t.a", "@unread", "a"], err="ar: @unread: No such file or directory\n", rc=1)
    else:
        x.check(A, ["qc", "t.a", "@missing", "a"], err=llvm_err("@missing: No such file or directory"), rc=1)
        x.check(A, ["qc", "t.a", "@", "a"],
                err=f"cannot not open file '{x.dir}': Is a directory\n" + llvm_err("@: No such file or directory"), rc=1)
        x.check(A, ["qc", "t.a", "@d1", "a"],
                err=f"cannot not open file '{x.path('d1')}': Is a directory\n" +
                llvm_err("@d1: No such file or directory"), rc=1)
        x.check(A, ["qc", "t.a", "@unread", "a"],
                err=f"cannot not open file '{x.path('unread')}': Permission denied\n" +
                llvm_err("@unread: No such file or directory"), rc=1)
    os.chmod(x.path("unread"), 0o644)


@exp("E-RSP-WINDOWS", tools=("llvm",))
def _(x, fam):
    x.write("a b", "x"); x.write("a\\b", "x"); x.write("ab", "x")
    for content, quoting, want in ((b'"a b"', "windows", ["a b"]), (b"a\\b", "windows", ["a\\b"]),
                                   (b"a\\b", "posix", ["ab"]), (b"'a b'", "windows", None)):
        x.write("rsp", content)
        if x.exists("t.a"):
            os.unlink(x.path("t.a"))
        o, e, c = x.run("llvm-ar", ["qc", "t.a", f"--rsp-quoting={quoting}", "@rsp"])
        c = c if x.exists("t.a") else 1
        got = x.members("t.a") if c == 0 else None
        x.eq(f"{content!r} {quoting}", want, got)
    # The quoting option is honoured wherever it appears, even after @file.
    x.write("rsp", b"a\\b")
    if x.exists("t.a"):
        os.unlink(x.path("t.a"))
    x.check("llvm-ar", ["qc", "t.a", "@rsp", "--rsp-quoting", "windows"])
    x.eq("late option", ["a\\b"], x.members("t.a"))


@exp("E-RSP-RANLIB")
def _(x, fam):
    R = RL(fam)
    x.obj("f.o", "int f(void){return 1;}\n")
    x.check(AR(fam), ["rcS", "a.a", "f.o"])
    x.write("rsp", "a.a")
    if fam == "gnu":
        x.check(R, ["@rsp"])
        x.eq("ranlib expands @file", True, x.has_index("a.a"))
    else:
        x.check(R, ["@rsp"], err=llvm_err("unable to load '@rsp': No such file or directory", "llvm-ranlib"), rc=1)


# ==========================================================================
# 7. ranlib
# ==========================================================================

@exp("E-RANLIB")
def _(x, fam):
    R = RL(fam)
    x.obj("f.o", "int f(void){return 1;}\n")
    x.write("t.txt", "t\n")
    x.check(AR(fam), ["rcS", "a.a", "f.o"])
    x.check(AR(fam), ["rcS", "b.a", "f.o"])
    if fam == "gnu":
        x.check(R, ["nope.a"], err="ranlib: 'nope.a': No such file\n", rc=1)
        x.check(R, ["t.txt"], err="ranlib: t.txt: file format not recognized\n", rc=1)
        x.check(R, ["-x", "a.a"], err="ranlib: invalid option -- 'x'\n")
        x.eq("-x: archive still processed", True, x.has_index("a.a"))
        x.check(AR(fam), ["rcS", "a.a", "f.o"])
        x.check(R, ["-X32_64", "a.a"], err="".join(f"ranlib: invalid option -- '{c}'\n" for c in "X32_64"))
        x.eq("-X32_64: archive still processed", True, x.has_index("a.a"))
        x.check(AR(fam), ["rcS", "a.a", "f.o"])
        x.check(R, ["-vD", "a.a"], out=version("gnu-ranlib"))
        x.eq("-v exits first", False, x.has_index("a.a"))
        x.check(R, ["-D", "a.a"]); x.eq("-D", True, x.has_index("a.a"))
        x.check(R, ["-U", "a.a"])
        x.check(R, ["-t", "a.a"])
        x.check(R, ["a.a", "b.a"])
        x.eq("several archives", True, x.has_index("b.a"))
        x.check(R, ["--plugin", "x.so", "a.a"])
        x.check(R, ["-DUt", "a.a"])
        x.check(R, ["a.a", "nope.a"], err="ranlib: 'nope.a': No such file\n", rc=1)
        x.check(AR(fam), ["rcS", "z.a", "f.o"])
        x.check(R, ["-t", "z.a"], err="ranlib: z.a: no archive map to update\n", rc=1)
    else:
        P = "llvm-ranlib"
        x.check(R, ["nope.a"], err=llvm_err("unable to load 'nope.a': No such file or directory", P), rc=1)
        x.check(R, ["t.txt"], err=llvm_err("unable to load 't.txt': file too small to be an archive", P), rc=1)
        x.check(R, ["-x", "a.a"], err=llvm_err("Invalid option: '-x'", P), rc=1)
        x.check(R, ["-t", "a.a"], err=llvm_err("Invalid option: '-t'", P), rc=1)
        x.check(R, ["-v", "a.a"], err=llvm_err("Invalid option: '-v'", P), rc=1)
        x.check(R, ["-Dx", "a.a"], err=llvm_err("Invalid option: '-x'", P), rc=1)
        x.check(R, ["-vD", "a.a"], err=llvm_err("Invalid option: '-vD'", P), rc=1)
        x.check(R, ["-X32_64", "a.a"], err=llvm_err("-X32_64 option not supported on non AIX OS", P), rc=1)
        x.check(R, ["--plugin", "a.a"], err=llvm_err("Invalid option: '--plugin'", P), rc=1)
        x.eq("not processed", False, x.has_index("a.a"))
        x.check(R, ["-DU", "a.a"]); x.eq("-DU", True, x.has_index("a.a"))
        x.check(R, ["a.a", "b.a"]); x.eq("several archives", True, x.has_index("b.a"))
        x.check(R, ["b.a", "nope.a"], err=llvm_err("unable to load 'nope.a': No such file or directory", P), rc=1)
        x.check(R, ["--", "a.a"], err=llvm_err("Invalid option: '--'", P), rc=1)


@exp("E-RANLIB-DATE")
def _(x, fam):
    """-U and -D on the index; observed with GNU ar tv of the index member
    via nm is not possible, so the archive bytes are compared instead."""
    R = RL(fam)
    x.obj("f.o", "int f(void){return 1;}\n")
    x.check(AR(fam), ["rcS", "a.a", "f.o"])
    x.check(R, ["-D", "a.a"])
    d = x.read("a.a")
    x.check(AR(fam), ["rcS", "b.a", "f.o"])
    x.check(R, ["b.a"])
    x.eq("default is -D", d, x.read("b.a"))
    x.check(AR(fam), ["rcS", "c.a", "f.o"])
    x.check(R, ["-U", "c.a"])
    x.eq("-U differs from -D", True, x.read("c.a") != d)


# ==========================================================================
# 8. Thin archives, libdeps, L
# ==========================================================================

@exp("E-THIN")
def _(x, fam):
    A = AR(fam)
    x.write("a", "a\n"); x.write("b", "b\n"); x.write("sub/s", "s\n")
    x.check(A, ["rcT", "th.a", "a", "sub/s"])
    x.check(A, ["t", "th.a"], out="a\nsub/s\n")
    x.check(A, ["tO", "th.a"], out="a\nsub/s\n")
    x.check(A, ["rc", "--thin", "th.a", "b"])
    x.check(A, ["t", "th.a"], out="a\nsub/s\nb\n")
    x.check(A, ["t", "../th.a"], out="../a\n../sub/s\n../b\n", cwd="sub")
    x.check(A, ["rc", "--thin", "sub/th2.a", "a", "sub/s"])
    x.check(A, ["t", "sub/th2.a"], out="sub/../a\nsub/s\n")
    x.check(A, ["p", "th.a", "b"], out="b\n")
    x.check(A, ["qc", "n.a", "a", "b"])
    if fam == "gnu":
        x.check(A, ["x", "th.a"], err="ar: `x' cannot be used on thin archives.\n", rc=1)
        x.check(A, ["rcT", "n.a", "a"], err="ar: Cannot convert existing library n.a to thin format\n", rc=1)
        x.check(A, ["rc", "--thin", "n2.a", "n.a"])
        x.check(A, ["t", "n2.a"], out="a\nb\n")
    else:
        x.check(A, ["x", "th.a"], err=llvm_err("extracting from a thin archive is not supported"), rc=1)
        x.check(A, ["rcT", "n.a", "a"], err=llvm_err("cannot convert a regular archive to a thin one"), rc=1)
        x.check(A, ["rc", "--thin", "n2.a", "n.a"])
        x.check(A, ["t", "n2.a"], out="n.a\n")
        x.check(A, ["rc", "--thin", "--format=bsd", "n3.a", "a"], err=llvm_err("only the gnu format has a thin mode"), rc=1)
    if fam == "gnu":
        x.check(A, ["rc", "th.a", "a"], err="ar: Cannot convert existing thin library th.a to normal format\n", rc=1)
    else:
        # Modifying a thin archive without T keeps it thin.
        x.check(A, ["rc", "th.a", "a"])
    x.check(A, ["t", "th.a"], out="a\nsub/s\nb\n")


@exp("E-LIBDEPS", tools=("gnu",))
def _(x, fam):
    x.write("a", "a\n")
    x.check("gnu-ar", ["rcl", "-lfoo -L/x", "l.a", "a"])
    x.check("gnu-ar", ["t", "l.a"], out="a\n__.LIBDEP\n")
    x.check("gnu-ar", ["p", "l.a", "__.LIBDEP"], out="-lfoo -L/x\0")
    x.check("gnu-ar", ["rc", "--record-libdeps", "-lbar", "l2.a", "a"])
    x.check("gnu-ar", ["p", "l2.a", "__.LIBDEP"], out="-lbar\0")
    x.check("gnu-ar", ["rc", "--record-libdeps=-lbaz", "l3.a", "a"])
    x.check("gnu-ar", ["p", "l3.a", "__.LIBDEP"], out="-lbaz\0")
    x.check("gnu-ar", ["rcl", "l4.a", "a"], err="ar: a: file format not recognized\n", rc=1)
    x.check("llvm-ar", ["rc", "--record-libdeps", "-lbar", "l5.a", "a"], out=llvm_help(),
            err=llvm_err("unknown option -"), rc=1)


@exp("E-ADDLIB-L", tools=("llvm",))
def _(x, fam):
    for n in "abc":
        x.write(n, n + "\n")
    x.check("llvm-ar", ["qc", "in.a", "b", "c"])
    x.check("llvm-ar", ["qc", "o1.a", "a", "in.a"])
    x.check("llvm-ar", ["t", "o1.a"], out="a\nin.a\n")
    x.check("llvm-ar", ["qcL", "o2.a", "a", "in.a"])
    x.check("llvm-ar", ["t", "o2.a"], out="a\nb\nc\n")


# ==========================================================================
# 9. MRI scripts
# ==========================================================================

def mri(x, tool, script, **kw):
    return x.run(tool, ["-M"], stdin=script, **kw)


def mri_check(x, fam, script, out="", err="", rc=0, archives=None):
    """Runs `script`; `err` may be (line, text), its errors from that
    script line (turbonop-lib's GNU personality names it)."""
    A = AR(fam)
    line = None
    if isinstance(err, tuple):
        line, err = err
    out = expected(out, A, rc=rc, line=line)
    err = expected(err, A, rc=rc, line=line)
    o, e, c = mri(x, A, script)
    ctx = f"{x.eid} [{fam} -M {script!r}]"
    _cmp("stdout", out, o, ctx)
    _cmp("stderr", err, e, ctx)
    _cmp("exit status", rc, c, ctx)
    for name, want in (archives or {}).items():
        got = x.members(name) if x.exists(name) else None
        _cmp(f"members of {name}", want, got, ctx)


def mri_setup(x):
    for n in "abcd":
        x.write(n, n + "\n")
    for f in ("out.a", "out2.a", "lib.a"):
        if x.exists(f):
            os.unlink(x.path(f))
    subprocess.run([GNU_AR, "qc", "lib.a", "c", "d"], cwd=x.dir, check=True, env=BASE_ENV)


def temp_names(x):
    return [n for n in x.listdir() if re.fullmatch(r"st[A-Za-z0-9]{6}", n)]


@exp("E-MRI-GNU", tools=("gnu",))
def _(x, fam):
    cases = [
        ("basic", "create out.a\naddmod a\naddmod b\nsave\nend\n", "", "", 0, {"out.a": ["b", "a"]}),
        ("upper", "CREATE out.a\nADDMOD a,b\nSAVE\nEND\n", "", "", 0, {"out.a": ["a", "b"]}),
        ("blanks", "create out.a\naddmod a b\nsave\n", "", "", 0, {"out.a": ["a", "b"]}),
        ("comma-space", "create out.a\naddmod a , b\nsave\n", "", "", 0, {"out.a": ["a", "b"]}),
        ("nosave", "create out.a\naddmod a\nend\n", "", "", 0, {"out.a": None}),
        ("noend", "create out.a\naddmod a\nsave\n", "", "", 0, {"out.a": ["a"]}),
        ("comments", "* hello\n; hi\ncreate out.a ; c\naddmod a * x\nsave\n", "", "", 0, {"out.a": ["a"]}),
        ("continuation", "create out.a\naddmod a +\nb\nsave\n", "", "", 0, {"out.a": ["a", "b"]}),
        ("continuation-not-last", "create out.a\naddmod a, +  ; c\nb\nsave\n", "",
         (2, "ar: can't open file +\n"), 9, {"out.a": None}),
        ("addlib", "create out.a\naddlib lib.a\nsave\n", "", "", 0, {"out.a": ["d", "c"]}),
        ("addlib-modules", "create out.a\naddlib lib.a (d)\nsave\n", "", "", 0, {"out.a": ["d"]}),
        ("addlib-modules2", "create out.a\naddlib lib.a (c,d)\nsave\n", "", "", 0, {"out.a": ["c", "d"]}),
        ("delete", "create out.a\naddmod a b\ndelete a\nsave\n", "", "", 0, {"out.a": ["b"]}),
        ("delete-multi", "open lib.a\ndelete c d\nsave\n", "", "", 0, {"lib.a": []}),
        ("delete-missing", "open lib.a\ndelete zz\nsave\n", "", (2, "ar: can't find module file zz\n"), 9,
         {"lib.a": ["c", "d"]}),
        ("open-add", "open lib.a\naddmod a\nsave\n", "", "", 0, {"lib.a": ["a", "c", "d"]}),
        ("open-nosave", "open lib.a\naddmod a\nend\n", "", "", 0, {"lib.a": ["c", "d"]}),
        ("open-missing", "open nope.a\naddmod a\nsave\n", "", (1, "ar: Can't open input archive nope.a\n"), 9, {}),
        ("replace-ok", "open lib.a\nreplace c\nsave\n", "", "", 0, {"lib.a": ["c", "d"]}),
        ("replace-absent", "open lib.a\nreplace a\nsave\n", "", (2, "ar: can't find module file a\n"), 0,
         {"lib.a": ["c", "d", "a"]}),
        ("replace-nofile", "open lib.a\nreplace zz\nsave\n", "",
         (2, "ar: can't find module file zz\nar: can't open file zz\n"), 9, {"lib.a": ["c", "d"]}),
        ("no-open", "addmod a\n", "", (1, "ar: no open output archive\n"), 9, {}),
        ("save-none", "save\n", "", (1, "ar: no open output archive\n"), 9, {}),
        ("list-none", "list\n", "", (1, "ar: no open output archive\n"), 9, {}),
        ("missing-file", "create out.a\naddmod zz\naddmod a\nsave\n", "", (2, "ar: can't open file zz\n"), 9,
         {"out.a": None}),
        ("addlib-missing", "create out.a\naddlib zz.a\nsave\n", "", (2, "ar: zz.a: No such file or directory\n"), 9,
         {"out.a": None}),
        ("clear", "create out.a\naddmod a\nclear\naddmod b\nsave\n", "", "", 0, {"out.a": ["b"]}),
        ("clear-none", "clear\nend\n", "", "", 0, {}),
        ("verbose-none", "verbose\nend\n", "", "", 0, {}),
        ("after-end", "create out.a\naddmod a\nend\naddmod b\nsave\n", "", "", 0, {"out.a": None}),
        ("two-create", "create out.a\naddmod a\ncreate out2.a\naddmod b\nsave\n", "", "", 0,
         {"out.a": None, "out2.a": ["b"]}),
        ("save-twice", "create out.a\naddmod a\nsave\naddmod b\nsave\n", "", (4, "ar: no open output archive\n"), 9,
         {"out.a": ["a"]}),
        ("create-existing", "create lib.a\naddmod a\nsave\n", "", "", 0, {"lib.a": ["a"]}),
        ("dup", "create out.a\naddmod a a\nsave\n", "", "", 0, {"out.a": ["a", "a"]}),
        ("path", "create out.a\naddmod ./a\nsave\n", "", "", 0, {"out.a": ["a"]}),
        ("empty-lines", "create out.a\n\n\naddmod a\nsave\n", "", "", 0, {"out.a": ["a"]}),
        ("bogus", "create out.a\nfrobnicate\nsave\n", "Syntax error in archive script, line 2\n", "", 0,
         {"out.a": []}),
        ("bogus-args", "create out.a\nfoo bar\naddmod a\nsave\n",
         "Syntax error in archive script, line 2\nSyntax error in archive script, line 2\n", "", 0,
         {"out.a": ["a"]}),
        ("mixed-case", "CrEaTe out.a\nAdDmOd a\nSaVe\n",
         "Syntax error in archive script, line 1\nSyntax error in archive script, line 1\n"
         "Syntax error in archive script, line 2\nSyntax error in archive script, line 3\n", "", 0,
         {"out.a": None}),
        ("createl", "createl out.a\naddmod a\nsave\n",
         "Syntax error in archive script, line 1\nSyntax error in archive script, line 1\n",
         (2, "ar: no open output archive\n"), 9, {"out.a": None}),
        ("create-noname", "create\n", "Syntax error in archive script, line 2\n", "", 0, {}),
        ("no-final-newline", "create out.a\naddmod a\nsave", "Syntax error in archive script, line 3\n", "", 0,
         {"out.a": ["a"]}),
        ("quoted", 'create "out.a"\naddmod "a"\nsave\n', '""""', "", 0, {"out.a": ["a"]}),
        ("tab", "create\tout.a\naddmod\ta\nsave\n", "\t\t", "", 0, {"out.a": ["a"]}),
        ("crlf", "create out.a\r\naddmod a\r\nsave\r\n", "\r\r\r", "", 0, {"out.a": ["a"]}),
        ("directory", "open lib.a\ndirectory lib.a (c)\n", "c\n", "", 0, {}),
        ("directory-noopen", "directory lib.a (c)\n", "c\n", "", 0, {}),
        ("directory-all", "directory lib.a\n", "c\nd\n", "", 0, {}),
        ("directory-order", "directory lib.a (c d)\n", "d\nc\n", "", 0, {}),
        ("directory-verbose", "verbose\ndirectory lib.a (c d)\n",
         "rw-r--r-- 0/0      2 Jan  1 00:00 1970 d\nrw-r--r-- 0/0      2 Jan  1 00:00 1970 c\n", "", 0, {}),
        ("verbose-toggle", "verbose\nverbose\ndirectory lib.a (c)\n", "c\n", "", 0, {}),
    ]
    for cid, script, out, err, rc, archives in cases:
        mri_setup(x)
        try:
            mri_check(x, fam, script, out=out, err=err, rc=rc, archives=archives)
        except Mismatch as m:
            raise Mismatch(f"case {cid}: {m}")
        for t in temp_names(x):
            os.unlink(x.path(t))


@exp("E-MRI-GNU-FILES", tools=("gnu",))
def _(x, fam):
    mri_setup(x)
    x.write("c", "changed\n")
    mri_check(x, fam, "open lib.a\nextract c,d\n")
    x.eq("extract writes", b"c\n", x.read("c"))
    x.eq("temp left behind after OPEN without SAVE", 1, len(temp_names(x)))
    for t in temp_names(x):
        os.unlink(x.path(t))
    mri_check(x, fam, "open lib.a\nverbose\nextract c\nend\n", out="x - c\n")
    x.eq("END leaves the temp file too", 1, len(temp_names(x)))
    for t in temp_names(x):
        os.unlink(x.path(t))
    mri_check(x, fam, "open lib.a\naddmod a\nsave\n")
    x.eq("SAVE consumes the temp file", 0, len(temp_names(x)))
    mri_setup(x)
    mri_check(x, fam, "open lib.a\nextract zz\nend\n", err=(2, "ar: can't find module file zz\n"))
    mri_setup(x)
    o, e, c = mri(x, "gnu-ar", "open lib.a\nlist\nend\n")
    x.eq("list", True, re.fullmatch((r"open archive: " if TURBONOP_LIB else r"Current open archive is ")
                                   + r"st[A-Za-z0-9]{6}\n"
                                   r"rw-r--r-- 0/0      2 Jan  1 00:00 1970 c\n"
                                   r"rw-r--r-- 0/0      2 Jan  1 00:00 1970 d\n", o) is not None)
    o, e, c = mri(x, "gnu-ar", "open lib.a\ndirectory lib.a (c d) dir.txt\n")
    x.eq("directory to file", (b"d\nc\n", ""), (x.read("dir.txt"), o))
    # The archive is only written at SAVE: a failing later command leaves it.
    mri_setup(x)
    mri_check(x, fam, "create out.a\naddmod a\nsave\naddmod zz\n", err=(4, "ar: no open output archive\n"), rc=9,
              archives={"out.a": ["a"]})
    # ADDMOD in CREATE prepends; ADDLIB in order of lib reversed.
    mri_setup(x)
    mri_check(x, fam, "create out.a\naddmod a\naddmod b c\nsave\n", archives={"out.a": ["b", "c", "a"]})
    # -M ignores other arguments.
    mri_setup(x)
    x.check("gnu-ar", ["-M", "x.a", "-v"], stdin="create out.a\naddmod a\nsave\n")
    x.eq("args ignored", ["a"], x.members("out.a"))
    mri_setup(x)
    x.check("gnu-ar", ["Mt", "lib.a"], stdin="create out.a\naddmod a\nsave\n")
    x.eq("M in bundle", ["a"], x.members("out.a"))
    for t in temp_names(x):
        os.unlink(x.path(t))


@exp("E-MRI-GNU-PROMPT", tools=("gnu",))
def _(x, fam):
    """With a terminal on stdin GNU ar prompts with 'AR >' and carries on
    after errors."""
    mri_setup(x)
    master, slave = os.openpty()
    p = subprocess.Popen([ARGV0["gnu-ar"], "-M"], executable=GNU_AR, stdin=slave,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=x.dir, env=BASE_ENV)
    os.close(slave)
    os.write(master, b"addmod a\ncreate out.a\naddmod a\nsave\nend\n")
    out, err = p.communicate(timeout=20)
    os.close(master)
    x.eq("prompt stdout", "AR >AR >AR >AR >AR >", out.decode())
    x.eq("stderr", expected("ar: no open output archive\n", "gnu-ar", line=1), err.decode())
    x.eq("rc", 0, p.returncode)
    x.eq("saved", ["a"], x.members("out.a"))


@exp("E-MRI-LLVM", tools=("llvm",))
def _(x, fam):
    E = lambda line, msg: llvm_err(f"script line {line}: {msg}")
    cases = [
        ("basic", "create out.a\naddmod a\naddmod b\nsave\nend\n", "", 0, {"out.a": ["a", "b"]}),
        ("mixed-case", "CrEaTe out.a\nAdDmOd a\nSaVe\n", "", 0, {"out.a": ["a"]}),
        ("comma-list", "CREATE out.a\nADDMOD a,b\nSAVE\n", E(2, "a,b: No such file or directory"), 1, {"out.a": None}),
        ("blank-list", "create out.a\naddmod a b\nsave\n", E(2, "a b: No such file or directory"), 1, {}),
        ("continuation", "create out.a\naddmod a +\nb\nsave\n", E(2, "a +: No such file or directory"), 1, {}),
        ("nosave", "create out.a\naddmod a\n", "", 0, {"out.a": None}),
        ("comments", "* hello\n; hi\ncreate out.a ; c\naddmod a * x\nsave\n", "", 0, {"out.a": ["a"]}),
        ("star-in-name", "create out.a\naddmod a*b\nsave\n", "", 0, {"out.a": ["a"]}),
        ("addlib", "create out.a\naddlib lib.a\nsave\n", "", 0, {"out.a": ["c", "d"]}),
        ("addlib-modules", "create out.a\naddlib lib.a (d)\nsave\n",
         E(2, "could not open library lib.a (d): No such file or directory"), 1, {}),
        ("addlib-missing", "create out.a\naddlib zz.a\nsave\n",
         E(2, "could not open library zz.a: No such file or directory"), 1, {}),
        ("addlib-notarchive", "create out.a\naddlib a\nsave\n",
         E(2, "could not parse library: The file was not recognized as a valid object file"), 1, {}),
        ("delete", "create out.a\naddmod a\naddmod b\ndelete a\nsave\n", "", 0, {"out.a": ["b"]}),
        ("delete-basename", "create out.a\naddmod a\naddmod b\ndelete x/a\nsave\n", "", 0, {"out.a": ["b"]}),
        ("delete-missing", "create out.a\naddmod a\ndelete zz\nsave\n", "", 0, {"out.a": ["a"]}),
        ("after-end", "create out.a\naddmod a\nend\naddmod b\nsave\n", "", 0, {"out.a": ["a", "b"]}),
        ("save-twice", "create out.a\naddmod a\nsave\nsave\n", "", 0, {"out.a": ["a"]}),
        ("create-after-save", "create out.a\nsave\ncreate out2.a\n",
         E(3, "editing multiple archives not supported"), 1, {}),
        ("two-create", "create out.a\ncreate out2.a\n", E(2, "editing multiple archives not supported"), 1, {}),
        ("save-then-create", "save\ncreate out.a\n", E(2, "file already saved"), 1, {}),
        ("create-noname", "create\n", E(1, "missing archive name"), 1, {}),
        ("create-emptyquotes", 'create ""\n', E(1, "missing archive name"), 1, {}),
        ("quoted", 'create "out.a"\naddmod "a"\nsave\n', "", 0, {"out.a": ["a"]}),
        ("tab", "create\tout.a\nsave\n", E(1, "unknown command: create\tout.a"), 1, {}),
        ("spaces", "create    out.a\n   addmod    a   \nsave\n", "", 0, {"out.a": ["a"]}),
        ("crlf", "create out.a\r\naddmod a\r\nsave\r\n", "", 0, {"out.a": ["a"]}),
        ("lineno", "\n\n* c\ncreate out.a\nbogus\n", E(5, "unknown command: bogus"), 1, {}),
        ("no-open", "addmod a\n", E(1, "no output archive has been opened"), 1, {}),
        ("addlib-no-open", "addlib lib.a\n", E(1, "no output archive has been opened"), 1, {}),
        ("save-none", "save\n", llvm_err("No such file or directory"), 1, {}),
        ("addmod-noarg", "create out.a\naddmod\nsave\n", E(2, "No such file or directory"), 1, {}),
        ("open", "open lib.a\n", E(1, "unknown command: open"), 1, {}),
        ("clear", "create out.a\nclear\n", E(2, "unknown command: clear"), 1, {}),
        ("list", "create out.a\nlist\n", E(2, "unknown command: list"), 1, {}),
        ("createthin", "createthin out.a\naddmod a\nsave\n", "", 0, {"out.a": ["a"]}),
        ("createthin-addlib-regular", "createthin out.a\naddlib lib.a\nsave\n",
         E(2, "cannot add a regular archive's contents to a thin archive"), 1, {}),
        ("dash-file", "create out.a\naddmod -v\nsave\n", E(2, "-v: No such file or directory"), 1, {}),
        ("no-final-newline", "create out.a\naddmod a\nsave", "", 0, {"out.a": ["a"]}),
        ("nothing", "", "", 0, {}),
    ]
    for cid, script, err, rc, archives in cases:
        mri_setup(x)
        try:
            mri_check(x, fam, script, err=err, rc=rc, archives=archives)
        except Mismatch as m:
            raise Mismatch(f"case {cid}: {m}")
    mri_setup(x)
    H = llvm_help()
    x.check("llvm-ar", ["-M", "t.a"], out=H, err=llvm_err("cannot mix -M and other options"), rc=1, stdin="")
    x.check("llvm-ar", ["t", "-M"], out=H, err=llvm_err("cannot mix -M and other options"), rc=1, stdin="")
    x.check("llvm-ar", ["-M", "--format=gnu"], stdin="create out.a\naddmod a\nsave\n")
    x.check("llvm-ar", ["-M", "-M"], stdin="")
    x.check("llvm-ar", ["--thin", "-M"], stdin="create out2.a\naddmod a\nsave\n")
    x.check("llvm-ar", ["t", "out2.a"], out="a\n")
    x.eq("--thin with -M makes thin", b"!<thin>\n", x.read("out2.a")[:8])


# ==========================================================================
# Driver
# ==========================================================================

def main():
    global LLVM_BIN, VERBOSE, GNU_AR, GNU_RANLIB, TURBONOP_LIB
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--llvm-bin", default=os.environ.get("LLVM_BIN", LLVM_BIN))
    ap.add_argument("--gnu-ar", default=GNU_AR, help="the program run as GNU ar")
    ap.add_argument("--gnu-ranlib", default=GNU_RANLIB, help="the program run as GNU ranlib")
    ap.add_argument("-k", default="", help="run experiments whose ID contains this")
    ap.add_argument("--turbonop-lib", action="store_true",
                    help="the tools are turbonop-lib's stand-ins: expect its own version banner")
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory")
    a = ap.parse_args()
    LLVM_BIN = a.llvm_bin
    GNU_AR = a.gnu_ar
    GNU_RANLIB = a.gnu_ranlib
    VERBOSE = a.v
    TURBONOP_LIB = a.turbonop_lib
    if not os.path.exists(executable("llvm-ar")):
        sys.exit(f"llvm-ar not found in {LLVM_BIN}")
    root = tempfile.mkdtemp(prefix="ar-cli-exp-")
    n_ok = n_bad = 0
    try:
        for eid, fn, fam in EXPERIMENTS:
            if a.k not in eid:
                continue
            x = Exp(root, eid.replace("/", "_"))
            try:
                fn(x, fam)
                n_ok += 1
                print(f"ok    {eid}")
            except Mismatch as m:
                n_bad += 1
                FAILURES.append(eid)
                print(f"FAIL  {eid}\n  {m}")
            finally:
                for dp, dn, fn_ in os.walk(x.dir):
                    for d in dn:
                        try:
                            os.chmod(os.path.join(dp, d), 0o755)
                        except OSError:
                            pass
    finally:
        if a.keep:
            print(f"kept {root}")
        else:
            shutil.rmtree(root, ignore_errors=True)
    print(f"\n{n_ok} passed, {n_bad} failed")
    sys.exit(1 if n_bad else 0)


if __name__ == "__main__":
    main()
