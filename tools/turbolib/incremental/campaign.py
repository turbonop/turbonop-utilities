"""Incremental links of a large project against lib.exe's libraries and
turbolib's compact ones, edit by edit: what each edit costs each build.

    python campaign.py setup  --work DIR --llvm SRC --base COMMIT [--turbolib EXE]
    python campaign.py build  --work DIR                 (the first, full build)
    python campaign.py commits --work DIR --count N      (the next N commits that
                                                          touch llvm/lib or llvm/include)
    python campaign.py step   --work DIR --commit SHA | --edit NAME [--label TEXT]
    python campaign.py replay --work DIR --count N       (commits, then each step)
    python campaign.py edits  --work DIR [NAME...]       (the synthetic edits, in order)
    python campaign.py check  --work DIR                 (PDBs against full links)
    python campaign.py report --work DIR [--json FILE]

Two build directories of one LLVM source tree (a git worktree of SRC at
COMMIT, in DIR\\src): DIR\\A archives with lib.exe, DIR\\B with turbolib
(a copy named lib.exe, /TURBOLIB:compact in CMAKE_STATIC_LINKER_FLAGS).
Both are Debug, /Z7, with LLVM's precompiled headers, and link
/INCREMENTAL /verbose:incr. Each step applies an edit to the source tree
(a commit checked out, or one of `edits.py`'s edits) and then, in each
build:

1. regenerates build.ninja (Ninja's own rule: CMake runs when a CMakeLists
   changed);
2. compiles: every object the programs need, in both builds at once
   (Ninja on a file that includes build.ninja and names the objects), so
   the compiles fill the machine and aren't measured;
3. archives: Ninja builds the programs' libraries, one build at a time on
   an idle machine (the order alternates from step to step), in a job
   object: wall time, CPU time, peak commit of the largest process and of
   them all; each library's own time from .ninja_log;
4. links each program the same way (Ninja, -j1, the build's own command),
   recording what link.exe says: the modules it read again, "performing
   full link" and why, and any error. A link that fails is run again (it
   then links in full, as the next build would), and both are recorded.

Results go to DIR\\results.jsonl, one line per build, program, and step.
"""
import argparse
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
import time
from ctypes import wintypes

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "proof"))
import proof  # noqa: E402  (vs_env, tool, run_in_job's structures)

PROGRAMS = ("bin/opt.exe", "bin/llvm-readobj.exe")
BUILDS = ("A", "B")


def work_paths(work):
    return {
        "src": os.path.join(work, "src"),
        "A": os.path.join(work, "A"),
        "B": os.path.join(work, "B"),
        "bin": os.path.join(work, "turbolib-bin"),
        "results": os.path.join(work, "results.jsonl"),
        "state": os.path.join(work, "campaign.json"),
    }


def load_state(work):
    with open(work_paths(work)["state"]) as f:
        return json.load(f)


def save_state(work, state):
    with open(work_paths(work)["state"], "w") as f:
        json.dump(state, f, indent=1)


def git(src, *args, capture=True):
    r = subprocess.run(["git", "-C", src, *args], capture_output=capture, text=True,
                       errors="replace")
    if r.returncode:
        raise SystemExit(f"git {' '.join(args)}: {r.stderr}")
    return r.stdout


# --- Measuring ---------------------------------------------------------------

class BASIC_ACCOUNTING(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_longlong), ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                ("ActiveProcesses", wintypes.DWORD), ("TotalTerminatedProcesses", wintypes.DWORD)]


def run_measured(args, env, cwd=None, timeout=None):
    """Runs a command in a job object: its output, exit code, wall seconds,
    CPU seconds (user and kernel, every process), and peak commit of the
    largest process and of all of them at once."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    job = k32.CreateJobObjectW(None, None)
    limit = proof.EXTENDED_LIMIT()
    limit.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
    k32.SetInformationJobObject(wintypes.HANDLE(job), 9, ctypes.byref(limit), ctypes.sizeof(limit))
    start = time.perf_counter()
    p = subprocess.Popen(args, env=env, cwd=cwd, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, creationflags=0x4)  # CREATE_SUSPENDED
    if not k32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(int(p._handle))):
        raise SystemExit(f"AssignProcessToJobObject: {ctypes.get_last_error()}")
    proof.resume_main_thread(p.pid)
    try:
        out, _ = p.communicate(timeout=timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        k32.TerminateJobObject(wintypes.HANDLE(job), 124)
        out, _ = p.communicate()
        rc = 124
    seconds = time.perf_counter() - start
    info = proof.EXTENDED_LIMIT()
    k32.QueryInformationJobObject(wintypes.HANDLE(job), 9, ctypes.byref(info),
                                  ctypes.sizeof(info), None)
    acct = BASIC_ACCOUNTING()
    k32.QueryInformationJobObject(wintypes.HANDLE(job), 1, ctypes.byref(acct),
                                  ctypes.sizeof(acct), None)
    k32.CloseHandle(wintypes.HANDLE(job))
    return {
        "output": out.decode("utf-8", errors="replace"),
        "exit": rc,
        "seconds": round(seconds, 3),
        "cpu_seconds": round((acct.TotalUserTime + acct.TotalKernelTime) / 1e7, 3),
        "peak_process_commit": info.PeakProcessMemoryUsed,
        "peak_job_commit": info.PeakJobMemoryUsed,
    }


def wait_idle(seconds=3.0, threshold=5.0, limit=600):
    """Waits until the machine's CPU use stays under `threshold` percent
    for `seconds` (another session's work would skew the timings)."""
    deadline = time.time() + limit
    quiet = 0.0
    while time.time() < deadline:
        r = subprocess.run(["typeperf", r"\Processor(_Total)\% Processor Time", "-sc", "1"],
                           capture_output=True, text=True)
        m = re.findall(r'"([\d.]+)"', r.stdout)
        load = float(m[-1]) if m else 0.0
        if load < threshold:
            quiet += 1.0
            if quiet >= seconds:
                return load
        else:
            quiet = 0.0
    return None


# --- Setting up --------------------------------------------------------------

def configure(work, build, env):
    p = work_paths(work)
    args = [proof.tool("cmake", env), "-G", "Ninja", "-S", os.path.join(p["src"], "llvm"),
            "-B", p[build],
            "-DCMAKE_BUILD_TYPE=Debug",
            "-DCMAKE_POLICY_DEFAULT_CMP0141=NEW",
            "-DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=Embedded",
            "-DLLVM_ENABLE_PROJECTS=",
            "-DLLVM_TARGETS_TO_BUILD=X86",
            "-DLLVM_OPTIMIZED_TABLEGEN=ON",
            "-DLLVM_INCLUDE_TESTS=OFF", "-DLLVM_INCLUDE_BENCHMARKS=OFF",
            "-DLLVM_INCLUDE_EXAMPLES=OFF", "-DLLVM_INCLUDE_DOCS=OFF",
            "-DCMAKE_EXE_LINKER_FLAGS_DEBUG=/debug /INCREMENTAL /verbose:incr"]
    if build == "B":
        archiver = os.path.join(p["bin"], "lib.exe")
        args += ["-DCMAKE_AR=" + archiver,
                 "-DCMAKE_STATIC_LINKER_FLAGS=/machine:x64 /TURBOLIB:compact"]
    r = subprocess.run(args, env=env)
    if r.returncode:
        raise SystemExit(f"cmake {build}: exit {r.returncode}")


def setup(a):
    p = work_paths(a.work)
    os.makedirs(a.work, exist_ok=True)
    if not os.path.exists(p["src"]):
        git(a.llvm, "worktree", "add", "--detach", p["src"], a.base, capture=False)
    os.makedirs(p["bin"], exist_ok=True)
    shutil.copyfile(a.turbolib, os.path.join(p["bin"], "lib.exe"))
    env = proof.vs_env()
    for b in BUILDS:
        configure(a.work, b, env)
    save_state(a.work, {"base": git(p["src"], "rev-parse", "HEAD").strip(),
                        "llvm": a.llvm, "step": 0, "programs": list(PROGRAMS)})


# --- A step ------------------------------------------------------------------

def ninja(env):
    return proof.tool("ninja", env)


def inputs(build_dir, env, programs):
    """The objects and static libraries the programs are made of."""
    out = subprocess.run([ninja(env), "-C", build_dir, "-t", "inputs", *programs], env=env,
                         capture_output=True, text=True, check=True).stdout.split()
    objects = [x for x in out if x.lower().endswith(".obj")]
    libraries = [x for x in out if x.lower().endswith(".lib") and not os.path.isabs(x)
                 and x.replace("\\", "/").startswith("lib/")]
    return objects, libraries


def objects_ninja(build_dir, objects):
    """A Ninja file naming the objects as one target (too many for a
    command line)."""
    path = os.path.join(build_dir, "campaign-objects.ninja")
    escaped = " ".join(o.replace("$", "$$").replace(":", "$:").replace(" ", "$ ")
                       for o in objects)
    with open(path, "w", encoding="utf-8") as f:
        f.write("include build.ninja\n")
        f.write(f"build campaign_objects: phony {escaped}\n")
    return path


def mtimes(build_dir, files):
    out = {}
    for f in files:
        path = os.path.join(build_dir, f)
        out[f] = os.path.getmtime(path) if os.path.exists(path) else None
    return out


def ninja_log_since(build_dir, offset):
    """Ninja's log entries (output, ms) of the steps run since the log was
    `offset` bytes long."""
    entries = []
    with open(os.path.join(build_dir, ".ninja_log"), encoding="utf-8", errors="replace") as f:
        f.seek(offset)
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 4 and not line.startswith("#"):
                entries.append((parts[3], int(parts[1]) - int(parts[0])))
    return entries


def log_size(build_dir):
    path = os.path.join(build_dir, ".ninja_log")
    return os.path.getsize(path) if os.path.exists(path) else 0


LINE_CHANGED = re.compile(r"(\d+) new modules and (\d+) \(out of (\d+)\) modules have changed")


def link_facts(output):
    """What link.exe said about the incremental link."""
    facts = {"incremental": None, "new_modules": None, "changed_modules": None,
             "total_modules": None, "full_link": [], "errors": [], "warnings": []}
    for line in output.splitlines():
        m = LINE_CHANGED.search(line)
        if m:
            facts["new_modules"], facts["changed_modules"], facts["total_modules"] = (
                int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if "performing full link" in line or "next link will be a full link" in line:
            facts["full_link"].append(line.strip())
        for e in re.findall(r"\b(?:fatal )?error (LNK\d+)[^\r\n]*", line):
            facts["errors"].append(line.strip())
            break
        if re.search(r"\bwarning LNK\d+", line):
            facts["warnings"].append(line.strip())
    if facts["errors"]:
        facts["incremental"] = False
    elif facts["full_link"]:
        facts["incremental"] = False
    elif facts["changed_modules"] is not None:
        facts["incremental"] = True
    else:
        facts["incremental"] = False  # no .ilk: a first, full link
        facts["full_link"].append("(no incremental state: a full link)")
    return facts


def record(work, entry):
    with open(work_paths(work)["results"], "a") as f:
        f.write(json.dumps(entry) + "\n")


def run_step(work, label, apply, env):
    state = load_state(work)
    state["step"] += 1
    n = state["step"]
    save_state(work, state)
    p = work_paths(work)
    print(f"== step {n}: {label}", flush=True)
    apply()
    order = BUILDS if n % 2 else tuple(reversed(BUILDS))
    programs = state["programs"]

    # 1. build.ninja, again if a CMakeLists changed.
    for b in BUILDS:
        r = subprocess.run([ninja(env), "-C", p[b], "build.ninja"], env=env, capture_output=True,
                           text=True, errors="replace")
        if r.returncode:
            raise SystemExit(f"{b}: regenerating: {r.stdout[-3000:]}")

    # 2. The objects, both builds at once.
    libraries = {}
    procs = []
    for b in BUILDS:
        objs, libs = inputs(p[b], env, programs)
        libraries[b] = libs
        path = objects_ninja(p[b], objs)
        procs.append((b, subprocess.Popen([ninja(env), "-C", p[b], "-f", path,
                                           "campaign_objects"],
                                          env=env, stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT)))
    compiled = {}
    for b, proc in procs:
        out, _ = proc.communicate()
        text = out.decode("utf-8", errors="replace")
        if proc.returncode:
            raise SystemExit(f"{b}: compiling failed:\n{text[-5000:]}")
        compiled[b] = len(re.findall(r"^\[\d+/\d+\] Building", text, re.M))

    # 3. The libraries, one build at a time, on an idle machine.
    for b in order:
        load = wait_idle()
        before = mtimes(p[b], libraries[b])
        mark = log_size(p[b])
        r = run_measured([ninja(env), "-C", p[b], *libraries[b]], env)
        if r["exit"]:
            raise SystemExit(f"{b}: archiving failed:\n{r['output'][-5000:]}")
        after = mtimes(p[b], libraries[b])
        archived = sorted(x for x in libraries[b] if before[x] != after[x])
        per_library = {o: ms for o, ms in ninja_log_since(p[b], mark) if o.lower().endswith(".lib")}
        record(work, {"step": n, "label": label, "build": b, "phase": "archive",
                      "compiled": compiled[b], "archived": archived,
                      "library_ms": per_library, "load_before": load,
                      **{k: v for k, v in r.items() if k != "output"}})

    # 4. The programs, one build at a time.
    for program in programs:
        for b in order:
            load = wait_idle()
            r = run_measured([ninja(env), "-C", p[b], "-j1", program], env)
            facts = link_facts(r["output"])
            entry = {"step": n, "label": label, "build": b, "phase": "link",
                     "program": program, "load_before": load,
                     **{k: v for k, v in r.items() if k != "output"}, **facts}
            if r["exit"]:
                entry["output_tail"] = r["output"][-4000:]
            record(work, entry)
            print(f"   {b} {program}: {r['seconds']:.1f} s, exit {r['exit']}, "
                  f"changed {facts['changed_modules']}/{facts['total_modules']}, "
                  f"new {facts['new_modules']}, full: {facts['full_link'] or '-'}, "
                  f"errors: {facts['errors'] or '-'}", flush=True)
            if r["exit"]:
                # link.exe deleted its state; the next build links in full.
                again = run_measured([ninja(env), "-C", p[b], "-j1", program], env)
                facts2 = link_facts(again["output"])
                record(work, {"step": n, "label": label, "build": b, "phase": "relink",
                              "program": program,
                              **{k: v for k, v in again.items() if k != "output"}, **facts2})
                if again["exit"]:
                    raise SystemExit(f"{b} {program}: relink failed too:\n"
                                     f"{again['output'][-5000:]}")


def checkout(work, commit):
    def apply():
        git(work_paths(work)["src"], "checkout", "-q", "--detach", commit)
    return apply


# --- Commands ----------------------------------------------------------------

def build_cmd(a):
    """The first build: everything the programs need, then a full link."""
    env = proof.vs_env()
    run_step(a.work, "initial build", lambda: None, env)


def touches_code(src, commit):
    files = git(src, "diff-tree", "--no-commit-id", "--name-only", "-r", commit).split()
    return any(re.match(r"llvm/(lib|include)/.*\.(cpp|h|inc|def|td)$", f) for f in files), files


def commits_cmd(a):
    state = load_state(a.work)
    src = work_paths(a.work)["src"]
    head = git(src, "rev-parse", "HEAD").strip()
    branch = a.branch or "origin/main"
    listed = git(state["llvm"], "rev-list", "--first-parent", "--reverse",
                 f"{head}..{branch}").split()
    chosen = []
    for c in listed:
        ok, _ = touches_code(state["llvm"], c)
        if ok:
            chosen.append(c)
        if len(chosen) >= a.count:
            break
    for c in chosen:
        print(c, git(state["llvm"], "log", "-1", "--format=%s", c).strip())
    return chosen


def replay(a):
    env = proof.vs_env()
    state = load_state(a.work)
    src = work_paths(a.work)["src"]
    head = git(src, "rev-parse", "HEAD").strip()
    listed = git(state["llvm"], "rev-list", "--first-parent", "--reverse",
                 f"{head}..{a.branch or 'origin/main'}").split()
    done = 0
    for c in listed:
        if done >= a.count:
            break
        ok, files = touches_code(state["llvm"], c)
        subject = git(state["llvm"], "log", "-1", "--format=%s", c).strip()
        if not ok:
            # Not built: the next step's checkout takes its changes too.
            continue
        run_step(a.work, f"commit {c[:12]} {subject[:80]}", checkout(a.work, c), env)
        done += 1


def step_cmd(a):
    env = proof.vs_env()
    if a.commit:
        run_step(a.work, a.label or f"commit {a.commit[:12]}", checkout(a.work, a.commit), env)
    else:
        import edits
        edit = edits.EDITS[a.edit]
        run_step(a.work, a.label or f"edit {a.edit}",
                 lambda: edit(work_paths(a.work)["src"]), env)


def edits_cmd(a):
    import edits
    env = proof.vs_env()
    names = a.names or list(edits.EDITS)
    for name in names:
        edit = edits.EDITS[name]
        run_step(a.work, f"edit {name}", lambda e=edit: e(work_paths(a.work)["src"]), env)


def report(a):
    rows = [json.loads(line) for line in open(work_paths(a.work)["results"])]
    import statistics

    def pct(values, q):
        if not values:
            return None
        v = sorted(values)
        return v[min(len(v) - 1, int(round(q * (len(v) - 1))))]

    steps = sorted({r["step"] for r in rows if r["step"] > 1})
    out = {"steps": len(steps), "programs": {}, "archive": {}, "fallbacks": []}
    # Archiving: per step, each build's wall time.
    arch = {b: {r["step"]: r for r in rows if r["phase"] == "archive" and r["build"] == b}
            for b in BUILDS}
    ratio = [arch["B"][s]["seconds"] / arch["A"][s]["seconds"] for s in steps
             if s in arch["A"] and s in arch["B"] and arch["A"][s]["seconds"] > 0]
    out["archive"] = {
        "A_sum": round(sum(arch["A"][s]["seconds"] for s in steps if s in arch["A"]), 1),
        "B_sum": round(sum(arch["B"][s]["seconds"] for s in steps if s in arch["B"]), 1),
        "B_over_A_median": round(statistics.median(ratio), 3) if ratio else None,
        "B_over_A_p90": round(pct(ratio, 0.9), 3) if ratio else None,
        "B_over_A_worst": round(max(ratio), 3) if ratio else None,
    }
    for program in {r.get("program") for r in rows if r["phase"] == "link"}:
        link = {b: {r["step"]: r for r in rows if r["phase"] == "link" and r["build"] == b
                    and r["program"] == program} for b in BUILDS}
        relink = {b: {r["step"]: r for r in rows if r["phase"] == "relink" and r["build"] == b
                      and r["program"] == program} for b in BUILDS}

        def total(b, s):
            t = link[b][s]["seconds"] + arch[b][s]["seconds"]
            if s in relink[b]:
                t += relink[b][s]["seconds"]
            return t
        both = [s for s in steps if s in link["A"] and s in link["B"]]
        ratios = [total("B", s) / total("A", s) for s in both if total("A", s) > 0]
        link_ratios = [link["B"][s]["seconds"] / link["A"][s]["seconds"] for s in both
                       if link["A"][s]["seconds"] > 0]
        out["programs"][program] = {
            "steps": len(both),
            "archive_plus_link_A_sum": round(sum(total("A", s) for s in both), 1),
            "archive_plus_link_B_sum": round(sum(total("B", s) for s in both), 1),
            "B_over_A_median": round(statistics.median(ratios), 3) if ratios else None,
            "B_over_A_p90": round(pct(ratios, 0.9), 3) if ratios else None,
            "B_over_A_worst": round(max(ratios), 3) if ratios else None,
            "B_faster_or_equal": sum(1 for x in ratios if x <= 1.0),
            "link_B_over_A_median": round(statistics.median(link_ratios), 3) if link_ratios else None,
            "full_links": {b: sum(1 for s in both if not link[b][s]["incremental"]) for b in BUILDS},
            "failed_links": {b: sum(1 for s in both if link[b][s]["exit"]) for b in BUILDS},
            "changed_modules": {b: [link[b][s]["changed_modules"] for s in both] for b in BUILDS},
            "peak_commit_max": {b: max(link[b][s]["peak_process_commit"] for s in both)
                                for b in BUILDS},
        }
        for s in both:
            for b in BUILDS:
                r = link[b][s]
                if not r["incremental"] or r["exit"]:
                    out["fallbacks"].append({"step": s, "label": r["label"], "build": b,
                                             "program": program, "exit": r["exit"],
                                             "full_link": r["full_link"], "errors": r["errors"]})
    text = json.dumps(out, indent=1)
    print(text)
    if a.json:
        with open(a.json, "w") as f:
            f.write(text)


def check(a):
    """Each program's PDB, linked incrementally, against a full link of the
    same libraries: the functions, their lines, the types, and the data
    must read the same through DIA (tools/diadump)."""
    import run as fixture  # tools/turbolib/incremental/run.py's diadump
    env = proof.vs_env()
    p = work_paths(a.work)
    state = load_state(a.work)
    diadump = fixture.build_diadump(env) if hasattr(fixture, "build_diadump") else None
    if diadump is None:
        raise SystemExit("run.py has no build_diadump")
    for b in BUILDS:
        for program in state["programs"]:
            name = os.path.splitext(os.path.basename(program))[0]
            full_dir = os.path.join(a.work, "full", b)
            r = subprocess.run([sys.executable, os.path.join(HERE, "..", "proof", "proof.py"),
                                "relink", p[b], full_dir, program, "--link-opt",
                                "/INCREMENTAL:NO"], env=env)
            if r.returncode:
                raise SystemExit(f"{b} {program}: full link failed")
            inc = os.path.join(p[b], "bin", name + ".pdb")
            full = os.path.join(full_dir, name + ".pdb")
            same = fixture.compare_pdbs(diadump, inc, full, env)
            print(f"{b} {program}: {'same' if same else 'DIFFERENT'}", flush=True)
            record(a.work, {"step": state["step"], "phase": "check", "build": b,
                            "program": program, "same": same})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup")
    s.add_argument("--work", required=True)
    s.add_argument("--llvm", required=True)
    s.add_argument("--base", required=True)
    s.add_argument("--turbolib", default=os.path.join(proof.REPO, "target", "release",
                                                      "turbolib.exe"))
    for name in ("build", "check"):
        s = sub.add_parser(name)
        s.add_argument("--work", required=True)
    for name in ("commits", "replay"):
        s = sub.add_parser(name)
        s.add_argument("--work", required=True)
        s.add_argument("--count", type=int, default=20)
        s.add_argument("--branch")
    s = sub.add_parser("step")
    s.add_argument("--work", required=True)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--commit")
    g.add_argument("--edit")
    s.add_argument("--label")
    s = sub.add_parser("edits")
    s.add_argument("--work", required=True)
    s.add_argument("names", nargs="*")
    s = sub.add_parser("report")
    s.add_argument("--work", required=True)
    s.add_argument("--json")
    a = ap.parse_args()
    {"setup": setup, "build": build_cmd, "commits": commits_cmd, "replay": replay,
     "step": step_cmd, "edits": edits_cmd, "report": report, "check": check}[a.cmd](a)


if __name__ == "__main__":
    main()
