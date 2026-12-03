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
# The PCH objects LLVM's libraries share (relative to a build directory).
PCH_OBJECTS = (r"lib\Support\CMakeFiles\LLVMSupport.dir\cmake_pch.cxx.obj",
               r"lib\IR\CMakeFiles\LLVMCore.dir\cmake_pch.cxx.obj",
               r"lib\CodeGen\CMakeFiles\LLVMCodeGen.dir\cmake_pch.cxx.obj")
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


def wait_idle(seconds=3.0, threshold=10.0, limit=120):
    """Waits until the machine's CPU use stays under `threshold` percent
    for `seconds` (another session's work would skew the timings), at most
    `limit` seconds (Defender scanning a build's new files keeps a machine
    busier than that for long): the load seen last, recorded with each
    measurement."""
    deadline = time.time() + limit
    load = 0.0
    while time.time() < deadline:
        # One typeperf for the samples (one each second): a process each
        # cost more than the wait itself.
        r = subprocess.run(["typeperf", r"\Processor(_Total)\% Processor Time", "-si", "1",
                            "-sc", str(max(1, round(seconds)))],
                           capture_output=True, text=True)
        loads = [float(x) for x in re.findall(r'"([\d.]+)"\s*$', r.stdout, re.M)]
        if not loads:
            return 0.0
        load = loads[-1]
        if max(loads) < threshold:
            return load
    return load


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
        # As a build that archives its PCH objects apart passes them: LLVM's
        # libraries reuse the PCH objects of Support, IR, and CodeGen.
        pchs = " ".join(f"/TURBOLIB:pch={os.path.join(p[build], x)}" for x in PCH_OBJECTS)
        args += ["-DCMAKE_AR=" + archiver,
                 f"-DCMAKE_STATIC_LINKER_FLAGS=/machine:x64 /TURBOLIB:compact {pchs}"]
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


def archiver_hash(work):
    """The first 16 hex digits of the SHA-256 of B's archiver (turbolib as
    lib.exe), so that a stale build of it shows in the records."""
    import hashlib
    with open(os.path.join(work_paths(work)["bin"], "lib.exe"), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16]


def file_size(path):
    return os.path.getsize(path) if os.path.exists(path) else 0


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
    if "ninja: no work to do" in output:
        facts["incremental"] = None  # nothing changed: no link
        facts["full_link"] = []
        return facts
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


def keep_history(work, step, archived):
    """lib.exe's libraries, kept for experiments without links (fold the
    two versions of a library with a turbolib and compare its decisions):
    history/current holds every library as it is, and history/<step>/before
    and history/<step>/after each one this step archived again."""
    p = work_paths(work)
    current = os.path.join(work, "history", "current")
    if not os.path.exists(current):
        # The first time: the libraries as they are now (after this step).
        for root, _, files in os.walk(os.path.join(p["A"], "lib")):
            for f in files:
                if f.lower().endswith(".lib"):
                    rel = os.path.relpath(os.path.join(root, f), p["A"])
                    os.makedirs(os.path.dirname(os.path.join(current, rel)), exist_ok=True)
                    shutil.copyfile(os.path.join(root, f), os.path.join(current, rel))
        return
    for rel in archived:
        before = os.path.join(work, "history", str(step), "before", rel)
        after = os.path.join(work, "history", str(step), "after", rel)
        os.makedirs(os.path.dirname(before), exist_ok=True)
        os.makedirs(os.path.dirname(after), exist_ok=True)
        if os.path.exists(os.path.join(current, rel)):
            shutil.copyfile(os.path.join(current, rel), before)
        shutil.copyfile(os.path.join(p["A"], rel), after)
        os.makedirs(os.path.dirname(os.path.join(current, rel)), exist_ok=True)
        shutil.copyfile(os.path.join(p["A"], rel), os.path.join(current, rel))


def member_stamps(lib_path):
    """A COFF library's members, in order: (name, COFF header stamp), the
    stamp being what link.exe's incremental links compare."""
    out = []
    if not os.path.exists(lib_path):
        return out
    with open(lib_path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            return out
        long_names = b""
        pos = 8
        size_all = os.fstat(f.fileno()).st_size
        while pos + 60 <= size_all:
            f.seek(pos)
            header = f.read(60)
            name = header[:16].decode("latin-1").rstrip()
            size = int(header[48:58].decode().strip() or 0)
            body = pos + 60
            if name == "//":
                long_names = f.read(size)
            elif name not in ("/", "/<ECSYMBOLS>/"):
                if name.startswith("/") and name[1:].isdigit():
                    off = int(name[1:])
                    end = long_names.find(b"\0", off)
                    name = long_names[off:end if end >= 0 else None].decode("latin-1")
                name = name.rstrip("/")
                head = f.read(12)
                stamp = None
                if len(head) >= 12:
                    if head[0:2] == b"\0\0" and head[2:4] == b"\xff\xff":
                        stamp = int.from_bytes(head[8:12], "little")  # big-obj, import
                    else:
                        stamp = int.from_bytes(head[4:8], "little")
                out.append((name, stamp))
            pos = body + size + (size & 1)
    return out


def stamp_changes(before, after):
    """Members whose stamp changed, and those added and removed, by name
    (a name twice counts in order)."""
    def keyed(members):
        seen = {}
        out = {}
        for name, stamp in members:
            k = seen.get(name, 0)
            seen[name] = k + 1
            out[(name, k)] = stamp
        return out
    b, a = keyed(before), keyed(after)
    changed = sorted(k[0] for k in a if k in b and a[k] != b[k])
    added = sorted(k[0] for k in a if k not in b)
    removed = sorted(k[0] for k in b if k not in a)
    return changed, added, removed


def record(work, entry):
    with open(work_paths(work)["results"], "a") as f:
        f.write(json.dumps(entry) + "\n")


def previous_lines(output):
    """Each library's `turbolib: previous:` line (with --stats in
    TURBOLIB_OPTIONS): what turbolib kept and wrote unfolded, or why it
    folded afresh. Ninja prints a command's output after its description
    line ("Linking CXX static library lib/X.lib")."""
    out = {}
    library = None
    for line in output.splitlines():
        m = re.search(r"static library (\S+\.lib)", line)
        if m:
            library = os.path.basename(m.group(1))
        elif "turbolib: previous:" in line and library:
            out[library] = line.split("turbolib: previous:", 1)[1].strip()
    return out


def run_step(work, label, apply, env):
    state = load_state(work)
    state["step"] += 1
    n = state["step"]
    save_state(work, state)
    p = work_paths(work)
    print(f"== step {n}: {label}", flush=True)
    # Where the step's time goes (wall seconds by stage), printed and
    # recorded at its end.
    stages = {}
    mark = [time.perf_counter()]

    def lap(stage):
        now = time.perf_counter()
        stages[stage] = stages.get(stage, 0.0) + now - mark[0]
        mark[0] = now

    apply()
    lap("apply")
    order = BUILDS if n % 2 else tuple(reversed(BUILDS))
    programs = state["programs"]

    # 1. build.ninja, again if a CMakeLists changed.
    for b in BUILDS:
        r = subprocess.run([ninja(env), "-C", p[b], "build.ninja"], env=env, capture_output=True,
                           text=True, errors="replace")
        if r.returncode:
            raise SystemExit(f"{b}: regenerating: {r.stdout[-3000:]}")
    lap("regenerate")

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
            # A link of the build's own tools can fail (link.exe's LNK1235
            # or LNK1236 on an incremental relink): recorded, and the build
            # run again, as a timed link is (link.exe deleted its state, so
            # the link is a full one).
            errors = sorted(set(re.findall(r"[^\r\n]*fatal error LNK\d+[^\r\n]*", text)))
            record(work, {"step": n, "label": label, "build": b, "phase": "compile-failure",
                          "errors": errors[:5], "output_tail": text[-4000:]})
            print(f"   {b}: compiling failed, run again: {errors[:2]}", flush=True)
            path = objects_ninja(p[b], inputs(p[b], env, programs)[0])
            again = subprocess.run([ninja(env), "-C", p[b], "-f", path, "campaign_objects"],
                                   env=env, capture_output=True, text=True, errors="replace")
            if again.returncode:
                raise SystemExit(f"{b}: compiling failed:\n{again.stdout[-5000:]}")
            text += again.stdout
        compiled[b] = len(re.findall(r"^\[\d+/\d+\] Building", text, re.M))

    lap("compile")

    # 3. The libraries, one build at a time, on an idle machine.
    for b in order:
        load = wait_idle()
        lap("wait")
        before = mtimes(p[b], libraries[b])
        stamps_before = {x: member_stamps(os.path.join(p[b], x)) for x in libraries[b]}
        log_mark = log_size(p[b])
        lap("bookkeeping")
        r = run_measured([ninja(env), "-C", p[b], *libraries[b]], env)
        lap("archive")
        if r["exit"]:
            raise SystemExit(f"{b}: archiving failed:\n{r['output'][-5000:]}")
        after = mtimes(p[b], libraries[b])
        archived = sorted(x for x in libraries[b] if before[x] != after[x])
        per_library = {o: ms for o, ms in ninja_log_since(p[b], log_mark)
                       if o.lower().endswith(".lib")}
        members = {}
        for x in archived:
            changed, added, removed = stamp_changes(stamps_before[x],
                                                    member_stamps(os.path.join(p[b], x)))
            members[x] = {"changed": changed, "added": added, "removed": removed}
        if b == "A":
            keep_history(work, n, archived)
        record(work, {"step": n, "label": label, "build": b, "phase": "archive",
                      "compiled": compiled[b], "archived": archived, "members": members,
                      "library_ms": per_library, "load_before": load,
                      "previous": previous_lines(r["output"]),
                      "sizes": {x: file_size(os.path.join(p[b], x)) for x in libraries[b]},
                      "archiver": archiver_hash(work) if b == "B" else None,
                      **{k: v for k, v in r.items() if k != "output"}})
        lap("bookkeeping")

    # 4. The programs, one build at a time: link.exe run as the build runs
    # it, but directly (CMake's vs_link_exe keeps link.exe's output to
    # itself, and with it /VERBOSE:INCR's).
    links = {b: link_commands(p[b], programs, env) for b in BUILDS}
    lap("bookkeeping")
    for program in programs:
        for b in order:
            load = wait_idle()
            lap("wait")
            r = run_measured(links[b][program], env, cwd=p[b])
            lap("link")
            facts = link_facts(r["output"])
            entry = {"step": n, "label": label, "build": b, "phase": "link",
                     "program": program, "load_before": load,
                     **{k: v for k, v in r.items() if k != "output"}, **facts}
            if r["exit"] or not facts["incremental"]:
                entry["output_tail"] = r["output"][-4000:]
            record(work, entry)
            print(f"   {b} {program}: {r['seconds']:.1f} s, exit {r['exit']}, "
                  f"changed {facts['changed_modules']}/{facts['total_modules']}, "
                  f"new {facts['new_modules']}, full: {facts['full_link'] or '-'}, "
                  f"errors: {facts['errors'] or '-'}", flush=True)
            if r["exit"]:
                # link.exe deleted its state; the next build links in full.
                again = run_measured(links[b][program], env, cwd=p[b])
                facts2 = link_facts(again["output"])
                record(work, {"step": n, "label": label, "build": b, "phase": "relink",
                              "program": program,
                              **{k: v for k, v in again.items() if k != "output"}, **facts2})
                if again["exit"]:
                    raise SystemExit(f"{b} {program}: relink failed too:\n"
                                     f"{again['output'][-5000:]}")
                lap("link")
    lap("bookkeeping")
    record(work, {"step": n, "label": label, "phase": "timing",
                  **{k: round(v, 1) for k, v in stages.items()}})
    print("   time: " + ", ".join(f"{k} {v:.0f} s" for k, v in stages.items())
          + f"; {sum(stages.values()):.0f} s in all", flush=True)


def link_commands(build_dir, programs, env):
    """Each program's link.exe command, as the build has it (Ninja's
    compilation database, its response file read in), without CMake's
    vs_link_exe around it and its manifest step after it: [link.exe,
    @a response file of the rest]."""
    out = subprocess.run([ninja(env), "-C", build_dir, "-t", "compdb", "-x"], env=env,
                         capture_output=True, check=True).stdout
    entries = {e["output"].replace("\\", "/"): e
               for e in json.loads(out.decode("utf-8", errors="surrogateescape"))}
    commands = {}
    for program in programs:
        command = entries[program]["command"]
        command = command.split(" -- ", 1)[1].split(" && ", 1)[0].strip()
        if command.startswith('"'):
            exe, _, rest = command[1:].partition('"')
        else:
            exe, _, rest = command.partition(" ")
        if not exe.lower().endswith("link.exe"):
            raise SystemExit(f"{program}: not a link.exe command: {command[:300]}")
        rsp = os.path.join(build_dir, "campaign-" + os.path.basename(program) + ".rsp")
        with open(rsp, "w", encoding="utf-8") as f:
            f.write(rest.strip() + "\n")
        commands[program] = [exe, "@" + rsp]
    return commands


def checkout(work, commit):
    def apply():
        git(work_paths(work)["src"], "checkout", "-q", "--detach", commit)
    return apply


# --- Commands ----------------------------------------------------------------

def build_cmd(a):
    """The first build: everything the programs need, then a full link,
    from no incremental state: each build's programs' .ilk and .pdb deleted
    first (a .pdb kept from an earlier run grows across runs until link.exe
    refuses it: LNK1140, LNK1318, seen on the replays)."""
    env = proof.vs_env()
    for b in BUILDS:
        bin_dir = os.path.join(work_paths(a.work)[b], "bin")
        if os.path.isdir(bin_dir):
            for name in os.listdir(bin_dir):
                if name.lower().endswith((".ilk", ".pdb")):
                    os.remove(os.path.join(bin_dir, name))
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
    # Each step's members whose stamps changed: A's are the recompiled ones;
    # B's beyond those are turbolib's own members and givers whose fold
    # decisions changed though their sources didn't.
    churn = []
    for s in steps:
        a, b = arch["A"].get(s), arch["B"].get(s)
        if not a or not b:
            continue
        recompiled = {(lib, m) for lib, d in a.get("members", {}).items()
                      for m in d["changed"] + d["added"]}
        made, givers = [], []
        for lib, d in b.get("members", {}).items():
            for m in d["changed"] + d["added"]:
                if m.startswith("turbolib"):
                    made.append(f"{lib}({m})")
                elif (lib, m) not in recompiled:
                    givers.append(f"{lib}({m})")
        churn.append({"step": s, "label": b["label"], "recompiled": len(recompiled),
                      "turbolib_members": len(made), "other_givers": len(givers),
                      "examples": (made + givers)[:12]})
    out["churn"] = churn
    text = json.dumps(out, indent=1)
    print(text)
    if a is not None and a.json:
        with open(a.json, "w") as f:
            f.write(text)


def dia_view(diadump, pdb):
    """What DIA reads in a PDB, without addresses: the functions, each
    one's (line, file) pairs, the user-defined types with their sizes, and
    the data."""
    text = subprocess.run([diadump, pdb], capture_output=True, text=True, errors="replace",
                          timeout=7200).stdout
    funcs, lines, udts, data = [], [], set(), set()
    for line in text.splitlines():
        if line.startswith("FUNC "):
            _, rva, length, name = line.split(" ", 3)
            funcs.append((int(rva, 16), int(length, 16), name))
        elif line.startswith("LINE "):
            _, rva, _length, number, file = line.split(" ", 4)
            lines.append((int(rva, 16), int(number), os.path.basename(file).lower()))
        elif line.startswith("UDT "):
            _, size, name = line.split(" ", 2)
            udts.add((name, size))
        elif line.startswith("DATA "):
            data.add(line.split(" ", 2)[2])
    funcs.sort()
    lines.sort()
    import bisect
    starts = [f[0] for f in funcs]
    by_func = {}
    for rva, number, file in lines:
        i = bisect.bisect_right(starts, rva) - 1
        if i >= 0 and rva < funcs[i][0] + max(funcs[i][1], 1):
            by_func.setdefault(funcs[i][2], set()).add((number, file))
    names = {}
    for _, _, name in funcs:
        names[name] = names.get(name, 0) + 1
    return {"functions": names, "lines": by_func, "types": udts, "data": data}


def compare_views(x, y):
    """How two PDBs' views differ (counts, and the first few of each)."""
    fx, fy = set(x["functions"]), set(y["functions"])
    count_differs = sorted(f for f in fx & fy if x["functions"][f] != y["functions"][f])
    lines_differ = sorted(f for f in fx & fy if x["lines"].get(f) != y["lines"].get(f))
    out = {
        "functions": (len(fx), len(fy)),
        "only_first": sorted(fx - fy), "only_second": sorted(fy - fx),
        "copies_differ": count_differs,
        "lines_differ": lines_differ,
        "types_only_first": sorted(x["types"] - y["types"]),
        "types_only_second": sorted(y["types"] - x["types"]),
        "data_only_first": sorted(x["data"] - y["data"]),
        "data_only_second": sorted(y["data"] - x["data"]),
    }
    same = not any(out[k] for k in out if k != "functions")
    summary = {k: (len(v) if isinstance(v, list) else v) for k, v in out.items()}
    examples = {k: v[:10] for k, v in out.items() if isinstance(v, list) and v}
    return same, summary, examples


def check(a):
    """Each program's PDB, as the campaign's incremental links left it,
    against a full link (/INCREMENTAL:NO) of the same libraries: what DIA
    reads (tools/diadump: every function and its lines, the user-defined
    types and their sizes, the data) must be the same. And the compact
    build's against lib.exe's build's."""
    import run as fixture  # tools/turbolib/incremental/run.py: diadump
    env = proof.vs_env()
    p = work_paths(a.work)
    state = load_state(a.work)
    os.makedirs(fixture.WORK, exist_ok=True)
    diadump = fixture.build_diadump(env)
    for program in state["programs"]:
        name = os.path.splitext(os.path.basename(program))[0]
        views = {}
        for b in BUILDS:
            full_dir = os.path.join(a.work, "full", b)
            r = subprocess.run([sys.executable, os.path.join(HERE, "..", "proof", "proof.py"),
                                "relink", p[b], full_dir, program,
                                "--link-opt=/INCREMENTAL:NO"], env=env,
                               capture_output=True, text=True)
            if r.returncode:
                raise SystemExit(f"{b} {program}: full link failed:\n{r.stdout}{r.stderr}")
            views[b, "incremental"] = dia_view(diadump, os.path.join(p[b], "bin", name + ".pdb"))
            views[b, "full"] = dia_view(diadump, os.path.join(full_dir, name + ".pdb"))
        pairs = [(("A", "incremental"), ("A", "full")), (("B", "incremental"), ("B", "full")),
                 (("A", "incremental"), ("B", "incremental")), (("A", "full"), ("B", "full"))]
        for x, y in pairs:
            same, summary, examples = compare_views(views[x], views[y])
            what = f"{program}: {x[0]} {x[1]} vs {y[0]} {y[1]}"
            print(f"{'same' if same else 'DIFFERENT'} {what}: {json.dumps(summary)}", flush=True)
            if not same:
                print(f"   {json.dumps(examples)[:3000]}", flush=True)
            record(a.work, {"step": state["step"], "phase": "check", "program": program,
                            "first": list(x), "second": list(y), "same": same,
                            "summary": summary, "examples": examples})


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
