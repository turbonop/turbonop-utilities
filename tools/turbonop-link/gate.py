"""Whether a change to turbonop-link is safe to merge: two linkers, the one
before and the one after, over the workloads of docs/turbonop-link-architecture.md.

    python -I gate.py <workloads.json> identity <before.exe> <after.exe> [workload ...]
    python -I gate.py <workloads.json> like <link.exe> <after.exe> [workload ...]
    python -I gate.py <workloads.json> performance <before.exe> <after.exe> [workload ...]
                      [--pairs N] [--record results.jsonl]

`identity`: both write the same bytes (image, PDB, map, import library) and
say the same, on each workload, and at 1, 3, and all threads.

`like`: the second's image has the same bytes as the first's, link.exe (run where
it is), on each small workload. (Not the PDB, the map or the messages, which are
ours; nor the image's record of its PDB's age.)

`performance`: paired links, interleaved, each linker in either directory for
half of them. A measure worse by more than one standard error is measured again
with twice as many pairs; worse by more than two and a half over both runs'
pairs, again with four times as many; worse by more than that over all three
runs' pairs, and the gate fails. Only the measures in doubt are judged again.
(By simulation, two linkers that are the same fail about one measure in 800.
Each run judged on its own let a small, steady slowdown pass: 2.1, 2.0 and 1.2
errors worse are 2.8 together.)

Exits 0 if the gate passes, 1 if it fails, 2 if it couldn't be run.

A workload file (kept on the machine whose paths it names; README.md):

    {"work": "where links write, emptied first",
     "environment": {"LIB": "..."},
     "workloads": [{"name": "...", "directory": "where the linker runs",
                    "response": "its response file", "options": ["/DEBUG"],
                    "image": "chrome.dll", "debug": true, "library": true,
                    "environment": {"PATH": "..."},
                    "stamped": true,
                    "edit": {"marker": "%EDIT%", "versions": ["a.obj", "b.obj"]},
                    "gates": ["identity", "performance"],
                    "pairs": 12, "repeat": 1}]}

With `edit`, the workload is a relink: the response file's marker is an
object's path, a first link is made with the first version, and each link
after it has the next one, in turn.

With `stamped`, the image has the time it was linked (no /Brepro, with which no
relink is a patch): it and the PDB's GUID are blanked where outputs are compared.
"""

import argparse
import hashlib
import json
import os
import shutil
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import measure  # noqa: E402

MEASURES = ("wall", "user", "kernel", "commit")
LINKER = "turbonop-link.exe"
# Below this share of the measure, a difference is the clock's or the page's
# size, not the linker's.
RESOLUTION = 0.001
# Each run of the performance gate: how many times the workload's pairs, and
# how many standard errors worse a measure may be, over the pairs of all runs so
# far, before the next run decides (the last one: before the gate fails).
RUNS = ((1, 1), (2, 2.5), (4, 2.5))


class CannotRun(Exception):
    """The gate has no answer."""


def empty(path):
    """`path`, a directory with nothing in it."""
    if os.path.isdir(path):
        shutil.rmtree(path)
    os.makedirs(path)
    return path


def place_linker(exe, directory):
    """The linker copied into `directory` under its own name (the PDB records
    its path), tried again while an earlier one's process is ending."""
    to = os.path.join(directory, LINKER)
    for attempt in range(50):
        try:
            shutil.copyfile(exe, to)
            return to
        except PermissionError:
            time.sleep(0.1 * (attempt + 1))
    raise CannotRun(f"{to}: in use")


def read_text(path):
    """A response file's text: UTF-16 if it begins with its mark (as
    /LINKREPRO writes it), else UTF-8."""
    with open(path, "rb") as f:
        data = f.read()
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")


def stamps_of(image):
    """What in an image says when it was linked: its time stamp (also as a
    FILETIME), and its PDB's GUID if it has one."""
    number = lambda at, size=4: int.from_bytes(image[at:at + size], "little")
    header = number(60)
    stamp = image[header + 8:header + 12]
    # (And as a FILETIME, 100 ns since 1601, as the PDB's /src/headerblock
    # has it.)
    seconds = int.from_bytes(stamp, "little") + 11_644_473_600
    stamps = [stamp, (seconds * 10_000_000).to_bytes(8, "little")]
    # (The CodeView record the debug directory points to: "RSDS" may be in
    # the image's data too.)
    optional = header + 24
    directories = optional + (112 if number(optional, 2) == 0x20B else 96)
    rva, size = number(directories + 6 * 8), number(directories + 6 * 8 + 4)
    sections = optional + number(header + 20, 2)
    for s in range(number(header + 6, 2)):
        at = sections + 40 * s
        start, raw, offset = number(at + 12), number(at + 16), number(at + 20)
        if start <= rva < start + raw:
            directory = offset + rva - start
            for e in range(directory, directory + size, 28):
                record = number(e + 24)
                if number(e + 12) == 2 and image[record:record + 4] == b"RSDS":
                    stamps.append(image[record + 4:record + 20])
            break
    return stamps


class Workload:
    """One linker's links of one workload, all in the directory `home`."""

    def __init__(self, given, linker, home, environment, options=()):
        self.name = given["name"]
        self.directory = given["directory"]
        self.linker = linker
        self.environment = dict(environment, **given.get("environment", {}))
        self.output = empty(os.path.join(home, "out"))
        self.log = os.path.join(home, "log.txt")
        self.edit = given.get("edit")
        self.image = given["image"]
        self.stamped = given.get("stamped", False)
        self.stamps = []
        self.turn = 0
        text = read_text(given["response"])
        if self.edit:
            self.object = os.path.join(home, "edited.obj")
            if self.edit["marker"] not in text:
                raise CannotRun(f"{self.name}: no {self.edit['marker']} in its response file")
            text = text.replace(self.edit["marker"], self.object)
        response = os.path.join(home, "link.rsp")
        with open(response, "w", encoding="utf-16") as f:
            f.write(text)
        image = os.path.join(self.output, given["image"])
        self.words = [linker, "/NOLOGO", f"@{response}", *given.get("options", []), *options,
                      f"/OUT:{image}"]
        # (What each link must write, or two linkers that both forget it agree.)
        self.expected = {given["image"]}
        if given.get("debug"):
            self.words.append(f"/PDB:{image}.pdb")
            self.expected.add(given["image"] + ".pdb")
        if given.get("library"):
            self.words.append(f"/IMPLIB:{image}.lib")
            self.expected.add(given["image"] + ".lib")

    def link(self, helpers=False):
        """One link: its measures (`helpers`: as `measure.run` has it)."""
        if self.edit:
            versions = self.edit["versions"]
            shutil.copyfile(versions[self.turn % len(versions)], self.object)
            os.utime(self.object)
            self.turn += 1
        code, measures = measure.run(
            self.words, self.directory, self.environment, self.log, helpers=helpers)
        if code != 0:
            with open(self.log, encoding="utf-8", errors="replace") as f:
                said = f.read(2000)
            raise CannotRun(f"{self.name}: exit code {code}\n{said}")
        return measures

    def written(self):
        """Each output's hash, and what the linker said."""
        found = {}
        for name in sorted(os.listdir(self.output)):
            # (The state of incremental links: our own format, free to change.)
            if name.lower().endswith(".ilk"):
                continue
            path = os.path.join(self.output, name)
            if os.path.isfile(path):
                with open(path, "rb") as f:
                    if self.stamped:
                        found[name] = f.read()
                    else:
                        found[name] = hashlib.file_digest(f, "sha256").hexdigest()
        if missing := self.expected - found.keys():
            raise CannotRun(f"{self.name}: not written: {', '.join(sorted(missing))}")
        if self.stamped:
            # (The links' before too: a PDB updated in place has theirs in the
            # blocks it no longer uses.)
            self.stamps += stamps_of(found[self.image])
            for name, data in found.items():
                for stamp in self.stamps:
                    data = data.replace(stamp, bytes(len(stamp)))
                found[name] = hashlib.sha256(data).hexdigest()
        with open(self.log, "rb") as f:
            found["what it said"] = hashlib.sha256(f.read()).hexdigest()
        return found


def identity(given, before, after, work, environment):
    """What differs between the two linkers' outputs of a workload."""
    links = 1 + len(given["edit"]["versions"]) if given.get("edit") else 1
    differing = []

    def outputs(exe, options=()):
        home = empty(os.path.join(work, "identity"))
        w = Workload(given, place_linker(exe, home), home, environment, options)
        out = []
        for _ in range(links):
            w.link()
            out.append(w.written())
        return out

    def compare(label, a, b):
        for step, (x, y) in enumerate(zip(a, b)):
            for name in sorted(x.keys() | y.keys()):
                if x.get(name) != y.get(name):
                    at = f", link {step + 1}" if links > 1 else ""
                    differing.append(f"{name} ({label}{at})")

    ours = outputs(after)
    compare("before and after", outputs(before), ours)
    for threads in (1, 3):
        compare(f"{threads} and the default threads",
                outputs(after, [f"/TURBONOP:threads={threads}"]), ours)
    return differing


def like(given, reference, after, work, environment):
    """Where the linker's image differs from link.exe's, if it does."""
    images = []
    for exe in (reference, after):
        home = empty(os.path.join(work, "like"))
        # (link.exe's own files are beside it.)
        linker = exe if exe == reference else place_linker(exe, home)
        Workload(given, linker, home, environment).link(helpers=exe == reference)
        with open(os.path.join(home, "out", given["image"]), "rb") as f:
            images.append(without_age(f.read()))
    a, b = images
    if len(a) != len(b):
        return [f"its size: {len(b)} bytes, {len(a)} link.exe's"]
    at = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return [f"{len(at)} bytes, the first at {at[0]:#x}"] if at else []


def without_age(image):
    """An image's bytes, its PDB's age blanked: link.exe counts its writes to
    the PDB, which with code generation are several."""
    at = image.find(b"RSDS")
    return image if at < 0 else image[:at + 20] + bytes(4) + image[at + 24:]


def pairs(given, before, after, work, environment, count, show):
    """Paired links: each measure's values for each linker."""
    repeat = given.get("repeat", 1)
    values = [{m: [] for m in MEASURES} for _ in range(2)]
    sides = []
    for n in range(count):
        # (Where a linker's files are can cost it something: halfway, the two
        # change places.)
        if n in (0, count // 2):
            sides = []
            for exe, name in zip((before, after), "ab" if n == 0 else "ba"):
                home = empty(os.path.join(work, "performance", name))
                w = Workload(given, place_linker(exe, home), home, environment)
                w.link()  # (Not measured: its inputs now cached, its outputs there.)
                sides.append(w)
        for side in ((0, 1) if n % 2 == 0 else (1, 0)):
            runs = [sides[side].link() for _ in range(repeat)]
            for m in MEASURES:
                values[side][m].append(statistics.fmean(r[m] for r in runs))
        show(f"\r  {given['name']}: pair {n + 1} of {count}  ")
    show("\r" + " " * 60 + "\r")
    return values


def judge(values):
    """For each measure: before's mean, the mean difference, its standard
    error, and how many standard errors worse after is."""
    out = {}
    for m in MEASURES:
        a, b = values[0][m], values[1][m]
        differences = [y - x for x, y in zip(a, b)]
        mean, base = statistics.fmean(differences), statistics.fmean(a)
        error = statistics.stdev(differences) / len(differences) ** 0.5
        error = max(error, base * RESOLUTION)
        out[m] = {"before": base, "difference": mean, "error": error, "worse": mean / error}
    return out


def show_judged(judged):
    for m, j in judged.items():
        unit, places = ("MiB", 1) if m == "commit" else ("s", 3)
        share = 100 * j["difference"] / j["before"] if j["before"] else 0.0
        print(f"    {m:7} {j['before']:10.{places}f} {unit:3}  {j['difference']:+9.{places}f} "
              f"± {j['error']:.{places}f}  ({share:+.2f}%)  {j['worse']:+.1f} errors")


def performance(given, before, after, work, environment, count):
    """Whether after is no slower than before, and the runs that say so."""
    show = (lambda s: print(s, end="", flush=True)) if sys.stdout.isatty() else (lambda s: None)
    doubtful, runs = list(MEASURES), []
    total = [{m: [] for m in MEASURES} for _ in range(2)]
    for times, limit in RUNS:
        if runs:
            print(f"  {', '.join(doubtful)}: perhaps worse; measured again:")
        values = pairs(given, before, after, work, environment, times * count, show)
        for so_far, new in zip(total, values):
            for m in MEASURES:
                so_far[m] += new[m]
        print(f"  {times * count} pairs:")
        show_judged(judge(values))
        judged = judge(total)
        if runs:
            print(f"  all {len(total[0]['wall'])} pairs:")
            show_judged(judged)
        sys.stdout.flush()
        runs.append({"run": judge(values), "so far": judged})
        doubtful = [m for m in doubtful if judged[m]["worse"] > limit]
        if not doubtful:
            return True, runs
    print(f"  worse: {', '.join(doubtful)}")
    return False, runs


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("workloads")
    parser.add_argument("gate", choices=("identity", "like", "performance"))
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("only", nargs="*")
    parser.add_argument("--pairs", type=int)
    parser.add_argument("--record")
    given = parser.parse_args()
    with open(given.workloads, encoding="utf-8") as f:
        file = json.load(f)
    chosen = [w for w in file["workloads"]
              if given.gate in w.get("gates", ("identity", "performance"))
              and (not given.only or w["name"] in given.only)]
    unknown = set(given.only) - {w["name"] for w in chosen}
    if unknown or not chosen:
        raise CannotRun(f"no such workload for this gate: {', '.join(sorted(unknown)) or 'any'}")
    if given.pairs is not None and given.pairs < 2:
        raise CannotRun("at least two pairs, to know the error")
    environment = dict(os.environ, **file.get("environment", {}))
    # (The linker's own variables would add to its command line.)
    for name in ("LINK", "_LINK_", "LINK_REPRO"):
        environment.pop(name, None)
    work = file["work"]
    os.makedirs(work, exist_ok=True)
    if given.gate == "performance" and (load := measure.busy()) > 0.05:
        raise CannotRun(f"the machine is {load:.0%} busy: the times would mean nothing")
    failed, not_run = [], []
    for w in chosen:
        print(w["name"], flush=True)
        try:
            if given.gate == "identity":
                differing = identity(w, given.before, given.after, work, environment)
                passed = not differing
                for d in differing:
                    print(f"    differs: {d}")
            elif given.gate == "like":
                differing = like(w, given.before, given.after, work, environment)
                passed = not differing
                for d in differing:
                    print(f"    differs: {d}")
            else:
                count = given.pairs or w.get("pairs", 12)
                passed, runs = performance(w, given.before, given.after, work, environment, count)
        except (CannotRun, OSError) as e:
            print(f"  NOT RUN: {e}", flush=True)
            not_run.append(w["name"])
            continue
        if given.gate == "performance":
            if given.record:
                with open(given.record, "a", encoding="utf-8") as f:
                    f.write(json.dumps({
                        "at": time.strftime("%Y-%m-%dT%H:%M:%S"), "workload": w["name"],
                        "before": os.path.basename(given.before),
                        "after": os.path.basename(given.after),
                        "passed": passed, "runs": runs}) + "\n")
        print("  passes" if passed else "  FAILS", flush=True)
        if not passed:
            failed.append(w["name"])
    said = [f"FAILS on {', '.join(failed)}"] if failed else []
    said += [f"not run: {', '.join(not_run)}"] if not_run else []
    print(f"{given.gate}: " + ("; ".join(said) or "passes"))
    return 1 if failed else 2 if not_run else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CannotRun as e:
        print(f"gate: {e}", file=sys.stderr)
        sys.exit(2)
