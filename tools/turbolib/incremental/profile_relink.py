"""Where link.exe spends an edit-loop relink of opt, sampled with xperf:
B's libraries folded with the variant's options (edit_loop.py's way, with
`previous`), a first link and two edits, then a third edit's relink under
xperf (CPU sampling with stacks); then link.exe's functions by samples
(exclusive and inclusive), with the Microsoft symbol server's public
symbols. The trace stays on this machine.

    python profile_relink.py LABEL [--options "OPT ..."] [--side A|B]
"""
import argparse
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import edit_loop  # noqa: E402
import opt_timing as timing  # noqa: E402

XPERF = r"C:\Program Files (x86)\Windows Kits\10\Windows Performance Toolkit\xperf.exe"
SYMBOLS = r"srv*Z:\jm\symcache*https://msdl.microsoft.com/download/symbols"
OUT = r"Z:\jm\tmp\incr-profile"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--options", default="")
    ap.add_argument("--side", default="B")
    a = ap.parse_args()
    options = a.options.split()
    os.makedirs(OUT, exist_ok=True)
    d = os.path.join(timing.W, a.side)
    libs = sorted(p for p in os.listdir(os.path.join(timing.W, "A", "lib"))
                  if p.lower().endswith(".lib") and p.startswith("LLVM"))
    if a.side == "B":
        for lib in libs:
            out = os.path.join(d, "lib", lib)
            if os.path.exists(out):
                os.remove(out)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            list(pool.map(lambda l: edit_loop.fold(l, options), libs))
    for n in ("opt.exe", "opt.ilk", "opt.pdb"):
        p = os.path.join(d, "bin", n)
        if os.path.exists(p):
            os.remove(p)
    edit_loop.relink(d, "opt.rsp")

    def edit():
        time.sleep(2.2)
        for lib, member in timing.CHANGED.items():
            timing.bump(os.path.join(timing.W, "A", "lib", lib), member)
            if a.side == "B":
                edit_loop.fold(lib, options)

    for _ in range(2):
        edit()
        edit_loop.relink(d, "opt.rsp")
    edit()
    etl = os.path.join(OUT, f"{a.label}.etl")
    subprocess.run([XPERF, "-on", "PROC_THREAD+LOADER+PROFILE", "-stackwalk", "Profile",
                    "-SetProfInt", "1221"], check=True, capture_output=True)
    rc, wall, phases, changed, full, errors, sizes = edit_loop.relink(d, "opt.rsp")
    subprocess.run([XPERF, "-d", etl], check=True, capture_output=True)
    print(f"{a.label} {a.side}: relink {wall:.2f} s, changed {changed}, full {full[:1]}", flush=True)
    for p in phases:
        print(f"    {p[:120]}", flush=True)
    env = dict(os.environ)
    env["_NT_SYMBOL_PATH"] = SYMBOLS
    report = os.path.join(OUT, f"{a.label}.txt")
    subprocess.run([XPERF, "-i", etl, "-symbols", "-o", report, "-a", "profile", "-detail"],
                   env=env, capture_output=True)
    text = open(report, errors="replace").read() if os.path.exists(report) else ""
    # The link.exe lines: "module!function, samples" as xperf's profile
    # action prints them.
    rows = []
    for line in text.splitlines():
        if "link.exe!" in line or "mspdbcore" in line.lower() or "mspdb" in line.lower():
            nums = re.findall(r"\b(\d+)\b", line)
            if nums:
                rows.append((int(nums[0]), line.strip()[:150]))
    rows.sort(reverse=True)
    print(f"  {report}: top functions", flush=True)
    for n, line in rows[:25]:
        print(f"    {line}", flush=True)


if __name__ == "__main__":
    main()
