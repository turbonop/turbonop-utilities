"""Each side's opt.pdb after a step: its size and stream count (hexcavator
pdb -summary), appended to OUT as one JSON line.

    python pdbstat.py HEXCAVATOR WORK LABEL OUT
"""
import json
import os
import re
import subprocess
import sys

hexc, work, label, out = sys.argv[1:5]
row = {"label": label}
for side in "AB":
    pdb = os.path.join(work, side, "bin", "opt.pdb")
    if not os.path.exists(pdb):
        row[side] = None
        continue
    r = subprocess.run([hexc, "pdb", "-summary", pdb], capture_output=True, text=True,
                       errors="replace")
    streams = re.search(r"Streams:\s+(\d+)", r.stdout)
    modules = re.search(r"Modules:\s+(\d+)", r.stdout)
    row[side] = {"bytes": os.path.getsize(pdb),
                 "streams": int(streams.group(1)) if streams else None,
                 "modules": int(modules.group(1)) if modules else None}
with open(out, "a") as f:
    f.write(json.dumps(row) + "\n")
print(json.dumps(row))
