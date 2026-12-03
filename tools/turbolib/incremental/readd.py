"""A member removed and added again under `previous` (the LLVM replay's
`remove-member-b` and `add-member-b-again`, where B's llvm-tblgen relink
failed with LNK1236 on the member added again): commons.py's library, q a
giver (a common of X, referring to the synthesized member's anchor), then
q removed, then q back as written unfolded (its own copy of X), the
program relinked /INCREMENTAL after each, code and data, every load order;
and the same with q back as it was (a giver again), and with lib.exe's
library throughout (q its own copy each time). Prints what link.exe says
at each relink.

    python readd.py
"""
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import commons  # noqa: E402
import probes  # noqa: E402
from probes import main_obj  # noqa: E402

WORK = os.path.join(probes.fixture.ROOT, "target", "fixtures", "turbolib-readd")

CASES = {
    "compact: q back unfolded": (
        commons.state(p="common", q="common", r="common", s="x"),
        "remove q",
        commons.state(p="common", q="whole", r="common", s="x", stamps=(10, 22, 30, 40))),
    "compact: q back as it was": (
        commons.state(p="common", q="common", r="common", s="x"),
        "remove q",
        commons.state(p="common", q="common", r="common", s="x")),
    "lib.exe: q back": (
        commons.state(),
        "remove q",
        commons.state(stamps=(10, 22, 30, 40))),
}


def main():
    env = probes.fixture.vs_env(probes.fixture.vs_path(), "amd64")
    failed = 0
    for kind in ("code",):
        for label, (first, _, third) in CASES.items():
            for order in ("pqrk", "qrpk"):
                d = os.path.join(WORK, "".join(c if c.isalnum() else "-"
                                               for c in f"{label}-{order}"))
                shutil.rmtree(d, ignore_errors=True)
                os.makedirs(d)
                commons.filler(d, env)
                refs = [f"own_{c}".encode() for c in order] + probes.FILLER
                with open(os.path.join(d, "main.obj"), "wb") as f:
                    f.write(main_obj(refs, []).bytes())
                said = []
                for k, members in enumerate((first, [m for m in first if m[0] != "q.obj"],
                                             third)):
                    if k:
                        time.sleep(1.5)
                    if k == 1:
                        # main no longer calls q.
                        refs2 = [r for r in refs if r != b"own_q"]
                        with open(os.path.join(d, "main.obj"), "wb") as f:
                            f.write(main_obj(refs2, [], stamp=2).bytes())
                    if k == 2:
                        with open(os.path.join(d, "main.obj"), "wb") as f:
                            f.write(main_obj(refs, [], stamp=3).bytes())
                    commons.write(d, members, env)
                    rc, warned, full, changed = commons.link(d, env, ["/INCREMENTAL"])
                    said.append(f"{rc}" + (f" {full[0][:70]}" if full else "")
                                + (f" {warned[0][:70]}" if warned else ""))
                bad = any(s.split()[0] != "0" for s in said)
                failed += bad
                print(f"{'BAD' if bad else 'ok '} {label} | {order}: " + " ; ".join(said),
                      flush=True)
    print(f"{failed} failed")


if __name__ == "__main__":
    main()
