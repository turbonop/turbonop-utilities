# SPDX-License-Identifier: Apache-2.0
"""Writes the names of Android's own resources that applications may use, as
crates/formats/android/src/platform_names.txt has them.

    python tools/android/platform_names.py

Out of the newest platform of the Android SDK (ANDROID_HOME,
ANDROID_SDK_ROOT, or the usual places), as its `aapt2 dump resources` lists
them. Ids are never given to another resource, so the newest platform's are
the older ones' too.
"""

import os
import re
import subprocess

from build import PLATFORM, android

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "crates", "formats", "android", "src", "platform_names.txt")


def main():
    dump = subprocess.run([android("aapt2"), "dump", "resources", PLATFORM], capture_output=True, check=True)
    names, symbols, attribute = {}, {}, None
    for line in dump.stdout.decode("utf-8", "replace").splitlines():
        if m := re.match(r"    resource 0x(\w+) ([\w^-]+)/(\S+)( PUBLIC)?", line):
            attribute = None
            if m[4]:
                names[int(m[1], 16)] = (m[2], m[3])
                attribute = m[3] if m[2] == "attr" else None
        elif attribute and (m := re.match(r"      \(\) \(attr\) type=(\S+)", line)):
            kind = {"enum", "flags"} & set(m[1].split("|"))
            if kind:
                symbols[attribute] = (kind.pop(), {})
        elif attribute in symbols and (m := re.match(r"        (\S+)\(0x\w+\)=0x(\w+)", line)):
            # (Of several of one value, the last: match_parent, once
            # fill_parent.)
            symbols[attribute][1][int(m[2], 16)] = m[1]
    lines = []
    last = None
    for at, (kind, name) in sorted(names.items()):
        if last is None or at != last + 1:
            lines.append(f"{at:08x} {kind}")
        lines[-1] += f" {name}"
        last = at
    lines.append("")
    for name, (kind, values) in sorted(symbols.items()):
        lines.append(f"{name} {kind} " + " ".join(f"{n}={v:x}" for v, n in values.items()))
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
