"""Compares what NativeEntries.cs printed with hexcavator's names.

    python compare_entries.py <hexcavator> <its output>...

For each entry point that the runtime reported, the native code hexcavator
has at that address must be of the same type and method, with as many
parameters. Prints those that aren't, and how many are.
"""

import collections
import json
import re
import subprocess
import sys

NATIVE = "[native] "
# How an argument starts, unlike what is in a compiler's names (<Main>b__0).
ARGUMENTS = r"<(?=class |valuetype |native |bool|char|string|object|u?int|float|\[|!)"


def native_code(hexcavator, image):
    """Each native function's name, by its address in the image."""
    command = [hexcavator, "symbols", "--json", "--limit", "0", image, "kind=native-code"]
    answer = subprocess.run(command, capture_output=True, encoding="utf-8", check=True).stdout
    return {int(str(row["rva"]), 0): row["name"][len(NATIVE):] for row in json.loads(answer)["rows"]}


def parameter_count(text):
    """How many parameters there are up to the `)` that ends them."""
    depth = commas = 0
    for i, c in enumerate(text):
        if c in "<([":
            depth += 1
        elif c in ">)]":
            if depth == 0:
                return commas + 1 if text[:i].strip() else 0
            depth -= 1
        elif c == "," and depth == 0:
            commas += 1
    return None


def is_same(name, of_type, method, signature):
    owner, _, rest = name.partition("::")
    owner = re.sub(r"^\[[^\]]*\]", "", re.split(ARGUMENTS, owner, maxsplit=1)[0]).replace("/", "+")
    if owner != re.sub(r"\[.*$", "", of_type) or not rest.startswith(method):
        return False
    after = rest[len(method):]
    if not after.startswith("(") and not re.match(ARGUMENTS, after):
        return False
    depth = start = 0
    for start, c in enumerate(after):
        if c == "(" and depth == 0:
            break
        depth += {"<": 1, ">": -1}.get(c, 0)
    return parameter_count(after[start + 1:]) == parameter_count(signature.partition("  (")[2])


def main(hexcavator, *outputs):
    images = collections.defaultdict(set)
    for output in outputs:
        with open(output, encoding="utf-8") as lines:
            for line in lines:
                image, rva, *method = line.rstrip("\n").split("\t", 4)
                images[image].add((int(rva, 16), *method))
    count = same = 0
    for image, entries in sorted(images.items()):
        names = native_code(hexcavator, image)
        for rva, *method in sorted(entries):
            count += 1
            if is_same(names.get(rva, ""), *method):
                same += 1
            else:
                print(f"{image} {rva:#x}: {method} is {names.get(rva)}")
    print(f"{same} of {count} are the same")


main(*sys.argv[1:])
