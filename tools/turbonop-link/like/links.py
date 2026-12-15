"""turbonop-link's output compared with link.exe's (testdata/turbonop-link/like).

    links.py make <machine>
    links.py check <turbonop-link> [--link <link.exe>] [--require-link] [<image>...]

`make` runs the links of links.txt with the link.exe on PATH (build.cmd,
which makes their inputs, calls it), and keeps what each wrote
(but PDBs and export objects).

`check` runs every link with turbonop-link and with a real link.exe (the one
given, else the latest Visual Studio's), in the same directory, one after the
other, and compares the exit codes, the codes of the messages, and every file
written but the PDBs. Where link.exe's version isn't the one turbonop-link
follows, what names the version is left out of the images. `--require-link`
makes link.exe's absence a failure. The exit code is 1 if any link differs.
"""

import argparse
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.normpath(os.path.join(HERE, "..", "..", "..", "testdata", "turbonop-link", "like"))
MACHINES = ("x64", "x86", "arm64")
PROGRAM = "main.obj more.obj support.obj library.lib host.lib /ENTRY:entry /SUBSYSTEM:CONSOLE"
FOLLOWED = (14, 52, 37029)  # link.exe's version and build, which turbonop-link's images say are theirs.


def links():
    """links.txt's links: (image, machines, words)."""
    out = []
    with open(os.path.join(DATA, "links.txt"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            image, machines, words = (p.strip() for p in line.split("|"))
            machines = MACHINES if machines == "all" else tuple(machines.split())
            assert set(machines) <= set(MACHINES), line
            out.append((image, machines, words.replace("{program}", PROGRAM).split()))
    return out


def environment():
    """This one's, without the variables that hold linkers' options, and with
    the latest Windows SDK's rc.exe (which link.exe embeds manifests with)."""
    e = {k.upper(): v for k, v in os.environ.items() if k.upper() not in ("LINK", "_LINK_", "LINK_REPRO")}
    kits = os.path.join(e.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"), "Windows Kits", "10", "bin")
    sdks = [s for s in (os.listdir(kits) if os.path.isdir(kits) else []) if re.fullmatch(r"10(\.\d+){3}", s)]
    if sdks and not shutil.which("rc.exe", path=e["PATH"]):
        latest = max(sdks, key=lambda s: [int(n) for n in s.split(".")])
        e["PATH"] += os.pathsep + os.path.join(kits, latest, "x64")
    return e


def run(linker, directory, image, words, more=()):
    """Links in `directory`, as turned out: the exit code, the messages'
    codes, what was printed, and the files written."""
    before = set(os.listdir(directory))
    said = subprocess.run([linker, "/NOLOGO", "/Brepro", "/NODEFAULTLIB", f"/OUT:{image}", *words, *more],
                          cwd=directory, env=environment(), capture_output=True, text=True, errors="replace")
    text = said.stdout + said.stderr
    files = {}
    for name in sorted(set(os.listdir(directory)) - before):
        path = os.path.join(directory, name)
        with open(path, "rb") as f:
            files[name] = f.read()
        os.remove(path)
    return said.returncode, sorted(re.findall(r"LNK\d{4}", text)), text, files


def inputs_in(work, machine):
    """A directory of `machine`'s inputs in `work`, the shared ones above."""
    directory = os.path.join(work, machine)
    os.mkdir(directory)
    inputs = os.path.join(DATA, machine, "in")
    for name in os.listdir(inputs):
        shutil.copy(os.path.join(inputs, name), directory)
    for name in ("exports.def", "merged.def", "order.txt"):
        shutil.copy(os.path.join(DATA, name), work)
    return directory


def make(machine):
    linker = shutil.which("link.exe")
    kept = os.path.join(DATA, machine)
    for name in os.listdir(kept):
        if name != "in":
            os.remove(os.path.join(kept, name))
    with tempfile.TemporaryDirectory() as work:
        directory = inputs_in(work, machine)
        for image, machines, words in links():
            if machine not in machines:
                continue
            code, codes, text, files = run(linker, directory, image, words)
            if code:
                print(f"{machine}/{image}: link.exe's exit code is {code}:\n{text}", file=sys.stderr)
                return 1
            # (An export object names its linker's path.)
            for name, data in files.items():
                if not name.endswith((".pdb", ".exp")):
                    with open(os.path.join(kept, name), "wb") as f:
                        f.write(data)
            print(f"{machine}/{image}: {', '.join(files)} {' '.join(codes)}")
    return 0


def find_link():
    """The latest Visual Studio's link.exe (by vswhere)."""
    vswhere = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                           "Microsoft Visual Studio", "Installer", "vswhere.exe")
    if not os.path.isfile(vswhere):
        return None
    studio = subprocess.run([vswhere, "-latest", "-products", "*", "-property", "installationPath"],
                            capture_output=True, text=True).stdout.strip()
    tools = os.path.join(studio, "VC", "Tools", "MSVC")
    if not studio or not os.path.isdir(tools):
        return None
    host = "Hostarm64" if platform.machine().lower() in ("arm64", "aarch64") else "Hostx64"
    for version in sorted(os.listdir(tools), key=lambda v: [int(n) for n in v.split(".")], reverse=True):
        for target in MACHINES:
            path = os.path.join(tools, version, "bin", host, target, "link.exe")
            if os.path.isfile(path):
                return path
    return None


def version_of(linker):
    said = subprocess.run([linker], env=environment(), capture_output=True, text=True, errors="replace").stdout
    found = re.search(r"(\d+)\.(\d+)\.(\d+)", said)
    return tuple(int(n) for n in found.groups()) if found else None


def without_version(data):
    """An image's bytes but for what its linker's version decides (its
    version in the header) and what is a hash of the rest (the times, the
    PDB's GUID, the reproducible build's record, the checksum)."""
    if data[:2] != b"MZ":
        return data
    out = bytearray(data)
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    time = data[pe + 8:pe + 12]
    out[pe + 26:pe + 28] = bytes(2)
    out[pe + 88:pe + 92] = bytes(4)
    at = data.find(b"RSDS")
    if at >= 0:
        out[at + 4:at + 20] = bytes(16)
    # (The time is the hash's end, and the record its length and the hash.)
    at = data.find(struct.pack("<I", 32))
    while at >= 0:
        if data[at + 32:at + 36] == time:
            out[at + 4:at + 36] = bytes(32)
        at = data.find(struct.pack("<I", 32), at + 1)
    at = data.find(time)
    while at >= 0:
        out[at:at + 4] = bytes(4)
        at = data.find(time, at + 4)
    return bytes(out)


def image_time(files):
    """The time stamp of the image among a link's `files`: under `/Brepro`, a
    hash, which the import library, the export object and the map repeat."""
    for data in files.values():
        if data[:2] == b"MZ":
            pe = struct.unpack_from("<I", data, 0x3C)[0]
            return data[pe + 8:pe + 12]
    return None


def without_time(name, data, time):
    """A link's file but for the image's time stamp, wherever it repeats it
    (as bytes, or in a map's "Timestamp is" line)."""
    if time is None or time == bytes(4):
        return data
    if name.endswith(".map"):
        stamp = f"{struct.unpack('<I', time)[0]:08x}".encode()
        return re.sub(rb"Timestamp is " + stamp + rb" \([^)]*\)", b"Timestamp is", data)
    return data.replace(time, bytes(4))


def without_member_times(data):
    """An archive (an import library) but for its members' time stamps (under
    `/Brepro`, hashes, which depend on the linker's version): an import
    object's, and an object's header's."""
    if data[:8] != b"!<arch>\n":
        return data
    out = bytearray(data)
    at = 8
    while at + 60 <= len(data):
        size = int(data[at + 48:at + 58].strip() or b"0")
        member = at + 60
        if data[member:member + 4] == b"\x00\x00\xff\xff":
            out[member + 8:member + 12] = bytes(4)
        elif size >= 20 and data[member:member + 2] != b"\x00\x00":
            out[member + 4:member + 8] = bytes(4)
        at = member + size + (size & 1)
    return bytes(out)


def without_object_time(data):
    """An export object but for its time stamps: its header's, and its
    export directory's (the hash of the rest, under `/Brepro`)."""
    out = bytearray(data)
    out[4:8] = bytes(4)
    count = struct.unpack_from("<H", data, 2)[0]
    for i in range(count):
        at = 20 + 40 * i
        if data[at:at + 8].rstrip(b"\x00") == b".edata":
            raw = struct.unpack_from("<I", data, at + 20)[0]
            out[raw + 4:raw + 8] = bytes(4)
    return bytes(out)


LINKER_NAME = b"Microsoft (R) LINK"


def without_linker_version(data):
    """A file but for the version its CodeView gives the linker: the major,
    minor and build before each "Microsoft (R) LINK" (a name its length
    leads), or the front and back ends' eight numbers before it (a name a
    zero ends)."""
    out = bytearray(data)
    at = data.find(LINKER_NAME)
    while at >= 0:
        if at >= 7 and data[at - 1] == len(LINKER_NAME):
            out[at - 7:at - 1] = bytes(6)
        elif at >= 16:
            out[at - 16:at] = bytes(16)
        at = data.find(LINKER_NAME, at + 1)
    return bytes(out)


COMP_ID = b"@comp.id"


def without_comp_id(data):
    """An object, or an archive of them, but for its `@comp.id` symbols'
    values: the linker's product and build."""
    out = bytearray(data)
    at = data.find(COMP_ID)
    while at >= 0:
        out[at + len(COMP_ID):at + len(COMP_ID) + 4] = bytes(4)
        at = data.find(COMP_ID, at + 1)
    return bytes(out)


def exports_object(data):
    """What an export object (.exp) says, but for its linker's path: its
    sections, but the one that holds the path, and its symbols' names."""
    machine, count, _, symbols_at, symbol_count = struct.unpack_from("<HHIII", data)
    strings = data[symbols_at + 18 * symbol_count:]
    sections = []
    for i in range(count):
        at = 20 + 40 * i
        size, raw, relocations, _, relocation_count = struct.unpack_from("<IIIIH", data, at + 16)
        if data[at:at + 8] != b".debug$S":
            sections.append((data[at:at + 8], data[at + 36:at + 40], data[raw:raw + size],
                             data[relocations:relocations + 10 * relocation_count]))
    symbols, i = [], 0
    while i < symbol_count:
        entry = data[symbols_at + 18 * i:symbols_at + 18 * (i + 1)]
        symbols.append(entry)
        i += 1 + entry[17]
    return machine, sections, symbols, strings


def first_difference(a, b):
    return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))


def check(ours, reference, only):
    version = version_of(reference)
    print(f"link.exe is {reference}, {'.'.join(map(str, version)) if version else 'of no version it says'}")
    same_version = version is not None and version[:3] == FOLLOWED
    more = () if same_version else ("/EMITTOOLVERSIONINFO:NO",)
    failed = compared = 0
    with tempfile.TemporaryDirectory() as work:
        for machine in MACHINES:
            directory = inputs_in(work, machine)
            for image, machines, words in links():
                if machine not in machines or only and image not in only:
                    continue
                a = run(reference, directory, image, words, more)
                b = run(ours, directory, image, words, more)
                compared += 1
                wrong = []
                if a[0] != b[0]:
                    wrong.append(f"the exit code is {b[0]}, link.exe's {a[0]}")
                if a[1] != b[1]:
                    wrong.append(f"the messages are {' '.join(b[1]) or 'none'}, link.exe's {' '.join(a[1]) or 'none'}")
                # (A link that fails leaves no files with turbonop-link; with
                # link.exe, those it had made.)
                if set(a[3]) != set(b[3]) and not (a[0] and b[0]):
                    wrong.append(f"the files are {' '.join(b[3])}, link.exe's {' '.join(a[3])}")
                for name in sorted(set(a[3]) & set(b[3])):
                    if name.endswith(".pdb"):
                        continue
                    x, y = a[3][name], b[3][name]
                    if not same_version:
                        x, y = without_version(x), without_version(y)
                        x = without_time(name, x, image_time(a[3]))
                        y = without_time(name, y, image_time(b[3]))
                        x, y = without_linker_version(x), without_linker_version(y)
                        if name.endswith((".lib", ".exp")):
                            x, y = without_comp_id(x), without_comp_id(y)
                        if name.endswith(".lib"):
                            x, y = without_member_times(x), without_member_times(y)
                        if name.endswith(".exp"):
                            x, y = without_object_time(x), without_object_time(y)
                    if name.endswith(".exp"):
                        if exports_object(x) != exports_object(y):
                            wrong.append(f"{name} says something else")
                    elif x != y:
                        wrong.append(f"{name}: {len(y)} bytes, link.exe's {len(x)}; the first difference "
                                     f"is at {first_difference(x, y):#x}")
                if wrong:
                    failed += 1
                    print(f"DIFFERS  {machine}/{image}: {'; '.join(wrong)}")
                    if a[0] != b[0]:
                        print(f"link.exe:\n{a[2]}\nturbonop-link:\n{b[2]}")
    print(f"{compared} links, {failed} unlike link.exe's")
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("make").add_argument("machine", choices=MACHINES)
    c = commands.add_parser("check")
    c.add_argument("linker")
    c.add_argument("--link")
    c.add_argument("--require-link", action="store_true")
    c.add_argument("image", nargs="*")
    a = parser.parse_args()
    if a.command == "make":
        return make(a.machine)
    reference = a.link or find_link()
    if not reference:
        print("no link.exe found")
        return 1 if a.require_link else 0
    return check(os.path.abspath(a.linker), reference, a.image)


if __name__ == "__main__":
    sys.exit(main())
