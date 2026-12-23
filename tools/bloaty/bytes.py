"""Compares what bloaty and hexcavator say of every byte of the fixtures.

    python bytes.py <bloaty> <ranges> [--show CAUSE] [FILE...]

`ranges` is crates/analysis/program/examples/ranges.rs, built: it prints a
source's label for each range of a file, as bloaty's --raw-map does. Every
byte the two label differently is put down to one of the causes in CAUSES
(README.md says what is known of each); what fits none is listed, and makes
the exit code 1. The entries of ELF's symbol and relocation tables are checked
against a reading of the file that is neither tool's: the owner of each must be
the owner of the address it describes.
"""

import collections
import pathlib
import re
import struct
import subprocess
import sys

SOURCES = (
    "segments sections symbols rawsymbols fullsymbols compileunits inlines "
    "armembers inputfiles"
).split()
SYMBOLS = {"symbols", "rawsymbols", "fullsymbols"}
TESTDATA = pathlib.Path(__file__).resolve().parents[2] / "testdata"

CAUSES = {
    "names": "a symbol's name, shown otherwise; the bytes are the same symbol's",
    "start": "the first bytes of a section aren't padding of what is before it",
    "tables": "table entries go with what they describe (checked against the file)",
    "string table": "strings of the symbol tables' entries, as above",
    "references": "data goes to the code that refers to it, up to the next thing",
    "dwarf": "DWARF 5's tables, locations, and names",
    "vtables": "a vtable is the unit's that defines it, not one's that uses it",
    "thread-local": "a thread-local variable's initial value is its own",
    "debug file": "a separate debug file or MiniDebugInfo is found and read",
    "stripped": "functions of a stripped file, from its unwind tables and exports",
    "universal": "a universal file's images, each at its own addresses",
    "Mach-O symbols": "a symbol ends where its section does; none is the header's",
    "Mach-O objects": "an object's segments, sections, labels, and symbols at 0",
    "Mach-O archives": "static libraries of Mach-O objects are read",
    "wasm": "functions and variables of WebAssembly by name",
    "padding": "short gaps after ranges that differ (one of the above)",
}


def fixtures():
    def pick(folder, suffixes):
        files = (TESTDATA / folder).iterdir()
        return [p for p in files if p.is_file() and p.suffix in suffixes]

    elf = {"", ".o", ".a", ".so", ".debug", ".zlib", ".zstd", ".zdebug"}
    shops = [TESTDATA / "four-formats" / f"shop.{x}" for x in ("elf", "macho", "wasm")]
    return (
        sorted(pick("elf", elf))
        + sorted(pick("macho", {"", ".o", ".a", ".dylib", ".dwarf"}))
        + sorted(pick("wasm", {".wasm", ".o"}))
        + shops
    )


RAW = re.compile(r"^([0-9a-f]+)-([0-9a-f]+)\t +(\d+)\t\t(.*)$")


def run(command):
    p = subprocess.run([str(c) for c in command], capture_output=True)
    return None if p.returncode else p.stdout.decode("utf8", "replace").split("\n")


def bloaty_ranges(bloaty, file, source):
    lines = run([bloaty, file, "-d", source, "--raw-map"])
    if lines is None:
        return None
    out, domain = {"F": [], "M": []}, None
    for line in lines:
        line = line.rstrip("\r")
        if line in ("FILE MAP:", "VM MAP:"):
            domain = "F" if line[0] == "F" else "M"
        elif domain and (m := RAW.match(line)) and not m[4].startswith("[-- "):
            out[domain].append((int(m[1], 16), int(m[2], 16), m[4]))
    return out


def our_ranges(ranges, file, source):
    lines = run([ranges, file, source])
    if lines is None:
        return None
    out = {"F": [], "M": []}
    for line in lines:
        t = line.rstrip("\r").split("\t", 3)
        if len(t) == 4:
            out[t[0]].append((int(t[1], 16), int(t[2], 16), t[3]))
    return out


def sweep(*maps):
    """(start, end, each map's label) of the runs they label alike."""
    cuts = sorted({x for m in maps for a, b, _ in m for x in (a, b)})
    at = [0] * len(maps)
    for a, b in zip(cuts, cuts[1:]):
        labels = []
        for k, m in enumerate(maps):
            while at[k] < len(m) and m[at[k]][1] <= a:
                at[k] += 1
            inside = at[k] < len(m) and m[at[k]][0] <= a
            labels.append(m[at[k]][2] if inside else None)
        if any(l is not None for l in labels):
            yield a, b, labels


def label_at(ranges, at):
    for a, b, label in ranges:
        if a <= at < b:
            return label
    return None


def described(data):
    """An ELF image's symbol and relocation table entries, and the names of
    the symbols: (start, end, the address each describes: None of a
    thread-local variable, whose value is no address)."""
    if data[:4] != b"\x7fELF":
        return []
    wide = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    kind = struct.unpack_from(e + "H", data, 16)[0]
    if kind == 1:
        return []
    shoff = struct.unpack_from(e + ("Q" if wide else "I"), data, 40 if wide else 32)[0]
    size, n = struct.unpack_from(e + "HH", data, 58 if wide else 46)
    sections = []
    for i in range(n):
        f = struct.unpack_from(e + ("IIQQQQIIQQ" if wide else "10I"), data, shoff + i * size)
        sections.append(f)  # name type flags addr offset size link info align entsize
    out = []
    for s in sections:
        kind, offset, size, entry = s[1], s[4], s[5], s[9]
        if kind in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            strings = sections[s[6]]
            for at in range(offset + entry, offset + size, entry):
                if wide:
                    name, info, _, shndx, value, _ = struct.unpack_from(e + "IBBHQQ", data, at)
                else:
                    name, value, _, info, _, shndx = struct.unpack_from(e + "IIIBBH", data, at)
                if shndx == 0 or info & 15 == 3:  # undefined, or a section
                    continue
                if info & 15 == 6:
                    value = None
                out.append((at, at + entry, value))
                if name:
                    start = strings[4] + name
                    out.append((start, data.index(b"\0", start) + 1, value))
        elif kind in (4, 9):  # SHT_RELA, SHT_REL
            for at in range(offset, offset + size, entry or 1):
                address = struct.unpack_from(e + ("Q" if wide else "I"), data, at)[0]
                out.append((at, at + entry, address))
    return out


def plain(name):
    name = name or ""
    name = re.sub(r"::h[0-9a-f]{16}$|\.llvm\.\d+$|\[[0-9a-f]{12,16}\]", "", name)
    for prefix in ("vtable for ", "typeinfo name for ", "typeinfo for ", "VTT for ",
                   "non-virtual thunk to ", "virtual thunk to "):
        name = name.removeprefix(prefix)
    return name


DWARF = re.compile(r"\.z?debug_|__z?debug_|__DWARF")
TABLE = re.compile(r"^\.(symtab|dynsym|rela?\.|eh_frame)|^Symbol Table|__debug_aranges")
STRINGS = re.compile(r"^\.(strtab|dynstr)|^String Table")


def cause(file, source, domain, a, b, theirs, ours, section, about):
    name, section = file.name, section or "[none]"
    fallback = (ours or "[").startswith("[")
    gap = (theirs or "[").startswith("[") and b - a <= 16
    if "universal" in name and (domain == "M" or section != "[Unmapped]"
                                or ours == "[Mach-O Headers]"):
        return "Mach-O archives" if name.endswith(".a") else "universal"
    if file.parent.name == "macho" and name.endswith(".a"):
        return "Mach-O archives"
    if about["wasm"]:
        return "wasm"
    if about["debug file"] and source != "sections":
        return "debug file"
    if about["stripped"] and source in SYMBOLS:
        return "stripped"
    if source in SYMBOLS and plain(theirs) == plain(ours):
        return "names"
    if about["rust"] and source in SYMBOLS and not fallback:
        return "names"
    if fallback and theirs and b - a <= 16 and a in about["starts"][domain]:
        return "start"
    if ".tdata" in section:
        return "thread-local"
    if about["macho object"]:
        return "Mach-O objects"
    if about["macho"] and source in SYMBOLS | {"inputfiles", "inlines"}:
        if section in ("[__TEXT]", "[__DATA]") or theirs == "__mh_execute_header":
            return "Mach-O symbols"
        if ours == "[Mach-O Headers]":
            return "Mach-O symbols"
    if TABLE.search(section) or STRINGS.search(section):
        for start, end, address in about["described"]:
            if domain == "F" and start <= a < end:
                if address is None:
                    return "thread-local"
                owner = label_at(about["ours"]["M"], address)
                if address == 0 and fallback:
                    # (A file's name, say: no variable of the storage's start.)
                    return "thread-local"
                if owner == ours:
                    return "tables" if TABLE.search(section) else "string table"
        if gap:
            return "padding"
        if section.startswith((".rela.plt", ".eh_frame")) or domain == "M" or about["macho"]:
            return "tables"
    if "data.rel.ro" in section or "__const" in section and source == "compileunits":
        return "vtables"
    if source == "compileunits":
        if DWARF.search(section):
            return "dwarf"
        # The variables only DWARF 5's indexed locations, or a split unit,
        # place; and what refers to them.
        return "padding" if gap else "dwarf"
    if source in SYMBOLS | {"inlines"} and not fallback:
        return "padding" if gap else "references"
    return None


def main():
    args = sys.argv[1:]
    show = None
    if "--show" in args:
        i = args.index("--show")
        show = args[i + 1]
        del args[i : i + 2]
    if len(args) < 2:
        sys.exit(__doc__)
    bloaty, ranges = args[:2]
    files = [pathlib.Path(f).resolve() for f in args[2:]] or fixtures()
    same = differ = refused = unexplained = 0
    total, seen = collections.Counter(), collections.defaultdict(set)
    for file in files:
        data = file.read_bytes()
        head = data[:4]
        wasm, elf = head == b"\0asm", head == b"\x7fELF"
        macho = head in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
                         b"\xfe\xed\xfa\xcf")
        sections = bloaty_ranges(bloaty, file, "sections") or {"F": [], "M": []}
        has = {label for _, _, label in sections["F"]}
        filetype = struct.unpack_from("<I", data, 12)[0] if macho else 0
        table = described(data) if elf else []
        about = {
            "wasm": wasm,
            "macho": macho,
            "macho object": macho and filetype == 1,
            "rust": file.name.startswith("rust"),
            "stripped": elf and ".symtab" not in has,
            "debug file": elf and ".gnu_debugdata" in has
            or (elf and ".gnu_debuglink" in has),
            "starts": {d: {a for a, _, l in sections[d]} for d in "FM"},
            "described": table,
        }
        for source in SOURCES:
            theirs = bloaty_ranges(bloaty, file, source)
            ours = our_ranges(ranges, file, source)
            if theirs is None:
                refused += 1
                continue
            if ours is None:
                print(f"{file.name} {source}: only hexcavator fails")
                unexplained += 1
                continue
            about["ours"] = ours
            differs = False
            for domain in "FM":
                maps = (theirs[domain], ours[domain], sections[domain])
                last = None
                for a, b, (x, y, z) in sweep(*maps):
                    if x == y:
                        continue
                    differs = True
                    why = cause(file, source, domain, a, b, x, y, z, about)
                    if why is None and last == (a, "start") and b - a <= 16:
                        why = "start"  # (and the gap after them)
                    last = (b, why)
                    total[why] += b - a
                    seen[why].add((file.name, source))
                    unexplained += why is None
                    if why is None or show == why:
                        where = f"{file.name} {source} {domain} {a:#x}+{b - a} {z}"
                        print(f"{where}: bloaty {x!r}, hexcavator {y!r}")
            differ += differs
            same += not differs
    print(f"{same} reports the same, {differ} different, {refused} bloaty refuses")
    for why, size in total.most_common():
        what = CAUSES.get(why, "?")
        print(f"{size:8} bytes in {len(seen[why]):3} reports: {why or 'UNEXPLAINED'}: {what}")
    sys.exit(unexplained > 0)


if __name__ == "__main__":
    main()
