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
    "dropped": "a function the linker dropped, at 0 in DWARF, isn't the header",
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
    "Mach-O headers": "a Mach-O file's headers are in the segment that loads them",
    "dSYM": "a dSYM's sections of code and data have none of its bytes",
    "one file": "all the memory of a file that is no library is that file's",
    "Mach-O objects": "an object's segments, sections, labels, and symbols at 0",
    "Mach-O archives": "static libraries of Mach-O objects are read",
    "wasm": "functions and variables of WebAssembly by name",
    "padding": "short gaps after ranges that differ (one of the above)",
}


MAGICS = (b"\x7fELF", b"\0asm", b"!<ar", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
          b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
# Not images: COFF libraries, core dumps, bitcode, Java's classes (whose magic is a universal
# file's), and what the fuzzers broke.
SKIPPED = {"coredump", "llvm-bitcode", "java", "fuzz"}


def fixtures():
    """Every ELF, Mach-O, and WebAssembly file, object, and library."""
    out = []
    for p in sorted(TESTDATA.rglob("*")):
        if p.is_file() and p.suffix != ".lib" and not SKIPPED & set(p.relative_to(TESTDATA).parts):
            with p.open("rb") as f:
                if f.read(4) in MAGICS:
                    out.append(p)
    return out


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
    the symbols: (start, end, the address each describes, or in an object the
    offset in the file, as ("F", offset); None of a thread-local variable,
    whose value is no address)."""
    if data[:4] != b"\x7fELF":
        return []
    wide = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    relocatable = struct.unpack_from(e + "H", data, 16)[0] == 1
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
                elif relocatable:
                    if shndx >= n or sections[shndx][1] == 8:  # SHT_NOBITS
                        continue
                    value = ("F", sections[shndx][4] + value)
                out.append((at, at + entry, value))
                if name:
                    start = strings[4] + name
                    out.append((start, data.index(b"\0", start) + 1, value))
        elif kind in (4, 9):  # SHT_RELA, SHT_REL
            for at in range(offset, offset + size, entry or 1):
                address = struct.unpack_from(e + ("Q" if wide else "I"), data, at)[0]
                if relocatable:
                    address = ("F", sections[s[7]][4] + address)
                out.append((at, at + entry, address))
    return out


def elf_sections(data):
    """An ELF file's sections: (start, end) in the file."""
    if data[:4] != b"\x7fELF":
        return []
    wide = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    shoff = struct.unpack_from(e + ("Q" if wide else "I"), data, 40 if wide else 32)[0]
    size, n = struct.unpack_from(e + "HH", data, 58 if wide else 46)
    out = []
    for i in range(n):
        f = struct.unpack_from(e + ("IIQQQQIIQQ" if wide else "10I"), data, shoff + i * size)
        if f[1] != 8:  # SHT_NOBITS
            out.append((f[4], f[4] + f[5]))
    return sorted(out)


def short_sections(sections, a, b):
    """Whether `a..b` is whole sections of at most 16 bytes, one after another
    (an object's `.group`s): each is taken for padding in its turn."""
    for start, end in sections:
        if start == a and 0 < end - start <= 16:
            a = end
    return a == b


def plain(name):
    name = name or ""
    name = re.sub(r"::h[0-9a-f]{16}$|\.llvm\.\d+$|\[[0-9a-f]{12,16}\]", "", name)
    for prefix in ("vtable for ", "typeinfo name for ", "typeinfo for ", "VTT for ",
                   "non-virtual thunk to ", "virtual thunk to "):
        name = name.removeprefix(prefix)
    return name


def headers_of(data, macho):
    """Of a little-endian Mach-O file: how many bytes of its headers come
    before the command of the segment that loads them, and the address they
    are loaded at (both 0 if no segment does)."""
    if macho and data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        wide = data[0] == 0xCF
        at = 32 if wide else 28
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            command, size = struct.unpack_from("<II", data, at)
            if command == (0x19 if wide else 1):
                address, _, offset, bytes_ = struct.unpack_from("<4Q" if wide else "<4I", data, at + 24)
                if offset == 0 and bytes_:
                    return {"before": at, "loaded at": address}
            at += size
    return {"before": 0, "loaded at": 0}


def archive_members(data):
    """An archive's members: (offset of its contents, its contents)."""
    at = 8
    while data[:8] == b"!<arch>\n" and at + 60 <= len(data):
        size = int(data[at + 48 : at + 58])
        start = at + 60
        if data[at : at + 3] == b"#1/":  # (BSD: the name comes first.)
            name = int(data[at + 3 : at + 16])
            yield start + name, data[start + name : start + size]
        else:
            yield start, data[start : start + size]
        at = start + size + (size & 1)


def described_in(data):
    """[`described`], of an archive's members too."""
    out = described(data)
    for base, member in archive_members(data):
        for start, end, address in described(member):
            if isinstance(address, tuple):
                address = ("F", base + address[1])
            out.append((base + start, base + end, address))
    return out


def is_macho_archive(data):
    return any(m[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")
               for _, m in archive_members(data))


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
    if about["macho archive"]:
        return "Mach-O archives"
    if about["wasm"]:
        return "wasm"
    if about["debug file"] and source != "sections":
        return "debug file"
    if about["stripped"] and source in SYMBOLS:
        return "stripped"
    if source in SYMBOLS and plain(theirs) == plain(ours):
        return "names"
    if source == "inlines" and theirs and ours and theirs.endswith("/" + ours):
        return "names"  # (A Windows path, joined to its unit's directory.)
    if about["rust"] and source in SYMBOLS and not fallback:
        return "names"
    if domain == "F" and b <= 64 and about["image at 0"] and source == "compileunits":
        return "dropped"
    if fallback and theirs and b - a <= 16 and a in about["starts"][domain]:
        return "start"
    if fallback and domain == "F" and short_sections(about["headers"], a, b):
        return "start"
    if ".tdata" in section:
        return "thread-local"
    if source in SYMBOLS and fallback and theirs in about["thread-local"]:
        return "thread-local"
    if about["macho object"]:
        return "Mach-O objects"
    if about["dsym"]:
        return "dSYM"
    if source == "armembers" and ours == str(file):
        return "one file"
    if about["macho"]:
        # (Up to the command of the first segment loaded, the one that has
        # them: bloaty names them before it.)
        start = 0 if domain == "F" else about["loaded at"]
        if a >= start and b <= start + about["before"]:
            return "Mach-O headers"
    if about["macho"] and source in SYMBOLS | {"inputfiles", "inlines"}:
        if section in ("[__TEXT]", "[__DATA]") or theirs == "__mh_execute_header":
            return "Mach-O symbols"
        if ours == "[Mach-O Headers]":
            return "Mach-O symbols"
    if (ours or "").startswith("[LOAD") and b - a <= 16:
        if a and label_at(about["theirs"][domain], a - 1) == theirs:
            return "padding"  # (Between sections, after what differs.)
    if TABLE.search(section) or STRINGS.search(section):
        for start, end, address in about["described"]:
            if domain == "F" and start <= a < end:
                if address is None:
                    return "thread-local"
                space, address = address if isinstance(address, tuple) else ("M", address)
                owner = label_at(about["ours"][space], address)
                if fallback and (owner or "[").startswith("["):
                    # (What it describes is no one's, so neither is it.)
                    return "tables"
                if address == 0 and fallback:
                    # (A file's name, say: no variable of the storage's start.)
                    return "thread-local"
                if owner == ours:
                    return "tables" if TABLE.search(section) else "string table"
        if gap:
            return "padding"
        if section.startswith((".rela.plt", ".eh_frame")) or domain == "M" or about["macho"]:
            return "tables"
    if section.startswith((".rel.", ".rela.")):
        return "padding" if gap else None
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
        table = described_in(data)
        about = {
            "wasm": wasm,
            "macho": macho,
            "macho archive": is_macho_archive(data),
            "macho object": macho and filetype == 1,
            "dsym": macho and filetype == 10,
            **headers_of(data, macho),
            "thread-local": {data[a : b - 1].decode("utf8", "replace")
                             for a, b, address in table if address is None},
            "rust": file.name.startswith("rust"),
            "stripped": elf and ".symtab" not in has,
            "debug file": elf and ".gnu_debugdata" in has
            or (elf and ".gnu_debuglink" in has),
            "starts": {d: {a for a, _, l in sections[d]} for d in "FM"},
            "described": table,
            "image at 0": elf and any(a == 0 for a, _, _ in sections["M"]),
            "headers": elf_sections(data),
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
            about["ours"], about["theirs"] = ours, theirs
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
