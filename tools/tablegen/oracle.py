#!/usr/bin/env python3
"""The TableGen family's canonical encodings against LLVM's assembler.

Reads samples (as `crates/isa/any/examples/tablegen_oracle.rs` writes them:
`<bytes> <our canonical bytes, or !error> <opcode>`), disassembles each
sample's bytes with llvm-mc, assembles that text again (LLVM's canonical
encoding of the instruction), and compares it with ours. Prints the counts
by outcome, and the disagreements by opcode with examples.

    cargo run --release -p turbonop-isa-any --example tablegen_oracle -- rv64 > rv64.txt
    python tools/tablegen/oracle.py rv64 rv64.txt [path/to/llvm-mc]

Outcomes: `agree`; `differ` (both encode, differently); `ours only` (LLVM's
assembler rejects the text its disassembler wrote, or LLVM's disassembler
doesn't decode the bytes); `llvm only` (ours doesn't encode the machine
instruction, LLVM's does).
"""

import collections
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def riscv_features():
    """The standard extensions `Features::standard` enables."""
    text = open(os.path.join(ROOT, "crates/isa/riscv/src/lib.rs"), encoding="utf-8").read()
    block = text[text.index("const STANDARD: &[&str] = &[") :]
    block = block[: block.index("];")]
    return ["+" + n for n in re.findall(r'"([^"]+)"', block)]


def configuration(name):
    """llvm-mc's arguments for a configuration, and the assembler's
    directives (no compression, no reordering, no macros)."""
    if name in ("rv32", "rv64"):
        features = riscv_features() + (["+64bit"] if name == "rv64" else [])
        triple = "riscv64" if name == "rv64" else "riscv32"
        return [f"-triple={triple}", "-mattr=" + ",".join(features)], ["-M", "no-aliases"], ".option exact\n"
    if name in ("la32", "la64"):
        triple = "loongarch64" if name == "la64" else "loongarch32"
        return [f"-triple={triple}", "-mattr=+d,+lsx,+lasx,+lvz,+lbt"], [], ""
    if name in ("ppc64be", "ppc64le"):
        triple = "powerpc64" if name == "ppc64be" else "powerpc64le"
        return [f"-triple={triple}", "-mcpu=future"], [], ""
    mips = {
        "mips32r2": ("mips", "mips32r2", ""),
        "mips32r6": ("mips", "mips32r6", ""),
        "mips64r2": ("mips64", "mips64r2", ""),
        "mips64r6": ("mips64", "mips64r6", ""),
        "octeon": ("mips64", "octeon", ""),
        "micromips": ("mips", "mips32r2", "+micromips"),
        "micromipsr6": ("mips", "mips32r6", "+micromips"),
    }
    triple, cpu, attr = mips[name]
    args = [f"-triple={triple}", f"-mcpu={cpu}"] + ([f"-mattr={attr}"] if attr else [])
    directives = ".set noreorder\n.set nomacro\n" + (".set micromips\n" if attr else "")
    return args, [], directives


ENCODING = re.compile(r"^\s*(.*?)\s*# encoding: \[([^\]]*)\]")

# A word each configuration's disassembler writes one line for, between
# samples (its output keeps no input bytes): a trap, a breakpoint.
SEPARATOR = {
    "rv32": "73001000",
    "rv64": "73001000",
    "la32": "00002a00",
    "la64": "00002a00",
    "ppc64be": "7fe00008",
    "ppc64le": "0800e07f",
    "micromips": "00000007",
    "micromipsr6": "00000007",
}


def to_hex(listing):
    return "".join(f"{int(b, 16):02x}" for b in listing.split(",") if b.strip())


def lines_of(mc, args, extra, path):
    out = subprocess.run([mc, "--disassemble", *args, *extra, path], capture_output=True, text=True)
    return [l.strip() for l in out.stdout.splitlines() if l.strip() and not l.strip().startswith(".")]


def disassemble(mc, args, extra, separator, samples):
    """Each sample's text as llvm-mc's disassembler writes it (None if it
    doesn't decode it), by the samples' order."""
    def write(words):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            for b in words:
                f.write(" ".join("0x" + b[k : k + 2] for k in range(0, len(b), 2)) + "\n")
            return f.name
    path = write([separator])
    mark = lines_of(mc, args, extra, path)
    os.unlink(path)
    words = []
    for b in samples:
        words += [separator, b]
    words.append(separator)
    path = write(words)
    lines = lines_of(mc, args, extra, path)
    os.unlink(path)
    text = []
    k = 0
    # (Separator, then the sample's line if it decoded, for each.)
    for _ in samples:
        if k < len(lines) and mark and lines[k] == mark[0]:
            k += 1
        if k < len(lines) and not (mark and lines[k] == mark[0]):
            text.append(lines[k])
            k += 1
        else:
            text.append(None)
    return text


def decode(name, byte_lines):
    """Our opcode of each of LLVM's encodings (`-`: none)."""
    exe = os.path.join(ROOT, "target", "release", "examples", "tablegen_oracle")
    out = subprocess.run([exe, name, "decode"], input="\n".join(byte_lines) + "\n", capture_output=True, text=True)
    return out.stdout.split()


def assemble(mc, args, directives, lines):
    """Each line assembled (by its index): its bytes, or None."""
    # (PowerPC's `.+16`: a displacement, 16.)
    lines = [re.sub(r"\.([+-])(\d+)", lambda m: ("-" if m.group(1) == "-" else "") + m.group(2), t) for t in lines]
    source = directives + "".join(f"L{k}:\n\t{t}\n" for k, t in enumerate(lines))
    out = subprocess.run([mc, "-show-encoding", *args], input=source, capture_output=True, text=True)
    got = collections.defaultdict(str)
    current = None
    for line in out.stdout.splitlines():
        label = re.match(r"^L(\d+):", line)
        if label:
            current = int(label.group(1))
            continue
        m = ENCODING.match(line)
        if m and current is not None:
            got[current] += to_hex(m.group(2))
    return got


def main():
    name, path = sys.argv[1], sys.argv[2]
    rest = [a for a in sys.argv[3:] if a != "-v"]
    mc = rest[0] if rest else "C:/jm/dev/llvm-project/build-release/bin/llvm-mc.exe"
    args, extra, directives = configuration(name)
    samples = []
    for line in open(path, encoding="utf-8"):
        parts = line.split()
        if len(parts) == 3:
            samples.append(parts)
    separator = SEPARATOR.get(name, "0000000d")
    text = disassemble(mc, args, extra, separator, [s[0] for s in samples])
    decoded = [(s, t) for s, t in zip(samples, text) if t]
    llvm = assemble(mc, args, directives, [t for _, t in decoded])
    theirs_opcode = decode(name, [llvm.get(k) or "" for k in range(len(decoded))])
    counts = collections.Counter()
    examples = collections.defaultdict(list)
    for s, t in zip(samples, text):
        if not t:
            counts["not decoded by llvm"] += 1
            examples[("not decoded by llvm", s[2])].append(s[0])
    for k, ((bytes_, ours, opcode), t) in enumerate(decoded):
        theirs = llvm.get(k)
        if ours.startswith("!"):
            outcome = "llvm only" if theirs else "neither encodes"
        elif not theirs:
            outcome = "ours only"
        elif theirs == ours:
            outcome = "agree"
        elif k < len(theirs_opcode) and theirs_opcode[k] != opcode:
            # (LLVM's text, an alias, is another instruction's.)
            outcome = "llvm's text is another instruction"
        elif theirs != bytes_ and ours == bytes_:
            # (LLVM's text doesn't give its bytes back.)
            outcome = "llvm's text round trip differs"
        else:
            outcome = "differ"
        counts[outcome] += 1
        if outcome != "agree":
            examples[(outcome, opcode)].append(f"{bytes_} ({t}): ours {ours}, llvm {theirs or '-'}")
    print(f"{name}: {len(samples)} samples: " + ", ".join(f"{n} {o}" for o, n in sorted(counts.items())))
    # (Each disagreement in full; what only one side encodes, by opcode.)
    brief = collections.defaultdict(list)
    for (outcome, opcode), ex in sorted(examples.items()):
        if outcome in ("differ", "llvm only") or "-v" in sys.argv:
            print(f"  {outcome}: {opcode}: {len(ex)}; " + "; ".join(ex[:2]))
        else:
            brief[outcome].append(f"{opcode} {len(ex)}")
    for outcome, ops in sorted(brief.items()):
        print(f"  {outcome}: " + ", ".join(ops))


if __name__ == "__main__":
    main()
