# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# (Its expected output is LLVM's; see crates/isa/arm64/LICENSE-LLVM.)

"""Generates crates/isa/arm32/tests/data/access.txt: LLVM's view of what
each sample word reads and writes, the oracle for turbonop-arm32's access
data (tests/it/access.rs).

The words are the text golden file's (up to four of each encoding). For
each, llvm-mc's disassembler (--show-inst) gives its MCInst: the opcode and
its operands, of which the first NumDefs are written and the rest read (a
tied operand, such as a written-back base, is in both); an optional
definition (`cc_out`: the flags, where the instruction sets them) and a
list's registers, as MCInstrDesc says. The implicit registers, and whether
it loads or stores, come from the TableGen records and MCInstrDesc. So
nothing of it is by Arm's names, which turbonop-arm32's data is from.

    python access_golden.py <golden.txt> <llvm-mc> <llvm arm.json> <ARMGenInstrInfo.inc> > access.txt

(arm.json: `llvm-tblgen --dump-json` of llvm/lib/Target/ARM/ARM.td.)

Each line: the instruction set, the word, LLVM's opcode, `w:` the registers
written and `r:` those read (as LLVM names them), and `m:` load or store.
"""

import json
import os
import re
import subprocess
import sys


def descriptions(path):
    """NumOperands, NumDefs, and flags by opcode name."""
    out = {}
    row = re.compile(r"\{ \d+,\s*(\d+),\s*(\d+),.*?,\s*(0(?:\|\(1ULL<<MCID::\w+\))*), 0x[0-9a-fA-F]+ULL \},\s*// (\w+)")
    for line in open(path, encoding="utf-8"):
        m = row.search(line)
        if m:
            out[m.group(4)] = (int(m.group(1)), int(m.group(2)), set(re.findall(r"MCID::(\w+)", m.group(3))))
    return out


def instructions(mc, triple, lines):
    """Each line's MCInst (its name, its operands), or None."""
    p = subprocess.run(
        [mc, "--disassemble", f"-triple={triple}", "--show-inst",
         "--mattr=+v8.6a,+fp-armv8,+neon,+crypto,+crc,+dotprod,+fullfp16,+fp16fml,+bf16,+i8mm,"
         "+ras,+sb,+mp,+virtualization,+trustzone,+hwdiv-arm,+hwdiv"],
        input="\n".join(lines) + "\n", capture_output=True, text=True,
    )
    bad = {int(m.group(1)) for m in re.finditer(r"<stdin>:(\d+):\d+: warning: invalid instruction encoding", p.stderr)}
    insts = []
    for line in p.stdout.splitlines():
        m = re.search(r"<MCInst #\d+ (\w+)", line)
        if m:
            insts.append((m.group(1), []))
        m = re.search(r"<MCOperand (Reg|Imm|Expr|SFPImm|DFPImm|Inst):([^>]*)>", line)
        if m and insts:
            insts[-1][1].append((m.group(1), m.group(2)))
    good = [i for i in range(len(lines)) if i + 1 not in bad]
    if len(good) != len(insts):
        raise SystemExit(f"llvm-mc's output doesn't line up with its input ({len(good)}, {len(insts)})")
    out = [None] * len(lines)
    for i, inst in zip(good, insts):
        out[i] = inst
    return out


def main():
    golden, mc, json_path, info_path = sys.argv[1:5]
    records = json.load(open(json_path, encoding="utf-8"))
    desc = descriptions(info_path)
    words = {"A32": [], "T32": []}
    for line in open(golden, encoding="utf-8"):
        if line.startswith("#"):
            continue
        iset, word = line.split()[:2]
        words["A32" if iset == "A32" else "T32"].append((iset, int(word, 16)))
    out = []
    for iset, triple in (("A32", "armv8.6a"), ("T32", "thumbv8.6a")):
        lines = []
        for form, w in words[iset]:
            if iset == "A32":
                b = w.to_bytes(4, "little")
            elif form == "T16":
                b = w.to_bytes(2, "little")
            else:
                b = (w >> 16).to_bytes(2, "little") + (w & 0xffff).to_bytes(2, "little")
            lines.append(" ".join(f"0x{x:02x}" for x in b))
        # (IT would make the words after it conditional: each alone.)
        for (form, w), inst in zip(words[iset], instructions(mc, triple, lines)):
            if inst is None or inst[0].startswith("t2IT"):
                continue
            opcode, ops = inst
            count, defs, flags = desc[opcode]
            r = records[opcode]
            writes, reads = [], []
            for i, (kind, v) in enumerate(ops):
                if kind != "Reg" or not v:
                    continue
                # (A loaded list's registers, from its own operand on.)
                listed = i >= count - 1 and re.search("LDM|POP", opcode)
                optional = "HasOptionalDef" in flags and i == count - 1 and v == "CPSR"
                several = re.fullmatch(r"[RDSQ]\d+(_[RDSQ]\d+)+", v)
                names = v.split("_") if several else [v]
                (writes if i < defs or listed or optional else reads).extend(names)
            for x in r.get("Defs") or []:
                writes.append(x["def"])
            for x in r.get("Uses") or []:
                reads.append(x["def"])
            mem = [m for m, f in (("load", "MayLoad"), ("store", "MayStore")) if f in flags]
            fmt = lambda x: ",".join(dict.fromkeys(x)) or "-"
            out.append(f"{form} {w:08X} {opcode} w:{fmt(writes)} r:{fmt(reads)} m:{','.join(mem) or '-'}")
    print("# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception")
    print("# LLVM's view of each word's reads and writes: generated by tools/arm32/access_golden.py.")
    if os.environ.get("LLVM_REV"):
        print(f"# LLVM {os.environ['LLVM_REV']}.")
    print("\n".join(out))


if __name__ == "__main__":
    main()
