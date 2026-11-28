"""Writes crates/isa/loongarch/src/generated/tables.rs: LoongArch's instructions as
LLVM's TableGen describes them (`llvm-tblgen --dump-json` of
llvm/lib/Target/LoongArch/LoongArch.td; see tools/tablegen/tablegen.py):
those LLVM's disassembler decodes (the base, F and D, LSX and LASX, LVZ,
LBT, and the LA v1.1 and v1.2 additions), and its aliases.

Usage: python extract.py <loongarch.json> <out tables.rs>
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tablegen"))

import tablegen  # noqa: E402
from tablegen import Skip  # noqa: E402


class LoongArch(tablegen.Extractor):
    TOOL = "loongarch/extract.py"
    SOURCE = "llvm/lib/Target/LoongArch/LoongArch.td"
    NAMESPACES = [""]
    # GPRs, FPRs (both widths), LSX's and LASX's vectors, the condition
    # flags, the FP control and status registers, LBT's scratch registers.
    FILES = {"R": 0, "F": 1, "VR": 2, "XR": 3, "FCC": 4, "FCSR": 5, "SCR": 6}
    # The major opcode's bits (encodings are told apart from the top).
    KEY32 = [22, 23, 24, 25, 26, 27, 28, 29, 30, 31]
    KEY16 = []
    PRINTS = {
        "printAtomicMemOp": "AtomicMem",
    }

    # The PC-relative instructions: (their immediate, its shift, the low
    # bits of the PC cleared). `pcalau12i` is from its 4 KiB page.
    PC_RELATIVE = {
        "PCADDI": ("imm20", 2, 0, False),
        "PCADDU12I": ("imm20", 12, 0, False),
        "PCADDU18I": ("imm20", 18, 0, False),
        "PCALAU12I": ("imm20", 12, 12, False),
    }

    def pc_relative(self, name):
        return self.PC_RELATIVE.get(name)

    def attributes(self, name):
        """The atomic memory operations (`am*`), LL and SC are atomic and
        may order; `dbar` and `ibar` order; the CSR, IOCSR, TLB, cache
        operation, `idle`, and `ertn` instructions are privileged."""
        a = 0
        if re.match(r"(AM[A-Z]+_|LL_|SC_|LLACQ_|SCREL_)", name):
            a |= 1 | 2
        if name in ("DBAR", "IBAR"):
            a |= 2
        if re.match(r"(CSR|IOCSR|TLB|CACOP|IDLE$|ERTN$|LDDIR$|LDPTE$|INVTLB$)", name):
            a |= 4
        # Floating-point arithmetic, conversions, and compares, scalar and
        # vector, may raise floating-point exceptions (LLVM marks none).
        if re.match(
            r"X?V?F(ADD|SUB|MUL|DIV|MADD|MSUB|NMADD|NMSUB|MAX|MIN|MAXA|MINA|SQRT|RECIP|RSQRT|"
            r"SCALEB|LOGB|CMP|CVT|FINT|TINT|RINT)",
            name,
        ):
            a |= 8
        return a

    def memory_size(self, name):
        """The scalar and vector loads' and stores' sizes, by their names
        (`LD_W` 4, `FLDX_D` 8, `VLD` 16, `XVLD` 32, `AMADD_D` 8)."""
        m = re.fullmatch(
            r"(?:LD|ST|LDX|STX|LDPTR|STPTR|LDGT|LDLE|STGT|STLE|AM[A-Z]+(?:_DB)?|LL|SC|LLACQ|SCREL)_([BHWDQ])U?",
            name,
        ) or re.fullmatch(r"F(?:LD|ST|LDX|STX|LDGT|LDLE|STGT|STLE)_([SD])", name)
        if m:
            return {"B": 1, "H": 2, "W": 4, "S": 4, "D": 8, "Q": 16}[m.group(1)]
        if re.fullmatch(r"VLDX?|VSTX?", name):
            return 16
        if re.fullmatch(r"XVLDX?|XVSTX?", name):
            return 32
        return 0

    def memory_operands(self, r, names):
        """A memory access's operands, as LoongArch writes them apart: `rj`
        the base, then an offset (`si12`, `si14`, `imm12`, ...) or an
        index (`rk`); an atomic's `rj` alone."""
        if "rj" not in names:
            return None
        # (An atomic's rk is its value, not an index: rj is the address.)
        if r["AsmString"].startswith("am"):
            return (names.index("rj"), None)
        rest = [n for n in names if re.fullmatch(r"(si|ui|imm)\d+", n) or n == "rk"]
        return (names.index("rj"), names.index(rest[0]) if rest else None)

    def reg_of(self, name):
        """A register record's (file, number)."""
        m = re.fullmatch(r"(R|F|VR|XR|FCC|FCSR|SCR)(\d+)(_64)?", name)
        if m and (m[3] is None or m[1] == "F"):
            return (m[1], int(m[2]))
        return None

    def reg_decoder(self, dec, rc):
        table = {
            "DecodeGPRRegisterClass": ("RegSimple", 0),
            "DecodeGPRNoR0R1RegisterClass": ("RegSimple", 0),
            "DecodeFPR32RegisterClass": ("RegSimple", 0),
            "DecodeFPR64RegisterClass": ("RegSimple", 0),
            "DecodeCFRRegisterClass": ("RegSimple", 0),
            "DecodeFCSRRegisterClass": ("RegSimple", 0),
            "DecodeLSX128RegisterClass": ("RegSimple", 0),
            "DecodeLASX256RegisterClass": ("RegSimple", 0),
            "DecodeSCRRegisterClass": ("RegSimple", 0),
        }
        if dec in table:
            return table[dec]
        raise Skip(f"register decoder {dec} ({rc})")

    def imm_decoder(self, dec, cls):
        pats = [
            (r"decodeUImmOperand<(\d+)>", lambda m: ("UImmAdd", int(m[1]), 0)),
            (r"decodeUImmOperand<(\d+), (-?\d+)>", lambda m: ("UImmAdd", int(m[1]), int(m[2]))),
            (r"decodeSImmOperand<(\d+)>", lambda m: ("SImm", int(m[1]), 0)),
            # (Shifted left S, then sign-extended from N + S bits; a
            # branch's is relative to its address, as it prints.)
            (
                r"decodeSImmOperand<(\d+), (\d+)(, true)?>",
                lambda m: ("SImmLsl", int(m[1]) + int(m[2]), int(m[2])),
            ),
            (r"", lambda m: ("Raw", 0, 0)),
        ]
        for p, f in pats:
            m = re.fullmatch(p, dec)
            if m:
                return f(m)
        raise Skip(f"immediate decoder {dec} ({cls})")

    def imm_pred(self, cls):
        # (`simm16_lsl2_br`: 18 bits, the low two zero; `uimm2_plus1`.)
        m = re.fullmatch(r"([su])imm(\d+)(_lsl(\d+))?(_\w+)?", cls)
        if not m:
            return None
        s = int(m[4] or 0)
        if m[5] and "plus1" in m[5]:
            return None
        return (m[1] == "s", int(m[2]) + s, s, False)

    def add_inst(self, n):
        super().add_inst(n)
        i = self.insts[-1]
        if n == "UD":
            # (Its operand is in rd and rj both, which must be equal; the
            # crate checks that, and decodes AMSWAP.W otherwise, as LLVM's
            # DecodeAMOrUDInstruction does. Its value: rd's.)
            name, kind, segs, tie = i["ops"][0]
            i["ops"][0] = (name, kind, [(0, 0, 5)], tie)


if __name__ == "__main__":
    tablegen.main(LoongArch)
