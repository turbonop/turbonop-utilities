"""Writes crates/isa/powerpc/src/generated/tables.rs: PowerPC's instructions as LLVM's
TableGen describes them (`llvm-tblgen --dump-json` of
llvm/lib/Target/PowerPC/PPC.td; see tools/tablegen/tablegen.py): those
LLVM's disassembler decodes (32- and 64-bit, Altivec, VSX, the prefixed
instructions of ISA 3.1, MMA, ...; not SPE's, whose encodings are
others'), and its aliases.

Usage: python extract.py <ppc.json> <out tables.rs>
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tablegen"))

import tablegen  # noqa: E402
from tablegen import Skip  # noqa: E402


class PowerPc(tablegen.Extractor):
    TOOL = "powerpc/extract.py"
    SOURCE = "llvm/lib/Target/PowerPC/PPC.td"
    # (SPE's table is LLVM's only with SPE on: its encodings are
    # Altivec's.)
    NAMESPACES = [""]
    # GPRs (32- and 64-bit alike; `ZERO` is r0 read as 0); the 64 VSX
    # registers (the FPRs are 0 to 31, Altivec's 32 to 63); condition
    # register fields, and their bits; FPR pairs; VSX register pairs; MMA's
    # accumulators; dense math registers.
    FILES = {
        "R": 0,
        "VS": 1,
        "CR": 2,
        "CRBIT": 3,
        "FP": 4,
        "VSP": 5,
        "ACC": 6,
        "WACC": 7,
        "WACC_HI": 8,
        "DMR": 9,
        "DMRROWP": 10,
        "DMRP": 11,
        "DMRROW": 12,
    }
    # The primary opcode (bits 26-31) and the extended opcode's low bits;
    # a prefixed instruction's prefix's and suffix's primary opcodes.
    KEY32 = [1, 2, 3, 4, 5, 26, 27, 28, 29, 30, 31]
    KEY16 = []
    KEY64 = [26, 27, 28, 29, 30, 31, 58, 59, 60, 61, 62, 63]
    PRINTS = {
        "printUImmOperand": "Operand",
        "printSImmOperand": "Operand",
        "printS16ImmOperand": "Operand",
        "printU16ImmOperand": "Operand",
        "printS32ImmOperand": "Operand",
        "printNegS32ImmOperand": "Operand",
        "printS34ImmOperand": "Operand",
        "printImmZeroOperand": "Operand",
        "printU8ImmOperandTrunc": "Operand",
        "printAbsBranchOperand": "AbsBranch",
        "printcrbitm": "CrBitM",
        "printMemRegImm": "MemRegImm",
        "printMemRegImmHash": "MemRegImm",
        "printMemRegImm34": "MemRegImm",
        "printMemRegImm34PCRel": "MemRegImm",
        "printMemRegReg": "MemRegReg",
    }

    def print_name(self, method):
        # (`printUImmOperand<5>`: its template's arguments aside.)
        return super().print_name(re.sub(r"<.*>$", "", method))

    def memory_operands(self, r, names):
        """A memory access's operands, PowerPC's complex `$addr` (or
        `$src`, `$dst`): a displacement form's (`addr` the displacement,
        `addr.RA` the base) or an indexed form's (`addr` the base,
        `addr.RB` the index); or a register alone. (A base of RA 0 is
        none: the crate says so.)"""
        for k, n in enumerate(names):
            if f"{n}.RA" in names:
                return (names.index(f"{n}.RA"), k)
            if f"{n}.RB" in names:
                return (k, names.index(f"{n}.RB"))
        # (A length-controlled vector access's `$addr`: a register alone.)
        if "addr" in names:
            return (names.index("addr"), None)
        return None

    # How control leaves an instruction: `bc` and its kin by their BO
    # operand (always, or on a condition).
    # (The absolute branches' targets, `ba`'s and `bla`'s: LLVM's records
    # don't say they're targets.)
    TARGET_OPERANDS = ["absdirectbrtarget", "abscalltarget", "abscondbrtarget"]

    # What the integer instructions compute: (operation, a, b, computed in
    # bits[, a destination no operand names]). (RA's `ZERO`, r0 read as 0,
    # is 0: `li` is `addi`'s.)
    OPERATIONS_BY_NAME = {
        "ADDI": ("Add", "RA", "D", 0),
        "ADDIS": ("Add", "RA", ("D", 16), 0),
        "LI": ("Term", "D", None, 0),
        "LIS": ("Term", ("D", 16), None, 0),
        "ADD4": ("Add", "RA", "RB", 0),
        "SUBF": ("Subtract", "RB", "RA", 0),
        "AND": ("And", "RST", "RB", 0),
        "OR": ("Or", "RST", "RB", 0),
        "XOR": ("Xor", "RST", "RB", 0),
        "ORI": ("Or", "RST", "D", 0),
        "ORIS": ("Or", "RST", ("D", 16), 0),
        "XORI": ("Xor", "RST", "D", 0),
        "XORIS": ("Xor", "RST", ("D", 16), 0),
        "MULLD": ("Multiply", "RA", "RB", 0),
        "MFLR": ("Term", "LR", None, 0),
        "MFCTR": ("Term", "CTR", None, 0),
        "MTLR": ("Term", "RST", None, 0, "LR"),
        "MTCTR": ("Term", "RST", None, 0, "CTR"),
    }

    def operation(self, name):
        return self.OPERATIONS_BY_NAME.get(name)

    def links(self, name):
        """The calls' return address, in LR (`bl`, `bla`, `bctrl`)."""
        return ("LR", 0) if name in ("BL", "BLA", "BCTRL", "gBCL", "gBCLA", "BDNZL") else None

    def jumps_to(self, name):
        """`bctr`'s and `bctrl`'s targets: CTR."""
        return ("Term", "CTR", None) if name in ("BCTR", "BCTRL") else None

    def load_extension(self, name):
        """The integer loads' (`lbz`, `lhz`, `lwz` zero-extend; `lha`,
        `lwa` sign-extend; `ld` is a register's width), indexed and
        prefixed (and their PC-relative forms) alike; not the updating
        ones (two destinations)."""
        if name.startswith("P"):
            name = re.sub(r"(?:nopc|onlypc|pc)$", "", name)
        m = re.fullmatch(r"P?(LBZ|LHZ|LWZ|LHA|LWA|LD)X?8?", name)
        if not m:
            return None
        return {"LD": "full", "LHA": "sign", "LWA": "sign"}.get(m.group(1), "zero")

    def pc_relative(self, name):
        """The prefixed instructions' PC-relative forms (R = 1: `pld 3,
        x@pcrel`'s `PLDpc`; not `PLDnopc`, R = 0): a load's or store's
        displacement, `paddi`'s and `pla`'s SI, from the instruction.
        (`paddis` isn't: how its immediate is shifted isn't known here.)"""
        if not re.fullmatch(r"P\w+pc", name) or name.endswith("nopc"):
            return None
        if name in ("PADDIpc", "PADDI8pc", "PLApc", "PLA8pc"):
            return ("SI", 0, 0, False)
        if name.startswith(("PL", "PST")):
            return (None, 0, 0, False)
        return None

    GROUPS = [
        "jump",  # b, ba
        "call",  # bl, bla
        "bc",  # bc, bca: a jump, if BO says always, else conditional
        "bcl",  # bcl, bcla: a call, so
        "return",  # blr, the interrupt returns
        "jump_ctr",  # bctr
        "call_register",  # blrl, bctrl
        "bclr",  # bclr: a return, if BO says always, else conditional
        "bcctr",  # bcctr: an indirect jump, so
        "bc_call_register",  # bclrl, bcctrl: an indirect call, so
        "branch",  # bdnz, bdz (on CTR): conditional
        "branch_call",  # bdnzl, bdzl: a conditional call
        "branch_return",  # bdnzlr, bdzlr: a conditional return
        "branch_call_register",  # bdnzlrl, bdzlrl: a conditional indirect call
        "trap",  # trap, attn, stop
        "trap_if",  # tw, td, twi, tdi: on a condition
        "system_call",  # sc, scv
    ]

    def group(self, name):
        # (The `-` and `+` hint forms, `m` and `p`: as the instruction.)
        base = re.sub(r"[mp]$", "", name)
        groups = {
            "B": "jump", "BA": "jump",
            "BL": "call", "BLA": "call",
            "gBC": "bc", "gBCA": "bc",
            "gBCL": "bcl", "gBCLA": "bcl",
            "BLR": "return",
            "BCTR": "jump_ctr",
            "BLRL": "call_register", "BCTRL": "call_register",
            "gBCLR": "bclr",
            "gBCCTR": "bcctr",
            "gBCLRL": "bc_call_register", "gBCCTRL": "bc_call_register",
            "TRAP": "trap", "ATTN": "trap", "STOP": "trap",
            "TW": "trap_if", "TWI": "trap_if", "TD": "trap_if", "TDI": "trap_if",
            "SC": "system_call", "SCV": "system_call",
        }
        if base in groups:
            return groups[base]
        if base in ("RFI", "RFID", "HRFID", "RFCI", "RFDI", "RFMCI", "RFEBB"):
            return "return"
        m = re.fullmatch(r"BD(?:NZ|Z)(A|L|LA|LR|LRL)?", base)
        if m:
            return {
                None: "branch", "A": "branch",
                "L": "branch_call", "LA": "branch_call",
                "LR": "branch_return",
                "LRL": "branch_call_register",
            }[m.group(1)]
        return None

    def attributes(self, name):
        """Load-and-reserve and store-conditional are atomic and may order;
        the barriers order; the MSR's, the interrupt returns', the TLB's,
        the SLB's, and `dcbi` are privileged."""
        a = 0
        if re.fullmatch(r"L[BHWDQ]ARXL?|ST[BHWDQ]CX", name):
            a |= 1 | 2
        if name in ("SYNC", "LWSYNC", "ISYNC", "EIEIO", "PTESYNC", "MSGSYNC", "MBAR"):
            a |= 2
        if re.match(r"(MTMSR|MFMSR|RFI|RFID|HRFID|RFCI|RFDI|RFMCI|TLBI|TLBSYNC|SLB|DCBI$|MSGSND|MSGCLR)", name):
            a |= 4
        return a

    def memory_size(self, name):
        """The loads' and stores' sizes, by their names (`LWZ` 4, `STDUX`
        8, `PLFD` 8, `LXV` 16, `LXVP` 32, `LWARX` 4; a prefixed one's
        PC-relative forms, `PLDpc`, as it)."""
        sizes = {"B": 1, "H": 2, "W": 4, "D": 8, "Q": 16}
        if name.startswith("P"):
            name = re.sub(r"(?:nopc|onlypc|pc)$", "", name)
        if re.fullmatch(r"P?(?:LXSD|STXSD)", name):
            return 8
        if re.fullmatch(r"P?(?:LXSSP|STXSSP)", name):
            return 4
        m = re.fullmatch(r"P?(?:L|ST)([BHWDQ])(?:Z|A)?(?:U)?(?:X)?(?:8|_rec)?", name) or re.fullmatch(
            r"L([BHWDQ])ARXL?|ST([BHWDQ])CX", name
        )
        if m:
            return sizes[next(g for g in m.groups() if g)]
        m = re.fullmatch(r"P?(?:L|ST)F([SD])(?:U)?(?:X)?", name)
        if m:
            return 4 if m.group(1) == "S" else 8
        if re.fullmatch(r"P?(?:LXV|STXV)X?|(?:LVX|STVX)L?|LXVD2X|STXVD2X|LXVW4X|STXVW4X", name):
            return 16
        if re.fullmatch(r"P?(?:LXVP|STXVP)X?", name):
            return 32
        return 0

    def reg_of(self, name):
        """A register record's (file, number): by its encoding, Altivec's
        (`V`, `VF`) past the FPRs'."""
        r = self.d.get(name)
        if not r or "HWEncoding" not in r:
            return None
        n = sum(b << i for i, b in enumerate(r["HWEncoding"]))
        m = re.fullmatch(r"([A-Za-z_]+?)(\d+)(LT|GT|EQ|UN)?", name)
        if name in ("ZERO", "ZERO8"):
            # (r0 read as 0, where an operand's class says (RA's in
            # `addi`, a base's): a number of its own, past the GPRs, so
            # that it's no read of r0.)
            return ("R", 32)
        if not m:
            return None
        base = m[1]
        if base in ("R", "X"):
            return ("R", n)
        if base in ("F", "VSL", "VSX"):
            return ("VS", n)
        if base == "V":
            return ("VS", 32 + n)
        if base == "VF":
            # (VF's encoding is already VSX's.)
            return ("VS", n)
        if base == "CR" and m[3]:
            return ("CRBIT", n)
        if base == "CR":
            return ("CR", n)
        table = {
            "Fpair": "FP",
            "VSRp": "VSP",
            "ACC": "ACC",
            "UACC": "ACC",
            "WACC": "WACC",
            "WACC_HI": "WACC_HI",
            "DMR": "DMR",
            "DMRROWp": "DMRROWP",
            "DMRp": "DMRP",
            "DMRROW": "DMRROW",
        }
        if base in table:
            return (table[base], n)
        return None

    def reg_class_record(self, rc):
        # (GPR pairs decode as LLVM's GPR table does: any register.)
        if rc == "G8pRC":
            return "G8RC"
        # (The pointer classes, by hardware mode: 64-bit's.)
        r = self.d[rc]
        if "HwModeSelect" in r.get("!superclasses", []):
            objs = r.get("Objects") or []
            return objs[-1]["def"]
        return rc

    def reg_decoder(self, dec, rc):
        rc = self.reg_class_record(rc)
        if dec == "decodeVSRpEvenOperands":
            return ("RegHalf", 0)
        if re.fullmatch(r"Decode(GPRC_NOR0|G8RC_NOX0)RegisterClass", dec):
            # (LLVM's own table: 0 is ZERO, r0 read as 0; else the GPR.)
            return ("RegOrZero", 32)
        if dec == "DecodeFpRCRegisterClass":
            return ("RegPair", 0)
        if dec.startswith("Decode") and dec.endswith("RegisterClass") or dec == "":
            # (Each class's table: its field indexes its registers, which
            # are numbered from its first.)
            regs = self.members({"kind": "def", "def": rc})
            return ("RegSimple", min(n for _, n in regs))
        raise Skip(f"register decoder {dec} ({rc})")

    def imm_decoder(self, dec, cls):
        if cls == "dispRI":
            # (Its field as it is, which LLVM's printer reads as a short.)
            return ("SImm", 16, 0)
        pats = [
            (r"decodeUImmOperand<(\d+)>", lambda m: ("UImm", int(m[1]), 0)),
            (r"decodeSImmOperand<(\d+)>", lambda m: ("SImm", int(m[1]), 0)),
            (r"decodeCondBrTarget", lambda m: ("SImmLsl", 16, 2)),
            (r"decodeDirectBrTarget", lambda m: ("SImmLsl", 26, 2)),
            (r"decodeDispRIXOperand", lambda m: ("SImmLsl", 16, 2)),
            (r"decodeDispRIX16Operand", lambda m: ("SImmLsl", 16, 4)),
            (r"decodeDispRIHashOperand", lambda m: ("RiHash", 6, 0)),
            (r"decodeImmZeroOperand", lambda m: ("Zero", 0, 0)),
            (r"decodeCRBitMOperand", lambda m: ("CrBitM", self.FILES["CR"], 0)),
            (r"", lambda m: ("Raw", 0, 0)),
        ]
        for p, f in pats:
            m = re.fullmatch(p, dec)
            if m:
                return f(m)
        raise Skip(f"immediate decoder {dec} ({cls})")


    def more(self):
        # The features of the CPU llvm-objdump takes a PowerPC ELF file's
        # code to be (`future`'s: every one but SPE's and BookE's).
        d = self.d
        cpu = next(n for n in d["!instanceof"]["Processor"] if d[n]["Name"] == "future")
        self.future = [
            self.feature_list[self.features[f["def"]]][0]
            for f in d[cpu]["Features"]
            if f["def"] in self.features
        ]

    def emit_more(self, w):
        w("/// The features of LLVM's `future` CPU, which llvm-objdump takes PowerPC")
        w("/// code to be for.")
        w("pub static FUTURE: &[&str] = &[")
        for f in self.future:
            w(f'    "{f}",')
        w("];")
        w("")


if __name__ == "__main__":
    tablegen.main(PowerPc)
