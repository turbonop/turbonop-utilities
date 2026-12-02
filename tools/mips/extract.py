"""Writes crates/isa/mips/src/generated/tables.rs: MIPS's instructions as LLVM's
TableGen describes them (`llvm-tblgen --dump-json` of
llvm/lib/Target/Mips/Mips.td; see tools/tablegen/tablegen.py): those
LLVM's disassembler decodes in its standard encoding (MIPS I to MIPS64
R6, with MSA, DSP, the virtualization and microcontroller extensions,
and Cavium's), its decoder tables in the order it tries them, each by the
features that enable it, and its aliases; and micromips.rs, the same of
microMIPS's encoding (its 16- and 32-bit instructions, Release 6's, and
its 64-bit floating point registers').

Usage: python extract.py <mips.json> <out tables.rs> <out micromips.rs>
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tablegen"))

import tablegen  # noqa: E402
from tablegen import Skip  # noqa: E402


class Mips(tablegen.Extractor):
    TOOL = "mips/extract.py"
    SOURCE = "llvm/lib/Target/Mips/Mips.td"
    # LLVM's decoder tables, in the order MipsDisassembler tries them
    # (microMIPS's aren't decoded here: its encodings are others').
    NAMESPACES = [
        "COP3_",
        "Mips32r6_64r6_GP64",
        "Mips32r6_64r6_PTR64",
        "Mips32r6_64r6",
        "Mips32_64_PTR64",
        "CnMips",
        "CnMipsP",
        "Mips64",
        "MipsFP64",
        "Mips",
        # (Never decoded from: the instructions LLVM's decoder chooses by
        # hand among, Release 6's compact branches.)
        "Mips32r6_64r6_Ambiguous",
    ]
    # Each table's features: all of the first, none of the second (as
    # MipsDisassembler::getInstruction checks them).
    SPACES = {
        "COP3_": ([], ["mips32", "mips3"]),
        "Mips32r6_64r6_GP64": (["mips32r6", "gp64"], []),
        "Mips32r6_64r6_PTR64": (["mips32r6", "ptr64"], []),
        "Mips32r6_64r6": (["mips32r6"], []),
        "Mips32_64_PTR64": (["mips2", "ptr64"], []),
        "CnMips": (["cnmips"], []),
        "CnMipsP": (["cnmipsp"], []),
        "Mips64": (["gp64"], []),
        "MipsFP64": (["fp64"], []),
        "Mips": ([], []),
        "Mips32r6_64r6_Ambiguous": (["mips32r6"], ["mips32r6"]),
    }
    FILES = {
        "GPR": 0,
        "FPR": 1,
        "MSA": 2,
        "AC": 3,
        "HI": 4,
        "LO": 5,
        "FCC": 6,
        "FCR": 7,
        "COP0": 8,
        "COP2": 9,
        "COP3": 10,
        "HWR": 11,
        "MSACTRL": 12,
    }
    # The major opcode, and the low bits of the function field.
    KEY32 = [0, 1, 2, 3, 4, 5, 26, 27, 28, 29, 30, 31]
    KEY16 = []
    PRINTS = {
        "printUImm": "UImm",
        "printJumpOperand": "AbsBranch",
        "printMemOperand": "Mem",
        "printCOP0Operand": "Cop0",
        "printFCCOperand": "Fcc",
        "printOperandFromEnd": "FromEnd",
    }

    def print_name(self, method):
        m = re.fullmatch(r"printUImm<(\d+)(?:, (\d+))?>", method)
        if m:
            return f"UImm {{ bits: {m[1]}, offset: {m[2] or 0} }}"
        m = re.fullmatch(r"printOperandFromEnd<(\d+)>", method)
        if m:
            return f"FromEnd({m[1]})"
        return super().print_name(method)

    # How control leaves an instruction (MIPS's and microMIPS's alike: one
    # list, one numbering).
    GROUPS = [
        "j",  # j: a jump
        "jal",  # jal, jalx, bal, balc: a call
        "bc",  # bc, b16: a jump
        "beq",  # beq: a jump if both registers are $zero, else conditional
        "bgezal",  # bgezal: a call if its register is $zero, else conditional
        "call_if",  # bltzal, bgezall, the compact *zalc: conditional calls
        "jr",  # jr: a return through $ra, else an indirect jump
        "jalr",  # jalr: to $zero, a return through $ra or a jump; else a call
        "jic",  # jic: a return through $ra with no offset, else a jump
        "call_register",  # jialc, 16-bit jalr: an indirect call
        "return",  # eret, deret, jraddiusp
        "trap",  # break, sdbbp
        "trap_if",  # teq, tge, ...: on a condition
        "system_call",  # syscall
    ]

    # What the integer instructions compute: (operation, a, b, computed
    # in bits; a 32-bit one's result sign-extended on MIPS64). Shifts by
    # an immediate only.
    OPERATIONS_BY_NAME = {
        "ADDiu": ("Add", "rs", "imm16", 32),
        "DADDiu": ("Add", "rs", "imm16", 0),
        "ADDu": ("Add", "rs", "rt", 32),
        "DADDu": ("Add", "rs", "rt", 0),
        "SUBu": ("Subtract", "rs", "rt", 32),
        "DSUBu": ("Subtract", "rs", "rt", 0),
        "AND": ("And", "rs", "rt", 0),
        "OR": ("Or", "rs", "rt", 0),
        "XOR": ("Xor", "rs", "rt", 0),
        "ANDi": ("And", "rs", "imm16", 0),
        "ORi": ("Or", "rs", "imm16", 0),
        "XORi": ("Xor", "rs", "imm16", 0),
        "SLL": ("ShiftLeft", "rt", "shamt", 32),
        "SRL": ("ShiftRightLogical", "rt", "shamt", 32),
        "SRA": ("ShiftRightArithmetic", "rt", "shamt", 32),
        "DSLL": ("ShiftLeft", "rt", "shamt", 0),
        "DSRL": ("ShiftRightLogical", "rt", "shamt", 0),
        "DSRA": ("ShiftRightArithmetic", "rt", "shamt", 0),
        "DSLL32": ("ShiftLeft", "rt", ("shamt", 0, 32), 0),
        "DSRL32": ("ShiftRightLogical", "rt", ("shamt", 0, 32), 0),
        "DSRA32": ("ShiftRightArithmetic", "rt", ("shamt", 0, 32), 0),
        # (`lui`: its 16 bits shifted into place, the 32 sign-extended.)
        "LUi": ("Term", ("imm16", 16), None, 32),
        "LUi64": ("Term", ("imm16", 16), None, 32),
    }

    def operation(self, name):
        return self.OPERATIONS_BY_NAME.get(name)

    # The integer loads' extension (`lb`, `lh`, `lw` sign-extend; `lbu`,
    # `lhu`, `lwu` don't; `ld` is a register's width), and the
    # PC-relative ones'.
    LOADS = {
        "LB": "sign", "LH": "sign", "LW": "sign", "LB64": "sign", "LH64": "sign",
        "LW64": "sign", "LWPC": "sign",
        "LBu": "zero", "LHu": "zero", "LWu": "zero", "LBu64": "zero", "LHu64": "zero",
        "LWUPC": "zero",
        "LD": "full", "LDPC": "full",
    }

    def load_extension(self, name):
        return self.LOADS.get(name)

    def links(self, name):
        """The calls' return addresses: past their delay slots (8 bytes
        on), or a compact one's (4)."""
        return {
            "JAL": ("R31", 8),
            "BGEZAL": ("R31", 8),
            "BLTZAL": ("R31", 8),
            "JALR": ("rd", 8),
            "JALR64": ("rd", 8),
            "BALC": ("R31", 4),
        }.get(name)

    def jumps_to(self, name):
        """`jr`'s and `jalr`'s targets: their register."""
        if name in ("JR", "JR64", "JALR", "JALR64"):
            return ("Term", "rs", None)
        return None

    # Release 6's PC-relative instructions, MIPS's and microMIPS's: (their
    # immediate, its shift, the low bits of the PC cleared, sign-extended
    # from 32 bits; the loads' sizes, which LLVM's records don't mark as
    # loads). (`addiupc`'s, `lwpc`'s, and `ldpc`'s immediates are decoded
    # scaled; `ldpc` is from its doubleword, microMIPS's `addiupc` from
    # its word.)
    PC_RELATIVE = {
        "AUIPC": ("imm", 16, 0, True),
        "AUIPC_MMR6": ("imm", 16, 0, True),
        "ALUIPC": ("imm", 16, 16, True),
        "ALUIPC_MMR6": ("imm", 16, 16, True),
        "ADDIUPC": ("imm", 0, 0, False),
        "ADDIUPC_MM": ("imm", 0, 2, False),
        "ADDIUPC_MMR6": ("imm", 0, 2, False),
        "LWPC": ("imm", 0, 0, False, 4),
        "LWPC_MMR6": ("imm", 0, 0, False, 4),
        "LWUPC": ("imm", 0, 0, False, 4),
        "LDPC": ("imm", 0, 3, False, 8),
    }

    def pc_relative(self, name):
        return self.PC_RELATIVE.get(name)

    def attributes(self, name):
        """LL and SC are atomic and may order; SYNC orders; coprocessor 0's
        moves, the TLB's, CACHE, WAIT, EI and DI, and the exception
        returns are privileged; the branch-likelies' delay slots run only
        if they're taken."""
        base = re.sub(r"(_MMR6|_MMR2|_MM|_R6|64|16)+$", "", name)
        a = 0
        if re.fullmatch(r"(LL|SC|LLD|SCD|LLE|SCE|LLWP|SCWP|LLDP|SCDP)", base):
            a |= 1 | 2
        if base in ("SYNC", "SYNCI"):
            a |= 2
        if re.fullmatch(r"(D?M[FT]H?C0|TLB[A-Z]*|CACHE|CACHEE|WAIT|EI|DI|ERET|ERETNC|DERET|RDPGPR|WRPGPR)", base):
            a |= 4
        if re.fullmatch(r"B(EQ|NE|LEZ|GTZ|LTZ|GEZ|LTZAL|GEZAL)L|BC[12][TF]L", base):
            a |= 16
        return a

    def memory_size(self, name):
        """The loads' and stores' sizes, by their names (`LW` 4, `LBU16_MM`
        1, `LDC1` 8); the unaligned halves' (`LWL`), and MSA's, aren't
        known."""
        # (microMIPS's `LWSP_MM` and `LWGP_MM`: `lw`'s, from `$sp` or `$gp`.)
        base = re.sub(r"(?:_MMR6|_MMR2|_MM|_R6|_E|E|64|16|SP|GP)+$", "", name)
        m = re.fullmatch(r"(?:L|S)([BHWD])U?(?:X|XC1)?", base) or re.fullmatch(
            r"(?:LL|SC)(D?)", base
        )
        if m:
            k = m.group(1)
            return {"B": 1, "H": 2, "W": 4, "D": 8, "": 4}[k]
        m = re.fullmatch(r"(?:L|S)([WD])C[123]", base)
        if m:
            return 4 if m.group(1) == "W" else 8
        return 0

    def group(self, name):
        base = re.sub(r"(?:_MMR6|_MMR2|_MM|_R6|_HB|64)+$", "", name)
        groups = {
            "J": "j",
            "JAL": "jal", "JALS": "jal", "JALX": "jal", "BAL": "jal", "BALC": "jal",
            "BC": "bc", "B16": "bc", "BC16": "bc",
            "BEQ": "beq",
            "BGEZAL": "bgezal", "BGEZALS": "bgezal",
            "BLTZAL": "call_if", "BLTZALS": "call_if", "BGEZALL": "call_if", "BLTZALL": "call_if",
            "BEQZALC": "call_if", "BNEZALC": "call_if", "BLEZALC": "call_if",
            "BGEZALC": "call_if", "BGTZALC": "call_if", "BLTZALC": "call_if",
            "JR": "jr", "JR16": "jr", "JRC16": "jr",
            "JALR": "jalr", "JALRS": "jalr", "JALRC": "jalr",
            "JIC": "jic",
            "JIALC": "call_register", "JALR16": "call_register", "JALRS16": "call_register",
            "JALRC16": "call_register",
            "ERET": "return", "ERETNC": "return", "DERET": "return",
            "JRADDIUSP": "return", "JRCADDIUSP": "return",
            "BREAK": "trap", "BREAK16": "trap", "SDBBP": "trap", "SDBBP16": "trap",
            "SYSCALL": "system_call",
        }
        if base in groups:
            return groups[base]
        if re.fullmatch(r"T(EQ|GE|GEU|LT|LTU|NE)I?(U)?", base):
            return "trap_if"
        return None

    def reg_of(self, name):
        r = self.d.get(name)
        if not r or "HWEncoding" not in r:
            return None
        n = sum(b << i for i, b in enumerate(r["HWEncoding"]))
        if re.fullmatch(r"(ZERO|AT|V[01]|A[0-3]|T\d|S\d|K[01]|GP|SP|FP|RA)(_64)?", name):
            return ("GPR", n)
        if re.fullmatch(r"R\d+(_64)?", name):
            return ("GPR", n)
        if re.fullmatch(r"(F\d+|D\d+_64|D\d+|F_HI\d+)", name):
            return ("FPR", n)
        if re.fullmatch(r"W\d+", name):
            return ("MSA", n)
        if re.fullmatch(r"AC\d+(_64)?", name):
            return ("AC", n)
        if re.fullmatch(r"HI\d+(_64)?", name):
            return ("HI", n)
        if re.fullmatch(r"LO\d+(_64)?", name):
            return ("LO", n)
        if re.fullmatch(r"FCC\d+", name):
            return ("FCC", n)
        if re.fullmatch(r"FCR\d+", name):
            return ("FCR", n)
        if re.fullmatch(r"COP0\d+(_\d)?", name):
            # (Their encoding is a register and a select, reg << 5 | sel;
            # numbered as their class orders them: sel * 32 + reg.)
            return ("COP0", (n >> 5) + 32 * (n & 7))
        if re.fullmatch(r"COP2\d+", name):
            return ("COP2", n)
        if re.fullmatch(r"COP3\d+", name):
            return ("COP3", n)
        if re.fullmatch(r"HWR\d+", name):
            return ("HWR", n)
        if name.startswith("MSA") and name[3:4].isupper() or re.fullmatch(r"MSA\d+", name):
            return ("MSACTRL", n)
        return None

    def add_inst(self, n):
        r = self.d[n]
        if n.startswith("CRC32"):
            # (LLVM's DecodeCRC: rd, encoded in no field, is rt.)
            r = self.d[n] = dict(r, Constraints="$rd = $rt")
        if n.startswith("INSVE_"):
            # (LLVM's DecodeINSVE_DF: n2, encoded in no field, is 0.)
            r = self.d[n] = dict(r, n2=[0])
        super().add_inst(n)

    def reg_class_record(self, rc):
        # (Pointers: GPRs, 32- or 64-bit alike in number.)
        if rc in ("mips_ptr_rc", "ptr_sp_rc", "ptr_gp_rc"):
            return "GPR32"
        return rc

    def reg_decoder(self, dec, rc):
        m = re.fullmatch(r"DecodeFixedPtrRegister<(\d+)>", dec)
        if m:
            return ("RegSingle", int(m[1]))
        if dec == "DecodeHWRegsRegisterClass":
            # (Only $29.)
            return ("RegOnly", 29)
        if dec == "DecodeMSACtrlRegisterClass":
            # (8 of its 32.)
            return ("RegIndex", 8)
        if dec == "DecodeCOP0RegisterClass":
            return ("RegSelect", 0)
        if dec == "DecodeFGR64RegisterClass" and rc == "AFGR64":
            # (`ldc1`, `sdc1`: their AFGR64 operand decoded as FGR64.)
            return ("RegIndex", 0, "FGR64")
        if dec == "DecodeAFGR64RegisterClass":
            # (An even field: the pair whose first it is.)
            return ("RegPair", 0)
        if dec in ("DecodePtrRegisterClass",) or re.fullmatch(r"Decode\w+RegisterClass", dec):
            # (getReg: the class's register the field indexes.)
            return ("RegIndex", 0)
        raise Skip(f"register decoder {dec} ({rc})")

    def imm_decoder(self, dec, cls):
        if cls in ("jmptarget", "calltarget"):
            # (LLVM's DecodeJumpTarget: the instruction's 26 bits, << 2.)
            return ("UImmLsl", 26, 2)

        def scale(s):
            s = int(s or 1)
            k = s.bit_length() - 1
            if 1 << k != s:
                raise Skip(f"immediate decoder {dec} ({cls})")
            return k

        m = re.fullmatch(r"DecodeSImmWithOffsetAndScale<(\d+)(?:, (-?\d+))?(?:, (\d+))?>", dec)
        if m and int(m[2] or 0) == 0:
            k = scale(m[3])
            return ("SImmLsl", int(m[1]) + k, k)
        m = re.fullmatch(r"DecodeUImmWithOffsetAndScale<(\d+), (-?\d+), (\d+)>", dec)
        if m and int(m[2]) == 0:
            return ("UImmLsl", int(m[1]), scale(m[3]))
        m = re.fullmatch(r"DecodeUImmWithOffset<(\d+), (-?\d+)>", dec)
        if m:
            return ("UImmAdd", int(m[1]), int(m[2]))
        table = {
            "": ("Raw", 0, 0),
            # (A branch's offset is from the delay slot's address: + 4.)
            "DecodeBranchTarget": ("BranchPlus4", 18, 2),
            "DecodeBranchTarget21": ("BranchPlus4", 23, 2),
            "DecodeBranchTarget26": ("BranchPlus4", 28, 2),
            "DecodeSimm19Lsl2": ("SImmLsl", 21, 2),
            "DecodeSimm18Lsl3": ("SImmLsl", 21, 3),
            "DecodeSimm23Lsl2": ("SImmLsl", 25, 2),
            "DecodeInsSize": ("InsSize", 0, 2),
        }
        if dec in table:
            return table[dec]
        raise Skip(f"immediate decoder {dec} ({cls})")


    def more(self):
        # Each register's name, by file and number (as LLVM's printer
        # writes them: lowercase).
        self.names = {}
        for n in self.d["!instanceof"]["Register"]:
            reg = self.reg_of(n)
            if reg is None:
                continue
            name = (self.d[n].get("AsmName") or "").lower()
            if name:
                self.names.setdefault(reg, name)
        # The instructions with a delay slot (the instruction after them
        # runs before they take effect).
        self.delayed = [k for k, i in enumerate(self.insts) if int(self.d[i["name"]].get("hasDelaySlot", 0))]

    def emit_more(self, w):
        w("/// Each register's name, by file and number, as LLVM writes it.")
        w("pub static REG_NAMES: &[&[&str]] = &[")
        for f in sorted(self.FILES, key=lambda f: self.FILES[f]):
            ns = [n for (ff, n) in self.names if ff == f]
            top = max(ns) + 1 if ns else 0
            items = [self.names.get((f, i), "") for i in range(top)]
            w("    &[" + ", ".join(f'"{x}"' for x in items) + "],")
        w("];")
        w("")
        w("/// The instructions (by index) with a delay slot.")
        w(f"pub static DELAY_SLOT: &[u16] = &{self.delayed};")
        w("")


class MicroMips(Mips):
    """microMIPS's instructions: LLVM's microMIPS decoder tables, which it
    tries (each of 16-bit instructions, then of 32-bit ones) in this
    order. Its opcodes are numbered from 0x8000 (MIPS's below), its
    operand names as MIPS's go on."""

    OPCODE_BASE = 0x8000
    CONTINUES_OPERAND_NAMES = True

    NAMESPACES = [
        "MicroMipsR6",
        "MicroMips",
        "MicroMipsFP64",
        # (Never decoded from: Release 6's compact branches LLVM's decoder
        # chooses among by hand.)
        "MicroMipsR6_Ambiguous",
    ]
    SPACES = {
        "MicroMipsR6": (["mips32r6"], []),
        "MicroMipsFP64": (["fp64"], []),
        "MicroMipsR6_Ambiguous": (["mips32r6"], ["mips32r6"]),
    }
    # The major opcode (a 32-bit instruction's in its first halfword, the
    # high one), and a 32-bit one's low bits of its minor opcode.
    KEY32 = [26, 27, 28, 29, 30, 31, 0, 1, 2, 3, 4, 5]
    KEY16 = [10, 11, 12, 13, 14, 15]
    PRINTS = dict(Mips.PRINTS, printRegisterList="RegList")

    # (Its forms' MIPS names: `ADDiu_MM` is `ADDiu`'s; `LW16_MM`,
    # `LWSP_MM`, and `LWGP_MM` are `LW`'s, their base `$sp` or `$gp`.)
    @staticmethod
    def mips_name(name, load=False):
        # (A load's `SP` and `GP` forms are its base's; elsewhere,
        # `ADDIUSP` is its own.)
        pattern = r"(?:16)?(?:SP|GP)?_MM(?:R6)?$" if load else r"_MM(?:R6)?$"
        base = re.sub(pattern, "", name)
        if base == name:
            return None
        return base

    def by_mips_name(self, table, name, load=False):
        base = self.mips_name(name, load)
        if base is None:
            return None
        for k, v in table.items():
            if k.upper() == base.upper():
                return v
        return None

    def operation(self, name):
        # (The 16-bit forms' operands are named apart, `rd` and `rt` as
        # their encodings have them: their own entries.)
        own = self.MICROMIPS_OPERATIONS.get(name)
        if own is not None:
            return own
        if re.search(r"16_MM", name):
            return None
        return self.by_mips_name(self.OPERATIONS_BY_NAME, name)

    # The 16-bit forms whose operands' names differ from their MIPS forms'.
    MICROMIPS_OPERATIONS = {
        "LI16_MM": ("Term", "imm", None, 0),
        "LI16_MMR6": ("Term", "imm", None, 0),
        "MOVE16_MM": ("Term", "rs", None, 0),
        "MOVE16_MMR6": ("Term", "rs", None, 0),
        "ADDU16_MM": ("Add", "rs", "rt", 32),
        "ADDU16_MMR6": ("Add", "rs", "rt", 32),
        "SUBU16_MM": ("Subtract", "rs", "rt", 32),
        "ADDIUS5_MM": ("Add", "rd", "imm", 32),
        "ADDIUR2_MM": ("Add", "rs", "imm", 32),
        "AND16_MM": ("And", "rt", "rs", 0),
        "OR16_MM": ("Or", "rt", "rs", 0),
        "XOR16_MM": ("Xor", "rt", "rs", 0),
        "SLL16_MM": ("ShiftLeft", "rt", "shamt", 32),
    }

    def load_extension(self, name):
        return self.by_mips_name(self.LOADS, name, load=True)

    def links(self, name):
        return None

    def jumps_to(self, name):
        return None

    def emit_more(self, w):
        # (Its registers' names are the standard tables'.)
        w("/// The instructions (by index) with a delay slot.")
        w(f"pub static DELAY_SLOT: &[u16] = &{self.delayed};")
        w("")

    def run(self):
        # (Release 6's compact branches LLVM's decoder chooses among, those
        # its records file in another table: never decoded from either.)
        for n in ("BLEZC_MMR6", "BGEZC_MMR6", "BGTZC_MMR6", "BLTZC_MMR6"):
            self.d[n] = dict(self.d[n], DecoderNamespace="MicroMipsR6_Ambiguous")
        super().run()
        # (`rdhwr`'s alias needs its select 0, which LLVM's decoder leaves
        # out: it never prints the alias, but the select, as 0.)
        rdhwr = self.inst_index.get("RDHWR_MM")
        self.aliases = [a for a in self.aliases if a["inst"] != rdhwr]

    def imm_decoder(self, dec, cls):
        if cls in ("jmptarget_mm", "calltarget_mm"):
            # (LLVM's DecodeJumpTargetMM: the instruction's 26 bits, << 1.)
            return ("UImmLsl", 26, 1)
        table = {
            # Branches: from the instruction (+ 4: from the next 32 bits,
            # as LLVM has them), their offsets in halfwords (or words).
            "DecodeBranchTargetMM": ("BranchPlus4", 17, 1),
            "DecodeBranchTarget21MM": ("BranchPlus4", 23, 2),
            "DecodeBranchTarget7MM": ("SImmLsl", 8, 1),
            "DecodeBranchTarget10MM": ("SImmLsl", 11, 1),
            "DecodeBranchTarget26MM": ("SImmLsl", 27, 1),
            "DecodeBranchTarget1SImm16": ("SImmLsl", 17, 1),
            "DecodePOOL16BEncodedField": ("ZeroIs", 3, 8),
            "DecodeANDI16Imm": ("Andi16", 4, 0),
            "DecodeLi16Imm": ("MaxIsMinus1", 7, 0),
            "DecodeLBU16Offset": ("MaxIsMinus1", 4, 0),
            "DecodeAddiur2Simm7": ("Addiur2", 3, 0),
            "DecodeSimm9SP": ("Simm9Sp", 9, 0),
            "DecodeRegListOperand": ("MipsRegList", 5, 0),
            "DecodeRegListOperand16": ("MipsRegList", 2, 1),
        }
        if dec in table:
            return table[dec]
        return super().imm_decoder(dec, cls)

    def add_inst(self, n):
        r = self.d[n]
        if n.startswith("MOVEP"):
            # (LLVM's DecodeMovePOperands: rd1 and rd2, a pair of registers
            # by bits 7 to 9, which TableGen's encoding leaves unnamed.)
            bits = list(r["Inst"])
            for k in range(3):
                bits[7 + k] = {"kind": "varbit", "var": "rd1", "index": k}
            self.d[n] = dict(r, Inst=bits, rd2=[0, 0, 0])
            super().add_inst(n)
            i = self.insts[-1]
            first = next(o for o in i["ops"] if o[0] == "rd1")
            gpr = self.reg_class("GPR32")
            for k, (name, _, _, _) in enumerate(i["ops"][:2]):
                key = f"movep#{k}"
                if key not in self.kind_index:
                    self.kind_index[key] = len(self.kinds)
                    self.kinds.append((f"movep_pair_{k}", gpr, ("MoveP", 3, k), "printOperand", False, None))
                i["ops"][k] = (name, self.kind_index[key], first[2], None)
            return
        if n in ("LWP_MM", "SWP_MM"):
            # (Its pair of registers decoded, and printed, as its first.)
            outs = r["OutOperandList"]
            ins = r["InOperandList"]

            def first(args):
                return [
                    [{"kind": "def", "def": "GPR32Opnd"}, a[1]] if a[0].get("def") == "GPR32PairOpnd" else a
                    for a in args
                ]

            r = self.d[n] = dict(
                r,
                OutOperandList=dict(outs, args=first(outs["args"])),
                InOperandList=dict(ins, args=first(ins["args"])),
            )
        if n == "RDHWR_MM":
            # (Its select, encoded in no field: 0, as LLVM's decoder leaves
            # it.)
            self.d[n] = dict(r, sel=[0] * 8)
        super().add_inst(n)


if __name__ == "__main__":
    tablegen.main(Mips)
    sys.argv[2] = sys.argv[3]
    tablegen.main(MicroMips)
