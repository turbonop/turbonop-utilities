"""Compares turbonop-x86's opcode tables with Intel XED's instruction data,
and gives each table line the XED ISA set (the CPU feature) it belongs to.

    python -I tools/x86/xedisa.py <xed>/obj/dgen crates/isa/x86/tables assign
    python -I tools/x86/xedisa.py <xed>/obj/dgen crates/isa/x86/tables missing
    python -I tools/x86/xedisa.py <xed>/obj/dgen crates/isa/x86/tables unassigned

`<xed>/obj/dgen` is a built XED's merged data (`all-dec-instructions.txt`,
`all-cpuid.txt`, `all-chip-models.txt`; XED, https://github.com/intelxed/xed,
is Apache-2.0: its data is read, not copied).

`assign` adds an `isa:` attribute to each table line that has none and
whose XED forms agree on one ISA set per vector length, and reports the
lines it couldn't decide. `missing` lists XED's instruction forms that no
table line covers, grouped by ISA set. `unassigned` lists table lines
without an `isa:` attribute.

A line's `isa:` attribute is one ISA set, or one per vector length the
line covers (in increasing order, comma-separated); `STEM_*` stands for
`STEM_128,STEM_256,STEM_512` (as many as the line's lengths).
"""

import os
import re
import sys
from collections import defaultdict

LEGACY, VEX, EVEX, XOP, AMD3DNOW = 'legacy', 'vex', 'evex', 'xop', '3dnow'

# Our map names: (encoding space, map number).
OUR_MAPS = {
    '': (LEGACY, 0), '0F': (LEGACY, 1), '0F38': (LEGACY, 2), '0F3A': (LEGACY, 3),
    '3DNOW': (AMD3DNOW, 0),
    'VEX.0F': (VEX, 1), 'VEX.0F38': (VEX, 2), 'VEX.0F3A': (VEX, 3), 'VEX.M5': (VEX, 5), 'VEX.M7': (VEX, 7),
    'EVEX.0F': (EVEX, 1), 'EVEX.0F38': (EVEX, 2), 'EVEX.0F3A': (EVEX, 3), 'EVEX.M4': (EVEX, 4),
    'EVEX.M5': (EVEX, 5), 'EVEX.M6': (EVEX, 6), 'EVEX.M7': (EVEX, 7),
    'XOP.8': (XOP, 8), 'XOP.9': (XOP, 9), 'XOP.A': (XOP, 10),
    'ALT': ('alt', 0), 'ALT.0F': ('alt', 1),
}
XED_MAPS = {'V0F': 1, 'V0F38': 2, 'V0F3A': 3, 'MAP4': 4, 'MAP5': 5, 'MAP6': 6, 'MAP7': 7,
            'XMAP8': 8, 'XMAP9': 9, 'XMAPA': 10}
XED_PP = {'VNP': 'NP', 'V66': '66', 'VF3': 'F3', 'VF2': 'F2'}


class Form:
    """One encoding's constraints; None is "any"."""
    __slots__ = ('space', 'map', 'opcode', 'pfx', 'reg', 'rm', 'mod', 'w', 'vl', 'mode',
                 'iclass', 'isa_set', 'where', 'mnemonic', 'line', 'nf', 'nd', 'os', 'where_tokens')

    def __init__(self):
        for s in self.__slots__:
            setattr(self, s, None)


def xed_records(path):
    """XED's records: (fields, [(pattern, operands)])."""
    cur = None
    pairs = []
    for line in open(path, encoding='utf-8'):
        line = line.strip()
        if line == '{':
            cur, pairs = {}, []
        elif line == '}':
            if cur is not None:
                yield cur, pairs
            cur = None
        elif cur is not None and ':' in line and not line.startswith('#'):
            k, v = line.split(':', 1)
            k, v = k.strip(), v.strip()
            if k == 'PATTERN':
                pairs.append([v, ''])
            elif k == 'OPERANDS' and pairs:
                pairs[-1][1] = v
            else:
                cur[k] = v


def bits(s):
    """`0b101` or `0b0101_1` to an int, or None for a variable field."""
    if s.startswith('0b'):
        return int(s[2:].replace('_', ''), 2)
    return None


def xed_forms(path):
    out = []
    for rec, pairs in xed_records(path):
        iclass = rec.get('ICLASS', '')
        isa_set = rec.get('ISA_SET') or rec.get('EXTENSION', '')
        isa_set = {'SSE4a': 'SSE4A'}.get(isa_set, isa_set)
        for pattern, _ in pairs:
            toks = pattern.split()
            f = Form()
            f.iclass, f.isa_set = iclass, isa_set
            f.where = pattern
            space = LEGACY
            hexes = []
            for t in toks:
                if t == 'VV1':
                    space = VEX
                elif t == 'EVV':
                    space = EVEX
                elif t == 'XOPV':
                    space = XOP
                elif t in XED_MAPS:
                    f.map = XED_MAPS[t]
                elif t in XED_PP:
                    f.pfx = XED_PP[t]
                elif t.startswith('0x'):
                    hexes.append(int(t, 16))
                elif t.startswith('0b'):
                    b = t[2:].replace('_', '')
                    hexes.append(int(b, 2) if len(b) == 8 else ('srm', int(b, 2)))
                elif t.startswith('SRM['):
                    v = bits(t[4:-1])
                    if hexes and isinstance(hexes[-1], tuple):
                        base = hexes[-1][1] << 3
                        hexes[-1] = base | v if v is not None else ('plusr', base)
                elif t.startswith('REG['):
                    f.reg = bits(t[4:-1])
                elif t.startswith('RM['):
                    f.rm = bits(t[3:-1])
                elif t == 'RM=4':
                    f.rm = 4
                elif t == 'MOD=3':
                    f.mod = 'reg'
                elif t == 'MOD!=3':
                    f.mod = 'mem'
                elif t in ('W0', 'norexw_prefix'):
                    f.w = 0
                elif t in ('W1', 'rexw_prefix'):
                    f.w = 1
                elif t == 'VL128':
                    f.vl = 0
                elif t == 'VL256':
                    f.vl = 1
                elif t == 'VL512':
                    f.vl = 2
                elif t in ('FIX_ROUND_LEN128()',):
                    f.vl = 'lig'
                elif t in ('FIX_ROUND_LEN512()',):
                    f.vl = 2
                elif t == 'mode64':
                    f.mode = 'o64'
                elif t == 'not64':
                    f.mode = 'i64'
                elif t == 'mode16':
                    f.mode = 'm16'
                elif t == 'mode32':
                    f.mode = 'm32'
                elif t in ('osz_refining_prefix', 'REFINING66()'):
                    f.pfx = '66'
                elif t in ('f2_refining_prefix',):
                    f.pfx = 'F2'
                elif t in ('f3_refining_prefix', 'refining_f3'):
                    f.pfx = 'F3'
                elif t == 'no_refining_prefix':
                    f.pfx = 'NP'
                elif t == 'ND=0':
                    f.nd = 0
                elif t == 'ND=1':
                    f.nd = 1
                elif t in ('NF=0', 'NO_SCC_NF0'):
                    f.nf = 0
                elif t in ('NF=1', 'NO_SCC_NF1'):
                    f.nf = 1
                elif t.startswith('EOSZ='):
                    f.os = {'1': 16, '2': 32, '3': 64}.get(t[5:])
            if space == LEGACY:
                seq = list(hexes)
                if seq and seq[0] == 0x0F:
                    if len(seq) > 1 and seq[1] == 0x0F:
                        space = AMD3DNOW
                        f.map = 0
                        seq = seq[-1:]
                    elif len(seq) > 1 and seq[1] in (0x38, 0x3A):
                        f.map = 2 if seq[1] == 0x38 else 3
                        seq = seq[2:]
                    else:
                        f.map = 1
                        seq = seq[1:]
                else:
                    f.map = 0
                if not seq:
                    continue
                op = seq[0]
            else:
                if not hexes:
                    continue
                op = hexes[0]
            f.space = space
            if isinstance(op, tuple):
                if op[0] == 'plusr':
                    f.opcode = ('plusr', op[1])
                else:
                    continue
            else:
                f.opcode = op
            out.append(f)
    return out


def our_lines(tables):
    """Our table lines, unexpanded, as (file, line number, text, Form)."""
    out = []
    for name in sorted(os.listdir(tables)):
        if not name.endswith('.txt') or not name[0].isdigit():
            continue
        with open(os.path.join(tables, name), encoding='utf-8') as fh:
            for n, raw in enumerate(fh, 1):
                line = raw.split('#')[0].strip()
                if not line:
                    continue
                encoding, rest = line.split(':', 1)
                inst, _, attrs = rest.partition(';')
                toks = encoding.split()
                f = Form()
                f.line = (name, n)
                mname = ''
                if toks and toks[0] in OUR_MAPS:
                    mname = toks.pop(0)
                f.space, f.map = OUR_MAPS[mname]
                op = toks.pop(0)
                if op.endswith('+r'):
                    f.opcode = ('plusr', int(op[:-2], 16))
                else:
                    f.opcode = int(op, 16)
                ls = []
                for t in toks:
                    if t in ('NP', '66', 'F3', 'F2'):
                        f.pfx = t
                    elif t == 'NP66':
                        f.pfx = 'NP66'
                    elif t == 'mem':
                        f.mod = 'mem'
                    elif t == 'reg':
                        f.mod = 'reg'
                    elif t in ('W0', 'W1'):
                        f.w = int(t[1])
                    elif t in ('L0', 'L1', 'L2'):
                        ls.append(int(t[1]))
                    elif t == 'LIG':
                        f.vl = 'lig'
                    elif t == 'o64':
                        f.mode = 'o64'
                    elif t == 'i64':
                        f.mode = 'i64'
                    elif t.startswith('!'):
                        b = int(t[1:], 16)
                        f.mod, f.reg, f.rm = 'reg', b >> 3 & 7, b & 7
                    elif re.fullmatch(r'/[0-7]', t):
                        f.reg = int(t[1])
                    elif t in ('ND0', 'ND1'):
                        f.nd = (f.nd or set()) | {int(t[2])}
                    elif t in ('NF0', 'NF1'):
                        f.nf = (f.nf or set()) | {int(t[2])}
                    elif t in ('os16', 'os32', 'os64'):
                        f.os = (f.os or set()) | {int(t[2:])}
                if 'LIG' in attrs.split():
                    f.vl = 'lig'
                if f.vl is None:
                    if ls:
                        f.vl = ls
                    elif f.space == VEX or f.space == XOP:
                        f.vl = [0, 1]
                    elif f.space == EVEX:
                        f.vl = [0] if f.map in (4,) else [0, 1, 2]
                if f.space == EVEX and f.map == 4 and f.vl != 'lig':
                    f.vl = [0]
                parts = inst.split()
                f.mnemonic = parts[0]
                f.where_tokens = toks
                out.append((name, n, raw.rstrip('\n'), f, attrs))
    return out


def vl_ok(ours, xed_vl):
    if xed_vl is None or ours is None:
        return True
    if ours == 'lig' or xed_vl == 'lig':
        return True
    return xed_vl == ours


def compatible(o, x, vl):
    if o.space != x.space or o.map != x.map:
        return False
    if isinstance(o.opcode, tuple) or isinstance(x.opcode, tuple):
        ob = o.opcode[1] if isinstance(o.opcode, tuple) else o.opcode
        xb = x.opcode[1] if isinstance(x.opcode, tuple) else x.opcode
        if isinstance(o.opcode, tuple) and isinstance(x.opcode, tuple):
            if ob != xb:
                return False
        elif isinstance(o.opcode, tuple):
            if not (ob <= xb < ob + 8):
                return False
        elif not (xb <= ob < xb + 8):
            return False
    elif o.opcode != x.opcode:
        return False
    if o.pfx is not None and x.pfx is not None:
        if o.pfx == 'NP66':
            if x.pfx not in ('NP', '66'):
                return False
        elif o.pfx != x.pfx:
            return False
    elif o.space == LEGACY and o.pfx not in (None, 'NP', 'NP66') and x.pfx is None:
        # Our mandatory prefix against XED's any: XED may ignore it, or
        # spell the prefix otherwise (rep); allowed, scored lower.
        pass
    for a in ('reg', 'rm'):
        ov, xv = getattr(o, a), getattr(x, a)
        if ov is not None and xv is not None and ov != xv:
            return False
    if o.mod is not None and x.mod is not None and o.mod != x.mod:
        return False
    if o.w is not None and x.w is not None and o.w != x.w:
        return False
    if not vl_ok(vl, x.vl):
        return False
    if o.mode == 'o64' and x.mode in ('i64', 'm16', 'm32'):
        return False
    if o.mode == 'i64' and x.mode == 'o64':
        return False
    if o.nd is not None and x.nd is not None and x.nd not in o.nd:
        return False
    if o.nf is not None and x.nf is not None and x.nf not in o.nf:
        return False
    return True


def norm(name):
    n = name.lower()
    for p in ('rep_', 'repe_', 'repne_'):
        if n.startswith(p):
            n = n[len(p):]
    for s in ('_lock', '_far', '_near', '_xmm', '_mmx'):
        if n.endswith(s):
            n = n[:-len(s)]
    return n.replace('_', '')


def candidates(o, xforms_by_key, vl):
    key = (o.space, o.map)
    return [x for x in xforms_by_key.get(key, ()) if compatible(o, x, vl)]


LEVEL_SETS = ['I86', 'I186', 'I286REAL', 'I286PROTECTED', 'I386', 'I486REAL', 'I486', 'PENTIUMREAL', 'LONGMODE']
REQUIREMENTS = {}


def decide(o, xs):
    """The ISA set XED gives these forms (preferring the iclass named as our
    mnemonic, and exact prefix matches), or None."""
    if not xs:
        return None, 'no XED form'
    m = norm(o.mnemonic)
    exact = [x for x in xs if norm(x.iclass) == m]
    named = exact or [x for x in xs if norm(x.iclass).startswith(m) or m.startswith(norm(x.iclass))]
    pool = named or xs
    if o.pfx and o.space == LEGACY:
        exact = [x for x in pool if x.pfx == o.pfx]
        if exact:
            pool = exact
    sets = sorted({x.isa_set for x in pool})
    if len(sets) == 1:
        return sets[0], None
    # Operand-size variants (16-, 32-, 64-bit) of the same instruction:
    # the mode and prefixes say which the CPU has.
    if all(s in LEVEL_SETS for s in sets):
        return min(sets, key=LEVEL_SETS.index), None
    reqs = {repr(REQUIREMENTS.get(s)) for s in sets}
    if len(reqs) == 1 and None not in [REQUIREMENTS.get(s) for s in sets]:
        return sorted(sets, key=lambda s: (s == 'AMD', s))[0], None
    return None, 'XED sets ' + ','.join(sets) + ' iclasses ' + ','.join(sorted({x.iclass for x in pool}))


def is_apx(o, attrs):
    return (o.space == EVEX and o.map in (4, 7)) or 'apx' in attrs.split()


def variants(o, attrs):
    """The line's variants, each a filter on XED's forms: per vector length
    (VEX, EVEX, XOP), or (APX) without and with ND or NF."""
    if is_apx(o, attrs):
        a = attrs.split()
        plain = (o.nd is None or 0 in o.nd) and (o.nf is None or 0 in o.nf)
        flagged = 'ndd' in a or 'nf' in a or (o.nd is not None and 1 in o.nd) or (o.nf is not None and 1 in o.nf)
        out = []
        if plain:
            out.append(('apx0', lambda x: x.nd in (0, None) and x.nf in (0, None)))
        if flagged:
            out.append(('apx1', lambda x: x.nd == 1 or x.nf == 1))
        if len(out) == 2 and 'SCC' in o.where_tokens:
            out = out[:1]
        return out
    return [(vl, None) for vl in vls(o)]


def vls(o):
    if o.vl == 'lig' or o.vl is None:
        return [None]
    return o.vl


def isa_token(sets, o, apx=False):
    if len(set(sets)) == 1:
        return sets[0]
    if not apx and o.vl not in (None, 'lig'):
        stems = {re.sub(r'_(128|256|512)$', '', s) for s in sets}
        if len(stems) == 1:
            want = [f'{next(iter(stems))}_{[128, 256, 512][l]}' for l in o.vl]
            if want == sets:
                return next(iter(stems)) + '_*'
    return ','.join(sets)


# ---- Features, ISA sets, and CPU models ----

# XED's CPUID bit names that ours rename (LLVM's spelling where it has one).
RENAME = {
    'adoxadcx': 'adx', 'movebe': 'movbe', 'rdwrfsgs': 'fsgsbase', 'sse4': 'sse4.1', 'sse42': 'sse4.2',
    'intel64': 'long-mode', 'fpu': 'x87', 'fxsave': 'fxsr', 'lahf': 'lahf-sahf', 'rdp': 'rdpid',
    'klsupported': 'keylocker', 'klwide': 'keylocker-wide', 'avx10_ver1': 'avx10.1', 'avx10_ver2': 'avx10.2',
    'amx_bf16_mirrored': 'amx_bf16', 'amx_int8_mirrored': 'amx_int8', 'amx_fp16_mirrored': 'amx_fp16',
    'amx_complex_mirrored': 'amx_complex', 'via_padlock_pmm': 'via_padlock_montmul',
}
# CPUID bits that say the OS (or firmware) enabled something, or a
# version that another bit already says: not features of a CPU.
DROP = {'osxsave', 'ospku', 'klenabled', 'via_padlock_rng_en', 'via_padlock_aes_en', 'via_padlock_sha_en',
        'via_padlock_pmm_en', 'ace_vsn1'}
# XED ISA sets with no CPUID bit: the feature each needs (none for I86).
NO_CPUID = {
    'I86': [], 'I186': ['i186'], 'I286REAL': ['i286'], 'I286PROTECTED': ['i286'], 'I386': ['i386'],
    'I486REAL': ['i486'], 'I486': ['i486'], 'PENTIUMREAL': ['pentium'], 'PPRO': ['p6'], 'X87': ['x87'],
    'PAUSE': ['pause'], 'PREFETCH_NOP': ['prefetch-nop'], 'RDPMC': ['rdpmc'], 'VMFUNC': ['vmfunc'],
    'AMD': ['amd'], '3DNOW': ['3dnow'], 'SVM': ['svm'], 'AMD_INVLPGB': ['amd-invlpgb'], 'XOP': ['xop'],
    'TBM': ['tbm'], 'FMA4': ['fma4'], 'TDX': ['tdx'],
    # In XED's instruction data but not its CPUID data.
    'CLZERO': ['clzero'], 'FAT_NOP': ['nopl'], 'LWP': ['lwp'], 'PPRO_UD0_LONG': ['ud0-modrm'],
    'PPRO_UD0_SHORT': ['ud0-short'], 'SGX_ENCLV': ['sgx-enclv'],
    'SSE_PREFETCH': ['sse-prefetch'],
}
# ISA sets that aren't XED's: instructions XED doesn't have. Each is
# documented where its table lines are.
OURS = {
    'I86_ALIAS': ['i8086-aliases'], 'I86_POP_CS': ['pop-cs'], 'LOADALL286': ['loadall286'],
    'LOADALL386': ['loadall386'], 'UMOV': ['umov'], 'TEST_REGISTERS': ['test-registers'],
    'IBTS_XBTS': ['ibts-xbts'], 'CMPXCHG486': ['cmpxchg486'], 'IA64_JMPE': ['ia64-jmpe'], 'PCOMMIT': ['pcommit'],
    'CYRIX_SMM': ['cyrix-smm'], 'CYRIX_SMINT_486': ['cyrix-smint-486'], 'CYRIX_GX': ['cyrix-gx'],
    'CYRIX_DEBUG': ['cyrix-debug'], 'AMX_TF32': ['amx-tf32'], 'BMM': ['bmm'],
}
# Features with no CPUID bit (or none XED names), and what they imply.
LEVELS = ['i186', 'i286', 'i386', 'i486', 'pentium', 'p6']
IMPLIES = {
    'i286': ['i186'], 'i386': ['i286'], 'i486': ['i386'], 'pentium': ['i486'], 'p6': ['pentium'],
    'long-mode': ['p6'], 'avx10.2': ['avx10.1'], 'sse2': ['sse'], 'sse3': ['sse2'], 'ssse3': ['sse3'],
    'sse4.1': ['ssse3'], 'sse4.2': ['sse4.1'], 'avx': ['sse4.2'], 'avx2': ['avx'], 'avx512f': ['avx2'],
    'sse': ['sse-prefetch'], 'keylocker-wide': ['keylocker'],
}
# Features off by default: their instructions take encodings that the
# default decodes as others (the 8086's aliases and POP CS, the 286's and
# 386's LOADALL, UMOV's SSE opcodes, short UD0's ModRM, CMPXCHG486's and
# VIA PadLock's IBTS and XBTS, Cyrix's VMX, MMX, GETSEC, and escapes).
OFF = ['i8086-aliases', 'pop-cs', 'loadall286', 'loadall386', 'umov', 'ud0-short', 'cmpxchg486',
       'cyrix-smm', 'cyrix-smint-486', 'cyrix-gx', 'cyrix-debug', 'via_padlock_rng', 'via_padlock_aes',
       'via_padlock_sha', 'via_padlock_montmul']


def feature_name(n):
    n = RENAME.get(n, n)
    return n.replace('_', '-')


def cpuid_sets(dgen):
    """XED's ISA sets' requirements: {set: [alternative feature lists]}."""
    out = {}
    for line in open(os.path.join(dgen, 'all-cpuid.txt'), encoding='utf-8'):
        line = line.split('#')[0].strip()
        if not line.startswith('XED_ISA_SET_'):
            continue
        key, _, rest = line.partition(':')
        name = key.split(',')[0][len('XED_ISA_SET_'):].strip()
        feats = []
        for tok in rest.split():
            if tok == 'n/a':
                feats = None
                break
            bit = tok.split('.')[0]
            if bit in DROP or bit == 'avx10_enabled':
                continue
            f = feature_name(bit)
            if f not in feats:
                feats.append(f)
        if feats is None:
            out.setdefault(name, [NO_CPUID.get(name, [feature_name(name.lower())])])
            continue
        if not feats and 'avx10_enabled' in rest:
            feats = ['avx10.1']
        if 'avx10_enabled' in rest and not any(f.startswith('avx10.') for f in feats):
            feats.append('avx10.1')
        out.setdefault(name, [])
        if feats not in out[name]:
            out[name].append(feats)
    for name, feats in NO_CPUID.items():
        out.setdefault(name, [feats])
    for name, feats in OURS.items():
        out.setdefault(name, [feats])
    return out


def chips(dgen, sets):
    """XED's chip models: {chip: set of ISA sets}, in file order."""
    text = open(os.path.join(dgen, 'all-chip-models.txt'), encoding='utf-8').read()
    text = re.sub(r'\\\s*\n', ' ', text)
    raw = {}
    for line in text.split('\n'):
        line = line.split('#')[0].strip()
        if not line or ':' not in line:
            continue
        name, _, rest = line.partition(':')
        raw[name.strip()] = rest.split()
    out = {}

    def resolve(name):
        if name in out:
            return out[name]
        have, nots = set(), set()
        for tok in raw[name]:
            m = re.fullmatch(r'ALL_OF\((\w+)\)', tok)
            if m:
                have |= resolve(m.group(1))
                continue
            m = re.fullmatch(r'NOT\((\w+)\)', tok)
            if m:
                nots.add(m.group(1))
                continue
            m = re.fullmatch(r'COMMON_SUBSET\((\w+),(\w+)\)', tok)
            if m:
                have |= resolve(m.group(1)) & resolve(m.group(2))
                continue
            have.add(tok)
        out[name] = have - nots
        return out[name]
    for name in raw:
        resolve(name)
    return {name: out[name] for name in raw}


# Our CPU models beyond XED's: (name, XED chip it extends or None, features
# added, features taken away, description).
MODELS = [
    ('8086', 'I86', ['i8086-aliases', 'pop-cs'], [], 'Intel 8086 and 8088 (no 8087)'),
    ('8086-8087', 'I86FP', ['i8086-aliases', 'pop-cs'], [], 'Intel 8086 or 8088 with an 8087'),
    ('80186', 'I186', [], [], 'Intel 80186 and 80188 (no 8087)'),
    ('80286', 'I286', ['loadall286'], [], 'Intel 80286 with an 80287'),
    ('80386', 'I386FP', ['loadall386', 'umov', 'test-registers'], [], 'Intel 80386 with an 80387'),
    ('80386-b0', 'I386FP', ['loadall386', 'umov', 'test-registers', 'ibts-xbts'], [],
     'Intel 80386 B0 stepping and before (IBTS and XBTS)'),
    ('80486', 'I486', ['umov', 'test-registers'], [], 'Intel 80486'),
    ('80486-a', 'I486', ['umov', 'test-registers', 'cmpxchg486'], [],
     'Intel 80486 A steppings (CMPXCHG at 0F A6 and 0F A7)'),
    ('x86-64', 'P4PRESCOTT', [], ['sse3', 'monitor', 'cmpxchg16b', 'lahf-sahf'],
     'the x86-64 psABI baseline (x86-64-v1)'),
]
# The psABI's levels above the baseline: (name, features added).
PSABI = [
    ('x86-64-v2', ['cmpxchg16b', 'lahf-sahf', 'popcnt', 'sse3', 'sse4.1', 'sse4.2', 'ssse3']),
    ('x86-64-v3', ['avx', 'avx2', 'bmi1', 'bmi2', 'f16c', 'fma', 'lzcnt', 'movbe', 'xsave']),
    ('x86-64-v4', ['avx512f', 'avx512bw', 'avx512cd', 'avx512dq', 'avx512vl']),
]


def write_data(dgen, tables):
    sets = cpuid_sets(dgen)
    features = []

    def add(f):
        if f not in features:
            features.append(f)
    for f in LEVELS:
        add(f)
    for alts in sets.values():
        for alt in alts:
            for f in alt:
                add(f)
    for f in list(IMPLIES) + [g for gs in IMPLIES.values() for g in gs] + OFF:
        add(feature_name(f))
    for _, _, plus, minus, _ in MODELS:
        for f in plus:
            add(f)
    for _, plus in PSABI:
        for f in plus:
            add(f)
    off = {feature_name(f) for f in OFF}
    with open(os.path.join(tables, 'features.txt'), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('# Generated by tools/x86/xedisa.py from Intel XED\'s CPUID data and its own lists.\n'
                 '# Do not edit.\n#\n# <feature> [: <implied features>] [; off]\n')
        for f in features:
            imp = IMPLIES.get(f, [])
            line = f + (' : ' + ' '.join(imp) if imp else '')
            if f in off:
                line += ' ; off'
            fh.write(line + '\n')
    with open(os.path.join(tables, 'isa-sets.txt'), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('# Generated by tools/x86/xedisa.py from Intel XED\'s CPUID data and its own lists.\n'
                 '# Do not edit.\n#\n# <ISA set> : <features> [| <features>]...: the features any one of which\n'
                 '# (each a list, all of which) the set\'s instructions need.\n')
        for name in sorted(sets):
            fh.write(f'{name} : ' + ' | '.join(' '.join(a) or '-' for a in sets[name]) + '\n')
    chip_sets = chips(dgen, sets)

    def feats_of(isa_sets):
        out = set()
        for s in isa_sets:
            alts = sets.get(s)
            if alts is None:
                print(f'warning: chip ISA set {s} has no CPUID data', file=sys.stderr)
                continue
            out |= set(alts[0])
        return out

    def closure(fs):
        fs = set(fs)
        work = list(fs)
        while work:
            for g in IMPLIES.get(work.pop(), []):
                if g not in fs:
                    fs.add(g)
                    work.append(g)
        return fs

    order = {f: i for i, f in enumerate(features)}
    with open(os.path.join(tables, 'cpus.txt'), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('# Generated by tools/x86/xedisa.py from Intel XED\'s chip models and its own lists.\n'
                 '# Do not edit.\n#\n# <model> : <features> ; <description>\n')
        rows = []
        for name, base, plus, minus, desc in MODELS:
            fs = (feats_of(chip_sets[base]) | set(plus)) - set(minus)
            rows.append((name, fs, desc))
        base = next(fs for n, fs, _ in rows if n == 'x86-64')
        for name, plus in PSABI:
            base = base | set(plus)
            rows.append((name, base, f'the x86-64 psABI\'s level {name[-2:]}'))
        for chip, isa_sets in chip_sets.items():
            rows.append((chip.lower().replace('_', '-'), feats_of(isa_sets), f'XED\'s {chip}'))
        for name, fs, desc in rows:
            fs = closure(fs)
            fh.write(f'{name} : ' + ' '.join(sorted(fs, key=lambda f: order[f])) + f' ; {desc}\n')


def main():
    dgen, tables, cmd = sys.argv[1:4]
    for name, alts in cpuid_sets(dgen).items():
        REQUIREMENTS[name] = alts
    if cmd == 'data':
        write_data(dgen, tables)
        return
    xforms = xed_forms(os.path.join(dgen, 'all-dec-instructions.txt'))
    by_key = defaultdict(list)
    for x in xforms:
        by_key[(x.space, x.map)].append(x)
    lines = our_lines(tables)
    if cmd in ('assign', 'dry'):
        edits = defaultdict(dict)
        undecided = 0
        for name, n, raw, o, attrs in lines:
            if re.search(r'(^|\s)isa:', attrs):
                continue
            sets, why = [], None
            for vl, keep in variants(o, attrs):
                xs = candidates(o, by_key, None if keep else vl)
                if keep:
                    xs = [x for x in xs if keep(x)]
                s, why = decide(o, xs)
                if s is None:
                    break
                sets.append(s)
            if why:
                undecided += 1
                print(f'{name}:{n}: {raw.strip()}  -- {why}')
                continue
            tok = 'isa:' + isa_token(sets, o, is_apx(o, attrs))
            text = raw.split('#')[0].rstrip()
            comment = raw[len(raw.split('#')[0]):]
            sep = ' ' if ';' in text else ' ; '
            new = f'{text}{sep}{tok}'
            if comment:
                new += ' ' + comment.strip()
            edits[name][n] = new
        print(f'{sum(len(e) for e in edits.values())} assigned, {undecided} undecided', file=sys.stderr)
        if cmd == 'assign':
            for name, e in edits.items():
                path = os.path.join(tables, name)
                with open(path, encoding='utf-8') as fh:
                    text = fh.read().split('\n')
                for n, new in e.items():
                    text[n - 1] = new
                with open(path, 'w', encoding='utf-8', newline='\n') as fh:
                    fh.write('\n'.join(text))
    elif cmd == 'missing':
        ours = defaultdict(list)
        for _, _, _, o, _ in lines:
            ours[(o.space, o.map)].append(o)
        missing = defaultdict(list)
        for x in xforms:
            covered = False
            for o in ours.get((x.space, x.map), ()):
                for vl in vls(o):
                    if compatible(o, x, vl) and (x.mode != 'o64' or o.mode != 'i64'):
                        covered = True
                        break
                if covered:
                    break
            if not covered:
                missing[x.isa_set].append(x)
        total = sum(len(v) for v in missing.values())
        print(f'# {len(xforms)} XED forms; {total} with no table line covering them')
        for s in sorted(missing):
            iclasses = sorted({x.iclass for x in missing[s]})
            print(f'{s} ({len(missing[s])} forms): {" ".join(iclasses)}')
            if '-v' in sys.argv:
                for x in missing[s]:
                    print(f'    {x.iclass}: {x.where}')
    elif cmd == 'unassigned':
        for name, n, raw, o, attrs in lines:
            if not re.search(r'(^|\s)isa:', attrs):
                print(f'{name}:{n}: {raw.strip()}')


if __name__ == '__main__':
    main()
