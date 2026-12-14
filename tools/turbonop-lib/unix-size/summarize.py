#!/usr/bin/env python3
"""Summarizes elfscan.py output: byte breakdown, compression, CREL, duplication.

    summarize.py scan.json [LIBNAMES-FILE]   (only those libraries, if given)
"""
import json, sys

d = json.load(open(sys.argv[1]))
if len(sys.argv) > 2:
    keep = set(open(sys.argv[2]).read().split())
    d = [r for r in d if r["lib"] in keep]
F = sum(r["file"] for r in d)
B, C = {}, {}
for r in d:
    for k, v in r["bytes"].items():
        B[k] = B.get(k, 0) + v
    for k, v in r["crel"].items():
        C[k] = C.get(k, 0) + v


def pct(x):
    return f"{100 * x / F:5.1f}%"


print(f"{len(d)} libraries, {F:,} bytes, {sum(r['members'] for r in d):,} members, {sum(r['count'].get('sections', 0) for r in d):,} sections")
groups = {
    "debug (.debug_*)": [k for k in B if k.startswith("debug")],
    "debug relocations (.rela.debug_*)": [k for k in B if k.startswith("rela.debug")],
    "code (.text*)": ["text"],
    "code relocations": ["rela.text"],
    "read-only data, data": ["rodata", "data", "data.rel.ro", "tdata", "init_array"],
    "data relocations": [k for k in B if k.startswith("rela.") and not k.startswith("rela.debug") and k not in ("rela.text", "rela.eh_frame")],
    ".eh_frame + relocations": ["eh_frame", "rela.eh_frame"],
    ".gcc_except_table": ["gcc_except_table"],
    ".symtab": ["symtab", "symtab_shndx"],
    ".strtab + .shstrtab": ["strtab", "shstrtab"],
    "section headers": ["section_headers"],
    ".group sections": ["group"],
    "ELF headers": ["elf_header"],
    ".comment, .note.*, .llvm_addrsig": ["comment", "note.GNU-stack", "note.gnu.property", "llvm_addrsig"],
    "archive index": ["archive_index"],
    "archive headers, long names": ["archive_headers", "archive_longnames"],
    "padding": ["padding"],
    "other": ["other", "nonelf_member"],
}
seen = set()
print("\nbreakdown")
for g, ks in groups.items():
    v = sum(B.get(k, 0) for k in ks)
    seen.update(ks)
    print(f"  {g:40s} {v:>16,} {pct(v)}")
rest = {k: v for k, v in B.items() if k not in seen}
if rest:
    print("  unclassified", rest)
print("  debug by section:", ", ".join(f"{k} {100*B[k]/F:.1f}%" for k in sorted([k for k in B if k.startswith('debug')], key=lambda k: -B[k])))
print("  debug relocations:", ", ".join(f"{k} {100*B[k]/F:.1f}%" for k in sorted([k for k in B if k.startswith('rela.debug')], key=lambda k: -B[k])))

print("\ncompression of .debug_* (saving, % of library)")
cin = sum(r["comp_in"] for r in d)
for lv in ["zstd1", "zstd3", "zstd9", "zlib1", "zlib6"]:
    out = sum(r["comp"][lv] for r in d)
    print(f"  {lv}: {cin:,} -> {out:,} ({out/cin:.3f}); saves {cin-out:,} = {pct(cin-out)}")
bk = {}
for r in d:
    for k, v in r["comp_bykind"].items():
        a = bk.setdefault(k, {})
        for kk, vv in v.items():
            a[kk] = a.get(kk, 0) + vv
print("  zstd3 ratio by section:", ", ".join(f"{k} {v['zstd3']/v['in']:.2f}" for k, v in sorted(bk.items(), key=lambda kv: -kv[1]['in'])))

print("\nCREL (LLVM's encoding) of every RELA section")
tot_r = tot_c = 0
for k in sorted(C, key=lambda k: -B.get(k, 0)):
    r = B.get(k, 0)
    tot_r += r
    tot_c += C[k]
    print(f"  {k:24s} {r:>16,} -> {C[k]:>14,} ({C[k]/max(r,1):.3f}); saves {pct(r - C[k])}")
print(f"  all relocations {tot_r:,} -> {tot_c:,}; saves {tot_r-tot_c:,} = {pct(tot_r - tot_c)}")

RT = {}
for r in d:
    for k, v in r["rela_targets"].items():
        a = RT.setdefault(k, {})
        for kk, vv in v.items():
            a[kk] = a.get(kk, 0) + vv
print("\ndebug relocations by target:", json.dumps(RT))

print("\nduplication across a library's members (total -> unique; duplicate % of library)")
for k in ["debug_str", "debug_line_str", "strtab_names", "comment"]:
    t = sum(r["dup"][k][0] for r in d)
    u = sum(r["dup"][k][1] for r in d)
    print(f"  {k:16s} {t:>16,} -> {u:>16,}; duplicates {pct(t-u)}")
t = sum(r["dup"]["eh_cie"][0] for r in d)
u = sum(r["dup"]["eh_cie"][1] for r in d)
n = sum(r["dup"]["eh_cie"][2] for r in d)
fde = sum(r["dup"]["eh_cie"][3] for r in d)
print(f"  .eh_frame CIEs: {n:,} CIEs, {t:,} bytes, {u:,} unique; FDEs {fde:,} bytes")
cnt = {}
for r in d:
    for k, v in r["count"].items():
        cnt[k] = cnt.get(k, 0) + v
print("\nsection counts:", ", ".join(f"{k} {v:,}" for k, v in sorted(cnt.items(), key=lambda kv: -kv[1])[:16]))
print(f"  per-object boilerplate sections' headers (.note.GNU-stack, .note.gnu.property, .comment, .llvm_addrsig): {64*sum(cnt.get(k,0) for k in ['note.GNU-stack','note.gnu.property','comment','llvm_addrsig']):,} bytes")
print(f"  .group headers + contents: {64*cnt.get('group',0) + B.get('group',0):,} = {pct(64*cnt.get('group',0) + B.get('group',0))}")
