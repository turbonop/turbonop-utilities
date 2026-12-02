"""The synthetic edits of campaign.py's `edits` command: each a change to
an LLVM source tree that a developer could make, chosen for what it does
to a compact library (see campaign.py).

Most work on three probe members this adds (`add-members`): IncrProbeA.cpp
and IncrProbeB.cpp in LLVMSupport and IncrProbeC.cpp in LLVMCore, with a
header they share (a struct, templates, and a template's static data
member with a dynamic initializer, as `std::num_put<...>::id` is). Real
code calls them (InitLLVM's constructor, LLVMContext's), so the programs
link them. They are compiled as every other member of their libraries is
(the libraries' precompiled headers, /Z7). The rest edit LLVM's own
headers: a line shift in one every member includes, and a precompiled
header.

Each edit is a function of the source tree's root, applied in the order of
EDITS; each one assumes the ones before it.
"""
import os
import re

HEADER = "llvm/include/llvm/Support/IncrProbe.h"
A = "llvm/lib/Support/IncrProbeA.cpp"
B = "llvm/lib/Support/IncrProbeB.cpp"
C = "llvm/lib/IR/IncrProbeC.cpp"

HEADER_TEXT = """\
// A probe for incremental links (tools/turbolib/incremental/edits.py).
#ifndef LLVM_SUPPORT_INCRPROBE_H
#define LLVM_SUPPORT_INCRPROBE_H

#include <string>

namespace llvm {

struct IncrProbeRecord {
  int A = 1;
  // FIELDS
};

// TYPES

template <class T> int incrProbeShared(T X) { return static_cast<int>(X) * 3 + 1; }

template <class T> int incrProbeOnly(T X) { return static_cast<int>(X) * 5 + 2; }

template <class T> struct IncrProbeRegistry {
  static std::string Name;
};
template <class T>
std::string IncrProbeRegistry<T>::Name = std::to_string(sizeof(T) * 7);

int incrProbeA();
int incrProbeB();
int incrProbeC();

} // namespace llvm

#endif
"""


def member_text(name, extra=""):
    return f"""\
// A probe for incremental links (tools/turbolib/incremental/edits.py).
#include "llvm/Support/IncrProbe.h"

using namespace llvm;

// FUNCTIONS

int llvm::{name}() {{
  IncrProbeRecord R;
  int V = incrProbeShared(R.A);
  // BODY
  return V;
}}
"""


def path(src, rel):
    return os.path.join(src, *rel.split("/"))


# Files whose lines end in CRLF (a checkout with core.autocrlf): edited
# with LF ends and written back with CRLF.
CRLF = set()


def read(src, rel):
    with open(path(src, rel), encoding="utf-8", newline="") as f:
        text = f.read()
    if "\r\n" in text:
        CRLF.add(rel)
        text = text.replace("\r\n", "\n")
    return text


def write(src, rel, text):
    if rel in CRLF or (not os.path.exists(path(src, rel)) and CRLF):
        text = text.replace("\n", "\r\n")
    with open(path(src, rel), "w", encoding="utf-8", newline="") as f:
        f.write(text)


def replace(src, rel, old, new, count=1):
    text = read(src, rel)
    if old not in text:
        raise SystemExit(f"{rel}: {old!r} not found")
    write(src, rel, text.replace(old, new, count))


def insert_after_marker(src, rel, marker, line):
    """Inserts `line` after the `// MARKER` comment."""
    replace(src, rel, f"// {marker}\n", f"// {marker}\n{line}\n")


def remove_line(src, rel, line):
    replace(src, rel, f"{line}\n", "")


def add_source(src, cmake, after, name):
    replace(src, cmake, f"  {after}\n", f"  {after}\n  {name}\n")


def call_in(src, rel, signature_re, call):
    """Inserts `call` at the start of the body of the function whose
    definition `signature_re` finds."""
    text = read(src, rel)
    m = re.search(signature_re, text)
    if not m:
        raise SystemExit(f"{rel}: {signature_re} not found")
    brace = text.index("{", m.end())
    write(src, rel, text[:brace + 1] + "\n  " + call + text[brace + 1:])


def add_members(src):
    write(src, HEADER, HEADER_TEXT)
    write(src, A, member_text("incrProbeA"))
    write(src, B, member_text("incrProbeB"))
    write(src, C, member_text("incrProbeC"))
    add_source(src, "llvm/lib/Support/CMakeLists.txt", "InitLLVM.cpp", "IncrProbeA.cpp")
    add_source(src, "llvm/lib/Support/CMakeLists.txt", "IncrProbeA.cpp", "IncrProbeB.cpp")
    add_source(src, "llvm/lib/IR/CMakeLists.txt", "LLVMContext.cpp", "IncrProbeC.cpp")
    call_in(src, "llvm/lib/Support/InitLLVM.cpp", r"InitLLVM::InitLLVM\(",
            "(void)incrProbeA(); (void)incrProbeB(); // incremental probe")
    replace(src, "llvm/lib/Support/InitLLVM.cpp", '#include "llvm/Support/InitLLVM.h"\n',
            '#include "llvm/Support/InitLLVM.h"\n#include "llvm/Support/IncrProbe.h"\n')
    call_in(src, "llvm/lib/IR/LLVMContext.cpp", r"LLVMContext::LLVMContext\(\)",
            "(void)incrProbeC(); // incremental probe")
    replace(src, "llvm/lib/IR/LLVMContext.cpp", '#include "llvm/IR/LLVMContext.h"\n',
            '#include "llvm/IR/LLVMContext.h"\n#include "llvm/Support/IncrProbe.h"\n')


def body_a(src):
    insert_after_marker(src, A, "BODY", "  V += 2; // body edit")


def body_a_again(src):
    replace(src, A, "  V += 2; // body edit\n", "  V += 3; // body edit\n")


def add_function_a(src):
    insert_after_marker(src, A, "FUNCTIONS",
                        "static int incrProbeExtraA(int X) { return X * 11 + 4; }")
    insert_after_marker(src, A, "BODY", "  V += incrProbeExtraA(V); // added function")


def remove_function_a(src):
    remove_line(src, A, "static int incrProbeExtraA(int X) { return X * 11 + 4; }")
    remove_line(src, A, "  V += incrProbeExtraA(V); // added function")


def template_one_holder(src):
    # incrProbeOnly<short>: in A alone.
    insert_after_marker(src, A, "BODY", "  V += incrProbeOnly<short>(4); // template")


def template_two_holders(src):
    # ... and now in B too: a COMDAT crossing from one holder to two (A's
    # source doesn't change).
    insert_after_marker(src, B, "BODY", "  V += incrProbeOnly<short>(5); // template")


def template_back_to_one(src):
    remove_line(src, B, "  V += incrProbeOnly<short>(5); // template")


def template_other_library(src):
    # ... in C, LLVMCore's: two libraries hold it.
    insert_after_marker(src, C, "BODY", "  V += incrProbeOnly<short>(6); // template")


def template_two_holders_again(src):
    insert_after_marker(src, B, "BODY", "  V += incrProbeOnly<short>(7); // template")


def dyninit_one_holder(src):
    # A template's static data member with a dynamic initializer (as
    # std::num_put<...>::id): in A alone.
    insert_after_marker(src, A, "BODY",
                        "  V += (int)IncrProbeRegistry<float>::Name.size(); // registry")


def dyninit_two_holders(src):
    insert_after_marker(src, B, "BODY",
                        "  V += (int)IncrProbeRegistry<float>::Name.size(); // registry")


def dyninit_other_library(src):
    insert_after_marker(src, C, "BODY",
                        "  V += (int)IncrProbeRegistry<float>::Name.size(); // registry")


def dyninit_back_to_one(src):
    remove_line(src, B, "  V += (int)IncrProbeRegistry<float>::Name.size(); // registry")
    remove_line(src, C, "  V += (int)IncrProbeRegistry<float>::Name.size(); // registry")


def struct_layout(src):
    # A field more in a struct the three members share: their shared types
    # change (and their code: the struct is bigger).
    insert_after_marker(src, HEADER, "FIELDS", "  int Extra = 7;")
    insert_after_marker(src, A, "BODY", "  V += R.Extra; // layout")


def struct_layout_again(src):
    replace(src, HEADER, "  int Extra = 7;\n", "  long long Extra = 7;\n")


def new_shared_type(src):
    # A new type two members hold (a new shared type record).
    insert_after_marker(src, HEADER, "TYPES",
                        "struct IncrProbeNew { double X = 1.5; int Y = 2; };")
    insert_after_marker(src, A, "BODY", "  { IncrProbeNew N; V += N.Y; } // new type")
    insert_after_marker(src, B, "BODY", "  { IncrProbeNew N; V += N.Y; } // new type")


def body_b(src):
    insert_after_marker(src, B, "BODY", "  V -= 1; // body edit")


def body_c(src):
    insert_after_marker(src, C, "BODY", "  V -= 2; // body edit")


def remove_member_b(src):
    replace(src, "llvm/lib/Support/CMakeLists.txt", "  IncrProbeB.cpp\n", "")
    replace(src, "llvm/lib/Support/InitLLVM.cpp",
            "(void)incrProbeA(); (void)incrProbeB(); // incremental probe",
            "(void)incrProbeA(); // incremental probe")
    os.remove(path(src, B))


def add_member_b_again(src):
    write(src, B, member_text("incrProbeB"))
    add_source(src, "llvm/lib/Support/CMakeLists.txt", "IncrProbeA.cpp", "IncrProbeB.cpp")
    replace(src, "llvm/lib/Support/InitLLVM.cpp",
            "(void)incrProbeA(); // incremental probe",
            "(void)incrProbeA(); (void)incrProbeB(); // incremental probe")


def line_shift_small_vector(src):
    # Two lines more at the top of SmallVector.h, which Support's
    # precompiled header includes: every member that uses it is compiled
    # again with its inline functions two lines lower (their code is the
    # same; their line records aren't).
    replace(src, "llvm/include/llvm/ADT/SmallVector.h", "#ifndef LLVM_ADT_SMALLVECTOR_H\n",
            "// incremental probe: a line shift\n//\n#ifndef LLVM_ADT_SMALLVECTOR_H\n")


def line_shift_small_vector_undone(src):
    replace(src, "llvm/include/llvm/ADT/SmallVector.h",
            "// incremental probe: a line shift\n//\n#ifndef LLVM_ADT_SMALLVECTOR_H\n",
            "#ifndef LLVM_ADT_SMALLVECTOR_H\n")


def pch_ir(src):
    # IR's precompiled header includes one more header: the members that
    # use it are compiled again with more types.
    replace(src, "llvm/include/llvm/IR/pch.h", '#include "llvm/IR/Function.h"\n',
            '#include "llvm/IR/Function.h"\n#include "llvm/Support/IncrProbe.h"\n')


EDITS = {
    "add-members": add_members,
    "body-a": body_a,
    "body-a-again": body_a_again,
    "add-function-a": add_function_a,
    "remove-function-a": remove_function_a,
    "template-one-holder": template_one_holder,
    "template-two-holders": template_two_holders,
    "template-back-to-one": template_back_to_one,
    "template-other-library": template_other_library,
    "template-two-holders-again": template_two_holders_again,
    "dyninit-one-holder": dyninit_one_holder,
    "dyninit-two-holders": dyninit_two_holders,
    "dyninit-other-library": dyninit_other_library,
    "dyninit-back-to-one": dyninit_back_to_one,
    "struct-layout": struct_layout,
    "struct-layout-again": struct_layout_again,
    "new-shared-type": new_shared_type,
    "body-b": body_b,
    "body-c": body_c,
    "remove-member-b": remove_member_b,
    "add-member-b-again": add_member_b_again,
    "line-shift-small-vector": line_shift_small_vector,
    "line-shift-small-vector-undone": line_shift_small_vector_undone,
    "pch-ir": pch_ir,
}
