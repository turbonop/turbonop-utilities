"""The LLVM replay's steps 220 to 223 in small (`previous.py`'s fixture and
checks): an inline type with a `double` member initializer (a constructor
and a `__real@` constant, COMDATs) used by two members at once, one of
them edited, then removed. Against lib.exe's library, every relink of
turbolib's must be incremental where lib.exe's is, print what lib.exe's
prints, and have its initializer tables.

At the removal, link.exe relinks lib.exe's library in full here ("symbol
'__real@3ff8000000000000' not defined by modified objects but referenced
by non-modified objects") and turbolib's incrementally; on the replay
(step 223) it was the other way round. link.exe links in full when the
member removed held the copy the image kept, and which copy that is
after both members changed at once is link.exe's choice
(docs/turbolib.md, "Initialization order in incremental images").

    python newtype.py TURBOLIB [OPTIONS]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import previous  # noqa: E402

previous.HEADER += "struct IncrNew { double X = 1.5; int Y = 2; };\n"
NEW = " + IncrNew{}.Y"
previous.STEPS = [
    ("first build", {"a": 1, "b": 2, "c": 3}, 2, "fresh"),
    ("nothing changed", {"a": 1, "b": 2, "c": 3}, 2, (3, 0, 0)),
    ("new type in a and b", {"a": f"1{NEW}", "b": f"2{NEW}", "c": 3}, 2, (1, 2, 0)),
    ("b edited", {"a": f"1{NEW}", "b": f"20{NEW}", "c": 3}, 2, (2, 2, 0)),
    ("b removed", {"a": f"1{NEW}", "c": 3}, 2, (2, 1, 1)),
]

if __name__ == "__main__":
    previous.main()
