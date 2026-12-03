# turbolib incremental linking: research after PR #166 (2026-12-03)

Branch `incremental-link-next`, off PR #166's head. Experiments only;
nothing here ships until measured and chosen.

## A's link.exe failures in run 3 were partly the setup's

The replays deleted every `.ilk` between runs but kept the programs'
`.pdb`s, which grew across runs: by run 3's end A's opt.pdb was 6,136 MiB
(32,534 streams), B's 1,713 MiB (16,952), and A's relinks failed with
LNK1140 ("limit exceeded for program database", steps 301, 315, 316, 317)
and LNK1318 (322). From a clean start (`lab301`, the PDBs deleted too)
those steps relink incrementally. In one session (28 commits, 24 edits;
`pdbstat.py` after each step):

| opt.pdb | start | end | streams, start to end |
|---|---|---|---|
| A (lib.exe's) | 802 MiB | 1,598 MiB | 2,883 to 10,364 |
| B (`compact previous`) | 741 MiB | 1,237 MiB | 3,862 to 11,266 |

B's is smaller and grows less in bytes; it has more streams (its
synthesized members are modules). Neither is near a limit in one session.

From a clean start, the failures are one each: A at commit 325afb76
(LNK1235, LLVMAnalysis's PCH object stored last), B at the `add-members`
edit (LNK1235 on LLVMX86CodeGen.lib, unchanged at that step).

## B's LNK1235 at `add-members`

LLVMX86CodeGen.lib grew 815,950 bytes at the step before (a member written
unfolded); at `add-members` only LLVMCore is archived, and opt's relink
fails reading LLVMX86CodeGen.lib. B's copy of LLVMCodeGen's PCH object in
that library is member 73 of 100 (after every input member, so it moved
when one grew); A's copy is its last member, and A's library grew 5,546
bytes. The rule measured before (a changed member's PCH object read again
at its new offset within the old library's size) doesn't explain it alone:
B's copy ends inside the old size. Tried: each library's PCH objects
first (`TURBOLIB_DEBUG_PCH_FIRST`, run 5), so that members changing size
never move them.

Run 5 tested nothing: the self-check pairs the original's members with
the rewritten library's in order, so a PCH object moved to member 1 is
"added members that aren't synthesized (no anchor)". The reuse is
refused, the fresh fold is refused for the same reason, and each library
is written unfolded: 62 of 63 of B's libraries were A's size (4,414 MiB
each side), so its 0 B-only full links through step 392 were A against A.
Stopped at step 392. Member order is what the self-check must keep (it
decides which definition link.exe takes, and the initializer order), so
moving input members is not a route; LNK1235 at `add-members` stays
open.

## Option C: groups whose givers all change at once (offline)

`orphans.py`: B's libraries folded afresh (497 synthesized members, about
581 MiB of saving, estimated as each member's size times its givers less
one), the build's dependencies (`ninja -t deps`, each object with its
library's PCH's), and the 300 first-parent commits before the replay's last.
A commit orphans a synthesized member when it recompiles every giver;
`previous` then folds that library afresh. 31 commits orphan at least one;
12 of them recompile more than 30.5% of opt's modules (A links in full
too), 19 don't (each a full link where A's relink is incremental).

| Rule (over the 288 commits A relinks incrementally) | costly commits | saving lost |
|---|---|---|
| none | 19 | 0% |
| at least 3 givers | 12 | 16.3% |
| at least 4 | 11 | 25.9% |
| at least 5 | 8 | 31.7% |
| at least 12 | 3 | 53.5% |
| givers at least 10% of the library's members | 13 | 33.3% |
| at least 3 givers and 10% | 9 | 38.2% |
| (oracle: every member ever orphaned out) | 0 | 49.0% |

The costly orphans are small groups whose givers co-change (Vectorize's
VPlan files, X86CodeGen's GISel files): at least 3 givers takes a third of
them for a sixth of the saving; nothing simple takes most of them cheaply.
At least 3 givers (`TURBOLIB_DEBUG_MIN_GIVERS=3`, run 4) is built but not
measured: run 4 was cancelled before it started (paused for quota).

## Without `previous` (run 6)

PR #166's binary, `--moved-names=commons --stats`, no `previous` (every
archiving folded afresh: deterministic output), from a clean start (the
`.ilk`s and `.pdb`s deleted), the 28-commit replay and the edits; B saved
21.18%. From `results.jsonl` (`fullcount.py`, which now also counts the
build's own tool links that fail while compiling):

| | steps | B-only full links | A-only | link failures A / B | tool-link failures A / B |
|---|---|---|---|---|---|
| run 6, no `previous` | 52 | 11 | 0 | 1 / 0 | 0 / 1 |
| run 3, `previous` (clean start) | 50 | 6 | 1 | 1 / 1 | 0 / 0 |

The B-only full links are the commons rule ("previously initialized and
is now common": a common copy moved to another member by the fresh fold).
B's tool-link failure is LNK1236 on LLVMSupport.lib(IncrProbeB.cpp.obj) at
`add-member-b-again` (a module that vanished, read again). At `add-members`
B linked in full instead of failing with LNK1235 as under `previous`. B's
incremental relinks of opt during the replay were 5.9 to 7.6 s against A's
3.3 to 3.5 s (steps 413 to 422); at `body-b` and `body-c` (one member
each) they matched A's. Without `previous` B is worse on full links and on
failures.

Run 6b (`edit_loop.py`, 3 rounds of 6 edits, `--options no-previous`
against `previous`) measured nothing. A's relinks and B's under
`previous` were full links at every edit ("precompiled types found";
about 17 s, not the 3.2 s measured before; likely the timing copies' PCH
objects no longer matching the source tree after run 6's rebuild, not
checked). B's without `previous` changed 0 of 1907 modules (1.4 s):
`edit_loop.py` edits by bumping a member's stamp, and a fresh fold drops
stamps, so B's libraries came out byte-identical and there was nothing to
relink. To measure it: rebuild the timing copies (`opt_timing.py`), and
make each edit change a member's contents, not only its stamp.
