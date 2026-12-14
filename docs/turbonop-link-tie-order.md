# Where a sort that isn't stable leaves elements that compare equal

This document defines a function: given a finite sequence of elements and a way
to compare two of them, it fixes one particular sorted arrangement, including
the relative order of elements that compare equal. It says what the result is.
How to compute it is left to the implementer, and any method that gives the same
arrangement is right.

turbonop-link places some import entries that compare equal by this rule, as
link.exe does. Its implementation, `crates/link/linker/src/fixed_tie_sort.rs`, was
written from this document and from observed results alone (a clean-room
implementation).

`fixed_tie_sort_vectors.txt`, beside the implementation, holds observed results:
what the public `qsort` function of Windows' C library did with sequences made for
the purpose. Each line has the integer keys of a sequence, a bar, and the original
zero-based places of its elements, listed in their final order. Only the keys were
compared.

## Input, and what is assumed of it

The input is a sequence of elements of any type, of any length (zero included),
and a three-way comparison of two elements. The comparison's result is negative,
zero or positive when its left operand belongs before, level with, or after its
right operand. Only the sign has meaning.

The comparison is assumed to be a consistent weak ordering: the same two elements
always compare the same way, exchanging the operands reverses the sign, an element
is level with itself, and both "before" and "level with" are transitive. We write
x < y, x = y and x > y for the three outcomes; x = y doesn't mean that x and y are
the same element, only that they tie.

If the comparison isn't consistent, the arrangement is not defined by this
document. The sort must still end, touch nothing outside the sequence, and leave
a rearrangement of the elements it was given, with none lost or repeated.

How many comparisons are made, of which elements, and in which order, is not part
of the result.

## Vocabulary

Positions are counted from zero. A *range* is a run of consecutive positions, from
its first position A to its last position B, both included; its length is
B - A + 1. To *exchange* two positions is to trade the elements at them; exchanging
a position with itself does nothing.

The result is defined by a rule for arranging one range. Arranging the whole
sequence means applying the rule to the range of all its positions. A range of
length 0 or 1 is already arranged.

## Short ranges: length 8 or less

The final arrangement is settled from the last position backwards. For each
position E, from B down to A + 1:

- among the elements now at positions A to E, take the greatest; where several tie
  as greatest, take the one at the lowest position;
- exchange it with the element at E, which is then final.

The displaced element goes to the position that the greatest one left, and that
matters, because it can change the order of the ties that are settled later.

## Long ranges: length 9 or more

A long range is rearranged in two stages, described below. Some of its positions
are then final, and up to two shorter ranges remain, each to be arranged by the
same rule, as a short or a long range according to its own length.

### Stage one: three places, and the pivot

Let M = A + floor(length / 2). For an even length, that is the upper of the two
central positions. Let x, y and z be the elements at A, M and B.

These three elements are put in ascending order in the same three positions, and
no other element moves. Elements that tie among the three keep their relative
order, with one exception: if x = y and both are greater than z, the result is z,
y, x (x and z trade places, and y stays at M), and not z, x, y.

The element now at M is the *pivot*, and P stands for its value in comparisons. The
element at A is now at most P, and the element at B is at least P.

### Stage two: low elements before high elements

Stage two concerns only the *interior*, positions A + 1 to B - 1. The elements at A
and B don't move in it. In particular, the element at B stays there even if it
ties with P.

Call an interior element *low* if it is at most P, and *high* if it is greater than
P. Elements that tie with P are therefore low, and so is the pivot itself, which has
no special treatment in this stage: it can be moved like any other low element.

Let L be the number of low elements in the interior (L is at least 1). The low
elements must come to fill the first L interior positions, A + 1 to A + L. Two
kinds of element are in the wrong place: high elements at positions up to A + L,
and low elements at positions beyond A + L. There are equally many of each. Pair
them from the outside inwards: the misplaced high element with the lowest position
goes with the misplaced low element with the highest position, the second lowest
with the second highest, and so on. Exchange the two positions of every pair.
Every other element stays where it is.

The pairs have no position in common, so the exchanges can be made in any order or
all at once. All of them are determined by the arrangement that stage one left.

### What remains

After stage two, positions A to A + L hold elements that are at most P, positions
A + L + 1 to B - 1 hold elements that are greater than P, and position B holds an
element that is at least P.

- **The lower range.** Let D be the highest position among A to A + L whose element
  is strictly less than P. The lower range is A to D. The positions D + 1 to A + L
  all hold elements that tie with P; they are final as they stand. If no element in
  A to A + L is strictly less than P, there is no lower range, and all of those
  positions are final.
- **The upper range.** This is A + L + 1 to B. It always includes position B. It
  gets no trimming like the lower range's: if the element at B ties with P, it is
  still an ordinary member of the upper range.

Only the unbroken run of ties at the end of positions A to A + L is set aside.
Elements that tie with P and lie before D belong to the lower range and can move
again.

The lower and upper ranges have no position in common, and arranging one can't
affect the other. They may be arranged in either order, or at the same time. Each
is shorter than the range it came from. An unfavourable input can, however, make
one of them almost as long as that range many times in succession, so the nesting
can become deep.

## Worked examples

An element is written as its key followed by its original place in
brackets: 5[0] has key 5 and came first.

### Four ties, a short range

Keys 1, 1, 1, 1. All tie, so the greatest is always the one at position 0.

| Settled position | Arrangement afterwards |
|---|---|
| start | 1[0] 1[1] 1[2] 1[3] |
| 3 | 1[3] 1[1] 1[2] 1[0] |
| 2 | 1[2] 1[1] 1[3] 1[0] |
| 1 | 1[1] 1[2] 1[3] 1[0] |

The final order is 1, 2, 3, 0.

### Ten elements, where the pivot moves

Keys 2, 1, 2, 3, 2, 1, 3, 2, 3, 1. Here A = 0, B = 9 and M = 5.

The three elements are 2[0], 1[5] and 1[9]. In ascending order, with the tie kept,
they are 1[5], 1[9], 2[0]. The arrangement becomes

1[5] 1[1] 2[2] 3[3] 2[4] **1[9]** 3[6] 2[7] 3[8] 2[0]

with the pivot 1[9] at position 5. The low interior elements are those at positions
1 and 5, so L = 2, and the low elements belong at positions 1 and 2. The one
misplaced high element is at position 2 and the one misplaced low element, the
pivot itself, is at position 5. Exchanging them gives

1[5] 1[1] 1[9] 3[3] 2[4] 2[2] 3[6] 2[7] 3[8] 2[0]

Nothing at positions 0 to 2 is less than the pivot, so there is no lower range and
these three are final. The upper range is positions 3 to 9, a short range of seven,
which becomes 2[4] 2[2] 2[7] 2[0] 3[8] 3[6] 3[3].

The final order is 5, 1, 9, 4, 2, 7, 0, 8, 6, 3.

### Eleven elements, with both ranges and ties set aside

Keys 5, 9, 5, 2, 8, 5, 5, 7, 3, 1, 6. Here A = 0, B = 10 and M = 5.

The three elements 5[0], 5[5] and 6[10] are already in order. The pivot is 5[5]. The
low interior elements are at positions 2, 3, 5, 6, 8 and 9, so L = 6. The misplaced
high elements are at positions 1 and 4, and the misplaced low ones at 8 and 9. The
pairs are 1 with 9, and 4 with 8. After the exchanges:

5[0] 1[9] 5[2] 2[3] 3[8] 5[5] 5[6] 7[7] 8[4] 9[1] 6[10]

Among positions 0 to 6, the last element less than 5 is at position 4. So 5[5] and
5[6] are final, and the lower range is positions 0 to 4; it includes two more
elements with key 5, which move again. It becomes 1[9] 2[3] 3[8] 5[2] 5[0]. The upper
range, positions 7 to 10, becomes 6[10] 7[7] 8[4] 9[1].

The final order is 9, 3, 8, 2, 0, 5, 6, 10, 7, 4, 1.
