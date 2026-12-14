// start: test-and-branches (BRANCH14, 32 KB) and a compare-and-branch
// (BRANCH19) to thunk-far.s's functions, past thunk-filler.s: with
// /DEBUG, the linker puts range-extension thunks in the room after it.
    .text
    .globl start
    .p2align 2
    .seh_proc start
start:
    .seh_endprologue
    tbz x0, #0, far_fn
    tbnz x0, #1, far_fn2
    tbz x0, #2, 1f
    cbz x1, far_fn
    b far_fn
1:
    tbnz x0, #3, far_fn2
    ret
    .seh_endproc
