// The functions start branches to, one branching back past the filler.
    .section .text$z,"xr"
    .globl far_fn
    .p2align 2
    .seh_proc far_fn
far_fn:
    .seh_endprologue
    tbz x0, #3, start
    cbnz x0, 1f
    ret
1:
    tbnz x1, #0, start
    b filler
    .seh_endproc

    .globl far_fn2
    .p2align 2
    .seh_proc far_fn2
far_fn2:
    .seh_endprologue
    ret
    .seh_endproc
