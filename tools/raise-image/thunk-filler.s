// 36 KB of code: past BRANCH14's reach, and enough code (32 KB) for a
// /DEBUG link to leave room for thunks after each piece that branches.
    .section .text$m,"xr"
    .globl filler
    .p2align 2
    .seh_proc filler
filler:
    .seh_endprologue
    .rept 9216
    nop
    .endr
    ret
    .seh_endproc
