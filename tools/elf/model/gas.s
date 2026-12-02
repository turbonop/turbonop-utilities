# The ELF object model's golden fixtures (tools/elf/model.sh): what GNU as
# writes that compilers don't: symbol versions (.symver), a group by hand,
# a note, local and global labels, and absolute and common symbols.
        .text
        .globl  versioned_v1, versioned_v2, plain
        .type   versioned_v1, @function
versioned_v1:
        ret
        .type   versioned_v2, @function
versioned_v2:
        call    plain@PLT
        ret
        .symver versioned_v1, versioned@VERS_1
        .symver versioned_v2, versioned@@VERS_2
        .type   plain, @function
plain:
        movq    data_in_group(%rip), %rax
        ret
        .section .data.grouped,"awG",@progbits,signature,comdat
        .globl  data_in_group
data_in_group:
        .quad   plain
        .section .note.fixture,"a",@note
        .balign 4
        .long   4, 8, 1
        .asciz  "Fix"
        .quad   0x0123456789abcdef
        .set    absolute_value, 0x1234
        .globl  absolute_value
        .comm   common_block, 64, 16
        .section .note.GNU-stack,"",@progbits
