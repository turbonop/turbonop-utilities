; Where x86's thread environment block holds the thread-local storage array:
; an absolute symbol, as the C runtime's tlssup gives it. The assembler's
; object is a member of library.lib.
.386
.model flat
public __tls_array
__tls_array equ 2Ch
end
