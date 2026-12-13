; Reserves the address range of the original thereap.exe image
; (0x401000-0x5B5000) inside this executable.
; The executable is linked at base 0x400000, and ".text$000" sorts before
; every other contribution to .text, so this block starts at 0x401000.
; runtime.cpp checks the address at startup.
.386
.model flat

PUBLIC _g_guestArea

GUEST_AREA SEGMENT PAGE PUBLIC 'CODE' ALIAS(".text$000")
_g_guestArea LABEL BYTE
    db 1B4000h dup (0)
GUEST_AREA ENDS

END
