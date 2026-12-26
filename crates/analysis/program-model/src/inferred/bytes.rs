//! What code's bytes say without its being decoded whole: the padding it
//! ends with, and where 32-bit ARM's branches change its instruction set.

/// Whether what 32-bit ARM's branch or call that `code` begins with (T32's
/// or A32's, its words `big`-endian) goes to is T32, if the instruction
/// says: `BLX` with an address goes to the other set, any other with an
/// address to its own; one with a register, to what that says.
pub(super) fn arm_branch_to(code: &[u8], t32: bool, big: bool) -> Option<bool> {
    let half = |at: usize| {
        let b = *code.get(at..)?.first_chunk::<2>()?;
        Some(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    if t32 {
        let first = half(0)?;
        return match first >> 11 {
            0b11110 => match half(2)? {
                second if second & 0xD000 == 0xC000 => Some(false),
                second => (second & 0x8000 != 0).then_some(true),
            },
            // (`B`, `CBZ`, `CBNZ`.)
            0b11010..=0b11100 => Some(true),
            _ => (first & 0xF500 == 0xB100).then_some(true),
        };
    }
    let (first, second) = (half(0)?, half(2)?);
    let top = if big { first } else { second };
    match (top >> 9 & 7, top >> 12) {
        (0b101, 0xF) => Some(true),
        (0b101, _) => Some(false),
        _ => None,
    }
}

/// How many bytes of padding 32-bit ARM's code `code` ends with, at least: a
/// `nop`, LLVM's linker's trap, or zeros.
pub(super) fn arm_padding(code: &[u8], t32: bool, big: bool) -> Option<usize> {
    let word = |at: usize| -> Option<u32> {
        let b = *code.get(at..)?.first_chunk::<4>()?;
        Some(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let half = |at: usize| -> Option<u16> {
        let b = *code.get(at..)?.first_chunk::<2>()?;
        Some(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    // (Not all there is: a function has an instruction.)
    let at = |n: usize| code.len().checked_sub(n).filter(|&at| at > 0);
    if !t32 {
        // (`nop`, and `mov r0, r0`, as it was before ARMv6K.)
        return matches!(word(at(4)?)?, 0 | 0xE320_F000 | 0xE1A0_0000 | 0xD4D4_D4D4).then_some(4);
    }
    // (Not the second half of an instruction of four bytes.)
    let whole = |at: usize| at.checked_sub(2).and_then(half).is_none_or(|h| h < 0xE800);
    let last = at(2)?;
    match half(last)? {
        0 | 0xD4D4 => Some(2),
        0xBF00 if whole(last) => Some(2),
        // (`nop.w`)
        0x8000 if half(last.checked_sub(2)?)? == 0xF3AF => at(4).map(|_| 4),
        _ => None,
    }
}

/// How much of x86 code `code` is before the zeros it is padded with at the
/// end. (A few can be an instruction's: the last of a call's or a jump's
/// offset, or of what a return takes off the stack.)
pub(super) fn before_zeros(code: &[u8]) -> usize {
    let zeros = code.iter().rev().take_while(|&&b| b == 0).count();
    let len = code.len() - zeros;
    if zeros < 4 {
        return code.len();
    }
    let own = match &code[..len] {
        [.., 0xE8 | 0xE9] => 4,
        [.., 0xE8 | 0xE9, _] => 3,
        [.., 0xE8 | 0xE9, _, _] => 2,
        [.., 0xE8 | 0xE9, _, _, _] | [.., 0xC2, _] => 1,
        _ => 0,
    };
    len + own
}

/// Whether x86 code `code` ends with padding after an instruction that
/// doesn't go on to what follows: a return, a jump, or a trap (or
/// anything, before an `int3`).
pub(super) fn ends_before_padding(mut code: &[u8]) -> bool {
    let mut padded = false;
    while let Some(n) = x86_padding(code) {
        if code.last() == Some(&0xCC) {
            return true;
        }
        padded = true;
        code = &code[..code.len() - n];
    }
    padded && leaves(code)
}

/// Whether x86 code `code` may end with an instruction that doesn't go on to
/// what follows, or padding: what is after it may be another function.
pub(super) fn goes_no_further(code: &[u8]) -> bool {
    x86_padding(code).is_some() || code.last() == Some(&0) || leaves(code)
}

/// Where the next thunk is in x86 code `code`, if it is one, padded to eight
/// bytes at most, then another: `jmp [slot]`, an import's; or `jmp function`.
pub(super) fn thunk_after_thunk(code: &[u8]) -> Option<usize> {
    let jump = |code: &[u8]| match code {
        [0xFF, 0x25, _, _, _, _, ..] => Some(6),
        [0xE9, _, _, _, _, ..] => Some(5),
        _ => None,
    };
    let end = jump(code)?;
    let padding = code[end..].iter().take_while(|b| matches!(b, 0x90 | 0xCC));
    let next = end + padding.count();
    (next <= 8 && jump(&code[next..]).is_some()).then_some(next)
}

/// Whether x86 code `code` may end with a return, a jump, or a trap.
fn leaves(code: &[u8]) -> bool {
    matches!(
        code,
        [.., 0xC3]
            | [.., 0xC2, _, _]
            | [.., 0xEB, _]
            | [.., 0xE9, _, _, _, _]
            | [.., 0xFF, 0x25, _, _, _, _]
            | [.., 0x0F, 0x0B]
            | [.., 0xCD, 0x29]
    )
}

/// How many bytes the padding instruction `code` ends with takes: `int3`,
/// or a `nop` of any length (`nop dword [rax + rax + 0]`, with prefixes).
pub(super) fn x86_padding(code: &[u8]) -> Option<usize> {
    let mut n = match code {
        [.., 0xCC] => return Some(1),
        [.., 0x90] => 1,
        [.., 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0] => 8,
        [.., 0x0F, 0x1F, 0x80, 0, 0, 0, 0] => 7,
        [.., 0x0F, 0x1F, 0x44, 0, 0] => 5,
        [.., 0x0F, 0x1F, 0x40, 0] => 4,
        [.., 0x0F, 0x1F, 0] => 3,
        _ => return None,
    };
    while let Some(0x66 | 0x2E) = code
        .len()
        .checked_sub(n + 1)
        .and_then(|i| code.get(i))
        .filter(|_| n < 15)
    {
        n += 1;
    }
    Some(n)
}
