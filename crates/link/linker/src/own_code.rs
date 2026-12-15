//! The code the linker makes itself, for each machine: an import's thunk,
//! and a delay-loaded import's thunk and its DLL's tail merge. Each piece
//! is link.exe's, byte for byte: its bytes, and the references in it, which
//! are relocated (and listed) as an object's are.

use crate::config::Machine;
use turbonop_coff::relocation::{amd64, arm64, i386};

/// What a reference in the linker's own code is to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Referent {
    /// The import's address table entry.
    Slot,
    /// The tail merge of the import's DLL.
    TailMerge,
    /// The DLL's delay-load descriptor.
    Descriptor,
    /// The delay-load helper (delayimp.lib's `__delayLoadHelper2`).
    Helper,
}

/// A reference in the linker's own code: where, its relocation type, and
/// what it's to.
#[derive(Clone, Copy, Debug)]
pub struct Reference {
    pub at: u32,
    pub kind: u16,
    pub to: Referent,
}

const fn reference(at: u32, kind: u16, to: Referent) -> Reference {
    Reference { at, kind, to }
}

/// A piece of the linker's own code: its references' fields are zeros.
#[derive(Debug)]
pub struct Code {
    pub bytes: &'static [u8],
    pub align: u32,
    pub references: &'static [Reference],
}

impl Code {
    pub fn size(&self) -> u32 {
        crate::n32(self.bytes.len())
    }

    /// Where it holds addresses that move with the image, if it does
    /// (x86's does), in order: all pointers' size.
    pub fn addresses(&self, machine: Machine) -> impl Iterator<Item = u32> {
        let address = machine.relocation_types().pointer();
        let references = self.references.iter();
        references.filter_map(move |r| (r.kind == address).then_some(r.at))
    }
}

/// How a tail merge unwinds.
#[derive(Debug)]
pub enum Unwind {
    /// The machine has no function table.
    None,
    /// The function table's entry is the code's start, its end (`covers`
    /// bytes on), and its unwind data's address.
    Data { covers: u32, data: &'static [u8] },
    /// The entry is the code's start and its unwind data, packed.
    Packed(u32),
}

/// A machine's.
#[derive(Debug)]
pub struct OwnCode {
    /// An import's thunk: a jump to what its address table entry holds.
    pub thunk: Code,
    /// A delay-loaded import's `__imp_load_`: its address table entry's
    /// address to a register, then a jump to its DLL's tail merge.
    pub delay_thunk: Code,
    /// A delay-loaded DLL's `__tailMerge_<dll>`: the registers with
    /// arguments saved, the helper called with the DLL's descriptor and the
    /// entry's address, the registers restored, then a jump to what it
    /// returned.
    pub tail_merge: Code,
    /// The tail merge's.
    pub unwind: Unwind,
}

impl OwnCode {
    pub const fn of(machine: Machine) -> &'static OwnCode {
        match machine {
            Machine::X64 => &X64,
            Machine::X86 => &X86,
            Machine::Arm64 => &ARM64,
        }
    }
}

use Referent::{Descriptor, Helper, Slot, TailMerge};

static X64: OwnCode = OwnCode {
    thunk: Code {
        bytes: &[0xFF, 0x25, 0, 0, 0, 0], // jmp [rip + slot]
        align: 1,
        references: &[reference(2, amd64::REL32, Slot)],
    },
    delay_thunk: Code {
        bytes: &[
            0x48, 0x8D, 0x05, 0, 0, 0, 0, // lea rax, [rip + slot]
            0xE9, 0, 0, 0, 0, // jmp tail merge
        ],
        align: 1,
        references: &[
            reference(3, amd64::REL32, Slot),
            reference(8, amd64::REL32, TailMerge),
        ],
    },
    tail_merge: Code {
        bytes: &[
            0x48, 0x89, 0x4C, 0x24, 0x08, // mov [rsp+8], rcx
            0x48, 0x89, 0x54, 0x24, 0x10, // mov [rsp+10h], rdx
            0x4C, 0x89, 0x44, 0x24, 0x18, // mov [rsp+18h], r8
            0x4C, 0x89, 0x4C, 0x24, 0x20, // mov [rsp+20h], r9
            0x48, 0x83, 0xEC, 0x68, // sub rsp, 68h
            0x66, 0x0F, 0x7F, 0x44, 0x24, 0x20, // movdqa [rsp+20h], xmm0
            0x66, 0x0F, 0x7F, 0x4C, 0x24, 0x30, // movdqa [rsp+30h], xmm1
            0x66, 0x0F, 0x7F, 0x54, 0x24, 0x40, // movdqa [rsp+40h], xmm2
            0x66, 0x0F, 0x7F, 0x5C, 0x24, 0x50, // movdqa [rsp+50h], xmm3
            0x48, 0x8B, 0xD0, // mov rdx, rax
            0x48, 0x8D, 0x0D, 0, 0, 0, 0, // lea rcx, [rip + descriptor]
            0xE8, 0, 0, 0, 0, // call __delayLoadHelper2
            0x66, 0x0F, 0x6F, 0x44, 0x24, 0x20, // movdqa xmm0, [rsp+20h]
            0x66, 0x0F, 0x6F, 0x4C, 0x24, 0x30, // movdqa xmm1, [rsp+30h]
            0x66, 0x0F, 0x6F, 0x54, 0x24, 0x40, // movdqa xmm2, [rsp+40h]
            0x66, 0x0F, 0x6F, 0x5C, 0x24, 0x50, // movdqa xmm3, [rsp+50h]
            0x48, 0x8B, 0x4C, 0x24, 0x70, // mov rcx, [rsp+70h]
            0x48, 0x8B, 0x54, 0x24, 0x78, // mov rdx, [rsp+78h]
            0x4C, 0x8B, 0x84, 0x24, 0x80, 0, 0, 0, // mov r8, [rsp+80h]
            0x4C, 0x8B, 0x8C, 0x24, 0x88, 0, 0, 0, // mov r9, [rsp+88h]
            0x48, 0x83, 0xC4, 0x68, // add rsp, 68h
            0xEB, 0x00, // jmp $+2
            0xFF, 0xE0, // jmp rax
        ],
        align: 1,
        references: &[
            reference(0x36, amd64::REL32, Descriptor),
            reference(0x3B, amd64::REL32, Helper),
        ],
    },
    unwind: Unwind::Data {
        // (All but `jmp rax`.)
        covers: 0x77,
        // A 0x18-byte prologue that allocates 0x68 bytes (`sub rsp, 68h`).
        data: &[0x01, 0x18, 0x01, 0x00, 0x18, 0xC2, 0x00, 0x00],
    },
};

static X86: OwnCode = OwnCode {
    thunk: Code {
        bytes: &[0xFF, 0x25, 0, 0, 0, 0], // jmp [slot]
        align: 1,
        references: &[reference(2, i386::DIR32, Slot)],
    },
    delay_thunk: Code {
        bytes: &[
            0xB8, 0, 0, 0, 0, // mov eax, slot
            0xE9, 0, 0, 0, 0, // jmp tail merge
        ],
        align: 1,
        references: &[
            reference(1, i386::DIR32, Slot),
            reference(6, i386::REL32, TailMerge),
        ],
    },
    tail_merge: Code {
        bytes: &[
            0x51, // push ecx
            0x52, // push edx
            0x50, // push eax
            0x68, 0, 0, 0, 0, // push descriptor
            0xE8, 0, 0, 0, 0,    // call ___delayLoadHelper2@8
            0x5A, // pop edx
            0x59, // pop ecx
            0xFF, 0xE0, // jmp eax
        ],
        align: 1,
        references: &[
            reference(4, i386::DIR32, Descriptor),
            reference(9, i386::REL32, Helper),
        ],
    },
    unwind: Unwind::None,
};

static ARM64: OwnCode = OwnCode {
    thunk: Code {
        bytes: &instructions::<3, 12>([
            0x9000_0010, // adrp x16, slot
            0xF940_0210, // ldr x16, [x16, slot's offset]
            0xD61F_0200, // br x16
        ]),
        align: 4,
        references: &[
            reference(0, arm64::PAGEBASE_REL21, Slot),
            reference(4, arm64::PAGEOFFSET_12L, Slot),
        ],
    },
    delay_thunk: Code {
        bytes: &instructions::<3, 12>([
            0x9000_0011, // adrp x17, slot
            0x9100_0231, // add x17, x17, slot's offset
            0x1400_0000, // b tail merge
        ]),
        align: 4,
        references: &[
            reference(0, arm64::PAGEBASE_REL21, Slot),
            reference(4, arm64::PAGEOFFSET_12A, Slot),
            reference(8, arm64::BRANCH26, TailMerge),
        ],
    },
    tail_merge: Code {
        bytes: &instructions::<27, 108>([
            0xA9B2_7BFD, // stp fp, lr, [sp, #-0xE0]!
            0x9100_03FD, // mov fp, sp
            0xA901_07E0, // stp x0, x1, [sp, #0x10]
            0xA902_0FE2, // stp x2, x3, [sp, #0x20]
            0xA903_17E4, // stp x4, x5, [sp, #0x30]
            0xA904_1FE6, // stp x6, x7, [sp, #0x40]
            0xF900_2BE8, // str x8, [sp, #0x50]
            0xAD03_07E0, // stp q0, q1, [sp, #0x60]
            0xAD04_0FE2, // stp q2, q3, [sp, #0x80]
            0xAD05_17E4, // stp q4, q5, [sp, #0xA0]
            0xAD06_1FE6, // stp q6, q7, [sp, #0xC0]
            0xAA11_03E1, // mov x1, x17
            0x9000_0000, // adrp x0, descriptor
            0x9100_0000, // add x0, x0, descriptor's offset
            0x9400_0000, // bl __delayLoadHelper2
            0xAA00_03F0, // mov x16, x0
            0xAD46_1FE6, // ldp q6, q7, [sp, #0xC0]
            0xAD45_17E4, // ldp q4, q5, [sp, #0xA0]
            0xAD44_0FE2, // ldp q2, q3, [sp, #0x80]
            0xAD43_07E0, // ldp q0, q1, [sp, #0x60]
            0xF940_2BE8, // ldr x8, [sp, #0x50]
            0xA944_1FE6, // ldp x6, x7, [sp, #0x40]
            0xA943_17E4, // ldp x4, x5, [sp, #0x30]
            0xA942_0FE2, // ldp x2, x3, [sp, #0x20]
            0xA941_07E0, // ldp x0, x1, [sp, #0x10]
            0xA8CE_7BFD, // ldp fp, lr, [sp], #0xE0
            0xD61F_0200, // br x16
        ]),
        align: 4,
        references: &[
            reference(0x30, arm64::PAGEBASE_REL21, Descriptor),
            reference(0x34, arm64::PAGEOFFSET_12A, Descriptor),
            reference(0x38, arm64::BRANCH26, Helper),
        ],
    },
    // A 0x6C-byte function with a 0xE0-byte frame, fp and lr saved.
    unwind: Unwind::Packed(0x0760_006D),
};

/// ARM64 instructions' bytes.
const fn instructions<const N: usize, const BYTES: usize>(words: [u32; N]) -> [u8; BYTES] {
    assert!(BYTES == 4 * N);
    let mut bytes = [0; BYTES];
    let mut i = 0;
    while i < BYTES {
        bytes[i] = words[i / 4].to_le_bytes()[i % 4];
        i += 1;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_coff::relocation::Types;

    const MACHINES: [Machine; 3] = [Machine::X64, Machine::X86, Machine::Arm64];

    /// Each reference is in its code, after the one before, and (x64's and
    /// x86's, whose fields are whole) at zeros.
    #[test]
    fn references_are_in_their_code() {
        for machine in MACHINES {
            let own = OwnCode::of(machine);
            for code in [&own.thunk, &own.delay_thunk, &own.tail_merge] {
                assert!(!code.references.is_empty());
                assert!(code.references.is_sorted_by(|a, b| a.at + 4 <= b.at));
                for r in code.references {
                    let field = &code.bytes[r.at as usize..][..4];
                    if machine.is_arm64() {
                        assert_eq!(r.at % 4, 0);
                    } else {
                        assert_eq!(field, [0; 4], "{machine:?} {:#x}", r.at);
                    }
                }
            }
        }
    }

    // The pieces' instructions, each reference at zeros: to the next
    // instruction (x64's, and x86's calls and jumps), or to 0.
    const X64_TEXT: [&str; 3] = [
        "\
jmp qword ptr [0000000000000006h]",
        "\
lea rax,[0000000000000007h]
jmp 000000000000000C",
        "\
mov qword ptr [rsp+8],rcx
mov qword ptr [rsp+10h],rdx
mov qword ptr [rsp+18h],r8
mov qword ptr [rsp+20h],r9
sub rsp,68h
movdqa xmmword ptr [rsp+20h],xmm0
movdqa xmmword ptr [rsp+30h],xmm1
movdqa xmmword ptr [rsp+40h],xmm2
movdqa xmmword ptr [rsp+50h],xmm3
mov rdx,rax
lea rcx,[000000000000003Ah]
call 000000000000003F
movdqa xmm0,xmmword ptr [rsp+20h]
movdqa xmm1,xmmword ptr [rsp+30h]
movdqa xmm2,xmmword ptr [rsp+40h]
movdqa xmm3,xmmword ptr [rsp+50h]
mov rcx,qword ptr [rsp+70h]
mov rdx,qword ptr [rsp+78h]
mov r8,qword ptr [rsp+0000000000000080h]
mov r9,qword ptr [rsp+0000000000000088h]
add rsp,68h
jmp 0000000000000077
jmp rax",
    ];

    const X86_TEXT: [&str; 3] = [
        "\
jmp dword ptr ds:[00000000h]",
        "\
mov eax,0
jmp 0000000A",
        "\
push ecx
push edx
push eax
push 0
call 0000000D
pop edx
pop ecx
jmp eax",
    ];

    const ARM64_TEXT: [&str; 3] = [
        "\
adrp xip0,0000000000000000
ldr xip0,[xip0]
br xip0",
        "\
adrp xip1,0000000000000000
add xip1,xip1,#0
b 0000000000000008",
        "\
stp fp,lr,[sp,#-0xE0]!
mov fp,sp
stp x0,x1,[sp,#0x10]
stp x2,x3,[sp,#0x20]
stp x4,x5,[sp,#0x30]
stp x6,x7,[sp,#0x40]
str x8,[sp,#0x50]
stp q0,q1,[sp,#0x60]
stp q2,q3,[sp,#0x80]
stp q4,q5,[sp,#0xA0]
stp q6,q7,[sp,#0xC0]
mov x1,xip1
adrp x0,0000000000000000
add x0,x0,#0
bl 0000000000000038
mov xip0,x0
ldp q6,q7,[sp,#0xC0]
ldp q4,q5,[sp,#0xA0]
ldp q2,q3,[sp,#0x80]
ldp q0,q1,[sp,#0x60]
ldr x8,[sp,#0x50]
ldp x6,x7,[sp,#0x40]
ldp x4,x5,[sp,#0x30]
ldp x2,x3,[sp,#0x20]
ldp x0,x1,[sp,#0x10]
ldp fp,lr,[sp],#0xE0
br xip0",
    ];

    /// `bytes`' instructions as text, one a line, each reference's address
    /// as if the code were at 0.
    fn disassembled<I: turbonop_isa::Format>(isa: &I, bytes: &[u8]) -> String {
        let context = isa.context(bytes, 0);
        let mut lines = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let i = isa.decode(&context, &bytes[at..], at as u64);
            let i = i.unwrap_or_else(|_| panic!("{at:#x}: no instruction"));
            let mut line = String::new();
            isa.format(
                &context,
                &i,
                at as u64,
                I::Syntax::default(),
                &turbonop_isa::Unnamed,
                &mut line,
            );
            let words: Vec<&str> = line.split_whitespace().collect();
            lines.push(words.join(" "));
            at += I::len(&i);
        }
        lines.join("\n")
    }

    /// Each piece is the instructions it should be.
    #[test]
    fn each_piece_is_its_instructions() {
        use turbonop_x86::{Mode, X86};
        for machine in MACHINES {
            let own = OwnCode::of(machine);
            let text = [&own.thunk, &own.delay_thunk, &own.tail_merge].map(|code| match machine {
                Machine::X64 => disassembled(&X86::with_default_features(Mode::Bits64), code.bytes),
                Machine::X86 => disassembled(&X86::with_default_features(Mode::Bits32), code.bytes),
                Machine::Arm64 => disassembled(&turbonop_arm64::Arm64, code.bytes),
            });
            let expected = match machine {
                Machine::X64 => X64_TEXT,
                Machine::X86 => X86_TEXT,
                Machine::Arm64 => ARM64_TEXT,
            };
            assert_eq!(text, expected, "{machine:?}");
        }
    }

    /// Only x86's code holds addresses.
    #[test]
    fn addresses_are_x86s() {
        for machine in MACHINES {
            let own = OwnCode::of(machine);
            let at = [&own.thunk, &own.delay_thunk, &own.tail_merge]
                .map(|code| code.addresses(machine).collect::<Vec<_>>());
            let expected: [&[u32]; 3] = if machine.relocation_types() == Types::I386 {
                [&[2], &[1], &[4]]
            } else {
                [&[], &[], &[]]
            };
            assert_eq!(at, expected, "{machine:?}");
        }
    }

    /// The unwind data is of the code it's with: ARM64's packed form has the
    /// length in words from bit 2 (a quarter of the bytes).
    #[test]
    fn unwind_data_fits_its_code() {
        for machine in MACHINES {
            let own = OwnCode::of(machine);
            match own.unwind {
                Unwind::None => assert!(machine.is_x86()),
                Unwind::Data { covers, .. } => assert_eq!(covers + 2, own.tail_merge.size()),
                Unwind::Packed(data) => {
                    assert_eq!((data >> 2 & 0x7FF) * 4, own.tail_merge.size());
                }
            }
        }
    }
}
