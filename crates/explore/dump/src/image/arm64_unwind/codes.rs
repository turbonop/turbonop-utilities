//! Each unwind code as the instruction it describes: its text, and the
//! encodings that match it.

use turbonop_pe_image::exception::Arm64UnwindCode as Code;

/// What dumpbin shows for one unwind code.
pub(super) struct Op {
    pub(super) text: String,
    /// The encodings that match the code, as (value, mask) (empty: not
    /// checked).
    pub(super) expected: Vec<(u32, u32)>,
    /// Whether the code stands for an instruction (and so moves on to the
    /// next one); markers (`end_c`, custom codes) do not.
    pub(super) instruction: bool,
}

impl Op {
    fn new(text: String, expected: Vec<u32>) -> Self {
        Self {
            text,
            expected: expected.into_iter().map(|e| (e, u32::MAX)).collect(),
            instruction: true,
        }
    }

    fn unchecked(text: &str) -> Self {
        Self::new(text.to_string(), Vec::new())
    }

    fn marker(text: String) -> Self {
        Self {
            text,
            expected: Vec::new(),
            instruction: false,
        }
    }
}

/// A mnemonic and its operands, in the unwind listing's columns.
fn asm(mnemonic: &str, operands: &str) -> String {
    format!("{mnemonic:<6}{operands}")
}

fn xreg(n: u32) -> String {
    match n {
        29 => "fp".into(),
        30 => "lr".into(),
        31 => "sp".into(),
        _ => format!("x{n}"),
    }
}

const SP: u32 = 31;

/// Load/store pair encodings: signed offset, pre-index, post-index.
#[derive(Clone, Copy)]
enum Class {
    X,
    D,
    Q,
}

impl Class {
    fn size(self) -> u32 {
        match self {
            Class::Q => 16,
            _ => 8,
        }
    }

    fn prefix(self) -> char {
        match self {
            Class::X => 'x',
            Class::D => 'd',
            Class::Q => 'q',
        }
    }

    fn name(self, n: u32) -> String {
        match self {
            Class::X => xreg(n),
            _ => format!("{}{n}", self.prefix()),
        }
    }

    /// `stp`/`ldp` base opcodes: (store offset, store pre-index, load
    /// offset, load post-index).
    fn pair_ops(self) -> [u32; 4] {
        match self {
            Class::X => [0xA900_0000, 0xA980_0000, 0xA940_0000, 0xA8C0_0000],
            Class::D => [0x6D00_0000, 0x6D80_0000, 0x6D40_0000, 0x6CC0_0000],
            Class::Q => [0xAD00_0000, 0xAD80_0000, 0xAD40_0000, 0xACC0_0000],
        }
    }

    /// `str`/`ldr`: (store unsigned offset, store pre-index, load unsigned
    /// offset, load post-index).
    fn single_ops(self) -> [u32; 4] {
        match self {
            Class::X => [0xF900_0000, 0xF800_0C00, 0xF940_0000, 0xF840_0400],
            Class::D => [0xFD00_0000, 0xFC00_0C00, 0xFD40_0000, 0xFC40_0400],
            Class::Q => [0x3D80_0000, 0x3C80_0C00, 0x3DC0_0000, 0x3CC0_0400],
        }
    }
}

/// A register save: `count` (1 or 2) registers of `class` from `reg`, at
/// `offset` from sp, or with `writeback`, at sp after moving it down by
/// `offset` (prolog) or up by it (epilog).
#[derive(Clone, Copy)]
struct Save {
    class: Class,
    reg: u32,
    /// The second register of a pair, when it is not `reg + 1` (`lr`).
    second: Option<u32>,
    pair: bool,
    offset: u32,
    writeback: bool,
}

impl Save {
    fn op(self, epilog: bool) -> Op {
        let c = self.class;
        let regs = if self.pair {
            let second = self.second.unwrap_or(self.reg + 1);
            format!("{},{}", c.name(self.reg), c.name(second))
        } else {
            c.name(self.reg)
        };
        let mnemonic = match (self.pair, epilog) {
            (true, false) => "stp",
            (true, true) => "ldp",
            (false, false) => "str",
            (false, true) => "ldr",
        };
        let addr = match (self.writeback, epilog) {
            (false, _) => format!("[sp,#0x{:X}]", self.offset),
            (true, false) => format!("[sp,#-0x{:X}]!", self.offset),
            (true, true) => format!("[sp],#0x{:X}", self.offset),
        };
        let rt = self.reg;
        let encoding = if self.pair {
            let rt2 = self.second.unwrap_or(rt + 1);
            let ops = c.pair_ops();
            let scale = c.size();
            let (base, imm) = match (self.writeback, epilog) {
                (false, false) => (ops[0], self.offset / scale),
                (true, false) => (ops[1], (self.offset / scale).wrapping_neg()),
                (false, true) => (ops[2], self.offset / scale),
                (true, true) => (ops[3], self.offset / scale),
            };
            base | (imm & 0x7F) << 15 | rt2 << 10 | SP << 5 | rt
        } else {
            let ops = c.single_ops();
            match (self.writeback, epilog) {
                (false, false) => ops[0] | (self.offset / c.size()) << 10 | SP << 5 | rt,
                (true, false) => ops[1] | (self.offset.wrapping_neg() & 0x1FF) << 12 | SP << 5 | rt,
                (false, true) => ops[2] | (self.offset / c.size()) << 10 | SP << 5 | rt,
                (true, true) => ops[3] | (self.offset & 0x1FF) << 12 | SP << 5 | rt,
            }
        };
        Op::new(asm(mnemonic, &format!("{regs},{addr}")), vec![encoding])
    }

    /// The save that a `save_next` after this one stands for.
    fn next(self, steps: u32) -> Self {
        let stride = 2 * self.class.size();
        Self {
            reg: self.reg + 2 * steps,
            offset: if self.writeback { 0 } else { self.offset } + stride * steps,
            writeback: false,
            ..self
        }
    }
}

fn save(class: Class, reg: u32, pair: bool, offset: u32, writeback: bool) -> Save {
    Save {
        class,
        reg,
        second: None,
        pair,
        offset,
        writeback,
    }
}

/// The register save a code stands for, if it is one.
fn as_save(code: &Code) -> Option<Save> {
    let reg = |r: u8| u32::from(r);
    Some(match *code {
        Code::SaveR19R20X { offset } => save(Class::X, 19, true, offset, true),
        Code::SaveFpLr { offset } => save(Class::X, 29, true, offset, false),
        Code::SaveFpLrX { offset } => save(Class::X, 29, true, offset, true),
        Code::SaveRegp { reg: r, offset } => save(Class::X, 19 + reg(r), true, offset, false),
        Code::SaveRegpX { reg: r, offset } => save(Class::X, 19 + reg(r), true, offset, true),
        Code::SaveReg { reg: r, offset } => save(Class::X, 19 + reg(r), false, offset, false),
        Code::SaveRegX { reg: r, offset } => save(Class::X, 19 + reg(r), false, offset, true),
        Code::SaveLrpair { reg: r, offset } => Save {
            second: Some(30),
            ..save(Class::X, 19 + 2 * reg(r), true, offset, false)
        },
        Code::SaveFregp { reg: r, offset } => save(Class::D, 8 + reg(r), true, offset, false),
        Code::SaveFregpX { reg: r, offset } => save(Class::D, 8 + reg(r), true, offset, true),
        Code::SaveFreg { reg: r, offset } => save(Class::D, 8 + reg(r), false, offset, false),
        Code::SaveFregX { reg: r, offset } => save(Class::D, 8 + reg(r), false, offset, true),
        Code::SaveAnyReg { raw } => {
            // 0pxrrrrr ffoooooo: pair, writeback, register; class, offset.
            let pair = raw & 0x4000 != 0;
            let writeback = raw & 0x2000 != 0;
            let reg = u32::from(raw >> 8 & 0x1F);
            let class = match raw >> 6 & 3 {
                0 => Class::X,
                1 => Class::D,
                2 => Class::Q,
                _ => return None,
            };
            let o = u32::from(raw & 0x3F);
            let offset = if writeback {
                (o + 1) * 16
            } else if pair || matches!(class, Class::Q) {
                o * 16
            } else {
                o * 8
            };
            save(class, reg, pair, offset, writeback)
        }
        _ => return None,
    })
}

/// `sub sp, sp, #size` (prolog) or `add sp, sp, #size` (epilog).
fn alloc(size: u32, epilog: bool, large: bool) -> Op {
    let text = if large {
        asm(
            if epilog { "add" } else { "sub" },
            &format!("sp,sp,Xm   ; Xm = 0x{size:X}"),
        )
    } else {
        asm(
            if epilog { "add" } else { "sub" },
            &format!("sp,sp,#0x{size:X}"),
        )
    };
    let expected = match (epilog, size < 0x1000) {
        // Small allocations may also be a `stp x0, x0, [sp, #-size]!`
        // (the GS cookie push).
        (false, true) => vec![
            0xD100_03FF | size << 10,
            0xA980_03E0 | ((size / 8).wrapping_neg() & 0x7F) << 15,
        ],
        (true, true) => vec![0x9100_03FF | size << 10],
        // dumpbin expects `add sp, sp, w0, uxtw #4`, not the
        // `add sp, sp, x15, lsl #4` compilers emit.
        (false, false) => vec![0xCB20_53FF],
        (true, false) => vec![0x8B20_53FF],
    };
    let mut op = Op::new(text, expected);
    if let Some(stp) = op.expected.get_mut(1) {
        // Any register pair will do.
        stp.1 = !(0x1F << 10 | 0x1F);
    }
    op
}

/// The ops of a code sequence (in code order). `save_next` codes continue
/// the nearest register save after them in code order (before them in the
/// prolog's execution order).
pub(super) fn ops(codes: &[(usize, Code)], epilog: bool) -> Vec<(Op, Option<String>)> {
    let mut out = Vec::with_capacity(codes.len());
    for (i, (_, code)) in codes.iter().enumerate() {
        let mut error = None;
        let op = match *code {
            Code::AllocS { size } | Code::AllocM { size } => alloc(size, epilog, false),
            Code::AllocL { size } => alloc(size, epilog, true),
            Code::AllocZ { count } => {
                let n = u32::from(count);
                let imm = if epilog { n } else { n.wrapping_neg() };
                Op::new(
                    asm(
                        "addvl",
                        &if epilog {
                            format!("sp,sp,#0x{n:X}")
                        } else {
                            format!("sp,sp,#-0x{n:X}")
                        },
                    ),
                    vec![0x043F_501F | (imm & 0x3F) << 5],
                )
            }
            Code::SetFp => {
                if epilog {
                    Op::unchecked(&asm("mov", "sp,fp"))
                } else {
                    Op::new(asm("mov", "fp,sp"), vec![0x9100_03FD])
                }
            }
            Code::AddFp { offset } => {
                if epilog {
                    Op::unchecked(&asm("sub", &format!("fp,sp,#0x{offset:X}")))
                } else {
                    Op::new(
                        asm("add", &format!("fp,sp,#0x{offset:X}")),
                        vec![0x9100_03FD | offset << 10],
                    )
                }
            }
            Code::Nop => Op::unchecked("nop"),
            Code::End => Op::unchecked("end"),
            Code::EndC => Op::marker("end_c".into()),
            Code::PacSignLr => {
                if epilog {
                    Op::new("autibsp".into(), vec![0xD503_23FF])
                } else {
                    Op::new("pacibsp".into(), vec![0xD503_237F])
                }
            }
            Code::Custom { op } => Op::marker(format!("custom {op:02X}")),
            Code::Reserved { op } => Op::marker(format!("reserved ({op:02X})")),
            Code::SaveNext => {
                let mut steps = 1;
                let mut base = None;
                for (_, later) in &codes[i + 1..] {
                    if matches!(later, Code::SaveNext) {
                        steps += 1;
                        continue;
                    }
                    base = Some(later);
                    break;
                }
                match base.and_then(as_save).filter(|s| s.pair) {
                    Some(s) => {
                        let next = s.next(steps);
                        if next.reg + 1 > 30 {
                            error = Some(format!(
                                "**** too many save_next_pair opcodes; referencing register x{}",
                                next.reg + 1
                            ));
                        }
                        next.op(epilog)
                    }
                    None => {
                        error = Some(match base {
                            Some(_) => {
                                let byte = codes[i + steps as usize].0;
                                format!(
                                    "**** save_next_pair opcode can only follow save_r19r20_x or save_[f]regp[_x], not {byte:02X}"
                                )
                            }
                            None => "**** save_next_pair opcode can only follow saving of register pairs".into(),
                        });
                        Op::unchecked(&asm("stp", "?"))
                    }
                }
            }
            ref other => match as_save(other) {
                Some(s) => s.op(epilog),
                None => Op::marker(String::new()),
            },
        };
        out.push((op, error));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_next_continues_the_pair_before_it() {
        // stp q6,q7,[sp,#-0xA0]! then two save_next codes (prolog order is
        // the reverse of code order).
        let codes = [
            (0, Code::SaveNext),
            (1, Code::SaveNext),
            (2, Code::SaveAnyReg { raw: 0x6689 }),
        ];
        let texts: Vec<String> = ops(&codes, false)
            .into_iter()
            .map(|(o, _)| o.text)
            .collect();
        assert_eq!(
            texts,
            [
                "stp   q10,q11,[sp,#0x40]",
                "stp   q8,q9,[sp,#0x20]",
                "stp   q6,q7,[sp,#-0xA0]!"
            ]
        );
    }
}
