//! What instructions compute, their operands, and their memory, against
//! LLVM's text of the golden file (its addresses) and by hand (the rest:
//! the words are llvm-mc's, of the text beside them).

use std::fmt::Write as _;

use turbonop_arm32::{A32, Context, EncodedInstruction, Register, T32};
use turbonop_isa::{
    Assignments, Base, Destination, Isa, Memory, MemoryAccess, Offset, Term, Update, Value,
};

fn register(r: Register) -> String {
    match r {
        Register::R(13) => "sp".into(),
        Register::R(14) => "lr".into(),
        Register::R(15) => "pc".into(),
        r => format!("{r:?}").replace(['(', ')'], "").to_lowercase(),
    }
}

fn memory(m: &MemoryAccess<Register>) -> String {
    let mut s = match m.base {
        Base::Register(r) => format!("[{}", register(r)),
        Base::Pc => "[pc".into(),
        other => format!("[{other:?}"),
    };
    if let Some(i) = m.index {
        let _ = write!(s, " + {} << {}", register(i.register), i.shift);
    }
    if m.displacement != 0 {
        let sign = if m.displacement < 0 { '-' } else { '+' };
        let _ = write!(s, " {sign} {:#x}", m.displacement.unsigned_abs());
    }
    s.push(']');
    match m.update {
        Update::None => {}
        Update::Pre => s.push('!'),
        Update::Post(Offset::Immediate(v)) => {
            let _ = write!(s, " then {v}");
        }
        Update::Post(Offset::Register(r)) => {
            let _ = write!(s, " then {}", register(r));
        }
        Update::Post(_) => s.push_str(" then ?"),
    }
    let _ = write!(s, ":{}", m.size.map_or("?".into(), |n| n.to_string()));
    s
}

fn term(t: &Term<Register>) -> String {
    match t {
        Term::Register(r) => register(*r),
        Term::Constant(v) => format!("{v:#x}"),
        Term::Address(a) => format!("@{a:x}"),
        other => format!("{other:?}"),
    }
}

/// An instruction's assignments, in short.
fn computes(thumb: bool, bytes: &[u8], at: u64) -> String {
    fn of<I>(isa: &I, bytes: &[u8], at: u64) -> String
    where
        I: Assignments<Register = Register>
            + Isa<EncodedInstruction = EncodedInstruction, Context = Context>,
    {
        let cx = Context::new();
        let i = isa.decode(&cx, bytes, at).unwrap();
        let mut all = Vec::new();
        for a in isa.assignments(&cx, &i, at) {
            let to = match a.destination {
                Destination::Register(r) => register(r),
                Destination::Pc => "pc".into(),
                Destination::Memory(m) => memory(&m),
            };
            let value = match a.value {
                Value::Term(t) => term(&t),
                Value::Binary(op, a, b) => format!("{op:?}({}, {})", term(&a), term(&b)),
                Value::Insert {
                    into,
                    value,
                    offset,
                    width,
                } => format!("{} with {} at {offset}:{width}", term(&into), term(&value)),
                Value::AddressOf(m) => format!("&{}", memory(&m)),
                Value::Load(m) => memory(&m),
            };
            let signed = a
                .sign_extended_from
                .map_or(String::new(), |n| format!(" s{n}"));
            all.push(format!("{to} = {value}{signed}"));
        }
        all.join("; ")
    }
    if thumb {
        of(&T32, bytes, at)
    } else {
        of(&A32, bytes, at)
    }
}

#[test]
fn a32_assignments() {
    for (word, text, expected) in [
        (0xE3010234u32, "movw r0, #0x1234", "r0 = 0x1234"),
        (
            0xE3450678,
            "movt r0, #0x5678",
            "r0 = r0 with 0x5678 at 16:16",
        ),
        (0xE3E01000, "mvn r1, #0", "r1 = 0xffffffff"),
        (0xE28F2004, "adr r2, #4", "r2 = @100c"),
        (0xE08F0000, "add r0, pc, r0", "r0 = Add(@1008, r0)"),
        (
            0xE7920100,
            "ldr r0, [r2, r0, lsl #2]",
            "r0 = [r2 + r0 << 2]:4",
        ),
        (0xE59F3008, "ldr r3, [pc, #8]", "r3 = [pc + 0x1010]:4"),
        (
            0xE79F3000,
            "ldr r3, [pc, r0]",
            "r3 = [pc + r0 << 0 + 0x1008]:4",
        ),
        (0xE28D1010, "add r1, sp, #16", "r1 = Add(sp, 0x10)"),
        (0xE24DD020, "sub sp, sp, #32", "sp = Subtract(sp, 0x20)"),
        (0xE2654000, "rsb r4, r5, #0", "r4 = Subtract(0x0, r5)"),
        (0xE3C540FF, "bic r4, r5, #255", "r4 = And(r5, 0xffffff00)"),
        (0xE1A01182, "lsl r1, r2, #3", "r1 = ShiftLeft(r2, 0x3)"),
        (
            0xE0821103,
            "add r1, r2, r3, lsl #2",
            "r1 = &[r2 + r3 << 2]:?",
        ),
        (0xE6EF1072, "uxtb r1, r2", "r1 = And(r2, 0xff)"),
        (0xE15210D3, "ldrsb r1, [r2, #-3]", "r1 = [r2 - 0x3]:1 s8"),
        (
            0xE92D4030,
            "push {r4, r5, lr}",
            "[sp - 0xc]:4 = r4; [sp - 0x8]:4 = r5; [sp - 0x4]:4 = lr",
        ),
        (0xE8BD8010, "pop {r4, pc}", "r4 = [sp]:4; pc = [sp + 0x4]:4"),
        (
            0xE9900006,
            "ldmib r0, {r1, r2}",
            "r1 = [r0 + 0x4]:4; r2 = [r0 + 0x8]:4",
        ),
        (
            0xE0C420D8,
            "ldrd r2, r3, [r4], #8",
            "r2 = [r4]:4; r3 = [r4 + 0x4]:4",
        ),
        (0xE5A21004, "str r1, [r2, #4]!", "[r2 + 0x4]!:4 = r1"),
        (0xEB00003E, "bl #0x100", "lr = @1004"),
        (0xE12FFF33, "blx r3", "pc = r3; lr = @1004"),
        (0x03A00001, "moveq r0, #1", ""),
        (0xE082F000, "add pc, r2, r0", "pc = Add(r2, r0)"),
        (0xE1A0000F, "mov r0, pc", "r0 = @1008"),
        (0xE6110002, "ldr r0, [r1], -r2", "r0 = [r1] then ?:4"),
    ] {
        assert_eq!(
            computes(false, &word.to_le_bytes(), 0x1000),
            expected,
            "{text}"
        );
    }
}

#[test]
fn t32_assignments() {
    for (bytes, text, expected) in [
        (&[0x05u8, 0x20][..], "movs r0, #5", "r0 = 0x5"),
        (&[0x4f, 0xf6, 0xfc, 0x71], "movw r1, #0xfffc", "r1 = 0xfffc"),
        (
            &[0xcf, 0xf6, 0xff, 0x71],
            "movt r1, #0xffff",
            "r1 = r1 with 0xffff at 16:16",
        ),
        (&[0x78, 0x44], "add r0, pc", "r0 = Add(r0, @1006)"),
        (&[0x6f, 0x46], "mov r7, sp", "r7 = sp"),
        (&[0x48, 0x1c], "adds r0, r1, #1", "r0 = Add(r1, 0x1)"),
        (&[0x03, 0x38], "subs r0, #3", "r0 = Subtract(r0, 0x3)"),
        (&[0x04, 0x48], "ldr r0, [pc, #16]", "r0 = [pc + 0x1014]:4"),
        (
            &[0x10, 0xb5],
            "push {r4, lr}",
            "[sp - 0x8]:4 = r4; [sp - 0x4]:4 = lr",
        ),
        (&[0x90, 0x47], "blx r2", "pc = r2; lr = @1005"),
        (
            &[0x51, 0xf8, 0x22, 0x00],
            "ldr.w r0, [r1, r2, lsl #2]",
            "r0 = [r1 + r2 << 2]:4",
        ),
        (
            &[0x20, 0xe9, 0x06, 0x00],
            "stmdb r0!, {r1, r2}",
            "[r0 - 0x8]:4 = r1; [r0 - 0x4]:4 = r2",
        ),
        (&[0x08, 0xb2], "sxth r0, r1", "r0 = r1 s16"),
    ] {
        assert_eq!(computes(true, bytes, 0x1002), expected, "{text}");
    }
}

/// The golden file's addresses, as LLVM writes them, against ours: the
/// base, the index and its shift, the distance, and how the base is
/// written back.
#[test]
fn addresses_agree_with_llvm() {
    let mut count = 0;
    let mut failures = Vec::new();
    for line in include_str!("../data/golden.txt").lines() {
        let Some((code, text)) = line.split_once('\t') else {
            continue;
        };
        let p: Vec<&str> = code.split_whitespace().collect();
        let (Some(&set), Some(Ok(word))) =
            (p.first(), p.get(1).map(|w| u32::from_str_radix(w, 16)))
        else {
            continue;
        };
        let Some((before, rest)) = text.split_once('[') else {
            continue;
        };
        // (A lane's `d1[2]`, before the address, or without one.)
        let rest = if before.ends_with(|c: char| c.is_ascii_digit()) {
            match rest.split_once(", [") {
                Some((_, r)) => r,
                None => continue,
            }
        } else {
            rest
        };
        // (A coprocessor's option in braces.)
        let Some((inside, after)) = rest.split_once(']').filter(|x| !x.1.contains('{')) else {
            continue;
        };
        let at = p.get(2).map_or(0, |a| u64::from_str_radix(a, 16).unwrap());
        let cx = Context::new();
        let m = match set {
            "A32" => {
                let i = A32.decode(&cx, &word.to_le_bytes(), at).unwrap();
                A32.memory_accesses(&cx, &i, at).next()
            }
            _ => {
                let i = if set == "T16" {
                    turbonop_arm32::decode_t32(word as u16, None)
                } else {
                    turbonop_arm32::decode_t32((word >> 16) as u16, Some(word as u16))
                };
                T32.memory_accesses(&cx, &i.unwrap(), at).next()
            }
        };
        let Some(m) = m else {
            failures.push(format!("{line}: no memory"));
            continue;
        };
        // (The PC written back is UNPREDICTABLE: here, as the encoding with
        // no write-back has it.)
        if inside.starts_with("pc") && !after.is_empty() {
            continue;
        }
        // What LLVM's text says, as `memory` writes ours.
        let mut parts = inside.split(", ");
        let base = parts.next().unwrap().split(':').next().unwrap();
        let pc = (at + if set == "A32" { 8 } else { 4 }) & !3;
        let constant = |s: &str| {
            let s = s.trim_start_matches('#');
            s.parse::<i64>().unwrap()
        };
        let mut expected = format!("[{base}");
        let mut displacement = if base == "pc" { pc as i64 } else { 0 };
        let mut known = true;
        if let Some(offset) = parts.next() {
            let shift = parts.next();
            if offset.starts_with('#') {
                displacement += constant(offset);
            } else if let Some(shift) = shift.filter(|s| !s.starts_with("lsl")) {
                known = false;
                let _ = shift;
            } else {
                known = !offset.starts_with('-');
                let n = shift.map_or(0, |s| constant(s.trim_start_matches("lsl ")));
                let _ = write!(expected, " + {offset} << {n}");
            }
        }
        if !known {
            expected = "[Unknown".into();
            displacement = 0;
        }
        if base == "pc" {
            displacement &= 0xFFFF_FFFF;
        }
        if displacement != 0 {
            let sign = if displacement < 0 { '-' } else { '+' };
            let _ = write!(expected, " {sign} {:#x}", displacement.unsigned_abs());
        }
        expected.push(']');
        if after.starts_with('!') && before.starts_with('v') && !before.starts_with("vldr") {
            let _ = write!(expected, " then {}", m.size.unwrap());
        } else if after.starts_with('!') {
            if known {
                expected.push('!');
            }
        } else if let Some(by) = after.strip_prefix(", ") {
            if by.starts_with('#') {
                let _ = write!(expected, " then {}", constant(by));
            } else if by.starts_with('-') || by.contains(", ") {
                expected.push_str(" then ?");
            } else {
                let _ = write!(expected, " then {by}");
            }
        }
        count += 1;
        let ours = memory(&m);
        let ours = ours.rsplit_once(':').unwrap().0;
        if ours != expected {
            failures.push(format!("{line}: {ours}, not {expected}"));
        }
    }
    assert!(count > 1_000, "{count}");
    assert!(
        failures.is_empty(),
        "{} of {count}:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
