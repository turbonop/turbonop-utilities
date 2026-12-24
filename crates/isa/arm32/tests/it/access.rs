//! Checks what this says each instruction reads and writes against LLVM's
//! descriptions (tests/data/access.txt, by tools/arm32/access_golden.py):
//! every register LLVM says a word writes, or reads, and its loads and
//! stores; and what this says beyond it, by what it is. Where LLVM's
//! description is known to leave something out, or to be another way of
//! saying the same, it's here, and why.

use std::collections::{BTreeMap, BTreeSet};

use turbonop_arm32::{A32, Context, EncodedInstruction, Register, T32};
use turbonop_isa::{Isa, Memory, Registers};

/// A register's parts: a general-purpose one's name; a vector's, its
/// words' (S registers', and as many past them).
fn parts(r: Register, out: &mut BTreeSet<String>) {
    let mut words = |first: u32, count: u32| {
        out.extend((first..first + count).map(|k| format!("V{k:02}")));
    };
    match r {
        Register::R(n) => {
            out.insert(format!("R{n}"));
        }
        Register::S(n) => words(u32::from(n), 1),
        Register::D(n) => words(2 * u32::from(n), 2),
        Register::Q(n) => words(4 * u32::from(n), 4),
        other => {
            out.insert(format!("{other:?}"));
        }
    }
}

/// LLVM's list of registers.
fn llvm(list: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for name in list.split(',').filter(|n| *n != "-") {
        let number = |p: &str| name.strip_prefix(p).and_then(|n| n.parse::<u8>().ok());
        let r = match name {
            "SP" => Register::SP,
            "LR" => Register::LR,
            "PC" => Register::PC,
            "CPSR" | "APSR_NZCV" | "APSR" => Register::Conditions,
            "FPSCR" | "FPSCR_NZCV" | "FPSCR_RM" => Register::Fpscr,
            _ => {
                if let Some(n) = number("R") {
                    Register::R(n)
                } else if let Some(n) = number("S") {
                    Register::S(n)
                } else if let Some(n) = number("D") {
                    Register::D(n)
                } else if let Some(n) = number("Q") {
                    Register::Q(n)
                } else {
                    // (FPEXC, FPSID, SPSR: no register here.)
                    continue;
                }
            }
        };
        parts(r, &mut out);
    }
    out
}

/// What this says a word reads and writes, and whether it loads and
/// stores.
fn ours(thumb: bool, i: &EncodedInstruction) -> (BTreeSet<String>, BTreeSet<String>, bool, bool) {
    fn of<I>(isa: &I, i: &EncodedInstruction) -> (BTreeSet<String>, BTreeSet<String>, bool, bool)
    where
        I: Memory<Register = Register>
            + Isa<EncodedInstruction = EncodedInstruction, Context = Context>,
    {
        let cx = Context::new();
        let (mut reads, mut writes) = (BTreeSet::new(), BTreeSet::new());
        for a in Registers::register_accesses(isa, &cx, i, 0x1000) {
            if a.access.may_read() {
                parts(a.register, &mut reads);
            }
            if a.access.may_write() {
                parts(a.register, &mut writes);
            }
        }
        let (mut loads, mut stores) = (false, false);
        for m in isa.memory_accesses(&cx, i, 0x1000) {
            loads |= m.access.may_read();
            stores |= m.access.may_write();
        }
        (reads, writes, loads, stores)
    }
    if thumb { of(&T32, i) } else { of(&A32, i) }
}

/// Whether a difference is known: `register` (or, of memory, `load` or
/// `store`) that only this (`more`) or only LLVM says `name` (LLVM's
/// `opcode`) reads or writes.
fn known(what: &str, name: &str, opcode: &str, register: &str) -> bool {
    let is = |names: &[&str]| names.iter().any(|n| name.starts_with(n));
    let bits = matches!(
        register,
        "Conditions" | "GreaterOrEqual" | "Saturation" | "Fpscr"
    );
    match what {
        // LLVM says calls and the like read SP so that it stays live; and
        // of a literal's PC, this says it is its memory's base alone.
        "doesn't read" => {
            register == "R13" && is(&["BL", "SVC", "SMC", "HVC"])
                || register == "R15" && (is(&["ADR", "PL", "TB"]) || name.contains("_l_"))
                || register == "R15" && is(&["LD", "ST", "VLD", "VST"])
        }
        "doesn't write" => {
            // (It says ADC sets the flags, whether or not it's ADCS.)
            register == "Conditions" && is(&["ADC", "SBC", "RSC"])
                // (Rt 15 is the flags', here of any status register.)
                || register == "R15" && is(&["VMRS"])
                // (Written back: UNPREDICTABLE.)
                || register == "R15" && is(&["LD", "ST", "VLD", "VST"])
        }
        // What LLVM leaves out: the flags but N, Z, C, and V, and what
        // rounding and the cumulative flags read and write.
        "reads more" | "writes more" if bits && register != "Conditions" => true,
        "reads more" => {
            // (RRX's carry; a condition where there should be none.)
            register == "Conditions" && (name.contains("_r_") || is(&["HVC"]))
                // (VFMAL accumulates.)
                || is(&["VFMAL", "VFMSL"])
                // (The first of the list alone, in LLVM.)
                || opcode.starts_with("VTB")
                || opcode.starts_with("VST")
        }
        "writes more" => {
            is(&["BL_i"]) && register == "R14"
                || is(&["VMRS"]) && register == "Conditions"
                || is(&["RFE"])
                // (Their write-back.)
                || is(&["LDC", "STC"]) || opcode.starts_with("VLD") || opcode.starts_with("VST")
                || opcode == "tLDMIA"
        }
        // LLVM's memory flags are for its scheduler: it says those it
        // doesn't model may do either, that a store exclusive loads, and
        // so on.
        "memory" => {
            is(&[
                "PL", "LDRT", "LDRBT", "LDRHT", "LDRSBT", "LDRSHT", "LDC", "STC", "RFE", "FLDM",
            ]) || is(&[
                "FSTM", "STREX", "STLEX", "LDREX", "MCR", "MRC", "NOP", "SEV", "WF",
            ]) || is(&[
                "UDF", "VMSR", "SEL", "SADD", "SASX", "SSAX", "SSUB", "UADD", "UASX",
            ]) || is(&["USAX", "USUB"])
        }
        _ => false,
    }
}

#[test]
fn agrees_with_llvm() {
    let text = include_str!("../data/access.txt");
    let mut failures: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut count = 0;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let p: Vec<&str> = line.split(' ').collect();
        let (thumb, word, opcode) = (p[0] != "A32", u32::from_str_radix(p[1], 16).unwrap(), p[2]);
        count += 1;
        let i = if thumb {
            let first = if p[0] == "T16" { word } else { word >> 16 };
            turbonop_arm32::decode_t32(first as u16, (p[0] != "T16").then_some(word as u16))
        } else {
            turbonop_arm32::decode_a32(word)
        };
        let i = i.unwrap_or_else(|| panic!("{line}: doesn't decode"));
        let (writes, reads) = (llvm(&p[3][2..]), llvm(&p[4][2..]));
        let (our_reads, our_writes, loads, stores) = ours(thumb, &i);
        let name = i.encoding().name();
        let name = format!(
            "{}_",
            name.split("_A").next().unwrap().split("_T").next().unwrap()
        );
        let mut fail = |what: &str, mut of: Vec<&String>| {
            of.retain(|r| !known(what, &name, opcode, r));
            if !of.is_empty() {
                failures
                    .entry(format!("{what} {name}"))
                    .or_default()
                    .push(format!(
                        "{} ({opcode}) {of:?} {line}",
                        turbonop_arm32::format::format(&i, 0x1000, Default::default())
                    ));
            }
        };
        fail("doesn't write", writes.difference(&our_writes).collect());
        fail("doesn't read", reads.difference(&our_reads).collect());
        fail("writes more", our_writes.difference(&writes).collect());
        fail("reads more", our_reads.difference(&reads).collect());
        let (load, store) = (p[5].contains("load"), p[5].contains("store"));
        if (load, store) != (loads, stores) {
            let s = format!("ours {loads} {stores}");
            fail("memory", vec![&s]);
        }
    }
    assert!(count > 6_000, "the golden file is too small");
    let mut report = String::new();
    for (what, of) in &failures {
        report.push_str(&format!("{what}: {} (e.g. {})\n", of.len(), of[0]));
    }
    assert!(failures.is_empty(), "{count} words:\n{report}");
}
