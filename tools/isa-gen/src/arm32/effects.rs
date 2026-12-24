//! What each AArch32 encoding reads, writes, and computes, as the crate's
//! `effects.rs` reads it: its registers' fields and how each is accessed,
//! its memory's addressing form and size, its implicit registers, and the
//! operation it is. From its assembler template and its name: the
//! template's order and names say what an operand is (`<Rd>` is a
//! destination, `<Rn>` a source, `[<Rn>, ...]` a base), and the rules here
//! say which destinations are read too. The crate's `tests/it/access.rs`
//! checks the result against LLVM's own instruction descriptions.

use std::fmt::Write as _;

use super::{Enc, GPRS, Rule, Spec, field, position, template_refs};

/// A register an encoding names.
struct Named {
    what: String,
    /// 1, read; 2, written; 3, both.
    access: u8,
    /// Part of the address (its base or index).
    address: bool,
    fields: Vec<(u32, u32)>,
    /// Its place in the template.
    at: usize,
    display: String,
}

/// Whether `n` starts with one of `prefixes`.
fn any(n: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| n.starts_with(p))
}

/// The mnemonic part of an encoding's name (`VMLA` of `VMLA_s_A1_Q`).
fn mnemonic(e: &Enc) -> &str {
    e.name.split('_').next().unwrap_or(&e.name)
}

/// Whether the vector or floating-point destination is read too: it
/// accumulates, or only part of it is written.
fn accumulates(e: &Enc) -> bool {
    let m = mnemonic(e);
    let n = e.name.as_str();
    any(
        m,
        &[
            "VMLA", "VMLS", "VNMLA", "VNMLS", "VFMA", "VFMS", "VFNMA", "VFNMS", "VQDMLAL",
            "VQDMLSL", "VQRDMLAH", "VQRDMLSH", "VABA", "VPADAL", "VSRA", "VRSRA", "VSLI", "VSRI",
            "VBSL", "VBIT", "VBIF", "VTBX", "VCMLA", "SHA1C", "SHA1M", "SHA1P", "SHA1SU",
            "SHA256", "AESD", "AESE", "VSWP", "VTRN", "VUZP", "VZIP", "VINS",
        ],
    ) || m.ends_with("DOT")
        || m.ends_with("MMLA")
        || any(n, &["VORR_i", "VBIC_i", "VMOV_rs"])
        // (Half precision, into one half of the register.)
        || (any(m, &["VCVTB", "VCVTT"]) && {
            let to = e.asm.split("}.").nth(1).unwrap_or("");
            to.starts_with("F16") || to.starts_with("BF16")
        })
}

/// Whether general-purpose destinations (`<Rd>`, `<RdLo>`, `<RdHi>`) are
/// read too.
fn updates(e: &Enc) -> bool {
    any(
        mnemonic(e),
        &["BFI", "BFC", "MOVT", "SMLAL", "SMLSLD", "UMLAL", "UMAAL"],
    )
}

fn loads(e: &Enc) -> bool {
    let m = mnemonic(e);
    any(m, &["LD", "VLD", "POP", "TBB", "TBH", "RFE", "FLD"])
}

fn stores(e: &Enc) -> bool {
    let m = mnemonic(e);
    any(m, &["ST", "VST", "PUSH", "SRS", "FST"])
}

/// How an operand is accessed.
fn access(e: &Enc, display: &str) -> u8 {
    let m = mnemonic(e);
    match display {
        "<Rd>" | "<RdLo>" | "<RdHi>" => 2 | u8::from(updates(e)),
        "<Rdn>" | "<Rdm>" => 3,
        "<Rt>" | "<Rt2>" => {
            let moved = any(
                &e.name,
                &["MRC", "MRRC", "VMRS", "VMOV_ss", "VMOV_d", "VMOV_sr", "VMOV_h", "VMOV_s_"],
            );
            if loads(e) || moved { 2 } else { 1 }
        }
        "<Sd>" | "<Dd>" | "<Qd>" | "<Dd[x]>" | "<Sdm>" | "<Ddm>" => {
            if stores(e) || any(m, &["VCMP"]) {
                1
            } else if accumulates(e) || display.ends_with("dm>") {
                3
            } else {
                2
            }
        }
        // (Two vectors exchanged.)
        "<Dm>" | "<Qm>" if any(m, &["VSWP", "VTRN", "VUZP", "VZIP"]) => 3,
        // (`VMOV <Sm>, <Sm1>, <Rt>, <Rt2>`, `VMOV <Dm>, <Rt>, <Rt2>`,
        // `VMOV <Sn>, <Rt>`.)
        "<Sm>" | "<Sm1>" | "<Dm>" if any(&e.name, &["VMOV_toss", "VMOV_tod"]) => 2,
        "<Sn>" if any(&e.name, &["VMOV_tos", "VMOV_toh"]) => 2,
        _ => 1,
    }
}

/// The registers an encoding names, in the template's order.
fn registers(e: &Enc, rules: &[Rule]) -> Vec<Named> {
    let n = e.name.as_str();
    let asm = e.asm.as_str();
    let f = |x: &str| field(e, x);
    let mut out: Vec<Named> = Vec::new();
    let bracket = asm.find('[').filter(|_| loads(e) || stores(e) || n.starts_with("PL"));
    let multiple = any(n, &["LDM", "STM", "VLDM", "VSTM", "FLDM", "FSTM", "RFE"]);
    let bits_of = |names: &[String]| -> Vec<(u32, u32)> {
        names
            .iter()
            .filter(|x| *x != "Q")
            .filter_map(|x| f(x))
            .collect()
    };
    let mut push = |what: &str, access: u8, fields: Vec<(u32, u32)>, at: usize, display: &str| {
        let address = display == "<Rn>" && (bracket.is_some_and(|b| at > b) || multiple)
            || display == "<Rm>" && bracket.is_some_and(|b| at > b);
        out.push(Named {
            what: what.into(),
            access,
            address,
            fields,
            at,
            display: display.into(),
        });
    };
    for (display, names) in &e.operands {
        let d = display.as_str();
        let at = position(asm, rules, d);
        let fields = bits_of(names);
        let how = access(e, d);
        let same_as_rt = e
            .operands
            .iter()
            .any(|(x, y)| x == "<Rt>" && y == names && d == "<Rt2>");
        match d {
            "<Rt2>" if same_as_rt => push("Next", how, fields, at, d),
            // (`VMRS APSR_nzcv, FPSCR`, `MRC ..., APSR_nzcv, ...`: 15 is
            // the flags.)
            "<Rt>" if any(n, &["VMRS", "MRC_"]) => push("RegisterOrFlags", how, fields, at, d),
            "<Rdm>" if n == "ADD_SP_r_T1" => push("Register", how, vec![(7, 7), (2, 0)], at, d),
            _ if GPRS.contains(&d) => push("Register", how, fields, at, d),
            // (Lanes of 16 bits are of D0 to D7, or S0 to S15: Vm's low
            // bits, its high one the lane's.)
            "<Sm>" if any(n, &["VFMAL_s", "VFMSL_s"]) => {
                let (vm, m) = (f("Vm").unwrap(), f("M").unwrap());
                push("Single", how, vec![(vm.1 + 2, vm.1), m], at, d);
            }
            "<Dm>" if any(n, &["VFMAL_s", "VFMSL_s", "VFMA_bfs"]) => {
                let vm = f("Vm").unwrap();
                push("Double", how, vec![(vm.1 + 2, vm.1)], at, d);
            }
            "<Dm>" | "<Dm[x]>" if e.operands.iter().any(|x| x.0 == "<index>") || d == "<Dm[x]>" => {
                let vm = f("Vm").unwrap();
                match f("size") {
                    // (As its size says.)
                    Some(size) => push("Scalar", how, vec![size, vm], at, d),
                    None if d == "<Dm>" => push("Double", how, vec![vm], at, d),
                    None => push("Double", how, vec![f("M").unwrap(), vm], at, d),
                }
            }
            "<Sd>" | "<Sn>" | "<Sm>" | "<Sdm>" => push("Single", how, fields, at, d),
            "<Sm1>" => push("SingleNext", how, fields, at, d),
            "<Dd>" | "<Dn>" | "<Dm>" | "<Ddm>" | "<Dd[x]>" | "<Dn[x]>" | "<Dm[x]>" => {
                let fields = fields.into_iter().take(2).collect();
                push("Double", how, fields, at, d);
            }
            "<Qd>" | "<Qn>" | "<Qm>" => push("Quad", how, fields, at, d),
            _ => {}
        }
    }
    let refs = template_refs(asm, rules);
    for (at, r) in &refs {
        let d = r.display.as_str();
        let list = d.starts_with("<registers") || d.ends_with("list>");
        if !list {
            continue;
        }
        let how = if loads(e) { 2 } else { 1 };
        if n.starts_with("VTB") {
            let fields = ["N", "Vn", "len"].iter().filter_map(|x| f(x)).collect();
            push("Table", 1, fields, *at, d);
        } else if any(n, &["VLD1", "VLD2", "VLD3", "VLD4", "VST1", "VST2", "VST3", "VST4"]) {
            let structs = &n[3..4];
            let kind = if n.contains("_m_") {
                "Whole"
            } else if n.contains("_1_") {
                "Lane"
            } else {
                "All"
            };
            let mut fields = vec![f("D").unwrap(), f("Vd").unwrap()];
            match kind {
                "Whole" => fields.push(f("itype").unwrap()),
                "Lane" => fields.extend([f("size").unwrap(), f("index_align").unwrap()]),
                _ => fields.extend([f("size").unwrap(), f("T").unwrap()]),
            }
            // (A lane loaded leaves the others.)
            let how = if kind == "Lane" && how == 2 { 3 } else { how };
            push(&format!("Elements{kind}({structs})"), how, fields, *at, d);
        } else {
            // (The operand's own reading: a list's, by its spec.)
            push("List", how, Vec::new(), *at, d);
        }
    }
    // The stack pointer, by name; an address's base, or a source, or both
    // a destination and one.
    let sp: Vec<usize> = asm.match_indices("SP").map(|x| x.0).collect();
    if any(n, &["PUSH", "POP"]) {
        push("Sp", 3, Vec::new(), usize::MAX, "implicit");
    } else if n.starts_with("SRS") {
        push("Sp", 3, Vec::new(), 0, "SP");
    } else if let Some(&at) = sp.first().filter(|_| !n.starts_with("CSDB")) {
        let how = if sp.len() > 1 { 3 } else { 1 };
        push("Sp", how, Vec::new(), at, "SP");
    }
    for r in &mut out {
        if r.what == "Sp" && (loads(e) || stores(e)) {
            r.address = true;
        }
    }
    out.sort_by_key(|r| r.at);
    out
}

/// An encoding's implicit registers and what else it does: `Flags`'s bits
/// (src/effects.rs).
fn flags(e: &Enc) -> Vec<&'static str> {
    let m = mnemonic(e);
    let n = e.name.as_str();
    let mut out = Vec::new();
    // Condition flags.
    let sets = any(m, &["CMP", "CMN", "TST", "TEQ"])
        || (m.ends_with('S')
            && any(
                m,
                &[
                    "ADCS", "ADDS", "ANDS", "BICS", "EORS", "ORRS", "ORNS", "RSBS", "RSCS", "SBCS",
                    "SUBS", "MOVS", "MVNS", "MULS", "MLAS", "SMLALS", "SMULLS", "UMLALS", "UMULLS",
                ],
            ));
    if sets {
        out.push("SETS_CONDITIONS");
    }
    if e.width == 16
        && e.aliases
            .iter()
            .zip(&e.alias_outside_it)
            .any(|(a, &outside)| outside && a.starts_with(&format!("{m}S")))
    {
        out.push("SETS_CONDITIONS_OUTSIDE_IT");
    }
    if any(m, &["ADC", "SBC", "RSC", "VSEL"]) || e.asm.contains("RRX") {
        out.push("READS_CONDITIONS");
    }
    // Greater-than-or-equal flags: the unsaturated parallel additions.
    let lanes = ["ADD16", "ADD8", "ASX", "SAX", "SUB16", "SUB8"];
    if lanes
        .iter()
        .any(|l| m == format!("S{l}") || m == format!("U{l}"))
    {
        out.push("SETS_GREATER");
    }
    if m == "SEL" {
        out.push("READS_GREATER");
    }
    if any(
        m,
        &[
            "SSAT", "USAT", "SMLABB", "SMLABT", "SMLATB", "SMLATT", "SMLAW", "SMLAD", "SMUAD",
            "SMLSD",
        ],
    ) && !m.starts_with("SMLSLD")
        || matches!(m, "QADD" | "QSUB" | "QDADD" | "QDSUB")
    {
        out.push("MAY_SATURATE");
    }
    // Floating point: its status, and rounding mode.
    if any(m, &["VCMP"]) || n.starts_with("VMSR") {
        out.push("SETS_FP_STATUS");
    }
    if n.starts_with("VMRS") {
        out.push("READS_FP_STATUS");
    }
    if any(m, &["VQ"]) {
        out.push("MAY_SET_FP_STATUS");
    }
    let float = any(
        n,
        &[
            "VADD_f", "VSUB_f", "VMUL_f", "VDIV", "VSQRT", "VFMA", "VFMS", "VFNM", "VMLA_f",
            "VMLS_f", "VNML", "VNMUL", "VCMP", "VCVT", "VJCVT", "VRINT", "VMAX_f", "VMIN_f",
            "VMAXNM", "VMINNM", "VABD_f", "VPADD_f", "VPMAX_f", "VPMIN_f", "VRECPS", "VRSQRTS",
            "VACG", "VCADD", "VCMLA", "VDOT",
        ],
    ) || any(
        n,
        &[
            "VRECPE", "VRSQRTE", "VCEQ", "VCGE", "VCGT", "VCLE", "VCLT", "VMLA_s", "VMLS_s",
            "VMUL_s",
        ],
    );
    if float {
        out.push("FLOATING_POINT");
    }
    // Control.
    if any(m, &["BL"]) {
        out.push("LINKS");
    }
    if any(
        m,
        &[
            "MCR", "MRC", "MRRC", "MSR", "MRS", "CPS", "SETEND", "SETPAN", "SVC", "HVC", "SMC",
            "ERET", "RFE", "SRS", "WF", "SEV", "YIELD", "DBG", "ESB", "TSB", "CLREX", "BXJ", "LDC",
            "STC", "DCPS", "UDF", "BKPT", "HLT", "CLRBHB", "CSDB",
        ],
    ) || any(n, &["VMSR", "VMRS", "LDM_e", "LDM_u", "STM_u"])
    {
        out.push("SYSTEM");
    }
    if any(
        m,
        &["DMB", "DSB", "ISB", "SSBB", "PSSBB", "LDA", "STL", "TSB", "CSDB"],
    ) || m == "SB"
    {
        out.push("BARRIER");
    }
    if any(m, &["LDREX", "STREX", "LDAEX", "STLEX"]) {
        out.push("ATOMIC");
    }
    if any(m, &["RFE", "SRS", "ERET", "SMC", "HVC", "CPS", "SETPAN"])
        || any(n, &["LDM_e", "LDM_u", "STM_u", "MSR_br", "MRS_br"])
    {
        out.push("PRIVILEGED");
    }
    // What a system register's write, or an exception's return, changes
    // isn't all said here.
    if any(m, &["MCR", "MSR", "CPS", "RFE", "SRS", "ERET", "SMC", "HVC", "SETPAN", "BXJ"])
        || any(n, &["LDM_e", "LDM_u", "STM_u", "LDC", "STC"])
    {
        out.push("UNMODELED");
    }
    if n.starts_with("MRS") {
        out.push("READS_CONDITIONS");
    }
    if any(n, &["MSR_i", "MSR_r"]) {
        out.push("SETS_CONDITIONS");
    }
    // The memory's direction and form.
    if loads(e) {
        out.push("LOADS");
    }
    if stores(e) {
        out.push("STORES");
    }
    if e.asm.contains("#-%{") {
        out.push("NEGATIVE");
    }
    let bang = e.asm.contains('!') && !e.asm.contains("{!}");
    if bang || any(n, &["PUSH", "POP"]) {
        out.push("WRITES_BACK");
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The form of an encoding's memory access, and its size in bytes (0:
/// none, or as its registers say).
fn memory(e: &Enc) -> (&'static str, u32) {
    let n = e.name.as_str();
    let m = mnemonic(e);
    let asm = e.asm.as_str();
    if n.starts_with("ADR") || !(loads(e) || stores(e) || n.starts_with("PL")) {
        return ("None", 0);
    }
    if any(n, &["LDM", "STM", "VLDM", "VSTM", "FLDM", "FSTM", "PUSH", "POP"]) {
        return ("Multiple", 0);
    }
    if any(n, &["RFE", "SRS"]) {
        return ("Multiple", 8);
    }
    let size = if n.starts_with("PL") {
        0
    } else if any(n, &["VLDR", "VSTR"]) {
        match n.rsplit('_').next() {
            Some("H") => 2,
            Some("S") => 4,
            _ => 8,
        }
    } else if m.starts_with('V') {
        0
    } else if any(m, &["LDC", "STC"]) {
        4
    } else if m == "TBB" {
        1
    } else if m == "TBH" {
        2
    } else {
        // (LDR, LDRB, LDRSH, LDRD, LDREXB, LDAEXH, LDRHT, ...)
        let rest = m
            .trim_start_matches("LDAEX")
            .trim_start_matches("STLEX")
            .trim_start_matches("LDREX")
            .trim_start_matches("STREX")
            .trim_start_matches("LDR")
            .trim_start_matches("STR")
            .trim_start_matches("LDA")
            .trim_start_matches("STL")
            .trim_start_matches('S')
            .trim_end_matches('T');
        match rest {
            "" => 4,
            "B" => 1,
            "H" => 2,
            "D" => 8,
            _ => panic!("{n}: a size this doesn't know ({rest})"),
        }
    };
    let Some(end) = asm.find(']') else {
        return ("Literal", size);
    };
    let after = &asm[end + 1..];
    let elements = m.starts_with('V') && !any(n, &["VLDR", "VSTR"]);
    let form = if elements && after.starts_with('!') {
        "PostSize"
    } else if after.starts_with('!') {
        "Pre"
    } else if any(m, &["LDC", "STC"]) && after.starts_with(", ") && !after.contains('#') {
        // (`[<Rn>], {option}`: no write-back.)
        "Offset"
    } else if after.contains("%{") {
        "Post"
    } else {
        "Offset"
    };
    (form, size)
}

/// The operation an encoding is, of those `Compute` has.
fn compute(e: &Enc) -> &'static str {
    let n = e.name.as_str();
    let m = mnemonic(e);
    if n.starts_with("ADR") {
        return "Address";
    }
    if n.starts_with("ADD_SP") || n.starts_with("ADDS_SP") {
        return "Add";
    }
    if n.starts_with("SUB_SP") || n.starts_with("SUBS_SP") {
        return "Subtract";
    }
    // (Shifted by a register: no one operation. But a move so is a shift
    // whose amount may be more than the width.)
    if n.contains("_rr_") {
        return "None";
    }
    match m {
        "ADD" | "ADDS" | "ADDW" => "Add",
        "SUB" | "SUBS" | "SUBW" => "Subtract",
        "RSB" | "RSBS" => "ReverseSubtract",
        "AND" | "ANDS" => "And",
        "ORR" | "ORRS" => "Or",
        "EOR" | "EORS" => "Xor",
        "BIC" | "BICS" => "AndNot",
        "ORN" | "ORNS" => "OrNot",
        "MOV" | "MOVS" => "Move",
        "MVN" | "MVNS" => "MoveNot",
        "MOVT" => "MoveTop",
        "MUL" | "MULS" => "Multiply",
        "UXTB" => "ZeroExtend(8)",
        "UXTH" => "ZeroExtend(16)",
        "SXTB" => "SignExtend(8)",
        "SXTH" => "SignExtend(16)",
        "BX" | "BLX" => "Jump",
        "LDR" | "LDRB" | "LDRH" | "LDRD" | "LDRT" | "LDRBT" | "LDRHT" | "LDA" | "LDAB" | "LDAH"
        | "LDREX" | "LDREXB" | "LDREXH" | "LDREXD" | "LDAEX" | "LDAEXB" | "LDAEXH" | "LDAEXD"
        | "POP" => "Load",
        "LDRSB" | "LDRSH" | "LDRSBT" | "LDRSHT" => "LoadSigned",
        "STR" | "STRB" | "STRH" | "STRD" | "STRT" | "STRBT" | "STRHT" | "STL" | "STLB" | "STLH"
        | "PUSH" => "Store",
        _ if any(n, &["LDM_e", "LDM_u", "STM_u"]) => "None",
        "LDM" | "LDMDA" | "LDMDB" | "LDMIB" => "Load",
        "STM" | "STMDA" | "STMDB" | "STMIB" => "Store",
        _ => "None",
    }
}

/// The effects' tables: each distinct one once, and each opcode's.
pub(super) fn write(order: &[&Enc], all: &[Vec<Spec>], rules: &[Rule], out: &mut String) {
    let mut effects: Vec<String> = Vec::new();
    let mut index = Vec::new();
    for (e, specs) in order.iter().zip(all) {
        let registers: Vec<String> = registers(e, rules)
            .iter()
            .map(|r| {
                // (Which operand it is, a shift's amount the shift's; or,
                // named by the text alone, which it comes before.)
                let of = |d: &str| specs.iter().position(|s| s.display == d);
                let operand = of(&r.display)
                    .or_else(|| of("<shift>").filter(|_| r.display == "<Rs>"))
                    .unwrap_or_else(|| specs.iter().filter(|s| s.at < r.at).count());
                let fields: Vec<String> =
                    r.fields.iter().map(|(h, l)| format!("({h}, {l})")).collect();
                format!(
                    "Named {{ what: What::{}, access: {}, address: {}, operand: {operand}, fields: &[{}] }}",
                    r.what,
                    r.access,
                    r.address,
                    fields.join(", ")
                )
            })
            .collect();
        let flags = flags(e);
        let flags = if flags.is_empty() {
            "0".to_string()
        } else {
            flags
                .iter()
                .map(|f| format!("flag::{f}"))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        let (form, size) = memory(e);
        let item = format!(
            "Effects {{ registers: &[{}], flags: {flags}, form: Form::{form}, size: {size}, compute: Compute::{} }}",
            registers.join(", "),
            compute(e)
        );
        let k = effects.iter().position(|x| *x == item).unwrap_or_else(|| {
            effects.push(item);
            effects.len() - 1
        });
        index.push(k);
    }
    writeln!(
        out,
        "pub(crate) static EFFECTS: [Effects; {}] = [\n    {},\n];",
        effects.len(),
        effects.join(",\n    ")
    )
    .unwrap();
    writeln!(
        out,
        "pub(crate) static EFFECT: [u16; {}] = {index:?};",
        index.len()
    )
    .unwrap();
}
