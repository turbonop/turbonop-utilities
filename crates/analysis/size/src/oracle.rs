//! Parsing llvm-objdump's disassembly, the oracle for
//! [`turbonop_listing::disasm::references`].

use turbonop_hash::Map as HashMap;

/// Each function's references, as llvm-objdump's disassembly gives them:
/// on x86-64 the `# 0x...` target of each RIP-relative operand; on ARM64
/// `adr`, and `adrp` pages completed by the `add` or `[reg, #imm]` that
/// uses the register (until something else writes it).
pub(crate) fn objdump_references(text: &str) -> Vec<(String, Vec<u64>)> {
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
    let mut out: Vec<(String, Vec<u64>)> = Vec::new();
    let mut pages: HashMap<String, u64> = HashMap::default();
    for line in text.lines() {
        if let Some(name) = line.strip_suffix(">:").and_then(|l| l.split_once(" <")) {
            out.push((name.1.to_string(), Vec::new()));
            pages.clear();
            continue;
        }
        // `  2011a0:      \tleaq ...` (ELF), `1000003c0:     \tpushq ...`
        // (Mach-O): an address, a colon, spaces, a tab.
        let Some((addr, inst)) = line.split_once(':') else {
            continue;
        };
        if !addr.trim().bytes().all(|b| b.is_ascii_hexdigit())
            || !inst.trim_start_matches(' ').starts_with('\t')
        {
            continue;
        }
        let inst = inst.trim_start();
        let Some(refs) = out.last_mut().map(|f| &mut f.1) else {
            continue;
        };
        let inst = inst
            .split(" //")
            .next()
            .unwrap()
            .split(" ; ")
            .next()
            .unwrap();
        if let Some((_, target)) = inst.split_once("# 0x") {
            // x86-64 (only RIP-relative operands get a target comment here).
            if inst.contains("(%rip)") {
                refs.push(hex(target.split_whitespace().next().unwrap()).unwrap());
            }
            continue;
        }
        let (mnemonic, ops) = inst.split_once('\t').unwrap_or((inst, ""));
        let ops: Vec<&str> = ops.split(", ").collect();
        let reg = |s: &str| s.trim_start_matches('[').replace('w', "x");
        match mnemonic {
            "adrp" => {
                pages.insert(reg(ops[0]), hex(ops[1].split(' ').next().unwrap()).unwrap());
                continue;
            }
            "adr" => refs.push(hex(ops[1].split(' ').next().unwrap()).unwrap()),
            "add" if ops.len() == 3 && ops[2].starts_with("#0x") => {
                if let Some(p) = pages.get(&reg(ops[1])) {
                    refs.push(p + hex(&ops[2][1..]).unwrap());
                }
            }
            _ => {
                let i = ops.iter().position(|o| o.starts_with('['));
                if let Some(i) = i
                    && ops.len() == i + 2
                    && ops[i + 1].starts_with("#0x")
                    && ops[i + 1].ends_with(']')
                    && let Some(p) = pages.get(&reg(ops[i]))
                {
                    refs.push(
                        p + hex(ops[i + 1].trim_end_matches(']').trim_start_matches('#')).unwrap(),
                    );
                } else if let Some(i) = i
                    && ops.len() == i + 1
                    && ops[i].ends_with(']')
                    && let Some(p) = pages.get(&reg(ops[i].trim_end_matches(']')))
                {
                    // `[x8]`: no offset.
                    refs.push(*p);
                }
            }
        }
        // The destination is no longer a page (stores write no register).
        if !mnemonic.starts_with("st") && !ops.is_empty() {
            pages.remove(&reg(ops[0]));
        }
    }
    out
}
