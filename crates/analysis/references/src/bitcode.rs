//! What the functions and variables of a file of LLVM bitcode are, to
//! compare: their IR, with what it names by name.

use turbonop_debuginfo::bitcode_backend::{BitcodeInfo, Object};
use turbonop_fingerprint::Item;
use turbonop_hash::Map;
use turbonop_llvm_ir::text::{LineKind, ModuleText, Style};
use turbonop_llvm_module::ValueRef;

/// The fingerprint of each function, variable, and alias, by address: its IR
/// as text, in which everything has its name or is written out
/// ([`Style::Names`]), without its own name. (What it calls is part of it by
/// name: a function whose callee changed is the same. Source lines and other
/// debug information aren't part of it.)
pub fn items(info: &BitcodeInfo<'_>) -> Map<u64, Item> {
    let bitcode = info.bitcode();
    let texts: Vec<Option<ModuleText<'_, '_>>> = (0..bitcode.modules.len())
        .map(|m| ModuleText::new(bitcode, m, Style::Names))
        .collect();
    let of = |o: &Object| {
        let text = texts.get(o.module as usize)?.as_ref()?;
        let module = bitcode.modules.get(o.module as usize)?;
        let own = module.ir_name(o.value).unwrap_or_default();
        let mut all = String::new();
        if let ValueRef::Function(f) = module.value(o.value)? {
            for line in text.function(f) {
                match line.kind {
                    LineKind::Signature => all.push_str(&line.text.replacen(&own, "@", 1)),
                    LineKind::Comment | LineKind::DebugRecord(_) => continue,
                    _ => all.push_str(&line.text),
                }
                all.push('\n');
            }
        } else {
            all = text.global(o.value)?.replacen(&own, "@", 1);
        }
        let item = turbonop_fingerprint::data(all.as_bytes(), all.len() as u64, &[]);
        Some((o.addr, item))
    };
    let all = turbonop_par::map_balanced(&info.contents().objects, 16, of);
    all.into_iter().flatten().collect()
}
