//! An ELF image's notes, and its compilers' `.comment`.

use turbonop_elf::SectionType;

use super::*;

pub(super) fn elf_items<'d>(e: &turbonop_elf::Elf<'d>) -> Vec<Item<'d>> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for s in e.sections().iter().filter(|s| s.kind == SectionType::NOTE) {
        let bytes = e.section_data(s);
        for (i, n) in e.notes_in(bytes).into_iter().enumerate() {
            let owner = String::from_utf8_lossy(n.name)
                .trim_end_matches('\0')
                .to_string();
            let (name, pairs) = note(&owner, n.kind, n.desc, e.endian(), e.class());
            let id = format!("{}#{i}", String::from_utf8_lossy(s.name));
            if !seen.insert((owner.clone(), n.kind, n.desc.to_vec())) {
                continue;
            }
            let mut item = Item::new(
                id,
                "Notes",
                &name,
                n.desc,
                if pairs.is_empty() {
                    View::Hex
                } else {
                    View::Table
                },
            );
            item.pairs = pairs;
            out.push(item);
        }
    }
    for s in e.sections() {
        let name = String::from_utf8_lossy(s.name).into_owned();
        if name == ".comment" {
            // (Strings, each ended with a NUL: one per tool that made it.)
            let bytes = e.section_data(s);
            let mut item = Item::new(name.clone(), "Sections", &name, bytes, View::Table);
            let mut strings: Vec<String> = bytes
                .split(|&b| b == 0)
                .filter(|x| !x.is_empty())
                .map(|x| String::from_utf8_lossy(x).into_owned())
                .collect();
            strings.dedup();
            item.pairs = strings
                .into_iter()
                .map(|x| ("Tool".to_string(), x))
                .collect();
            out.push(item);
        } else if name == ".gnu_debuglink" {
            let bytes = e.section_data(s);
            let file = bytes.split(|&b| b == 0).next().unwrap_or_default();
            let mut item = Item::new(name.clone(), "Sections", &name, bytes, View::Table);
            item.pairs.push((
                "Debug file".into(),
                String::from_utf8_lossy(file).into_owned(),
            ));
            out.push(item);
        }
    }
    out
}

/// A note's name and what it says, decoded where its kind is known.
fn note(
    owner: &str,
    kind: u32,
    desc: &[u8],
    endian: turbonop_core::Endian,
    class: turbonop_elf::Class,
) -> (String, Vec<(String, String)>) {
    let w = |i: usize| turbonop_core::u32_at(desc, i, endian);
    match (owner, kind) {
        ("GNU", 3) => (
            "GNU build ID".into(),
            vec![(
                "Build ID".into(),
                desc.iter().map(|b| format!("{b:02x}")).collect(),
            )],
        ),
        ("GNU", 1) => {
            let os = match w(0) {
                Some(0) => "Linux",
                Some(1) => "GNU Hurd",
                Some(2) => "Solaris",
                Some(3) => "FreeBSD",
                _ => "an unknown OS",
            };
            let version = format!(
                "{}.{}.{}",
                w(4).unwrap_or(0),
                w(8).unwrap_or(0),
                w(12).unwrap_or(0)
            );
            (
                "ABI tag".into(),
                vec![("OS".into(), os.into()), ("Minimum kernel".into(), version)],
            )
        }
        ("GNU", 4) => (
            "gold version".into(),
            vec![(
                "Linker".into(),
                String::from_utf8_lossy(desc)
                    .trim_end_matches('\0')
                    .to_string(),
            )],
        ),
        ("GNU", 5) => ("GNU properties".into(), properties(desc, endian, class)),
        // FDO's package metadata: JSON.
        ("FDO", 0xCAFE_1A7E) => (
            "Package metadata".into(),
            vec![(
                "JSON".into(),
                String::from_utf8_lossy(desc)
                    .trim_end_matches('\0')
                    .to_string(),
            )],
        ),
        ("Android", 1) => (
            "Android ident".into(),
            vec![("API level".into(), w(0).unwrap_or(0).to_string())],
        ),
        _ => (format!("{owner} note {kind}"), Vec::new()),
    }
}

/// A GNU property note's properties (each a type, a size, and its data,
/// aligned to the class's word): the ones a hardened build sets, named.
fn properties(
    desc: &[u8],
    endian: turbonop_core::Endian,
    class: turbonop_elf::Class,
) -> Vec<(String, String)> {
    let align = if matches!(class, turbonop_elf::Class::Elf64) {
        8
    } else {
        4
    };
    let bits = |x: u32, names: &[(u32, &str)]| -> String {
        let mut v: Vec<String> = names
            .iter()
            .filter(|(b, _)| x & b != 0)
            .map(|(_, n)| (*n).to_string())
            .collect();
        let rest = names.iter().fold(x, |x, (b, _)| x & !b);
        if rest != 0 {
            v.push(format!("{rest:#x}"));
        }
        if v.is_empty() {
            "none".into()
        } else {
            v.join(", ")
        }
    };
    let isa = [(1, "baseline"), (2, "v2"), (4, "v3"), (8, "v4")];
    let mut out = Vec::new();
    let mut at = 0usize;
    while let (Some(kind), Some(size)) = (
        turbonop_core::u32_at(desc, at, endian),
        turbonop_core::u32_at(desc, at + 4, endian),
    ) {
        let start = at + 8;
        let Some(end) = start
            .checked_add(size as usize)
            .filter(|&e| e <= desc.len())
        else {
            break;
        };
        let x = turbonop_core::u32_at(desc, start, endian).unwrap_or(0);
        let entry = match kind {
            0xC000_0000 => (
                "AArch64 features".to_string(),
                bits(x, &[(1, "BTI"), (2, "PAC"), (4, "GCS")]),
            ),
            0xC000_0002 => (
                "x86 features".to_string(),
                bits(
                    x,
                    &[(1, "IBT"), (2, "SHSTK"), (4, "LAM_U48"), (8, "LAM_U57")],
                ),
            ),
            0xC000_8002 => ("x86 ISA needed".to_string(), bits(x, &isa)),
            0xC001_0002 => ("x86 ISA used".to_string(), bits(x, &isa)),
            0xC000_8001 | 0xC001_0001 => ("x86 features used".to_string(), format!("{x:#x}")),
            1 => ("Stack size".to_string(), format!("{x} bytes")),
            2 => ("No copy relocations".to_string(), "yes".to_string()),
            _ => (
                format!("Property {kind:#x}"),
                desc[start..end]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            ),
        };
        out.push(entry);
        at = end.next_multiple_of(align);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_decoded() {
        use turbonop_core::Endian::{Big, Little};
        use turbonop_elf::Class::Elf64;
        let note = |o, k, d| super::note(o, k, d, Little, Elf64);
        let (name, pairs) = note("GNU", 1, &[0, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(name, "ABI tag");
        assert_eq!(pairs[1].1, "3.2.0");
        let (name, pairs) = note("GNU", 3, &[0xAB, 0xCD]);
        assert_eq!(
            (name.as_str(), pairs[0].1.as_str()),
            ("GNU build ID", "abcd")
        );
        assert!(note("XYZ", 9, &[]).1.is_empty());
        // Properties: IBT and SHSTK; an AArch64 one, big-endian; hostile sizes.
        let p = properties(
            &[2, 0, 0, 0xC0, 4, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0],
            Little,
            Elf64,
        );
        assert_eq!(p, [("x86 features".to_string(), "IBT, SHSTK".to_string())]);
        let p = properties(
            &[0xC0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0x11, 0, 0, 0, 0],
            Big,
            Elf64,
        );
        assert_eq!(
            p,
            [("AArch64 features".to_string(), "BTI, 0x10".to_string())]
        );
        assert!(properties(&[2, 0, 0, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, 3], Little, Elf64).is_empty());
    }
}
