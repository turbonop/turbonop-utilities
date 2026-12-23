//! A WebAssembly module's custom sections.

use turbonop_core::leb128;

use super::*;

pub(super) fn wasm_items<'d>(m: &turbonop_wasm::Module<'d>) -> Vec<Item<'d>> {
    let mut out = Vec::new();
    let data = m.data();
    for s in m.sections().iter().filter(|s| s.id == 0) {
        let name = String::from_utf8_lossy(s.name).into_owned();
        let start = usize::try_from(s.data_offset).unwrap_or(usize::MAX);
        let end = usize::try_from(s.contents_offset + s.contents_size).unwrap_or(0);
        let bytes = data.get(start..end).unwrap_or_default();
        let mut item = Item::new(name.clone(), "Custom sections", &name, bytes, View::Hex);
        if name == "producers" {
            item.pairs = producers(bytes);
            item.view = View::Table;
        } else if name == "target_features" {
            item.pairs = target_features(bytes);
            item.view = View::Table;
        } else if name.starts_with(".debug")
            || name == "name"
            || name == "linking"
            || name.starts_with("reloc.")
        {
            // (Shown elsewhere: hexcavator dump dwarf, hexcavator dump.)
            continue;
        } else if looks_like_text(bytes) {
            item.view = View::Text;
        }
        out.push(item);
    }
    out
}

/// A LEB128 number of at most ten bytes, and where the reader is after it.
fn leb(data: &[u8], at: &mut usize) -> Option<u64> {
    leb128::read_unsigned_bounded(data, at, leb128::MAX_LEN_64).ok()
}

fn wasm_name(data: &[u8], at: &mut usize) -> Option<String> {
    let n = usize::try_from(leb(data, at)?).ok()?;
    let s = data.get(*at..at.checked_add(n)?)?;
    *at += n;
    Some(String::from_utf8_lossy(s).into_owned())
}

/// The `producers` section: fields (language, processed-by, sdk), each
/// with names and versions.
pub fn producers(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    let Some(fields) = leb(data, &mut at) else {
        return out;
    };
    for _ in 0..fields {
        let Some(field) = wasm_name(data, &mut at) else {
            break;
        };
        let Some(count) = leb(data, &mut at) else {
            break;
        };
        let mut values = Vec::new();
        for _ in 0..count {
            let (Some(name), Some(version)) = (wasm_name(data, &mut at), wasm_name(data, &mut at))
            else {
                break;
            };
            values.push(if version.is_empty() {
                name
            } else {
                format!("{name} {version}")
            });
        }
        out.push((field, values.join(", ")));
    }
    out
}

/// The `target_features` section: each feature, and whether it's used
/// (`+`), required (`=`), or disallowed (`-`).
fn target_features(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    let Some(count) = leb(data, &mut at) else {
        return out;
    };
    for _ in 0..count {
        let Some(&prefix) = data.get(at) else { break };
        at += 1;
        let Some(name) = wasm_name(data, &mut at) else {
            break;
        };
        let how = match prefix {
            b'+' => "used",
            b'=' => "required",
            b'-' => "disallowed",
            _ => "?",
        };
        out.push((name, how.into()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_producers_and_features() {
        let mut p = vec![2u8];
        for (field, values) in [
            ("language", &[("C", "")][..]),
            ("processed-by", &[("clang", "19.0")][..]),
        ] {
            p.push(u8::try_from(field.len()).unwrap());
            p.extend_from_slice(field.as_bytes());
            p.push(u8::try_from(values.len()).unwrap());
            for (n, v) in values {
                p.push(u8::try_from(n.len()).unwrap());
                p.extend_from_slice(n.as_bytes());
                p.push(u8::try_from(v.len()).unwrap());
                p.extend_from_slice(v.as_bytes());
            }
        }
        assert_eq!(
            producers(&p),
            [
                ("language".into(), "C".into()),
                ("processed-by".into(), "clang 19.0".into())
            ]
        );
        assert_eq!(
            target_features(&[1, b'+', 4, b's', b'i', b'm', b'd']),
            [("simd".into(), "used".into())]
        );
        // Hostile: counts past the data.
        assert!(producers(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]).is_empty());
        let _ = target_features(&[0xFF, 0x01, b'+']);
    }
}
