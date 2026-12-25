//! What an item holds, in a line.

use turbonop_pe_image::resource_data::MenuItem;

use super::*;

/// What an item says, in a line.
pub(super) fn summary(item: &Item<'_>, items: &[Item<'_>]) -> String {
    let data = &*item.data;
    match item.view {
        View::Version => match turbonop_pe_image::version::VersionInfo::parse(data) {
            Some(v) => {
                let mut s = Vec::new();
                for key in ["ProductName", "FileDescription"] {
                    if let Some(x) = v.get(key) {
                        s.push(x.to_string());
                        break;
                    }
                }
                if let Some(f) = &v.fixed {
                    s.push(turbonop_pe_image::version::dotted(f.file_version));
                }
                if let Some(c) = v.get("CompanyName") {
                    s.push(format!("({c})"));
                }
                s.join(" ")
            }
            None => "(not a version resource)".into(),
        },
        // (A package's compiled XML has to be read whole: by its caller.)
        View::Xml => String::new(),
        View::Picture => package::picture_summary(data),
        View::Text => {
            let text = text_of(data);
            if item.group == "MANIFEST" {
                manifest_summary(&text)
            } else if text.contains("<plist") {
                plist_summary(&text)
            } else if item.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
                // (The JAR's own attributes, before those of its entries.)
                let own = text.lines().take_while(|l| !l.trim().is_empty());
                one_line(&own.collect::<Vec<_>>().join("; "))
            } else {
                one_line(&text)
            }
        }
        View::Strings => {
            let strings = rd::string_table(data, item.name_id.unwrap_or(1));
            let n = strings.len();
            let first = strings
                .first()
                .map(|(_, s)| format!(": {}", one_line(s)))
                .unwrap_or_default();
            format!("{n} string{}{first}", if n == 1 { "" } else { "s" })
        }
        View::Messages => {
            let m = rd::message_table(data);
            let first = m
                .first()
                .map(|m| format!(": {}", one_line(&m.text)))
                .unwrap_or_default();
            format!("{} messages{first}", m.len())
        }
        View::Dialog => match rd::dialog(data) {
            Some(d) => format!(
                "\"{}\": {} controls, {}×{} units",
                d.title,
                d.controls.len(),
                d.rect.2,
                d.rect.3
            ),
            None => "(not a dialog)".into(),
        },
        View::Menu => match rd::menu(data) {
            Some(m) => {
                // (A shortcut menu: one popup, unnamed, of its items.)
                let m = match m.as_slice() {
                    [MenuItem::Popup { text, items, .. }] if text.is_empty() => items.clone(),
                    _ => m,
                };
                let names: Vec<String> = m
                    .iter()
                    .take(16)
                    .map(|i| match i {
                        MenuItem::Popup { text, .. } | MenuItem::Command { text, .. } => {
                            text.replace('&', "")
                        }
                        MenuItem::Separator => "-".into(),
                    })
                    .collect();
                let more = if m.len() > names.len() { " …" } else { "" };
                names.join(" ") + more
            }
            None => "(not a menu)".into(),
        },
        View::Accelerators => format!("{} accelerators", rd::accelerators(data).len()),
        View::Group => match group_images(item, items) {
            Some((cursor, images)) => {
                let sizes: Vec<String> = images
                    .iter()
                    .map(|(g, d)| {
                        format!(
                            "{}×{}{}",
                            g.width,
                            g.height,
                            if d.starts_with(b"\x89PNG") {
                                " PNG"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect();
                let what = match (cursor, images.len()) {
                    (true, 1) => "cursor",
                    (true, _) => "cursors",
                    (false, 1) => "image",
                    (false, _) => "images",
                };
                format!("{} {what}: {}", images.len(), sizes.join(", "))
            }
            None => "(not an icon group)".into(),
        },
        View::Image { cursor } => {
            let bits = if cursor && data.len() >= 4 {
                &data[4..]
            } else {
                data
            };
            match image_size(bits) {
                Some((w, h, b)) => format!(
                    "{w}×{h}, {b} bits{}",
                    if bits.starts_with(b"\x89PNG") {
                        ", PNG"
                    } else {
                        ""
                    }
                ),
                None => String::new(),
            }
        }
        View::Bitmap => {
            let le = |i: usize| {
                data.get(i..i + 4)
                    .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            };
            match (le(4), le(8), data.get(14..16)) {
                (Some(w), Some(h), Some(b)) => format!(
                    "{w}×{}, {} bits",
                    h.unsigned_abs(),
                    u16::from_le_bytes([b[0], b[1]])
                ),
                _ => String::new(),
            }
        }
        // (Values of one kind: the values.)
        View::Table if !item.pairs.is_empty() && item.pairs.iter().all(|(k, _)| k == "Tool") => {
            one_line(
                &item
                    .pairs
                    .iter()
                    .map(|(_, v)| v.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
        View::Table => {
            let shown = item.pairs.iter().take(3);
            let mut shown: Vec<String> = shown
                .map(|(k, v)| format!("{k}: {}", one_line(v)))
                .collect();
            if item.pairs.len() > 3 {
                shown.push(format!("{} more", item.pairs.len() - 3));
            }
            shown.join("; ")
        }
        View::Hex => String::new(),
    }
}

/// The first line of `text`, trimmed, at most 100 characters.
fn one_line(text: &str) -> String {
    let trim = |l: &str| {
        l.trim_matches(|c: char| c.is_whitespace() || c == '\0')
            .to_string()
    };
    let line = text
        .lines()
        .map(trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    let line = line.as_str();
    let mut s: String = line.chars().take(100).collect();
    if line.chars().count() > 100 {
        s.push('…');
    }
    s
}

/// A property list's gist: its keys.
fn plist_summary(text: &str) -> String {
    let keys: Vec<&str> = text
        .split("<key>")
        .skip(1)
        .filter_map(|k| k.split_once("</key>").map(|(k, _)| k.trim()))
        .collect();
    one_line(&keys.join(", "))
}

/// A manifest's gist: the assemblies it depends on, and the execution
/// level it requests.
fn manifest_summary(text: &str) -> String {
    const SHOWN: usize = 8;
    let lower = text.to_ascii_lowercase();
    // (A quoted value, from its opening quote.)
    let quoted = |at: usize| {
        let mut rest = text.get(at..)?.chars();
        let quote = rest.next()?;
        let (value, _) = rest.as_str().split_once(quote)?;
        Some(value)
    };
    // The name after each: the first `name=` past it.
    let mut needed: Vec<&str> = Vec::new();
    let mut names = lower.match_indices("name=").map(|(i, m)| i + m.len());
    let mut name = names.next();
    for (start, _) in lower.match_indices("dependentassembly") {
        while name.is_some_and(|n| n < start) {
            name = names.next();
        }
        let Some(value) = name.and_then(quoted) else {
            continue;
        };
        // (Its start and end tags find the same.)
        if needed.last() != Some(&value) {
            needed.push(value);
        }
    }
    let shown = needed.iter().take(SHOWN);
    let mut parts: Vec<String> = shown.map(|n| format!("needs {n}")).collect();
    if needed.len() > SHOWN {
        parts.push(format!("needs {} more", needed.len() - SHOWN));
    }
    if let Some(i) = lower.find("requestedexecutionlevel")
        && let Some(n) = lower[i..].find("level=")
        && let Some(level) = quoted(i + n + "level=".len())
    {
        parts.push(format!("runs {level}"));
    }
    if lower.contains("dpiaware") || lower.contains("dpiawareness") {
        parts.push("DPI-aware".into());
    }
    if parts.is_empty() {
        one_line(text)
    } else {
        parts.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_in_a_line() {
        let m = r#"<assembly><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"/></dependentAssembly></dependency>
<trustInfo><security><requestedPrivileges><requestedExecutionLevel level='asInvoker' uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>"#;
        assert_eq!(
            manifest_summary(m),
            "needs Microsoft.Windows.Common-Controls; runs asInvoker"
        );
        assert_eq!(manifest_summary("<assembly/>"), "<assembly/>");
        // Cut short in a name: nothing named.
        for cut in ["<dependentAssembly name=", "<dependentAssembly name=é"] {
            assert_eq!(manifest_summary(cut), cut);
        }
        // More than are shown: how many.
        let many: String = (0..10)
            .map(|i| format!("<dependentAssembly name='a{i}'/>"))
            .collect();
        assert!(manifest_summary(&many).ends_with("needs a7; needs 2 more"));
    }
}
