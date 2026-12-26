//! `hexcavator resources`: what a binary holds besides its code and data, and
//! what it says of itself: a PE image's resources, decoded (version
//! information, manifests, string and message tables, dialogs, menus,
//! accelerators, icons, cursors, bitmaps); a Mach-O image's Info.plist,
//! entitlements, and versions; an ELF image's notes and `.comment`; a
//! WebAssembly module's producers and custom sections; a 16-bit (NE)
//! image's resources; a package's manifest, resource table, and files.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::resources::{self, Entry, Item, Question, Request, Response};
use turbonop_metadata::resources::decoded::{Dialog, MenuEntry, Version};
use turbonop_metadata::resources::{Decoded, View};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What a binary holds besides its code, and what it says of itself:

  PE: its resources (version information, manifests, string and message
      tables, dialogs, menus, accelerators, icons, cursors, bitmaps, HTML,
      raw data), by type, name, and language.
  Mach-O: its Info.plist, entitlements, and versions (build, source,
      library).
  ELF: its notes (build ID, ABI tag, package metadata, ...) and .comment.
  WebAssembly: its producers, target features, and custom sections.
  16-bit (NE): its resources.
  Packages (JARs, APKs, app bundles, AARs, ...): the manifest; an APK's or
      app bundle's resource table, each type's values by configuration; and
      every file that isn't code or a package of its own, compiled XML as
      XML.

Without options, a list: each with its size and what it says, in a line.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["show"],
        "<id>",
        "one of them, decoded in full (its id, as listed: VERSION/#1/1033, Info.plist, ...)",
    ),
    options::flag(&["all"], "all of them, decoded in full"),
    options::output(
        &["save"],
        "with --show: write it to the file instead: an icon or cursor group as an .ico or .cur file, a bitmap as a .bmp file, compiled XML as XML, the rest as stored",
    ),
    options::value(
        &["max"],
        "<size>",
        "the most of what isn't decoded to give (default 4k; 0: all)",
    ),
    options::flag(
        &["json"],
        "as JSON (with --show: a group's file, a bitmap, as base64)",
    ),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let save = args.value("save").map(Path::new);
    let most = args.size("max")?.unwrap_or(4096);
    let question = match (args.value("show"), save) {
        (None, Some(_)) => return Err(options::misused("--save needs --show <id>")),
        (Some(id), Some(_)) => Question::File(id),
        (Some(id), None) => Question::Item { id, most },
        (None, None) if args.has("all") => Question::All { most },
        (None, None) => Question::List,
    };
    let request = Request {
        image: Path::new(args.one("image")?),
        question,
    };
    let found = resources::compute(session, &request)?;
    if let (Response::File(file), Some(save)) = (&found, save) {
        std::fs::write(save, &file.bytes).map_err(|e| format!("{}: {e}", save.display()))?;
    }
    crate::out::answer(args, found, |found| match found {
        Response::List(l) => list(&l.path, l.items.iter(), l.truncated),
        Response::Item(item) => detail(item),
        Response::All(l) => {
            let mut out = list(&l.path, l.items.iter().map(|i| &i.entry), l.truncated);
            for item in &l.items {
                out.push('\n');
                out.push_str(&detail(item));
            }
            out
        }
        Response::File(file) => {
            let to = save.unwrap_or(Path::new("")).display();
            format!("{}: {} bytes to {to}\n", file.id, file.size)
        }
    })
}

/// Its size, but of what is gathered, not stored.
fn size(entry: &Entry) -> Option<String> {
    let gathered = entry.size == 0 && entry.view == View::Table;
    (!gathered).then(|| format!("{} bytes", entry.size))
}

/// A place and size, as `[x, y, width, height]`.
fn rect(rect: [i16; 4]) -> String {
    let [x, y, width, height] = rect;
    format!("[{x},{y},{width},{height}]")
}

fn detail(item: &Item) -> String {
    let mut out = String::new();
    let entry = &item.entry;
    let heading = [Some(entry.id.clone()), size(entry), entry.language.clone()];
    let heading: Vec<String> = heading.into_iter().flatten().collect();
    let _ = writeln!(out, "{}\n", heading.join("  "));
    match &item.content {
        Decoded::Version { version } => {
            if let Some(v) = version {
                version_text(&mut out, v);
            }
        }
        Decoded::Text { text } => out.push_str(text),
        Decoded::Strings { strings: texts } | Decoded::Messages { messages: texts } => {
            for (id, text) in texts {
                let _ = writeln!(out, "{id:>8}  {text}");
            }
        }
        Decoded::Dialog { dialog } => match dialog {
            Some(d) => dialog_text(&mut out, d),
            None => out.push_str("(not a dialog template)\n"),
        },
        Decoded::Menu { menu } => match menu {
            Some(items) => menu_text(&mut out, items, 0),
            None => out.push_str("(not a menu template)\n"),
        },
        Decoded::Accelerators { accelerators } => {
            for a in accelerators {
                let _ = writeln!(out, "  {:<20} {}", a.keys, a.id);
            }
        }
        Decoded::Group { group } => {
            for i in group.iter().flat_map(|g| &g.images) {
                let _ = writeln!(
                    out,
                    "  #{:<6} {}×{}, {} bits, {} bytes{}",
                    i.id,
                    i.width,
                    i.height,
                    i.bits,
                    i.size,
                    if i.png { " (PNG)" } else { "" }
                );
            }
            let _ = writeln!(
                out,
                "\n(hexcavator resources --show {} --save <file.ico> writes it out)",
                entry.id
            );
        }
        Decoded::Image { .. } => {
            let _ = writeln!(
                out,
                "{}\n(hexcavator resources --show {} --save <file> writes it out)",
                entry.summary, entry.id
            );
        }
        Decoded::Table { pairs } => {
            for (name, value) in pairs {
                let _ = writeln!(out, "{name:<22} {value}");
            }
        }
        Decoded::Damaged { damaged } => {
            let _ = writeln!(out, "(it can't be read: {damaged})");
        }
        Decoded::Hex { bytes, .. } => hex_text(&mut out, bytes, entry.size),
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn version_text(out: &mut String, v: &Version) {
    if let Some(f) = &v.fixed {
        let _ = writeln!(out, "File version     {}", f.file_version);
        let _ = writeln!(out, "Product version  {}", f.product_version);
        let _ = writeln!(out, "Type             {}", f.file_type);
        if !f.flags.is_empty() {
            let _ = writeln!(out, "Flags            {}", f.flags.join(", "));
        }
    }
    for t in &v.tables {
        let _ = writeln!(out, "\n{}:", t.key);
        for (name, value) in &t.strings {
            let _ = writeln!(out, "  {name:<20} {value}");
        }
    }
}

fn dialog_text(out: &mut String, d: &Dialog) {
    let _ = writeln!(
        out,
        "\"{}\"  at {} (dialog units), style {}",
        d.title,
        rect(d.rect),
        d.style
    );
    if let Some(f) = &d.font {
        let _ = writeln!(out, "font: {} {} pt", f.face, f.size);
    }
    for c in &d.controls {
        // (Quoted and escaped: it may have line breaks.)
        let text = c
            .text
            .as_ref()
            .map(|t| format!(" {}", serde_json::json!(t)));
        let _ = writeln!(
            out,
            "  {:>6}  {:<12}{}  at {}",
            c.id,
            c.class.as_deref().unwrap_or(""),
            text.unwrap_or_default(),
            rect(c.rect)
        );
    }
}

fn menu_text(out: &mut String, items: &[MenuEntry], depth: usize) {
    let pad = "  ".repeat(depth);
    for i in items {
        match i {
            MenuEntry::Separator { .. } => {
                let _ = writeln!(out, "{pad}--------");
            }
            MenuEntry::Command { text, id } => {
                let _ = writeln!(out, "{pad}{text}  ({id})");
            }
            MenuEntry::Popup { text, items } => {
                let text = if text.is_empty() { "(popup)" } else { text };
                let _ = writeln!(out, "{pad}{text}");
                menu_text(out, items, depth + 1);
            }
        }
    }
}

/// `bytes`, the first of `size`.
fn hex_text(out: &mut String, bytes: &[u8], size: usize) {
    for (i, row) in bytes.chunks(16).enumerate() {
        let hex: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = row
            .iter()
            .map(|&b| {
                if (0x20..0x7F).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(out, "{:08x}  {:<48} {text}", i * 16, hex.join(" "));
    }
    if size > bytes.len() {
        let more = size - bytes.len();
        let _ = writeln!(out, "… ({more} bytes more; --limit 0 shows all)");
    }
}

fn list<'e>(file: &str, items: impl Iterator<Item = &'e Entry> + Clone, truncated: bool) -> String {
    let mut out = String::new();
    let count = items.clone().count();
    if count == 0 {
        let _ = writeln!(out, "{file}: no resources or metadata");
        return out;
    }
    let total: usize = items.clone().map(|i| i.size).sum();
    let _ = writeln!(
        out,
        "{file}: {}, {total} bytes",
        crate::out::counted(count, "item", "items")
    );
    let mut group = "";
    for i in items.clone() {
        if i.group != group {
            group = &i.group;
            let n = items.clone().filter(|x| x.group == group).count();
            let _ = writeln!(out, "\n{group} ({n})");
        }
        let _ = writeln!(
            out,
            "  {:<24} {:<28} {:>12}  {}",
            i.id,
            i.language.as_deref().unwrap_or(""),
            size(i).unwrap_or_default(),
            i.summary
        );
    }
    if truncated {
        let _ = writeln!(
            out,
            "\n(more than an undamaged image has: only the first {count} listed)"
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_left_out_is_said() {
        let entry = Entry {
            id: "x".to_string(),
            group: "Custom sections".to_string(),
            name: "x".to_string(),
            language: None,
            size: 10_000,
            summary: String::new(),
            is_file: false,
            view: View::Hex,
        };
        let shown = |bytes: usize| {
            detail(&Item {
                entry: entry.clone(),
                content: Decoded::Hex {
                    bytes: vec![0; bytes],
                    truncated: bytes < 10_000,
                },
            })
        };
        let text = shown(16);
        assert!(
            text.contains("… (9984 bytes more; --limit 0 shows all)"),
            "{text}"
        );
        assert!(!shown(10_000).contains("more"));
        let text = list("f", std::iter::once(&entry), true);
        assert!(text.contains("only the first 1 listed"), "{text}");
    }
}
