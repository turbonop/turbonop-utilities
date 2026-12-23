//! `hexcavator resources`: what a binary holds besides its code and data, and
//! what it says of itself: a PE image's resources, decoded (version
//! information, manifests, string and message tables, dialogs, menus,
//! accelerators, icons, cursors, bitmaps); a Mach-O image's Info.plist,
//! entitlements, and versions; an ELF image's notes and `.comment`; a
//! WebAssembly module's producers and custom sections; a 16-bit (NE)
//! image's resources.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use turbonop_explore::Session;

use serde_json::{Value, json};
use turbonop_metadata::resources::{Item, Resources, View, language, single_image, text_of};
use turbonop_mmap::Mmap;
use turbonop_pe_image::{resource_data as rd, resource_data::MenuItem, resource_data::NameOrId};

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
        "with --show: write it to the file instead: an icon or cursor group as an .ico or .cur file, a bitmap as a .bmp file, the rest as stored",
    ),
    options::value(
        &["limit", "n"],
        "<bytes>",
        "the most bytes to show of what isn't decoded (default 4096; 64 KB as JSON; 0: all)",
    ),
    options::flag(
        &["json"],
        "as JSON (with --show: a group's file, a bitmap, as base64)",
    ),
];

struct Options {
    image: Option<String>,
    show: Option<String>,
    save: Option<(String, PathBuf)>,
    json: bool,
    all: bool,
    /// The most bytes shown of what isn't decoded, if given.
    most: Option<usize>,
}

impl Options {
    /// The most bytes shown of what isn't decoded.
    fn most(&self) -> usize {
        self.most.unwrap_or(if self.json { 1 << 16 } else { 4096 })
    }
}

/// What `args` ask for.
fn asked(args: &Arguments) -> Result<Options, options::Failure> {
    let show = args.text("show");
    let save = match (args.path("save"), &show) {
        (None, _) => None,
        (Some(file), Some(id)) => Some((id.clone(), file)),
        (Some(_), None) => return Err(options::misused("--save needs --show <id>")),
    };
    Ok(Options {
        image: Some(args.one("image")?.to_string()),
        show,
        save,
        json: args.has("json"),
        all: args.has("all"),
        most: match args.has("limit") {
            true => Some(args.limit()?),
            false => None,
        },
    })
}

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let slice = session.slice();
    let o = asked(args)?;
    let path = o.image.clone().unwrap_or_default();
    let map = Mmap::open(&path).map_err(|e| format!("{path}: {e}"))?;
    let held = Resources::read(&map, slice).map_err(|e| format!("{path}: {e}"))?;
    let file = Path::new(&path)
        .file_name()
        .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
    let found = |id: &str| -> Result<&Item<'_>, String> {
        held.find(id).ok_or_else(|| {
            format!("{file} has no resource '{id}' (hexcavator resources {path} lists them)")
        })
    };
    let text = if let Some((id, out)) = &o.save {
        let item = found(id)?;
        let bytes = held.file(item);
        std::fs::write(out, &bytes).map_err(|e| format!("{}: {e}", out.display()))?;
        format!("{}: {} bytes to {}\n", item.id, bytes.len(), out.display())
    } else if let Some(id) = &o.show {
        let item = found(id)?;
        let detail = detail(item, &held, o.most());
        if o.json {
            format!(
                "{}\n",
                serde_json::to_string_pretty(&detail).unwrap_or_default()
            )
        } else {
            detail_text(item, &detail, o.most())
        }
    } else if o.all {
        if o.json {
            let all: Vec<Value> = held
                .items
                .iter()
                .map(|i| detail(i, &held, o.most()))
                .collect();
            format!(
                "{}\n",
                serde_json::to_string_pretty(&listed(&file, all, held.cut)).unwrap_or_default()
            )
        } else {
            let mut out = list_text(&file, &held);
            for i in &held.items {
                out.push('\n');
                out.push_str(&detail_text(i, &detail(i, &held, o.most()), o.most()));
            }
            out
        }
    } else if o.json {
        let list: Vec<Value> = held
            .items
            .iter()
            .map(|i| {
                json!({
                    "id": i.id,
                    "group": i.group,
                    "name": i.name,
                    "language": i.language.map(language),
                    "size": i.data.len(),
                    "summary": held.summary(i),
                    "view": i.view.name(),
                })
            })
            .collect();
        format!(
            "{}\n",
            serde_json::to_string_pretty(&listed(&file, list, held.cut)).unwrap_or_default()
        )
    } else {
        list_text(&file, &held)
    };
    Ok(crate::out::print(text.as_bytes()))
}

/// The JSON of a list of items: `truncated` if there are more (a damaged
/// image's).
fn listed(file: &str, items: Vec<Value>, cut: bool) -> Value {
    let mut v = json!({ "file": file, "items": items });
    if cut {
        v["truncated"] = true.into();
    }
    v
}

/// Base64 (RFC 4648), for images in JSON.
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn name_or_id(n: &NameOrId) -> Value {
    match n {
        NameOrId::None => Value::Null,
        NameOrId::Id(i) => json!(format!("#{i}")),
        NameOrId::Name(s) => json!(s),
    }
}

fn menu_json(items: &[MenuItem]) -> Vec<Value> {
    items
        .iter()
        .map(|i| match i {
            MenuItem::Command { text, id, .. } => json!({ "text": text, "id": id }),
            MenuItem::Popup { text, items, .. } => {
                json!({ "text": text, "items": menu_json(items) })
            }
            MenuItem::Separator => json!({ "separator": true }),
        })
        .collect()
}

/// A virtual key's name (for accelerators).
fn key_name(key: u16, virtual_key: bool) -> String {
    if !virtual_key {
        return match char::from_u32(u32::from(key)) {
            Some(c) if !c.is_control() => format!("'{c}'"),
            _ => format!("{key:#x}"),
        };
    }
    match key {
        0x08 => "Backspace".into(),
        0x09 => "Tab".into(),
        0x0D => "Enter".into(),
        0x1B => "Esc".into(),
        0x20 => "Space".into(),
        0x21 => "PageUp".into(),
        0x22 => "PageDown".into(),
        0x23 => "End".into(),
        0x24 => "Home".into(),
        0x25 => "Left".into(),
        0x26 => "Up".into(),
        0x27 => "Right".into(),
        0x28 => "Down".into(),
        0x2D => "Insert".into(),
        0x2E => "Delete".into(),
        0x30..=0x39 | 0x41..=0x5A => {
            char::from_u32(u32::from(key)).map_or_else(String::new, String::from)
        }
        0x70..=0x87 => format!("F{}", key - 0x6F),
        _ => format!("VK {key:#04x}"),
    }
}

/// An item decoded, as JSON; `most` bytes of it, if it's shown as bytes.
fn detail<'d>(item: &Item<'d>, held: &Resources<'d>, most: usize) -> Value {
    let data = item.data;
    let mut v = json!({
        "id": item.id,
        "group": item.group,
        "name": item.name,
        "language": item.language.map(language),
        "size": data.len(),
        "view": item.view.name(),
    });
    match item.view {
        View::Version => {
            if let Some(info) = turbonop_pe_image::version::VersionInfo::parse(data) {
                let fixed = info.fixed.as_ref().map(|f| {
                    json!({
                        "fileVersion": turbonop_pe_image::version::dotted(f.file_version),
                        "productVersion": turbonop_pe_image::version::dotted(f.product_version),
                        "flags": f.flag_names(),
                        "type": f.type_name(),
                    })
                });
                v["fixed"] = fixed.into();
                v["tables"] = info
                    .tables
                    .iter()
                    .map(|t| json!({ "key": t.key, "strings": t.strings }))
                    .collect::<Vec<_>>()
                    .into();
                v["translations"] = info
                    .translations
                    .iter()
                    .map(|(l, c)| json!({ "language": language(*l), "codePage": c }))
                    .collect::<Vec<_>>()
                    .into();
            }
        }
        View::Text => v["text"] = text_of(data).into(),
        View::Strings => {
            v["strings"] = rd::string_table(data, item.name_id.unwrap_or(1))
                .into_iter()
                .map(|(id, s)| json!([id, s.trim_end_matches('\0')]))
                .collect::<Vec<_>>()
                .into();
        }
        View::Messages => {
            v["messages"] = rd::message_table(data)
                .into_iter()
                .map(|m| json!([m.id, m.text.trim_end_matches(['\0', '\r', '\n'])]))
                .collect::<Vec<_>>()
                .into();
        }
        View::Dialog => {
            if let Some(d) = rd::dialog(data) {
                v["dialog"] = json!({
                    "title": d.title,
                    "rect": [d.rect.0, d.rect.1, d.rect.2, d.rect.3],
                    "style": format!("{:#010x}", d.style),
                    "exStyle": format!("{:#010x}", d.ex_style),
                    "font": d.font.as_ref().map(|f| json!({ "size": f.0, "weight": f.1, "italic": f.2, "face": f.3 })),
                    "menu": name_or_id(&d.menu),
                    "class": name_or_id(&d.class),
                    "controls": d.controls.iter().map(|c| json!({
                        "id": if c.id == 0xFFFF || c.id == u32::MAX { -1 } else { i64::from(c.id) },
                        "class": match &c.class {
                            NameOrId::Id(a) => rd::control_class(*a).map_or_else(|| json!(format!("#{a}")), |n| json!(n)),
                            other => name_or_id(other),
                        },
                        "text": name_or_id(&c.text),
                        "rect": [c.rect.0, c.rect.1, c.rect.2, c.rect.3],
                        "style": format!("{:#010x}", c.style),
                    })).collect::<Vec<_>>(),
                });
            }
        }
        View::Menu => v["menu"] = rd::menu(data).map(|m| menu_json(&m)).into(),
        View::Accelerators => {
            v["accelerators"] = rd::accelerators(data)
                .into_iter()
                .map(|a| {
                    let mut keys = Vec::new();
                    for (bit, name) in [(8, "Ctrl"), (0x10, "Alt"), (4, "Shift")] {
                        if a.flags & bit != 0 {
                            keys.push(name.to_string());
                        }
                    }
                    keys.push(key_name(a.key, a.flags & 1 != 0));
                    json!({ "keys": keys.join("+"), "id": a.id })
                })
                .collect::<Vec<_>>()
                .into();
        }
        View::Group => {
            if let Some((cursor, images)) = held.images(item) {
                v["cursor"] = cursor.into();
                v["images"] = images
                    .iter()
                    .map(|(g, d)| {
                        let bits = if cursor && d.len() >= 4 { &d[4..] } else { d };
                        json!({ "width": g.width, "height": g.height, "bits": g.bits, "bytes": d.len(), "id": g.id, "png": bits.starts_with(b"\x89PNG"), "file": base64(&single_image(d, cursor)) })
                    })
                    .collect::<Vec<_>>()
                    .into();
                v["file"] = base64(&rd::icon_file(cursor, &images)).into();
                v["mime"] = "image/x-icon".into();
            }
        }
        View::Image { cursor } => {
            v["file"] = base64(&single_image(data, cursor)).into();
            v["mime"] = "image/x-icon".into();
            v["summary"] = held.summary(item).into();
        }
        View::Bitmap => {
            if let Some(bmp) = rd::bmp_file(data) {
                v["file"] = base64(&bmp).into();
                v["mime"] = "image/bmp".into();
            }
            v["summary"] = held.summary(item).into();
        }
        View::Table => {
            v["pairs"] = item
                .pairs
                .iter()
                .map(|(k, x)| json!([k, x]))
                .collect::<Vec<_>>()
                .into();
        }
        View::Hex => {
            // (`size` says how many there are; --limit 0 gives all.)
            v["hex"] = base64(&data[..data.len().min(most)]).into();
            v["truncated"] = (data.len() > most).into();
        }
    }
    v
}

fn detail_text(item: &Item<'_>, v: &Value, most: usize) -> String {
    let mut out = String::new();
    let lang = item
        .language
        .map(|l| format!("  {}", language(l)))
        .unwrap_or_default();
    if item.data.is_empty() && !item.pairs.is_empty() {
        let _ = writeln!(out, "{}{lang}\n", item.id);
    } else {
        let _ = writeln!(out, "{}  {} bytes{lang}\n", item.id, item.data.len());
    }
    let s = |x: &Value| x.as_str().unwrap_or("").to_string();
    match item.view {
        View::Version => {
            if let Some(f) = v["fixed"].as_object() {
                let _ = writeln!(out, "File version     {}", s(&f["fileVersion"]));
                let _ = writeln!(out, "Product version  {}", s(&f["productVersion"]));
                let _ = writeln!(out, "Type             {}", s(&f["type"]));
                let flags: Vec<String> = f["flags"]
                    .as_array()
                    .map(|a| a.iter().map(s).collect())
                    .unwrap_or_default();
                if !flags.is_empty() {
                    let _ = writeln!(out, "Flags            {}", flags.join(", "));
                }
            }
            for t in v["tables"].as_array().into_iter().flatten() {
                let _ = writeln!(out, "\n{}:", s(&t["key"]));
                for p in t["strings"].as_array().into_iter().flatten() {
                    let _ = writeln!(out, "  {:<20} {}", s(&p[0]), s(&p[1]));
                }
            }
        }
        View::Text => out.push_str(&s(&v["text"])),
        View::Strings | View::Messages => {
            let key = if item.view == View::Strings {
                "strings"
            } else {
                "messages"
            };
            for p in v[key].as_array().into_iter().flatten() {
                let _ = writeln!(out, "{:>8}  {}", p[0].as_u64().unwrap_or(0), s(&p[1]));
            }
        }
        View::Dialog => {
            let d = &v["dialog"];
            let _ = writeln!(
                out,
                "\"{}\"  at {} (dialog units), style {}",
                s(&d["title"]),
                d["rect"],
                s(&d["style"])
            );
            if d["font"].is_object() {
                let _ = writeln!(
                    out,
                    "font: {} {} pt",
                    s(&d["font"]["face"]),
                    d["font"]["size"]
                );
            }
            for c in d["controls"].as_array().into_iter().flatten() {
                let text = if c["text"].is_null() {
                    String::new()
                } else {
                    format!(" {}", c["text"])
                };
                let id = c["id"].to_string();
                let _ = writeln!(
                    out,
                    "  {id:>6}  {:<12}{text}  at {}",
                    s(&c["class"]),
                    c["rect"]
                );
            }
        }
        View::Menu => {
            fn walk(out: &mut String, items: &[Value], depth: usize) {
                for i in items {
                    let pad = "  ".repeat(depth);
                    if i["separator"] == true {
                        let _ = writeln!(out, "{pad}--------");
                    } else if let Some(sub) = i["items"].as_array() {
                        let text = i["text"].as_str().unwrap_or("");
                        let _ = writeln!(
                            out,
                            "{pad}{}",
                            if text.is_empty() { "(popup)" } else { text }
                        );
                        walk(out, sub, depth + 1);
                    } else {
                        let _ = writeln!(
                            out,
                            "{pad}{}  ({})",
                            i["text"].as_str().unwrap_or(""),
                            i["id"]
                        );
                    }
                }
            }
            walk(
                &mut out,
                v["menu"].as_array().map_or(&[][..], Vec::as_slice),
                0,
            );
        }
        View::Accelerators => {
            for a in v["accelerators"].as_array().into_iter().flatten() {
                let _ = writeln!(out, "  {:<20} {}", s(&a["keys"]), a["id"]);
            }
        }
        View::Group => {
            for i in v["images"].as_array().into_iter().flatten() {
                let _ = writeln!(
                    out,
                    "  #{:<6} {}×{}, {} bits, {} bytes{}",
                    i["id"],
                    i["width"],
                    i["height"],
                    i["bits"],
                    i["bytes"],
                    if i["png"] == true { " (PNG)" } else { "" }
                );
            }
            let _ = writeln!(
                out,
                "\n(hexcavator resources --show {} --save <file.ico> writes it out)",
                item.id
            );
        }
        View::Image { .. } | View::Bitmap => {
            let _ = writeln!(
                out,
                "{}\n(hexcavator resources --show {} --save <file> writes it out)",
                s(&v["summary"]),
                item.id
            );
        }
        View::Table => {
            for p in v["pairs"].as_array().into_iter().flatten() {
                let _ = writeln!(out, "{:<22} {}", s(&p[0]), s(&p[1]));
            }
        }
        View::Hex => {
            let shown = &item.data[..item.data.len().min(most)];
            for (i, row) in shown.chunks(16).enumerate() {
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
            if item.data.len() > most {
                let more = item.data.len() - most;
                let _ = writeln!(out, "… ({more} bytes more; --limit 0 shows all)");
            }
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn list_text(file: &str, held: &Resources<'_>) -> String {
    let (items, cut) = (&held.items, held.cut);
    let mut out = String::new();
    let total: usize = items.iter().map(|i| i.data.len()).sum();
    if items.is_empty() {
        let _ = writeln!(out, "{file}: no resources or metadata");
        return out;
    }
    let _ = writeln!(out, "{file}: {} items, {total} bytes", items.len());
    let mut group = "";
    for i in items {
        if i.group != group {
            group = &i.group;
            let n = items.iter().filter(|x| x.group == group).count();
            let _ = writeln!(out, "\n{group} ({n})");
        }
        let lang = i.language.map(language).unwrap_or_default();
        let size = if i.data.is_empty() && !i.pairs.is_empty() {
            String::new()
        } else {
            format!("{} bytes", i.data.len())
        };
        let _ = writeln!(
            out,
            "  {:<24} {:<28} {:>12}  {}",
            i.id,
            lang,
            size,
            held.summary(i)
        );
    }
    if cut {
        let _ = writeln!(
            out,
            "\n(more than an undamaged image has: only the first {} listed)",
            items.len()
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn bytes_shown_and_left_out() {
        let data = [0u8; 10_000];
        let mut module = b"\0asm\x01\0\0\0\0\x92\x4e\x01x".to_vec();
        module.extend(data);
        let mut held = Resources::read(&module, turbonop_macho::SliceChoice::Host).unwrap();
        let item = held.find("x").unwrap();
        let all = detail(item, &held, usize::MAX);
        assert_eq!(all["truncated"], false);
        assert_eq!(all["hex"], base64(&data));
        let some = detail(item, &held, 16);
        assert_eq!(
            (&some["truncated"], &some["size"]),
            (&json!(true), &json!(10_000))
        );
        let text = detail_text(item, &some, 16);
        assert!(
            text.contains("… (9984 bytes more; --limit 0 shows all)"),
            "{text}"
        );
        assert!(!detail_text(item, &all, usize::MAX).contains("more"));
        assert_eq!(listed("f", Vec::new(), true)["truncated"], true);
        held.cut = true;
        assert!(list_text("f", &held).contains("only the first 1 listed"));
    }

    #[test]
    fn keys_named() {
        assert_eq!(key_name(0x70, true), "F1");
        assert_eq!(key_name(u16::from(b'O'), true), "O");
        assert_eq!(key_name(u16::from(b'o'), false), "'o'");
        assert_eq!(key_name(0xFF, true), "VK 0xff");
    }
}
