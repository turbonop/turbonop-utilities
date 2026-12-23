//! What a Mach-O image says of itself.

use super::*;

pub(super) fn macho_items<'d>(
    m: &turbonop_macho::MachO<'d>,
    image: Option<&turbonop_macho_image::ImageFile<'d>>,
) -> Vec<Item<'d>> {
    let mut out = Vec::new();
    let data = m.data();
    if let Some(s) = m.sections().iter().find(|s| s.sectname == b"__info_plist") {
        let start = s.offset as usize;
        let len = usize::try_from(s.size).unwrap_or(0);
        if let Some(bytes) = data.get(start..start.saturating_add(len)) {
            out.push(Item::new(
                "Info.plist".into(),
                "Info.plist",
                "__TEXT,__info_plist",
                bytes,
                View::Text,
            ));
        }
    }
    // (An object has no code signature.)
    if let Some(sig) = image.and_then(turbonop_macho_image::ImageFile::code_signature) {
        let (off, size) = m
            .command(turbonop_macho::LoadCommandType::CODE_SIGNATURE)
            .and_then(|lc| m.linkedit_data(lc))
            .unwrap_or((0, 0));
        let blobs = data
            .get(off as usize..(off as usize).saturating_add(size as usize))
            .unwrap_or_default();
        for b in &sig.blobs {
            let (name, view) = match b.magic {
                0xFADE_7171 => ("Entitlements", View::Text),
                0xFADE_7172 => ("Entitlements (DER)", View::Hex),
                _ => continue,
            };
            // (A blob: its magic and length, then its contents.)
            let start = b.offset as usize + 8;
            let end = (b.offset as usize).saturating_add(b.length as usize);
            if let Some(bytes) = blobs.get(start..end) {
                out.push(Item::new(name.into(), "Code signature", name, bytes, view));
            }
        }
    }
    let mut pairs = Vec::new();
    for b in m.build_versions() {
        let platform = match b.platform.0 {
            1 => "macOS",
            2 => "iOS",
            3 => "tvOS",
            4 => "watchOS",
            5 => "bridgeOS",
            6 => "Mac Catalyst",
            7 => "iOS Simulator",
            8 => "tvOS Simulator",
            9 => "watchOS Simulator",
            10 => "DriverKit",
            11 => "visionOS",
            12 => "visionOS Simulator",
            _ => "an unknown platform",
        };
        let v = turbonop_macho::version_string;
        pairs.push(("Platform".into(), platform.into()));
        pairs.push(("Minimum OS".into(), v(b.minos)));
        pairs.push(("SDK".into(), v(b.sdk)));
        // (The tools that built it: its compiler and linker, by version.)
        let tools: Vec<String> = b
            .tools
            .iter()
            .map(|t| match t.name() {
                Some(n) => format!("{n} {}", v(t.version)),
                None => format!("tool {} {}", t.tool.0, v(t.version)),
            })
            .collect();
        if !tools.is_empty() {
            pairs.push(("Built with".into(), tools.join(", ")));
        }
    }
    if let Some(u) = m.uuid() {
        let hex: String = u.iter().map(|b| format!("{b:02X}")).collect();
        let dashed = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        pairs.push(("UUID".into(), dashed));
    }
    pairs.extend(turbonop_signature::info::macho(m));
    if !pairs.is_empty() {
        let mut item = Item::new(
            "Versions".into(),
            "Versions",
            "load commands",
            &[],
            View::Table,
        );
        item.pairs = pairs;
        out.push(item);
    }
    out
}
