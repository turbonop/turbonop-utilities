//! What an image itself records of the tools that built it.

use std::fmt::Write as _;

/// The linker's environment block (key, value pairs).
pub type Environment = Vec<(String, String)>;

/// What the image itself records of the tools that built it: a PE
/// image's linker version; an ELF image's `.comment` (each tool's); a
/// Mach-O image's `LC_BUILD_VERSION` (its platform, minimum OS, and SDK,
/// and each tool's version); a WebAssembly module's `producers`.
#[must_use]
pub fn recorded(image: &turbonop_image::AnyImage<'_>) -> Environment {
    use turbonop_image::AnyImage;
    let mut out = Vec::new();
    match image {
        AnyImage::Pe(pe) => {
            let h = pe.file().optional_header();
            out.push((
                "linker version".into(),
                format!(
                    "{}.{:02}",
                    h.major_linker_version(),
                    h.minor_linker_version()
                ),
            ));
        }
        AnyImage::Elf(_) | AnyImage::ElfObject(_) => {
            if let Some(e) = image.elf()
                && let Some(s) = e.section_by_name(b".comment")
            {
                let mut tools: Vec<String> = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for t in e.section_data(s).split(|&b| b == 0) {
                    let t = String::from_utf8_lossy(t).trim().to_string();
                    if !t.is_empty() && seen.insert(t.clone()) {
                        tools.push(t);
                    }
                }
                if !tools.is_empty() {
                    out.push(("comment".into(), tools.join("; ")));
                }
            }
        }
        AnyImage::MachO(_) | AnyImage::MachOObject(_) => {
            use turbonop_macho::version_string;
            let versions = image
                .macho()
                .map(turbonop_macho::MachO::build_versions)
                .unwrap_or_default();
            for b in versions {
                let mut platform = format!("{} {}", b.platform_name(), version_string(b.minos));
                if b.sdk != 0 {
                    let _ = write!(platform, " (SDK {})", version_string(b.sdk));
                }
                out.push(("platform".into(), platform));
                for t in &b.tools {
                    let name = t
                        .name()
                        .map_or_else(|| format!("tool {}", t.tool.0), str::to_string);
                    out.push((name, version_string(t.version)));
                }
            }
        }
        AnyImage::Wasm(m) => {
            let m = m.file();
            if let Some(s) = m.custom(b"producers") {
                let data = m.data();
                let start = usize::try_from(s.data_offset).unwrap_or(usize::MAX);
                let end = usize::try_from(s.contents_offset + s.contents_size).unwrap_or(0);
                out.extend(turbonop_metadata::resources::producers(
                    data.get(start..end).unwrap_or_default(),
                ));
            }
        }
        AnyImage::StaticLibrary(library) => {
            // (Each of its objects', once.)
            for (what, tool) in library.members().iter().flat_map(|m| recorded(&m.image)) {
                if !out.contains(&(what.clone(), tool.clone())) {
                    out.push((what, tool));
                }
            }
        }
        // (An object records no link, and bytecode has none.)
        AnyImage::CoffObject(_) | AnyImage::Bytecode(_) | AnyImage::Bitcode(_) => {}
    }
    out
}
