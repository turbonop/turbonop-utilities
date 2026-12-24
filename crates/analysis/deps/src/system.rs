//! What a system is whose libraries a graph has, by its own files: for a
//! reader on another machine.

use std::io::Read as _;
use std::path::Path;

use turbonop_image::Format;
use turbonop_mmap::Mmap;
use turbonop_pe_image::ImageFile;

use crate::Ctx;
use crate::elf::CLibrary;

/// What the system searched is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct System {
    /// Its name and version, by its own files: `Windows 10.0.26100.1`,
    /// `Ubuntu 26.04 LTS, glibc 2.43`, `macOS 15.1 (24B83)`. (`None`: they
    /// don't say, or no system was searched.)
    pub name: Option<String>,
    /// The machine it runs on, where they say.
    pub machine: Option<String>,
    /// Whether it is the one the search was made on (and not a copy of
    /// another's files).
    pub own: bool,
}

/// The most of a text file read.
const MAX_TEXT: u64 = 1 << 16;

/// What the system searched is.
pub(crate) fn read(ctx: &Ctx<'_>) -> System {
    let Some(root) = &ctx.sysroot else {
        return System::default();
    };
    let own = crate::search::host_sysroot(ctx.format).as_ref() == Some(root);
    let text = |at: &str| {
        let path = ctx.linked(&root.join(at));
        if !path.is_file() || !turbonop_mmap::is_local_path(&path) {
            return None;
        }
        let mut out = Vec::new();
        let file = std::fs::File::open(path).ok()?;
        file.take(MAX_TEXT).read_to_end(&mut out).ok()?;
        Some(String::from_utf8_lossy(&out).into_owned())
    };
    let (name, machine) = match ctx.format {
        Format::Pe => windows(root),
        Format::Elf => {
            let release = ["etc/os-release", "usr/lib/os-release"]
                .into_iter()
                .find_map(text)
                .and_then(|t| release_name(&t));
            let library = match crate::elf::c_library(ctx) {
                CLibrary::Glibc(Some((major, minor))) => Some(format!("glibc {major}.{minor}")),
                CLibrary::Musl => Some("musl".to_string()),
                CLibrary::Glibc(None) | CLibrary::Bionic | CLibrary::Other => None,
            };
            let name: Vec<String> = release.into_iter().chain(library).collect();
            ((!name.is_empty()).then(|| name.join(", ")), None)
        }
        Format::MachO => (
            text("System/Library/CoreServices/SystemVersion.plist").and_then(|t| macos_name(&t)),
            None,
        ),
        Format::Wasm
        | Format::Coff
        | Format::Dex
        | Format::Class
        | Format::Jar
        | Format::Bitcode => (None, None),
    };
    System { name, machine, own }
}

/// Windows', by its `ntdll.dll`.
fn windows(root: &Path) -> (Option<String>, Option<String>) {
    let path = root.join("System32").join("ntdll.dll");
    let Ok(map) = Mmap::open_named(path) else {
        return (None, None);
    };
    let Ok(pe) = ImageFile::parse(&map) else {
        return (None, None);
    };
    let version = pe.version_info().and_then(|v| v.fixed);
    (
        version.map(|v| {
            format!(
                "Windows {}",
                turbonop_pe_image::version::dotted(v.file_version)
            )
        }),
        Some(pe.machine().short_name().to_string()),
    )
}

/// `PRETTY_NAME` of an `os-release` file (shell assignments, quoted or not),
/// or its `NAME`.
fn release_name(text: &str) -> Option<String> {
    let value = |key: &str| {
        text.lines().find_map(|l| {
            let v = l.trim().strip_prefix(key)?.strip_prefix('=')?.trim();
            let quoted = ['"', '\'']
                .into_iter()
                .find_map(|q| v.strip_prefix(q)?.strip_suffix(q));
            let v = quoted.unwrap_or(v);
            (!v.is_empty()).then(|| v.to_string())
        })
    };
    value("PRETTY_NAME").or_else(|| value("NAME"))
}

/// macOS', by its `SystemVersion.plist` (XML).
fn macos_name(text: &str) -> Option<String> {
    let value = |key: &str| {
        let after = text.split_once(&format!("<key>{key}</key>"))?.1;
        let value = after.trim_start().strip_prefix("<string>")?;
        Some(value.split_once("</string>")?.0.trim().to_string())
    };
    let name = value("ProductName").unwrap_or_else(|| "macOS".into());
    let version = value("ProductVersion")?;
    Some(match value("ProductBuildVersion") {
        Some(build) => format!("{name} {version} ({build})"),
        None => format!("{name} {version}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let release = "NAME=Other\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\n";
        assert_eq!(release_name(release).as_deref(), Some("Ubuntu 26.04 LTS"));
        assert_eq!(release_name("NAME=Alpine\n").as_deref(), Some("Alpine"));
        assert_eq!(release_name("PRETTY_NAME=\"\"\nID=x"), None);
        let plist = "<dict>\n<key>ProductBuildVersion</key>\n<string>24B83</string>\n\
                     <key>ProductName</key>\n<string>macOS</string>\n\
                     <key>ProductVersion</key>\n<string>15.1</string></dict>";
        assert_eq!(macos_name(plist).as_deref(), Some("macOS 15.1 (24B83)"));
        assert_eq!(macos_name("<key>ProductVersion</key><integer>"), None);
        assert_eq!(macos_name(""), None);
    }
}
