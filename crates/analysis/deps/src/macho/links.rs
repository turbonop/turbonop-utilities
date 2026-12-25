//! What a Mach-O file says of where its libraries are, and of what loads
//! it.

use std::path::Path;

use turbonop_image::AnyImage;
use turbonop_macho::{CpuType, FileType, LoadCommandType, Platform, version_string};
use turbonop_macho_image::ImageFile;

use super::places::{NO_FALLBACK_SDK, is_variable};

/// The SDK an Intel image counts as built with, where it says none: 10.5;
/// and an ARM64 one: 11.0.
const INTEL_SDK: u32 = 0xA_0500;
const ARM64_SDK: u32 = 0xB_0000;

/// Where a Mach-O file's libraries are looked for, and how it loads (none,
/// an object's).
#[derive(Default)]
pub(crate) struct Links {
    /// Its run paths (`LC_RPATH`).
    pub rpaths: Vec<String>,
    /// Whether it is an executable.
    pub executable: bool,
    /// Its own name, and its version, if it is a library.
    pub own: Option<(String, u32)>,
    /// dyld's variables that it carries (`LC_DYLD_ENVIRONMENT`), of those
    /// that count here.
    pub environment: Vec<(String, String)>,
    /// The systems it is for.
    platforms: Vec<Platform>,
    /// The SDK it was built with (or counts as built with).
    pub sdk: u32,
}

impl Links {
    pub fn read(image: Option<&AnyImage<'_>>) -> Links {
        let Some(macho) = image.and_then(AnyImage::macho_image) else {
            return Links::default();
        };
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let commands = macho.load_commands().iter();
        let environment = commands
            .filter(|c| c.cmd == LoadCommandType::DYLD_ENVIRONMENT)
            .filter_map(|c| {
                let variable = text(macho.macho().command_string(c, 8)?);
                let (name, value) = variable.split_once('=')?;
                is_variable(name).then(|| (name.to_string(), value.to_string()))
            });
        let (platforms, sdk) = systems(macho);
        Links {
            rpaths: macho.rpaths().into_iter().map(text).collect(),
            executable: macho.header().filetype == FileType::EXECUTE,
            own: macho.own_dylib().map(|d| (text(d.name), d.current_version)),
            environment: environment.collect(),
            platforms,
            sdk,
        }
    }

    /// The system it is for (macOS, if it doesn't say, or it is for that and
    /// Mac Catalyst).
    pub fn platform(&self) -> Platform {
        match self.platforms.first() {
            Some(first) if !self.platforms.contains(&Platform::MACOS) => *first,
            _ => Platform::MACOS,
        }
    }

    /// Whether what it links is looked for in dyld's own fallback
    /// directories: it was built with an SDK of before the fall of 2023.
    pub fn has_fallbacks(&self) -> bool {
        let first = match self.platform() {
            Platform::MACOS => NO_FALLBACK_SDK,
            Platform::IOS | Platform::TVOS | Platform::MACCATALYST => 17 << 16,
            Platform::WATCHOS => 10 << 16,
            Platform::XROS | Platform::XROS_SIMULATOR => 2 << 16,
            _ => return false,
        };
        self.sdk < first
    }

    /// Why a process of `self`'s doesn't take `library`: it is for another
    /// system.
    pub fn refuses(&self, library: &Links) -> Option<String> {
        let is = |p: &Platform| {
            library.platforms.contains(p)
                || (matches!(*p, Platform::MACCATALYST | Platform::IOS)
                    && library.platforms.contains(&Platform::MACOS))
        };
        if self.platforms.is_empty()
            || library.platforms.is_empty()
            || self.platforms.iter().any(is)
        {
            return None;
        }
        let names = |of: &[Platform]| {
            let names: Vec<String> = of.iter().map(Platform::to_string).collect();
            names.join(" and ")
        };
        Some(format!(
            "it is for {}, not {}",
            names(&library.platforms),
            names(&self.platforms)
        ))
    }
}

/// The systems an image is for, and the SDK it was built with: by its
/// `LC_BUILD_VERSION`s, or the older commands.
fn systems(macho: &ImageFile<'_>) -> (Vec<Platform>, u32) {
    let builds = macho.macho().build_versions();
    if let Some(first) = builds.first() {
        let mac = builds.iter().find(|b| b.platform == Platform::MACOS);
        let sdk = mac.unwrap_or(first).sdk;
        return (builds.iter().map(|b| b.platform).collect(), sdk);
    }
    for command in macho.load_commands() {
        let platform = match command.cmd {
            LoadCommandType::VERSION_MIN_MACOSX => Platform::MACOS,
            LoadCommandType::VERSION_MIN_IPHONEOS => Platform::IOS,
            LoadCommandType::VERSION_MIN_TVOS => Platform::TVOS,
            LoadCommandType::VERSION_MIN_WATCHOS => Platform::WATCHOS,
            _ => continue,
        };
        // (Its version, and its SDK's: 0, none, which is then as old.)
        let Some([version, sdk]) = macho.macho().command_words::<2>(command) else {
            continue;
        };
        return (vec![platform], if sdk == 0 { version } else { sdk });
    }
    let intel = matches!(macho.header().cputype, CpuType::X86_64 | CpuType::X86);
    (Vec::new(), if intel { INTEL_SDK } else { ARM64_SDK })
}

/// `path`, its symbolic links followed (as the system tells dyld where a
/// file it opened is), or as it was, where it has none.
pub(crate) fn real(path: &Path, sysroot: Option<&Path>) -> std::path::PathBuf {
    let Ok(whole) = std::path::absolute(path) else {
        return path.to_path_buf();
    };
    // (An absolute link in a system's copy is from its root.)
    let root = sysroot
        .and_then(|r| std::path::absolute(r).ok())
        .filter(|r| whole.starts_with(r))
        .or_else(|| whole.ancestors().last().map(Path::to_path_buf));
    let Some(root) = root else {
        return path.to_path_buf();
    };
    let real = crate::search::follow_links(&whole, &root);
    if real == crate::search::normalize(&whole) {
        path.to_path_buf()
    } else {
        real
    }
}

/// `version` as text (`14.0`).
pub(crate) fn version(version: u32) -> String {
    version_string(version)
}
