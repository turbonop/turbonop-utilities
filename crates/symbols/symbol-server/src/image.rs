//! Image files (not their debug information): what a crash dump records of
//! a module, and where servers would have it.

use std::ops::Range;

use turbonop_image::{AnyImage, CodeId, ImageView};

use crate::{Location, Servers, hex, safe_name};

/// What identifies an image file (not its debug information) on a
/// symbol server: what a crash dump records of a module.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ImageKey {
    /// A PE image: its file name, `TimeDateStamp`, and `SizeOfImage`.
    Pe {
        /// Its file name (or path).
        name: String,
        /// Its file header's `TimeDateStamp`.
        time_date_stamp: u32,
        /// Its optional header's `SizeOfImage`.
        size_of_image: u32,
    },
    /// An ELF image: its file name and build ID.
    BuildId {
        /// Its file name (or path).
        name: String,
        /// Its `NT_GNU_BUILD_ID` (or the prefix of it older Breakpad
        /// recorded).
        build_id: Vec<u8>,
    },
    /// A Mach-O image: its file name and UUID.
    Uuid {
        /// Its file name (or path).
        name: String,
        /// Its `LC_UUID`.
        uuid: [u8; 16],
    },
}

impl ImageKey {
    /// The image's file name (as the dump recorded it, its directories
    /// dropped).
    pub fn name(&self) -> &str {
        let (ImageKey::Pe { name, .. }
        | ImageKey::BuildId { name, .. }
        | ImageKey::Uuid { name, .. }) = self;
        name.rsplit(['/', '\\']).next().unwrap_or(name)
    }

    /// The key's index directory, the part between the names
    /// (`<TIMESTAMP><size>`, `elf-buildid-<id>`, `mach-uuid-<uuid>`).
    pub fn index(&self) -> String {
        match self {
            ImageKey::Pe {
                time_date_stamp,
                size_of_image,
                ..
            } => format!("{time_date_stamp:08X}{size_of_image:x}"),
            ImageKey::BuildId { build_id, .. } => format!("elf-buildid-{}", hex(build_id)),
            ImageKey::Uuid { uuid, .. } => format!("mach-uuid-{}", hex(uuid)),
        }
    }

    /// The part of `data` that is the image this names, if it's there (a
    /// universal file's slice; else all of it).
    pub fn matches(&self, data: &[u8]) -> Option<Range<usize>> {
        if let ImageKey::Uuid { uuid, .. } = self
            && let Some(archs) = turbonop_macho::fat_archs(data)
        {
            return archs.iter().find_map(|a| {
                let start = usize::try_from(a.offset).ok()?;
                let end = start.checked_add(usize::try_from(a.size).ok()?)?;
                let slice = data.get(start..end)?;
                let m = turbonop_macho::MachO::parse(slice).ok()?;
                (m.uuid() == Some(*uuid)).then_some(start..end)
            });
        }
        let image = AnyImage::parse(data).ok()?;
        let all = 0..data.len();
        let same = match (self, image.code_id()?) {
            (
                ImageKey::Pe {
                    time_date_stamp,
                    size_of_image,
                    ..
                },
                CodeId::Pe {
                    time_date_stamp: stamp,
                    size_of_image: size,
                    ..
                },
            ) => stamp == *time_date_stamp && size == *size_of_image,
            // (Older Breakpad recorded a build ID's first 16 bytes.)
            (ImageKey::BuildId { build_id, .. }, CodeId::BuildId(id)) => {
                id == build_id.as_slice()
                    || (build_id.len() == 16 && id.len() > 16 && id.starts_with(build_id))
            }
            (ImageKey::Uuid { uuid, .. }, CodeId::Uuid(id)) => id == *uuid,
            (
                ImageKey::Pe { .. } | ImageKey::BuildId { .. } | ImageKey::Uuid { .. },
                CodeId::Pe { .. } | CodeId::BuildId(_) | CodeId::Uuid(_),
            ) => false,
        };
        same.then_some(all)
    }
}

/// The key a server with Microsoft's layout keeps an image under:
/// `app.exe/<TIMESTAMP><size>/app.exe`, `libc.so.6/elf-buildid-<id>/libc.so.6`,
/// `App/mach-uuid-<uuid>/App` (names lowercase, as SSQP's keys are).
pub fn image_ssqp_key(key: &ImageKey) -> Option<String> {
    let name = key.name().to_ascii_lowercase();
    if !safe_name(&name) {
        return None;
    }
    if let ImageKey::BuildId { build_id, .. } = key
        && build_id.len() < 2
    {
        return None;
    }
    Some(format!("{name}/{}/{name}", key.index()))
}

/// The path a debuginfod server serves an image at, if it can (ELF only:
/// `buildid/<id>/executable`).
pub fn image_debuginfod_path(key: &ImageKey) -> Option<String> {
    match key {
        ImageKey::BuildId { build_id, .. } if build_id.len() >= 2 => {
            Some(format!("buildid/{}/executable", hex(build_id)))
        }
        _ => None,
    }
}

/// Where the servers would have an image.
pub fn image_locations(servers: &Servers, key: &ImageKey) -> Vec<Location> {
    servers.locations(image_ssqp_key(key), image_debuginfod_path(key))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    #[test]
    fn image_keys() {
        let pe = ImageKey::Pe {
            name: r"C:\Windows\System32\NTDLL.dll".into(),
            time_date_stamp: 0x0A1B_2C3D,
            size_of_image: 0x1F_8000,
        };
        assert_eq!(pe.name(), "NTDLL.dll");
        assert_eq!(
            image_ssqp_key(&pe).as_deref(),
            Some("ntdll.dll/0A1B2C3D1f8000/ntdll.dll")
        );
        assert_eq!(image_debuginfod_path(&pe), None);
        let elf = ImageKey::BuildId {
            name: "/usr/lib/libc.so.6".into(),
            build_id: vec![0xab, 0xcd, 0xef],
        };
        assert_eq!(
            image_ssqp_key(&elf).as_deref(),
            Some("libc.so.6/elf-buildid-abcdef/libc.so.6")
        );
        assert_eq!(
            image_debuginfod_path(&elf).as_deref(),
            Some("buildid/abcdef/executable")
        );
        let mach = ImageKey::Uuid {
            name: "/System/Library/Frameworks/Foundation.framework/Foundation".into(),
            uuid: [0x0f; 16],
        };
        assert_eq!(
            image_ssqp_key(&mach).as_deref(),
            Some("foundation/mach-uuid-0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f/foundation")
        );
        // Names that would leave the key's directory.
        let bad = ImageKey::Pe {
            name: "a b.dll".into(),
            time_date_stamp: 1,
            size_of_image: 1,
        };
        assert_eq!(image_ssqp_key(&bad), None);
        let servers = Servers {
            symbol_servers: vec!["https://msdl.microsoft.com/download/symbols".into()],
            debuginfod: vec!["https://debuginfod.example/".into()],
            cache: Some(PathBuf::from("/c")),
        };
        let l = image_locations(&servers, &elf);
        assert_eq!(l.len(), 2);
        assert_eq!(
            l[0].url,
            "https://msdl.microsoft.com/download/symbols/libc.so.6/elf-buildid-abcdef/libc.so.6"
        );
        assert_eq!(
            l[0].cached,
            Some(
                Path::new("/c")
                    .join("libc.so.6")
                    .join("elf-buildid-abcdef")
                    .join("libc.so.6")
            )
        );
        assert_eq!(
            l[1].url,
            "https://debuginfod.example/buildid/abcdef/executable"
        );
        assert_eq!(
            l[1].cached,
            Some(Path::new("/c").join("abcdef").join("executable"))
        );
        assert_eq!(image_locations(&servers, &pe).len(), 1);
    }
}
