//! Files of a virtual machine's bytecode: a Java class file, an Android DEX
//! file, and the archives they are shipped in: JARs, APKs, app bundles, and
//! the like.
//!
//! None is loaded at an address: the runtime reads it as a file. So here an
//! address is an offset into the file, the whole of which is "in memory",
//! and the sections are the file's own parts, every byte in one: a DEX
//! file's as its map lists them, a class file's as its format orders them, a
//! JAR's entries, then its central directory; a runtime image's modules; an APK's entries by the
//! directory they are in.

mod parts;

use alloc::vec::Vec;
use std::sync::OnceLock;

use turbonop_core::{Endian, Result};
use turbonop_dex::Dex;
use turbonop_java::ClassFile;
use turbonop_java::runtime_image::Header;
use turbonop_zip::Archive;

use crate::view::{CodeId, Export, InitializerList, Library, Mapping, Segment, UnwindTable};
use crate::{
    Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot, PointerSlot,
    Section,
};

/// Which kind of file of bytecode one is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BytecodeKind {
    /// An Android DEX file (or a container of several).
    Dex,
    /// A Java class file.
    Class,
    /// A JAR: a ZIP archive with a manifest or classes.
    Jar,
    /// A web application: a JAR with a `WEB-INF`, in which its classes and
    /// the JARs it uses are.
    War,
    /// An enterprise application: a JAR of web applications and other
    /// modules, each a JAR.
    Ear,
    /// A module of the JDK's making: classes, native libraries, and
    /// configuration, in a ZIP archive with a header before it.
    Jmod,
    /// The image of a Java runtime: every module's classes and resources
    /// (`lib/modules`).
    RuntimeImage,
    /// An Android package.
    Apk,
    /// Several of one application (its base, and its splits), as bundletool
    /// writes them.
    ApkSet,
    /// An Android App Bundle, of which Google Play makes APKs.
    AppBundle,
    /// An Android library: a JAR, native libraries, and resources.
    Aar,
}

/// What a JMOD starts with, before the archive.
const JMOD_MAGIC: &[u8] = b"JM\x01\0";

impl BytecodeKind {
    /// Every kind.
    pub const ALL: [Self; 11] = [
        Self::Dex,
        Self::Class,
        Self::Jar,
        Self::War,
        Self::Ear,
        Self::Jmod,
        Self::RuntimeImage,
        Self::Apk,
        Self::ApkSet,
        Self::AppBundle,
        Self::Aar,
    ];

    /// What `data` is, by its first bytes (and a ZIP archive's entries), if
    /// it is one of these.
    pub fn of(data: &[u8]) -> Option<Self> {
        if turbonop_dex::header::is_dex(data) {
            return Some(Self::Dex);
        }
        if turbonop_java::is_class(data) {
            return Some(Self::Class);
        }
        if turbonop_java::runtime_image::is_runtime_image(data) {
            return Some(Self::RuntimeImage);
        }
        let is_module = data.starts_with(JMOD_MAGIC);
        if !is_module && !data.starts_with(b"PK\x03\x04") {
            return None;
        }
        let archive = Archive::parse(data).ok()?;
        if is_module {
            return Some(Self::Jmod);
        }
        Self::of_archive(&archive)
    }

    /// What `archive` is, by the names of its entries.
    pub fn of_archive(archive: &Archive<'_>) -> Option<Self> {
        let has = |name: &str| archive.find(name).is_some();
        if has("AndroidManifest.xml") {
            let is_library = has("classes.jar") || has("R.txt");
            return Some(if is_library { Self::Aar } else { Self::Apk });
        }
        let any = |f: &dyn Fn(&str) -> bool| archive.entries().iter().any(|e| f(&e.name()));
        if has("BundleConfig.pb") && any(&|n| n.ends_with("/manifest/AndroidManifest.xml")) {
            return Some(Self::AppBundle);
        }
        if has("toc.pb") && any(&|n| n.ends_with(".apk")) {
            return Some(Self::ApkSet);
        }
        if has("META-INF/application.xml") {
            return Some(Self::Ear);
        }
        if any(&|n| n.starts_with("WEB-INF/")) {
            return Some(Self::War);
        }
        // (A JAR of Android's has DEX files in it.)
        let is_jar = any(&|n| {
            n.eq_ignore_ascii_case(turbonop_java::jar::MANIFEST_NAME)
                || n.ends_with(".class")
                || n == "classes.dex"
        });
        is_jar.then_some(Self::Jar)
    }

    /// Its name, as text shows it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Dex => "DEX",
            Self::Class => "Java class",
            Self::Jar => "JAR",
            Self::War => "WAR",
            Self::Ear => "EAR",
            Self::Jmod => "JMOD",
            Self::RuntimeImage => "Java runtime image",
            Self::Apk => "APK",
            Self::ApkSet => "APK set",
            Self::AppBundle => "Android App Bundle",
            Self::Aar => "AAR",
        }
    }

    /// Its name in one word, as machine-readable answers have it: its usual
    /// extension.
    pub fn word(self) -> &'static str {
        match self {
            Self::Dex => "dex",
            Self::Class => "class",
            Self::Jar => "jar",
            Self::War => "war",
            Self::Ear => "ear",
            Self::Jmod => "jmod",
            Self::RuntimeImage => "jimage",
            Self::Apk => "apk",
            Self::ApkSet => "apks",
            Self::AppBundle => "aab",
            Self::Aar => "aar",
        }
    }

    /// Whether it is a ZIP archive (else a DEX or class file itself, or a
    /// runtime image).
    pub fn is_archive(self) -> bool {
        !matches!(self, Self::Dex | Self::Class | Self::RuntimeImage)
    }

    /// Whether its code is Android's (DEX files), not Java's.
    pub fn is_android(self) -> bool {
        matches!(self, Self::Dex | Self::Apk | Self::ApkSet | Self::AppBundle)
    }
}

/// A file of bytecode's view (see [`ImageView`]).
#[derive(Clone, Debug)]
pub struct BytecodeFile<'data> {
    kind: BytecodeKind,
    data: &'data [u8],
    sections: OnceLock<Vec<Section<'data>>>,
}

impl<'data> BytecodeFile<'data> {
    /// Reads `data`, a file of `kind`: checks that it reads.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub fn parse(data: &'data [u8], kind: BytecodeKind) -> Result<Self> {
        match kind {
            BytecodeKind::Dex => drop(Dex::parse_all(data)?),
            BytecodeKind::Class => drop(ClassFile::parse(data)?),
            BytecodeKind::RuntimeImage => _ = Header::parse(data)?,
            _ => drop(Archive::parse(data)?),
        }
        Ok(Self {
            kind,
            data,
            sections: OnceLock::new(),
        })
    }

    /// Which kind of file it is.
    pub fn bytecode(&self) -> BytecodeKind {
        self.kind
    }
}

impl<'data> ImageView<'data> for BytecodeFile<'data> {
    fn data(&self) -> &'data [u8] {
        self.data
    }

    fn format(&self) -> Format {
        Format::Bytecode(self.kind)
    }

    fn kind(&self) -> FileType {
        FileType::Linked
    }

    fn arch(&self) -> Arch {
        if self.kind.is_android() {
            Arch::Dalvik
        } else {
            Arch::Jvm
        }
    }

    fn hybrid(&self) -> Option<Hybrid> {
        None
    }

    fn endian(&self) -> Endian {
        match self.kind {
            BytecodeKind::Class => Endian::Big,
            _ => Endian::Little,
        }
    }

    fn symbol_prefix(&self) -> &'static str {
        ""
    }

    fn sections(&self) -> &[Section<'data>] {
        if let Some(known) = self.sections.get() {
            return known;
        }
        // (An archive is read on every core, so not within the lock: a
        // thread that waits for its part may take up another task, which
        // may ask for this.)
        let sections = parts::sections(self.data, self.kind);
        self.sections.get_or_init(|| sections)
    }

    fn section_alignment(&self) -> Option<u64> {
        None
    }

    fn file_alignment(&self) -> Option<u64> {
        None
    }

    fn image_base(&self) -> u64 {
        0
    }

    fn bytes_at(&self, address: u64, len: u64) -> Option<&'data [u8]> {
        let start = usize::try_from(address).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        self.data.get(start..end)
    }

    fn address_to_offset(&self, address: u64) -> Option<u64> {
        (address < self.data.len() as u64).then_some(address)
    }

    fn entry(&self) -> Option<u64> {
        None
    }

    fn segments(&self) -> &[Segment<'data>] {
        &[]
    }

    fn mapping(&self) -> Option<Mapping> {
        None
    }

    fn extent(&self) -> Option<(u64, u64)> {
        Some((0, self.data.len() as u64))
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        None
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        Vec::new()
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        // (Its classes' members: `turbonop_debuginfo::bytecode_backend`'s.)
        Vec::new()
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        Vec::new()
    }

    fn exports(&self) -> Vec<Export<'data>> {
        Vec::new()
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        Vec::new()
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        Vec::new()
    }

    fn initializers(&self) -> Vec<InitializerList> {
        Vec::new()
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        &[]
    }
}
