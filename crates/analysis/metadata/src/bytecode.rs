//! What bytecode says of itself: a class file, DEX files, and an archive of
//! either, as fields and as the lines written of them.

use serde::Serialize;
use turbonop_core::text::thousands as num;
use turbonop_dex::Dex;
use turbonop_java::runtime_image::RuntimeImage;
use turbonop_java::{ClassFile, Jar, access};
use turbonop_zip::{Archive, method};

use crate::application::Application;
use crate::managed::{Managed, PortablePdb};
use crate::native_aot::NativeAot;
use crate::package::{Package, signing_block_line};
use crate::summary::count;

/// What bytecode, or an archive of it, says of itself: nothing, of any
/// other file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bytecode {
    /// Of a class file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_file: Option<Class>,
    /// Of a DEX file: it, or each of a container's.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dex: Vec<DexHeader>,
    /// Of a ZIP archive of any kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<ArchiveContents>,
    /// What a Java runtime's image holds, if it is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_image: Option<RuntimeImageContents>,
    /// Of an archive with a manifest, or classes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jar: Option<JarContents>,
    /// Of an Android package: its name, version, API levels, signatures,
    /// and sizes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<Package>,
    /// Of a .NET assembly, or a module of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<Managed>,
    /// Of a program that .NET compiled ahead of time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_aot: Option<NativeAot>,
    /// Of a portable PDB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portable_pdb: Option<PortablePdb>,
    /// Of a .NET application's native host with the application in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<Application>,
    /// Why it can't be read, if it is such a file and can't be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// What a class file says of its class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Class {
    /// Its name, as Java writes it.
    pub name: String,
    /// `class`, `interface`, `annotation`, `enum`, or `module`.
    pub kind: &'static str,
    /// The class it extends, but for `java.lang.Object`.
    pub base: Option<String>,
    /// The interfaces it implements (or, one itself, extends).
    pub interfaces: Vec<String>,
    /// The file it was compiled from.
    pub source_file: Option<String>,
    /// The class file format's version.
    pub class_file_version: ClassVersion,
    /// Whether it needs that version's preview features.
    pub has_preview_features: bool,
    /// Its fields.
    pub field_count: usize,
    /// Its methods.
    pub method_count: usize,
    /// Its constant pool's entries.
    pub constant_count: usize,
    /// Its constant pool's size.
    pub constant_pool_size: u64,
    /// The attributes that can't be read.
    pub unreadable_attribute_count: usize,
}

/// A class file format's version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassVersion {
    /// Its major version.
    pub major: u16,
    /// The least Java that runs it, if it is one known.
    pub java: Option<String>,
}

/// What a DEX file's header says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DexHeader {
    /// Its format's version: `039`.
    pub format_version: String,
    /// Where it is in the file (in a container; or 0).
    pub offset: u64,
    /// Its size, as it says.
    pub size: u64,
    /// Its Adler-32 checksum.
    #[serde(serialize_with = "hexadecimal")]
    pub adler32: u32,
    /// Whether that is right.
    pub is_adler32_valid: bool,
    /// Its SHA-1 of itself.
    pub sha1: String,
    /// Whether that is right.
    pub is_sha1_valid: bool,
    /// The strings it has.
    pub string_count: u32,
    /// The types it names.
    pub type_count: u32,
    /// The methods' prototypes it names.
    pub prototype_count: u32,
    /// The fields it names, its own and others'.
    pub field_count: u32,
    /// The methods it names, its own and others': 65,536 at most.
    pub method_count: u32,
    /// The classes it defines.
    pub class_count: u32,
    /// Its call sites.
    pub call_site_count: u32,
    /// Its method handles.
    pub method_handle_count: u32,
    /// The methods it has code of.
    pub method_with_code_count: u64,
    /// Those methods' code items' size.
    pub code_size: u64,
    /// Whether it says which of its members are hidden API's.
    pub has_hidden_api_flags: bool,
}

/// What a ZIP archive holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveContents {
    /// Its entries, directories too.
    pub entry_count: usize,
    /// Its files' sizes uncompressed.
    pub unpacked_size: u64,
    /// The files stored uncompressed (but for empty ones).
    pub stored_count: usize,
    /// Those files' size.
    pub stored_size: u64,
    /// The size of what the file has before the archive.
    pub prefix_size: u64,
}

/// What the image of a Java runtime holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeImageContents {
    /// The format's version: `1.0`.
    pub image_version: String,
    /// Its modules, by name.
    pub modules: Vec<String>,
    /// Their files that are classes.
    pub class_count: usize,
    /// Those that aren't.
    pub resource_count: usize,
    /// Those that are compressed.
    pub compressed_count: usize,
    /// Their size uncompressed.
    pub unpacked_size: u64,
}

/// What an archive has as a JAR.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JarContents {
    /// The class that is run, as its manifest says.
    pub main_class: Option<String>,
    /// What made it, as its manifest says.
    pub created_by: Option<String>,
    /// Why its manifest can't be read, if it can't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_error: Option<String>,
    /// Its class files, of every version.
    pub class_count: usize,
    /// Those that can't be read.
    pub unreadable_class_count: usize,
    /// The packages they are in.
    pub package_count: usize,
    /// The oldest version of a class.
    pub oldest_version: Option<ClassVersion>,
    /// The newest version of a class: the Java that runs them all.
    pub newest_version: Option<ClassVersion>,
    /// Whether it has a module's descriptor.
    pub is_modular: bool,
    /// Whether it has other classes for later versions of Java.
    pub is_multi_release: bool,
    /// Those versions.
    pub releases: Vec<u32>,
    /// Its signatures' files.
    pub signature_files: Vec<String>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "what serde calls it with"
)]
fn hexadecimal<S: serde::Serializer>(value: &u32, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&format_args!("{value:#x}"))
}

impl Bytecode {
    pub(crate) fn of_class(data: &[u8]) -> Self {
        match ClassFile::parse(data) {
            Ok(c) => Self {
                class_file: Some(Class::of(&c)),
                ..Self::default()
            },
            Err(e) => Self::unreadable(format!("class file unreadable: {e}")),
        }
    }

    /// (Nothing, if `pe` isn't managed.)
    pub(crate) fn of_pe(pe: &turbonop_pe_image::ImageFile<'_>) -> Self {
        match turbonop_clr::CliImage::parse(pe) {
            Ok(cli) => Self {
                managed: cli.map(|cli| Managed::of(&cli)),
                ..Self::default()
            },
            Err(e) => Self::unreadable(format!("metadata unreadable: {e}")),
        }
    }

    pub(crate) fn of_portable_pdb(data: &[u8]) -> Self {
        match turbonop_clr::Metadata::parse(data) {
            Ok(metadata) => Self {
                portable_pdb: PortablePdb::of(&metadata),
                ..Self::default()
            },
            Err(e) => Self::unreadable(format!("metadata unreadable: {e}")),
        }
    }

    pub(crate) fn of_dex(data: &[u8]) -> Self {
        match Dex::parse_all(data) {
            Ok(all) => Self {
                dex: all.iter().map(DexHeader::of).collect(),
                ..Self::default()
            },
            Err(e) => Self::unreadable(format!("unreadable: {e}")),
        }
    }

    pub(crate) fn of_archive(data: &[u8], archive: Archive<'_>) -> Self {
        Self {
            archive: Some(ArchiveContents::of(&archive)),
            package: Package::of(data),
            jar: JarContents::of(&Jar::from_archive(archive)),
            ..Self::default()
        }
    }

    pub(crate) fn of_runtime_image(data: &[u8]) -> Self {
        match RuntimeImage::parse(data) {
            Ok(image) => Self {
                runtime_image: Some(RuntimeImageContents::of(&image)),
                ..Self::default()
            },
            Err(e) => Self::unreadable(format!("unreadable: {e}")),
        }
    }

    fn unreadable(why: String) -> Self {
        Self {
            unreadable: Some(why),
            ..Self::default()
        }
    }

    /// It, a line for each thing it says.
    pub(crate) fn lines(&self, data: &[u8]) -> Vec<String> {
        let mut out: Vec<String> = self.unreadable.iter().cloned().collect();
        out.extend(self.managed.iter().flat_map(Managed::lines));
        out.extend(self.native_aot.iter().flat_map(NativeAot::lines));
        out.extend(self.portable_pdb.iter().flat_map(PortablePdb::lines));
        out.extend(self.application.iter().flat_map(Application::lines));
        out.extend(self.class_file.iter().flat_map(Class::lines));
        if self.dex.len() > 1 {
            out.push(format!("container of {} DEX files", self.dex.len()));
        }
        let is_container = self.dex.len() > 1;
        out.extend(self.dex.iter().flat_map(|d| d.lines(is_container)));
        out.extend(self.archive.iter().flat_map(ArchiveContents::lines));
        out.extend(
            self.runtime_image
                .iter()
                .flat_map(RuntimeImageContents::lines),
        );
        out.extend(self.package.iter().flat_map(Package::lines));
        if self.archive.is_some() {
            out.extend(signing_block_line(data));
        }
        let is_package = self.package.is_some();
        out.extend(self.jar.iter().flat_map(|j| j.lines(is_package)));
        out
    }
}

impl ClassVersion {
    fn of(major: u16) -> Self {
        Self {
            major,
            java: turbonop_java::java_version_name(major).map(Into::into),
        }
    }

    /// The Java it is, or else its number.
    fn name(&self) -> String {
        match &self.java {
            Some(java) => format!("Java {java}"),
            None => format!("version {}", self.major),
        }
    }
}

impl Class {
    fn of(c: &ClassFile<'_>) -> Self {
        let dotted = |n: &str| n.replace('/', ".");
        let kind = if c.is_module() {
            "module"
        } else if c.access_flags & access::ANNOTATION != 0 {
            "annotation"
        } else if c.is_interface() {
            "interface"
        } else if c.access_flags & access::ENUM != 0 {
            "enum"
        } else {
            "class"
        };
        let base = c.super_name().ok().flatten();
        let pool = &c.layout().constant_pool;
        Self {
            name: c.name().map_or_else(|e| format!("<{e}>"), |n| dotted(&n)),
            kind,
            base: base.filter(|b| b != "java/lang/Object").map(|b| dotted(&b)),
            interfaces: c
                .interface_names()
                .unwrap_or_default()
                .iter()
                .map(|n| dotted(n))
                .collect(),
            source_file: c.source_file().map(Into::into),
            class_file_version: ClassVersion::of(c.major_version),
            has_preview_features: c.uses_preview_features(),
            field_count: c.fields.len(),
            method_count: c.methods.len(),
            constant_count: c.constant_pool.count().saturating_sub(1),
            constant_pool_size: pool.end - pool.start,
            unreadable_attribute_count: c.malformed_attributes().len(),
        }
    }

    fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(match (self.kind, &self.base) {
            ("module", _) => format!("module descriptor ({})", self.name),
            ("annotation", _) => format!("annotation interface {}", self.name),
            (kind, Some(base)) => format!("{kind} {} extends {base}", self.name),
            (kind, None) => format!("{kind} {}", self.name),
        });
        out.push(format!(
            "{} fields, {} methods, {} interfaces; constant pool of {} entries ({} bytes)",
            num(self.field_count),
            num(self.method_count),
            num(self.interfaces.len()),
            num(self.constant_count),
            num(self.constant_pool_size)
        ));
        if let Some(s) = &self.source_file {
            out.push(format!("source file: {s}"));
        }
        if self.unreadable_attribute_count > 0 {
            let bad = self.unreadable_attribute_count;
            out.push(format!("{bad} attributes unreadable"));
        }
        out
    }
}

impl DexHeader {
    fn of(d: &Dex<'_>) -> Self {
        let h = d.header();
        let valid = d.verify();
        let (mut with_code, mut code_size) = (0u64, 0u64);
        for class in turbonop_dex::size::class_sizes(d).into_iter().flatten() {
            for m in class.methods.iter().filter(|m| m.code != 0) {
                with_code += 1;
                code_size = code_size.saturating_add(u64::from(m.code));
            }
        }
        Self {
            format_version: h.version_str().into(),
            offset: d.offset() as u64,
            size: u64::from(h.file_size),
            adler32: h.checksum,
            is_adler32_valid: valid.checksum_ok,
            sha1: h.signature.iter().map(|b| format!("{b:02x}")).collect(),
            is_sha1_valid: valid.signature_ok,
            string_count: h.string_ids_size,
            type_count: h.type_ids_size,
            prototype_count: h.proto_ids_size,
            field_count: h.field_ids_size,
            method_count: h.method_ids_size,
            class_count: h.class_defs_size,
            call_site_count: d.call_site_count(),
            method_handle_count: d.method_handle_count(),
            method_with_code_count: with_code,
            code_size,
            has_hidden_api_flags: d.hiddenapi_offset().is_some(),
        }
    }

    fn lines(&self, is_in_container: bool) -> Vec<String> {
        let ok = |b: bool| if b { "valid" } else { "INVALID" };
        let at = if is_in_container {
            format!(" at {:#x}", self.offset)
        } else {
            String::new()
        };
        let mut out = vec![
            format!(
                "DEX {}{at}, {} bytes: checksum {:08x} {}, signature {} {}",
                self.format_version,
                num(self.size),
                self.adler32,
                ok(self.is_adler32_valid),
                self.sha1,
                ok(self.is_sha1_valid)
            ),
            format!(
                "{} strings, {} types, {} prototypes, {} fields, {} methods, {} classes",
                num(self.string_count),
                num(self.type_count),
                num(self.prototype_count),
                num(self.field_count),
                num(self.method_count),
                num(self.class_count)
            ),
            format!(
                "{} methods with code, {} bytes of code items",
                num(self.method_with_code_count),
                num(self.code_size)
            ),
        ];
        let extra: Vec<String> = [
            (self.call_site_count, "call sites"),
            (self.method_handle_count, "method handles"),
        ]
        .iter()
        .filter(|(n, _)| *n != 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        if !extra.is_empty() {
            out.push(extra.join(", "));
        }
        if self.has_hidden_api_flags {
            out.push("hidden-API flags".to_string());
        }
        out
    }
}

impl ArchiveContents {
    fn of(archive: &Archive<'_>) -> Self {
        let entries = archive.entries();
        let stored = entries
            .iter()
            .filter(|e| e.method == method::STORED && e.uncompressed_size > 0);
        let (stored_count, stored_size) = stored.fold((0, 0u64), |(n, size), e| {
            (n + 1, size.saturating_add(e.compressed_size))
        });
        let sizes = entries.iter().map(|e| e.uncompressed_size);
        Self {
            entry_count: archive.len(),
            unpacked_size: sizes.fold(0, u64::saturating_add),
            stored_count,
            stored_size,
            prefix_size: archive.base(),
        }
    }

    fn lines(&self) -> Vec<String> {
        let before = match self.prefix_size {
            0 => String::new(),
            size => format!(", after {} bytes of other data", num(size)),
        };
        let mut out = vec![format!(
            "{}, {} bytes uncompressed{before}",
            count(self.entry_count, "entry", "entries"),
            num(self.unpacked_size),
        )];
        if self.stored_count > 0 {
            let what = count(self.stored_count, "file", "files");
            let size = num(self.stored_size);
            out.push(format!("not compressed: {what}, {size} bytes"));
        }
        out
    }
}

impl RuntimeImageContents {
    fn of(image: &RuntimeImage<'_>) -> Self {
        let (major, minor) = image.header.version;
        let mut out = Self {
            image_version: format!("{major}.{minor}"),
            ..Self::default()
        };
        let mut modules = std::collections::BTreeSet::new();
        for r in image.resources.iter().filter(|r| !r.is_directory()) {
            modules.insert(r.module);
            *(if r.extension == b"class" {
                &mut out.class_count
            } else {
                &mut out.resource_count
            }) += 1;
            out.compressed_count += usize::from(r.is_compressed);
            out.unpacked_size = out.unpacked_size.saturating_add(r.size);
        }
        let name = |m: &[u8]| String::from_utf8_lossy(m).into_owned();
        out.modules = modules.into_iter().map(name).collect();
        out
    }

    fn lines(&self) -> Vec<String> {
        let mut out = vec![
            format!(
                "{}: {}",
                count(self.modules.len(), "module", "modules"),
                self.modules.join(", ")
            ),
            format!(
                "{}, {}, {} bytes uncompressed",
                count(self.class_count, "class", "classes"),
                count(self.resource_count, "other file", "other files"),
                num(self.unpacked_size)
            ),
        ];
        if self.compressed_count > 0 {
            let of = self.class_count + self.resource_count;
            out.push(format!(
                "compressed: {} of {}",
                num(self.compressed_count as u64),
                count(of, "file", "files")
            ));
        }
        out
    }
}

impl JarContents {
    /// What `jar` holds, if it has a manifest, classes, or signatures.
    fn of(jar: &Jar<'_>) -> Option<Self> {
        let mut out = Self {
            manifest_error: jar.manifest_error().map(|e| e.to_string()),
            is_multi_release: jar.is_multi_release(),
            ..Self::default()
        };
        if let Some(m) = jar.manifest() {
            out.main_class = m.main_class().map(Into::into);
            out.created_by = m.created_by().map(Into::into);
        }
        if out.is_multi_release {
            out.releases = jar.releases();
        }
        let signatures = jar.signature_files().into_iter();
        out.signature_files = signatures.map(|s| s.path).collect();
        let classes = jar.read_classes();
        out.class_count = classes.len();
        if !classes.is_empty() {
            out.package_count = jar.package_sizes().len();
            let read = classes.iter().filter_map(|(_, s)| s.as_ref().ok());
            let majors: Vec<u16> = read.map(|s| s.major_version).collect();
            out.unreadable_class_count = classes.len() - majors.len();
            out.oldest_version = majors.iter().min().copied().map(ClassVersion::of);
            out.newest_version = majors.iter().max().copied().map(ClassVersion::of);
            out.is_modular = classes.iter().any(|(c, read)| {
                c.class_name == "module-info" && c.release.is_none() && read.is_ok()
            });
        }
        let is_one = jar.manifest().is_some() || out != Self::default();
        is_one.then_some(out)
    }

    /// (A package's signatures are [`Package`]'s to say.)
    fn lines(&self, is_package: bool) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(e) = &self.manifest_error {
            out.push(format!("manifest unreadable: {e}"));
        }
        if let Some(c) = &self.main_class {
            out.push(format!("Main-Class: {c}"));
        }
        if let Some(c) = &self.created_by {
            out.push(format!("Created-By: {c}"));
        }
        if self.class_count > 0 {
            let range = match (&self.oldest_version, &self.newest_version) {
                (Some(lo), Some(hi)) if lo == hi => {
                    format!(", class version {} ({})", lo.major, lo.name())
                }
                (Some(lo), Some(hi)) => format!(
                    ", class versions {} to {} ({} to {})",
                    lo.major,
                    hi.major,
                    lo.name(),
                    hi.name()
                ),
                _ => String::new(),
            };
            out.push(format!(
                "{} classes in {} packages{range}",
                self.class_count, self.package_count
            ));
            if self.unreadable_class_count > 0 {
                out.push(format!(
                    "{} classes unreadable",
                    self.unreadable_class_count
                ));
            }
            if self.is_modular {
                out.push("modular JAR (module-info.class)".into());
            }
        }
        if self.is_multi_release {
            let r: Vec<String> = self.releases.iter().map(ToString::to_string).collect();
            out.push(format!("multi-release: versions {}", r.join(", ")));
        }
        if !is_package && !self.signature_files.is_empty() {
            out.push(format!("signed: {}", self.signature_files.join(", ")));
        }
        out
    }
}
