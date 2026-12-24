//! What an archive of Java's or Android's bytecode says of itself: a JAR's
//! manifest and classes; an Android package's name, version, API levels,
//! and signatures.

use std::collections::BTreeMap;

use serde::Serialize;
use turbonop_android::signing::{self, SigningBlock, id};
use turbonop_android::{Manifest, Table};
use turbonop_core::text::thousands as num;
use turbonop_image::BytecodeKind;
use turbonop_java::jar::SignatureFileKind;
use turbonop_signature::CertInfo;
use turbonop_signature::cms::SignedData;
use turbonop_signature::x509::Certificate;
use turbonop_zip::{Archive, method};

use crate::summary::count;

/// What an Android package, app bundle, or library says of itself. (Its
/// signatures are what it holds, not whether they are right.)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Package {
    /// Its application's id, or its own name.
    pub name: String,
    /// The split of an application that it is, if it is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split: Option<String>,
    /// Its version's number.
    pub version_code: Option<u64>,
    /// Its version, for people.
    pub version_name: Option<String>,
    /// The least API level it runs on.
    pub min_sdk: Option<String>,
    /// The API level it was made for.
    pub target_sdk: Option<String>,
    /// The greatest it installs on.
    pub max_sdk: Option<String>,
    /// The API level it was compiled with.
    pub compile_sdk: Option<String>,
    /// Whether it can be debugged.
    pub debuggable: bool,
    /// Whether its native libraries are unpacked as it is installed, if it
    /// says.
    pub extract_native_libs: Option<bool>,
    /// The permissions it asks for.
    pub permissions: Vec<String>,
    /// How many of each it has.
    pub activities: usize,
    /// See `activities`.
    pub services: usize,
    /// See `activities`.
    pub receivers: usize,
    /// See `activities`.
    pub providers: usize,
    /// Its DEX files, by path.
    pub dex_files: Vec<DexFile>,
    /// What its native libraries are for, and their sizes.
    pub native_libraries: Vec<Abi>,
    /// Its signatures, by scheme.
    pub signatures: Vec<Signature>,
    /// Its size as it is, a file.
    pub file_size: u64,
    /// Its files' sizes uncompressed.
    pub unpacked_size: u64,
    /// The least it takes installed, as far as it says: itself, and the
    /// native libraries of one ABI, if those are unpacked. (What the system
    /// makes of its code is besides.) Not known of a bundle, or a library.
    pub installed_size_at_least: Option<u64>,
}

/// A DEX file of a package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DexFile {
    /// Its path.
    pub path: String,
    /// The classes it defines.
    pub classes: u64,
    /// The methods it names, its own and others': 65,536 at most.
    pub methods: u64,
}

/// The native libraries of a package for one ABI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Abi {
    /// Its name: `arm64-v8a`.
    pub name: String,
    /// How many there are.
    pub libraries: usize,
    /// What they take in the package.
    pub size: u64,
    /// Their sizes.
    pub unpacked_size: u64,
}

/// A signature of a package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Signature {
    /// `v1` (a JAR's), `v2`, `v3`, `v3.1`.
    pub scheme: &'static str,
    /// The API levels it is for, if it says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sdks: Option<(u32, u32)>,
    /// The signer's certificate.
    pub certificate: Option<SignerCertificate>,
    /// Why it can't be read, if it can't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A signer's certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignerCertificate {
    /// Whom it names.
    pub subject: String,
    /// Its key's kind and size.
    pub key: String,
    /// The certificate's SHA-256, which says which key an application's
    /// updates must be signed with.
    pub sha256: String,
    /// When it is no longer valid.
    pub not_after: String,
}

impl SignerCertificate {
    fn of(c: &Certificate<'_>) -> Self {
        let c = CertInfo::of(c);
        Self {
            subject: c.subject,
            key: c.key,
            sha256: c.sha256,
            not_after: c.not_after.to_string(),
        }
    }
}

impl Package {
    /// What the package `data` says, if it is an Android one that says
    /// something (an AAR's manifest is text, which isn't read).
    #[must_use]
    pub fn of(data: &[u8]) -> Option<Self> {
        let archive = Archive::parse(data).ok()?;
        let kind = BytecodeKind::of_archive(&archive)?;
        let manifest = match kind {
            BytecodeKind::Apk => "AndroidManifest.xml",
            BytecodeKind::AppBundle => "base/manifest/AndroidManifest.xml",
            _ => return None,
        };
        let read = |name: &str| archive.read(archive.find(name)?).ok();
        let table = read("resources.arsc");
        let table = table.as_ref().and_then(|t| Table::parse(t).ok());
        let manifest = Manifest::parse(&read(manifest)?, table.as_ref()).ok()?;
        let [activities, services, receivers, providers] = manifest.components;
        let mut out = Self {
            name: manifest.package,
            split: manifest.split,
            version_code: manifest.version_code,
            version_name: manifest.version_name,
            min_sdk: manifest.min_sdk,
            target_sdk: manifest.target_sdk,
            max_sdk: manifest.max_sdk,
            compile_sdk: manifest.compile_sdk,
            debuggable: manifest.debuggable,
            extract_native_libs: manifest.extract_native_libs,
            permissions: manifest.permissions,
            activities,
            services,
            receivers,
            providers,
            dex_files: dex_files(&archive),
            native_libraries: abis(&archive),
            signatures: signatures(data, &archive),
            file_size: data.len() as u64,
            unpacked_size: unpacked(&archive),
            installed_size_at_least: None,
        };
        if kind == BytecodeKind::Apk {
            let native = out.native_libraries.iter().map(|a| a.unpacked_size).min();
            let native = native.filter(|_| out.extract_native_libs == Some(true));
            out.installed_size_at_least = Some(out.file_size.saturating_add(native.unwrap_or(0)));
        }
        Some(out)
    }

    /// It, a line for each thing it says.
    fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut line = format!("package {}", self.name);
        if let Some(split) = &self.split {
            line += &format!(", split {split}");
        }
        if let Some(v) = &self.version_name {
            line += &format!(", version {v}");
        }
        if let Some(v) = self.version_code {
            line += &format!(" (code {v})");
        }
        out.push(line);
        let levels: Vec<String> = [
            ("at least", &self.min_sdk),
            ("made for", &self.target_sdk),
            ("at most", &self.max_sdk),
            ("compiled with", &self.compile_sdk),
        ]
        .iter()
        .filter_map(|(what, level)| Some(format!("{what} {}", level.as_ref()?)))
        .collect();
        if !levels.is_empty() {
            out.push(format!("API level: {}", levels.join(", ")));
        }
        let parts: Vec<String> = [
            (self.activities, "activity", "activities"),
            (self.services, "service", "services"),
            (self.receivers, "receiver", "receivers"),
            (self.providers, "provider", "providers"),
        ]
        .iter()
        .filter(|(n, ..)| *n > 0)
        .map(|&(n, one, many)| count(n, one, many))
        .collect();
        if !parts.is_empty() {
            out.push(parts.join(", "));
        }
        if self.debuggable {
            out.push("debuggable".into());
        }
        if !self.permissions.is_empty() {
            out.push(format!("permissions: {}", self.permissions.join(", ")));
        }
        for d in &self.dex_files {
            out.push(format!(
                "{}: classes: {}; methods named: {}, of at most 65,536",
                d.path,
                num(d.classes),
                num(d.methods)
            ));
        }
        for a in &self.native_libraries {
            let mut line = format!(
                "native libraries for {}: {}, {} bytes",
                a.name,
                a.libraries,
                num(a.size)
            );
            if a.size != a.unpacked_size {
                line += &format!(" ({} uncompressed)", num(a.unpacked_size));
            }
            out.push(line);
        }
        out.extend(self.signature_lines());
        out.push(match self.installed_size_at_least {
            Some(least) => {
                let native = if least > self.file_size {
                    " (with one ABI's native libraries unpacked)"
                } else {
                    ""
                };
                format!(
                    "{} bytes as a file; installed, at least {}{native}, besides what the system \
                     compiles; what a store sends isn't known from it",
                    num(self.file_size),
                    num(least)
                )
            }
            None => format!(
                "{} bytes as a file, of which packages are made: neither what a store sends nor \
                 what is installed is known from it",
                num(self.file_size)
            ),
        });
        out
    }

    fn signature_lines(&self) -> Vec<String> {
        if self.signatures.is_empty() {
            return vec!["not signed".into()];
        }
        // (One certificate's schemes together.)
        let mut by: Vec<(&Signature, Vec<String>)> = Vec::new();
        for s in &self.signatures {
            let mut scheme = s.scheme.to_string();
            if let Some((from, to)) = s.sdks {
                scheme += &match to {
                    // (That is, no last one.)
                    0x7FFF_FFFF => format!(" (API level {from} and up)"),
                    to => format!(" (API levels {from} to {to})"),
                };
            }
            match by
                .iter_mut()
                .find(|(b, _)| b.certificate == s.certificate && b.error == s.error)
            {
                Some((_, schemes)) => schemes.push(scheme),
                None => by.push((s, vec![scheme])),
            }
        }
        by.iter()
            .map(|(s, schemes)| {
                let by = match (&s.certificate, &s.error) {
                    (Some(c), _) => format!(
                        "by {}, {}, SHA-256 {}, valid to {}",
                        c.subject, c.key, c.sha256, c.not_after
                    ),
                    (None, Some(e)) => format!("unreadable: {e}"),
                    (None, None) => "by no certificate".into(),
                };
                format!("signed (not verified here), {}: {by}", schemes.join(", "))
            })
            .collect()
    }
}

fn unpacked(archive: &Archive<'_>) -> u64 {
    let sizes = archive.entries().iter().map(|e| e.uncompressed_size);
    sizes.fold(0, u64::saturating_add)
}

fn dex_files(archive: &Archive<'_>) -> Vec<DexFile> {
    let entries = archive.entries().iter();
    let dex = entries.filter(|e| e.name().ends_with(".dex"));
    dex.filter_map(|e| {
        let start = archive.read_start(e, 0x100).ok()?;
        let header = turbonop_dex::header::Header::parse(&start, 0).ok()?;
        Some(DexFile {
            path: e.name().into_owned(),
            classes: u64::from(header.class_defs_size),
            methods: u64::from(header.method_ids_size),
        })
    })
    .collect()
}

fn abis(archive: &Archive<'_>) -> Vec<Abi> {
    let mut all: BTreeMap<String, Abi> = BTreeMap::new();
    for e in archive.entries() {
        let name = e.name();
        // (A bundle's are in each of its modules.)
        let within = name
            .strip_prefix("lib/")
            .or_else(|| name.split_once("/lib/").map(|(_, rest)| rest));
        let Some((abi, _)) = within.and_then(|w| w.split_once('/')) else {
            continue;
        };
        if e.is_dir() {
            continue;
        }
        let of = all.entry(abi.to_string()).or_insert_with(|| Abi {
            name: abi.to_string(),
            libraries: 0,
            size: 0,
            unpacked_size: 0,
        });
        of.libraries += 1;
        of.size = of.size.saturating_add(e.compressed_size);
        of.unpacked_size = of.unpacked_size.saturating_add(e.uncompressed_size);
    }
    all.into_values().collect()
}

/// The signatures `data`, a package, holds.
fn signatures(data: &[u8], archive: &Archive<'_>) -> Vec<Signature> {
    let failed = |scheme, error: String| Signature {
        scheme,
        sdks: None,
        certificate: None,
        error: Some(error),
    };
    let mut out = jar_signatures(data);
    let block = match SigningBlock::find(data, archive.central_directory().start) {
        Ok(Some(block)) => block,
        Ok(None) => return out,
        Err(e) => {
            out.push(failed("v2 or after", e.to_string()));
            return out;
        }
    };
    for (scheme, id) in [("v2", id::V2), ("v3", id::V3), ("v3.1", id::V3_1)] {
        match block.signers(id) {
            Ok(signers) => out.extend(signers.iter().map(|s| {
                let own = s.certificates.first();
                let certificate = own.and_then(|c| Certificate::from_der(c).ok());
                Signature {
                    scheme,
                    sdks: s.sdks,
                    certificate: certificate.as_ref().map(SignerCertificate::of),
                    error: None,
                }
            })),
            Err(e) => out.push(failed(scheme, e.to_string())),
        }
    }
    out
}

/// The signatures the archive `data` has as a JAR (scheme v1).
fn jar_signatures(data: &[u8]) -> Vec<Signature> {
    /// Far more than a signature is.
    const LARGEST: u64 = 16 << 20;
    let Ok(jar) = turbonop_java::Jar::parse(data) else {
        return Vec::new();
    };
    let archive = jar.archive();
    let files = jar.signature_files().into_iter();
    let blocks = files.filter(|f| f.kind == SignatureFileKind::SignatureBlock);
    blocks
        .map(|f| {
            let read = || -> Result<Option<SignerCertificate>, String> {
                let entry = archive.entries().get(f.index).ok_or("no entry")?;
                if entry.uncompressed_size > LARGEST {
                    return Err("too large".into());
                }
                let data = archive.read(entry).map_err(|e| e.to_string())?;
                let signed = SignedData::from_der(&data).map_err(|e| e.to_string())?;
                let signer = signed.signers.first();
                let own = signer.and_then(|s| signed.certificate(&s.id));
                Ok(own.map(SignerCertificate::of))
            };
            let (certificate, error) = match read() {
                Ok(c) => (c, None),
                Err(e) => (None, Some(format!("{}: {e}", f.path))),
            };
            Signature {
                scheme: "v1",
                sdks: None,
                certificate,
                error,
            }
        })
        .collect()
}

/// What the archive `data` holds, of whichever kind it is, a line each.
pub(crate) fn details(data: &[u8], archive: Archive<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let before = match archive.base() {
        0 => String::new(),
        base => format!(", after {} bytes of other data", num(base)),
    };
    out.push(format!(
        "{}, {} bytes uncompressed{before}",
        count(archive.len(), "entry", "entries"),
        num(unpacked(&archive)),
    ));
    let entries = archive.entries().iter();
    let stored = entries.filter(|e| e.method == method::STORED && e.uncompressed_size > 0);
    let (files, size) = stored.fold((0, 0u64), |(n, size), e| {
        (n + 1, size.saturating_add(e.compressed_size))
    });
    if files > 0 {
        let what = count(files, "file", "files");
        out.push(format!("not compressed: {what}, {} bytes", num(size)));
    }
    let package = Package::of(data);
    let is_package = package.is_some();
    out.extend(package.iter().flat_map(Package::lines));
    if let Ok(Some(block)) = SigningBlock::find(data, archive.central_directory().start) {
        let parts: Vec<String> = block
            .parts
            .iter()
            .map(|p| {
                let what = signing::name(p.id)
                    .map_or_else(|| format!("part {:#010x}", p.id), str::to_string);
                format!("{what} ({} bytes)", num(p.value.len()))
            })
            .collect();
        let size = block.range.end - block.range.start;
        out.push(format!(
            "signing block, {} bytes: {}",
            num(size),
            parts.join(", ")
        ));
    }
    out.extend(jar_details(archive, is_package));
    out
}

/// What the archive has as a JAR: its manifest's main class, classes and
/// packages, versions, signatures (but a package's, which [`Package`] has).
fn jar_details(archive: Archive<'_>, is_package: bool) -> Vec<String> {
    let mut out = Vec::new();
    let jar = turbonop_java::Jar::from_archive(archive);
    if let Some(e) = jar.manifest_error() {
        out.push(format!("manifest unreadable: {e}"));
    }
    if let Some(m) = jar.manifest() {
        if let Some(c) = m.main_class() {
            out.push(format!("Main-Class: {c}"));
        }
        if let Some(c) = m.created_by() {
            out.push(format!("Created-By: {c}"));
        }
    }
    let classes = jar.read_classes();
    if !classes.is_empty() {
        let packages = jar.package_sizes().len();
        let majors: Vec<u16> = classes
            .iter()
            .filter_map(|(_, s)| s.as_ref().ok().map(|s| s.major_version))
            .collect();
        let unreadable = classes.len() - majors.len();
        let range = match (majors.iter().min(), majors.iter().max()) {
            (Some(lo), Some(hi)) => {
                let name = |m: u16| {
                    turbonop_java::java_version_name(m)
                        .map_or_else(|| format!("version {m}"), |v| format!("Java {v}"))
                };
                if lo == hi {
                    format!(", class version {lo} ({})", name(*lo))
                } else {
                    format!(
                        ", class versions {lo} to {hi} ({} to {})",
                        name(*lo),
                        name(*hi)
                    )
                }
            }
            _ => String::new(),
        };
        out.push(format!(
            "{} classes in {packages} packages{range}",
            classes.len()
        ));
        if unreadable > 0 {
            out.push(format!("{unreadable} classes unreadable"));
        }
        if let Some((_, Ok(_))) = classes
            .iter()
            .find(|(c, _)| c.class_name == "module-info" && c.release.is_none())
        {
            out.push("modular JAR (module-info.class)".into());
        }
    }
    if jar.is_multi_release() {
        let r: Vec<String> = jar.releases().iter().map(ToString::to_string).collect();
        out.push(format!("multi-release: versions {}", r.join(", ")));
    }
    let sigs = jar.signature_files();
    if !is_package && !sigs.is_empty() {
        let names: Vec<&str> = sigs.iter().map(|s| s.path.as_str()).collect();
        out.push(format!("signed: {}", names.join(", ")));
    }
    out
}
