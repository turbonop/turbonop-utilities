//! What an Android package says of itself: its name, version, API levels,
//! and signatures.

use std::collections::BTreeMap;

use serde::Serialize;
use turbonop_android::signing::{self, SigningBlock, id};
use turbonop_android::{Manifest, Table, proto_table};
use turbonop_core::text::thousands as num;
use turbonop_image::BytecodeKind;
use turbonop_java::jar::SignatureFileKind;
use turbonop_signature::CertInfo;
use turbonop_signature::cms::SignedData;
use turbonop_signature::x509::Certificate;
use turbonop_zip::Archive;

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
    pub activity_count: usize,
    /// See `activity_count`.
    pub service_count: usize,
    /// See `activity_count`.
    pub receiver_count: usize,
    /// See `activity_count`.
    pub provider_count: usize,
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
    /// Whether it is a library, which nobody signs.
    #[serde(skip)]
    pub is_library: bool,
}

/// A DEX file of a package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DexFile {
    /// Its path.
    pub path: String,
    /// The classes it defines.
    pub class_count: u64,
    /// The methods it names, its own and others': 65,536 at most.
    pub method_count: u64,
}

/// The native libraries of a package for one ABI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Abi {
    /// Its name: `arm64-v8a`.
    pub name: String,
    /// How many there are.
    pub library_count: usize,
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

/// What `reference` (`@string/version`) is by default, if it is text, in
/// `table`, a bundle's.
fn text_in_bundle(table: &[u8], reference: &str) -> Option<String> {
    let types = proto_table::listed(table).ok()?;
    let mut reference = reference.to_string();
    // (Resources can refer to others: not around and around.)
    for _ in 0..16 {
        let (kind, name) = reference.strip_prefix('@')?.split_once('/')?;
        let of = types.iter().filter(|t| t.name == kind);
        let mut values = of.flat_map(|t| &t.values);
        let found = values.find(|v| v.name == name && v.config.is_empty())?;
        if let Some(text) = found.value.strip_prefix('"') {
            return Some(text.strip_suffix('"')?.to_string());
        }
        reference.clone_from(&found.value);
    }
    None
}

impl Package {
    /// What the package `data` says, if it is an Android one that says
    /// something.
    #[must_use]
    pub fn of(data: &[u8]) -> Option<Self> {
        let archive = Archive::parse(data).ok()?;
        let kind = BytecodeKind::of_archive(&archive)?;
        let manifest = match kind {
            BytecodeKind::Apk | BytecodeKind::Aar => "AndroidManifest.xml",
            BytecodeKind::AppBundle => "base/manifest/AndroidManifest.xml",
            _ => return None,
        };
        let read = |name: &str| archive.read(archive.find(name)?).ok();
        let table = read("resources.arsc");
        let table = table.as_ref().and_then(|t| Table::parse(t).ok());
        let mut manifest = Manifest::parse(&read(manifest)?, table.as_ref()).ok()?;
        // (A bundle's manifest has a resource's name, not its value.)
        if kind == BytecodeKind::AppBundle
            && let Some(version) = &mut manifest.version_name
            && version.starts_with('@')
            && let Some(table) = read("base/resources.pb")
            && let Some(found) = text_in_bundle(&table, version)
        {
            *version = found;
        }
        let [
            activity_count,
            service_count,
            receiver_count,
            provider_count,
        ] = manifest.components;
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
            activity_count,
            service_count,
            receiver_count,
            provider_count,
            dex_files: dex_files(&archive),
            native_libraries: abis(&archive),
            signatures: signatures(data, &archive),
            file_size: data.len() as u64,
            unpacked_size: unpacked(&archive),
            installed_size_at_least: None,
            is_library: kind == BytecodeKind::Aar,
        };
        if kind == BytecodeKind::Apk {
            let native = out.native_libraries.iter().map(|a| a.unpacked_size).min();
            let native = native.filter(|_| out.extract_native_libs == Some(true));
            out.installed_size_at_least = Some(out.file_size.saturating_add(native.unwrap_or(0)));
        }
        Some(out)
    }

    /// It, a line for each thing it says.
    pub(crate) fn lines(&self) -> Vec<String> {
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
            (self.activity_count, "activity", "activities"),
            (self.service_count, "service", "services"),
            (self.receiver_count, "receiver", "receivers"),
            (self.provider_count, "provider", "providers"),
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
                num(d.class_count),
                num(d.method_count)
            ));
        }
        for a in &self.native_libraries {
            let mut line = format!(
                "native libraries for {}: {}, {} bytes",
                a.name,
                a.library_count,
                num(a.size)
            );
            if a.size != a.unpacked_size {
                line += &format!(" ({} uncompressed)", num(a.unpacked_size));
            }
            out.push(line);
        }
        if !self.is_library || !self.signatures.is_empty() {
            out.extend(self.signature_lines());
        }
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
            class_count: u64::from(header.class_defs_size),
            method_count: u64::from(header.method_ids_size),
        })
    })
    .collect()
}

fn abis(archive: &Archive<'_>) -> Vec<Abi> {
    let mut all: BTreeMap<String, Abi> = BTreeMap::new();
    for e in archive.entries() {
        let name = e.name();
        // (A library's are in a directory of another name, a bundle's in
        // each of its modules.)
        let within = name
            .strip_prefix("lib/")
            .or_else(|| name.strip_prefix("jni/"))
            .or_else(|| name.split_once("/lib/").map(|(_, rest)| rest));
        let Some((abi, _)) = within.and_then(|w| w.split_once('/')) else {
            continue;
        };
        if e.is_dir() {
            continue;
        }
        let of = all.entry(abi.to_string()).or_insert_with(|| Abi {
            name: abi.to_string(),
            library_count: 0,
            size: 0,
            unpacked_size: 0,
        });
        of.library_count += 1;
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

/// The signing block of the archive `data`, if it has one, as a line.
pub(crate) fn signing_block_line(data: &[u8]) -> Option<String> {
    let archive = Archive::parse(data).ok()?;
    let start = archive.central_directory().start;
    let block = SigningBlock::find(data, start).ok()??;
    let parts = block.parts.iter().map(|p| {
        let what =
            signing::name(p.id).map_or_else(|| format!("part {:#010x}", p.id), str::to_string);
        format!("{what} ({} bytes)", num(p.value.len()))
    });
    let parts: Vec<String> = parts.collect();
    Some(format!(
        "signing block, {} bytes: {}",
        num(block.range.end - block.range.start),
        parts.join(", ")
    ))
}
