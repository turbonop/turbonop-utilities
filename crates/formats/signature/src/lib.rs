//! Code signatures, read and verified the same on every platform: a PE
//! image's Authenticode signatures, a Mach-O image's Apple code
//! signature (each architecture's, in a universal file), a signed JAR's,
//! and an Android package's (the APK Signature Schemes v1, v2, v3, and
//! v3.1).
//!
//! The parsing (DER, X.509, CMS, Authenticode's and Apple's structures)
//! is ours; the cryptography (hashes, RSA, ECDSA, DSA) is RustCrypto's. Trust
//! is a bundled set of roots (Microsoft's, Apple's, and the public code
//! signing authorities), plus any the caller adds: not the machine's, so
//! the answer is the same wherever it's asked. Revocation isn't checked
//! (it needs the network), nor are signatures kept outside the file (a
//! Windows catalog's, an app bundle's notarization ticket, scheme v4's
//! beside an Android package). Android asks for no authority's word: a
//! package's certificate isn't judged by the roots.
//!
//! # Evidence
//!
//! Covers Authenticode in PE images (nested signatures, timestamps,
//! certificate chains to the bundled roots) and Apple's code signature
//! (code directories, page hashes, requirements, entitlements, its CMS
//! signature); a JAR's signature files, blocks, and digests; an Android
//! package's signers, digests of the whole file, and what keeps a newer
//! scheme's signature from being taken out, and that its earlier keys
//! agreed to a new one. Leaves out: revocation, catalog signatures,
//! notarization tickets, and the machine's trust store (above), DSA keys
//! of other sizes than the standard's or without their parameters, and the
//! cryptography itself (RustCrypto's).
//!
//! Its oracles, and how they're checked:
//!
//! - Windows' verifier (`Get-AuthenticodeSignature`):
//!   tools/signature/oracle.ps1 compares `hexcavator signature`'s verdicts
//!   with Windows' (private: 3,000 of 3,000 signed files agreed; see
//!   apps/hexcavator/README.md).
//! - `signtool`'s and the linker's ad hoc signatures: hexcavator's
//!   `tests/it/signature.rs` (CI) verifies testdata/signature's files
//!   (signed by tools/signature/fixtures.ps1 with a test root) and a
//!   Mach-O image the linker signed: RSA with a nested signature, ECDSA, a
//!   changed file, an unsigned one, changed pages
//!   (`authenticode_with_a_nested_signature`, `authenticode_by_ecdsa`,
//!   `a_changed_file_fails`, `unsigned`,
//!   `macho_signed_ad_hoc_by_the_linker`).
//! - The parts: the unit tests (CI): DER lengths, OIDs, and times; hashes
//!   of "abc"; requirements as `codesign -d -r-` writes them
//!   (`identifier_and_anchor`); every bundled root parses and signs itself
//!   (`every_bundled_root_parses_and_signs_itself`).
//! - `jarsigner` and Android's `apksigner`: `tests/it/package.rs` (CI)
//!   verifies what they signed (testdata/java's `fixtures.jar`,
//!   testdata/signature's JARs and packages, and testdata/android's, by
//!   ECDSA up to P-521, RSA, RSASSA-PSS, and DSA of each size), the certificates' thumbprints those that
//!   `apksigner` prints; and packages changed since, in each of their
//!   parts.
//! - What must not be called valid: `tests/it` (CI): every byte of a
//!   signature changed, and every place it can be cut; tables that overlap,
//!   lie elsewhere, or hold more than they say; hashes of too few bytes, or
//!   of an unknown kind; and certificates and timestamps made there, whose
//!   signatures check and which prove nothing (issued by one that is no
//!   authority, or not for that; a time anyone could have stamped).
//! - Damage: the `der` fuzz target (certificates, CMS SignedData and its
//!   signers checked, code requirements) and `pe` and `macho` (through
//!   `hexcavator signature`), their fixed findings replayed by apps/fuzz's
//!   `regressions` test (CI).

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod apple;
pub mod authenticode;
pub mod cms;
pub mod crypto;
pub mod der;
pub mod info;
pub mod oid;
pub mod package;
pub mod requirement;
pub mod roots;
pub mod verify;
pub mod x509;

pub use apple::CodeSignature;
pub use authenticode::Signature;
pub use roots::Roots;
pub use verify::{CertInfo, Chain, Check, Link, Signer, Status, Timestamp};

/// A file's signatures.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// "pe", "macho", "jar", or "apk".
    pub format: &'static str,
    /// A PE image's Authenticode signatures (the primary first, then those
    /// nested in it).
    pub authenticode: Vec<Signature>,
    /// A Mach-O image's code signatures, one per architecture.
    pub apple: Vec<CodeSignature>,
    /// An archive's signatures: an Android package's by each scheme, the
    /// newest first, and a JAR's, one per signer.
    pub packages: Vec<Signature>,
    /// What it says it is: its company, product, versions, ... (a PE
    /// image's version resource; a Mach-O image's versions and Info.plist).
    pub info: info::Details,
}

impl Report {
    /// Whether it has any signature.
    pub fn signed(&self) -> bool {
        !self.authenticode.is_empty() || !self.apple.is_empty() || !self.packages.is_empty()
    }
}

/// The signatures of the file `data` (a PE or Mach-O image, a universal
/// file, a JAR, or an Android package), `roots` trusted.
pub fn of_file(data: &[u8], roots: &Roots) -> Result<Report, String> {
    if data.starts_with(b"MZ") {
        let pe = turbonop_pe_image::ImageFile::parse(data).map_err(|e| e.to_string())?;
        return Ok(Report {
            format: "pe",
            authenticode: authenticode::pe(&pe, roots),
            info: info::pe(&pe),
            ..Report::default()
        });
    }
    if let Some(archs) = turbonop_macho::fat_archs(data) {
        let mut apple = Vec::new();
        let mut details = None;
        for a in archs.iter().take(32) {
            let Some(slice) = usize::try_from(a.offset)
                .ok()
                .zip(usize::try_from(a.size).ok())
                .and_then(|(o, n)| data.get(o..o.checked_add(n)?))
            else {
                continue;
            };
            let name = a.cputype.arch_name(a.cpusubtype);
            if let Ok(m) = turbonop_macho::MachO::parse(slice) {
                // (The first architecture's details: they're the same.)
                details.get_or_insert_with(|| info::macho(&m));
                if let Some(s) = apple::macho(&m, name, roots) {
                    apple.push(s);
                }
            }
        }
        return Ok(Report {
            format: "macho",
            apple,
            info: details.unwrap_or_default(),
            ..Report::default()
        });
    }
    if let Ok(m) = turbonop_macho::MachO::parse(data) {
        let h = m.header();
        let name = h.cputype.arch_name(h.cpusubtype);
        return Ok(Report {
            format: "macho",
            apple: apple::macho(&m, name, roots).into_iter().collect(),
            info: info::macho(&m),
            ..Report::default()
        });
    }
    if turbonop_zip::is_zip(data) {
        return package::of_archive(data, roots);
    }
    Err("signatures are read from PE and Mach-O images, JARs, and Android packages".into())
}
