//! Authenticode: a PE image's signatures (its attribute certificates, and
//! the signatures nested in them), each checked: the image's hash, the
//! signer's signature, its chain, and its timestamps.

use std::collections::HashMap;

use turbonop_pe_image::ImageFile;
use turbonop_pe_image::extras::Certificate;

use crate::cms::{IndirectData, MAX_NESTING, OpusInfo, SignedData};
use crate::crypto::Hash;
use crate::oid;
use crate::package::Files;
use crate::roots::Roots;
use crate::verify::{self, CertInfo, Check, Signer, Status, Timestamp};
use crate::x509::hex;

/// A signature, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// "Authenticode", "Authenticode (nested)", "Apple", or a package's
    /// ("JAR signature", "APK Signature Scheme v2", ...).
    pub kind: &'static str,
    /// How it came out, all told, and why.
    pub status: Status,
    pub summary: String,
    /// The program's name and link (Authenticode's SpcSpOpusInfo).
    pub program: Option<String>,
    pub url: Option<String>,
    /// The hash it signed, of the file (Authenticode's): its algorithm,
    /// the signed value, and the file's.
    pub file_digest: Option<(String, String, Option<String>)>,
    /// What it says of each file of an archive (a JAR's).
    pub files: Option<Files>,
    /// Checks of the file (its hash).
    pub checks: Vec<Check>,
    pub signer: Option<Signer>,
    pub timestamps: Vec<Timestamp>,
    /// Every certificate it carries.
    pub certificates: Vec<CertInfo>,
}

impl Signature {
    /// One of which only this is known yet.
    pub(crate) fn new(kind: &'static str, status: Status, summary: String) -> Self {
        Self {
            kind,
            status,
            summary,
            program: None,
            url: None,
            file_digest: None,
            files: None,
            checks: Vec::new(),
            signer: None,
            timestamps: Vec::new(),
            certificates: Vec::new(),
        }
    }
}

/// The most signatures of a file checked.
pub const MAX_SIGNATURES: usize = 32;

/// A signature that couldn't be read.
pub(crate) fn unreadable(kind: &'static str, why: String) -> Signature {
    let summary = format!("unreadable: {why}");
    Signature {
        checks: vec![Check {
            name: "Format",
            status: Status::Fail,
            detail: why,
        }],
        ..Signature::new(kind, Status::Fail, summary)
    }
}

/// Where a PE image's certificate table is in the file, with its size, if
/// it has one.
fn certificate_table(pe: &ImageFile<'_>) -> Option<(u64, u64)> {
    let d = pe.data_directory(turbonop_pe_image::directory::SECURITY)?;
    let (start, size) = (u64::from(d.virtual_address.get()), u64::from(d.size.get()));
    (size > 0).then_some((start, size))
}

/// Why a PE image's certificate table can't be one, if it can't. No
/// signature covers what lies in it, so nothing that is loaded may: not
/// the headers, and no section.
fn misplaced(pe: &ImageFile<'_>, start: u64, size: u64) -> Option<String> {
    let end = start.saturating_add(size);
    if end > pe.data().len() as u64 {
        return Some("the certificate table lies past the end of the file".into());
    }
    if start < u64::from(pe.optional_header().size_of_headers()) {
        return Some("the certificate table lies in the headers".into());
    }
    let section = pe.sections().iter().find(|s| {
        let from = u64::from(s.pointer_to_raw_data.get());
        let to = from + u64::from(s.size_of_raw_data.get());
        from < to && from < end && start < to
    })?;
    Some(format!(
        "the certificate table lies over the section {}, which it would leave unsigned",
        String::from_utf8_lossy(section.raw_name())
    ))
}

/// Whether a PE image's certificate table holds anything that isn't one of
/// `certificates` (or the zeros that align them): no signature covers it,
/// so anyone could have put it there.
fn has_more(pe: &ImageFile<'_>, certificates: &[Certificate<'_>], start: u64, size: u64) -> bool {
    let data = pe.data();
    let mut at = start;
    let blank = |from: u64, to: u64| {
        usize::try_from(from)
            .ok()
            .zip(usize::try_from(to).ok())
            .and_then(|(from, to)| data.get(from..to))
            .is_some_and(|b| b.iter().all(|&b| b == 0))
    };
    for c in certificates {
        if !blank(at, c.offset) {
            return true;
        }
        at = c.offset + 8 + c.data.len() as u64;
    }
    !blank(at, start.saturating_add(size))
}

/// A PE image's Authenticode hash with `h`: all of it but its checksum, its
/// certificate table's directory entry, and the certificates. (None if the
/// certificates lie over anything else.)
pub fn image_hash(pe: &ImageFile<'_>, h: Hash) -> Option<Vec<u8>> {
    let data = pe.data();
    let (checksum, entry) =
        pe.checksum_and_directory_offsets(turbonop_pe_image::directory::SECURITY);
    let mut holes = vec![(checksum, 4)];
    if let Some(e) = entry {
        holes.push((e, 8));
    }
    if let Some((start, size)) = certificate_table(pe) {
        if misplaced(pe, start, size).is_some() {
            return None;
        }
        holes.push((start, size));
    }
    holes.sort_unstable();
    let mut hasher = h.hasher();
    let mut at = 0usize;
    for (from, n) in holes {
        let from = usize::try_from(from).ok()?;
        if from < at || from > data.len() {
            return None;
        }
        hasher.update(&data[at..from]);
        at = from.checked_add(usize::try_from(n).ok()?)?.min(data.len());
    }
    hasher.update(&data[at..]);
    Some(hasher.finish())
}

/// Every Authenticode signature of a PE image, checked, `roots` trusted.
pub fn pe(pe: &ImageFile<'_>, roots: &Roots) -> Vec<Signature> {
    let mut out = Vec::new();
    let mut hashes: HashMap<Hash, Option<Vec<u8>>> = HashMap::new();
    let certificates = pe.certificates();
    if let Some((start, size)) = certificate_table(pe) {
        // (It says it is signed: that nothing can be read isn't "unsigned".)
        if let Some(why) = misplaced(pe, start, size) {
            out.push(unreadable("Authenticode", why));
        } else if certificates.is_empty() {
            let why = "the certificate table holds no certificate".into();
            out.push(unreadable("Authenticode", why));
        } else if has_more(pe, &certificates, start, size) {
            let why = "the certificate table holds more than its certificates".into();
            out.push(unreadable("Authenticode", why));
        }
    }
    for cert in certificates {
        if out.len() >= MAX_SIGNATURES {
            break;
        }
        if cert.kind != turbonop_pe_image::extras::WIN_CERT_TYPE_PKCS_SIGNED_DATA {
            out.push(unreadable(
                "Authenticode",
                format!("a certificate of type {:#x}, not PKCS #7", cert.kind),
            ));
            continue;
        }
        match SignedData::from_der(cert.data) {
            Ok(sd) => one(pe, &sd, "Authenticode", 0, roots, &mut hashes, &mut out),
            Err(e) => out.push(unreadable("Authenticode", e.to_string())),
        }
    }
    out
}

fn one(
    pe: &ImageFile<'_>,
    sd: &SignedData<'_>,
    kind: &'static str,
    depth: usize,
    roots: &Roots,
    hashes: &mut HashMap<Hash, Option<Vec<u8>>>,
    out: &mut Vec<Signature>,
) {
    // (A hostile file could nest a great many: each costs checks.)
    if out.len() >= MAX_SIGNATURES {
        return;
    }
    let mut checks = Vec::new();
    let content = sd.content.as_ref().map(super::cms::Content::digested);
    // What it signed: the image's hash.
    let indirect = sd
        .content
        .as_ref()
        .filter(|_| sd.content_type == oid::SPC_INDIRECT_DATA)
        .and_then(|c| IndirectData::parse(c.tlv).ok());
    let mut file_digest = None;
    match &indirect {
        Some(ind) => {
            let alg = ind.digest_algorithm.name();
            match Hash::of(&ind.digest_algorithm.oid) {
                Some(h) => {
                    let computed = hashes.entry(h).or_insert_with(|| image_hash(pe, h)).clone();
                    checks.push(match &computed {
                        Some(c) if c == ind.digest => Check {
                            name: "File hash",
                            status: Status::Pass,
                            detail: format!("the file's {alg} matches the signed hash: it hasn't changed since it was signed"),
                        },
                        Some(_) => Check {
                            name: "File hash",
                            status: Status::Fail,
                            detail: format!("the file's {alg} isn't the signed hash: it was changed after it was signed"),
                        },
                        None => Check {
                            name: "File hash",
                            status: Status::Fail,
                            detail: "the image's headers don't let it be hashed".into(),
                        },
                    });
                    file_digest = Some((alg, hex(ind.digest), computed.map(|c| hex(&c))));
                }
                None => checks.push(Check {
                    name: "File hash",
                    status: Status::Unknown,
                    detail: format!("can't compute {alg}"),
                }),
            }
            if ind.data_type != oid::SPC_PE_IMAGE_DATA {
                checks.push(Check {
                    name: "Content",
                    status: Status::Warn,
                    detail: format!("signs {}, not a PE image", oid::display(&ind.data_type)),
                });
            }
        }
        None => checks.push(Check {
            name: "File hash",
            status: Status::Fail,
            detail: format!(
                "it signs {}, not an image's hash",
                oid::display(&sd.content_type)
            ),
        }),
    }
    let s = sd.signers.first();
    if sd.signers.len() != 1 {
        checks.push(Check {
            name: "Signers",
            status: Status::Warn,
            detail: format!("{} signers (Authenticode has one)", sd.signers.len()),
        });
    }
    let mut signer = None;
    let mut timestamps = Vec::new();
    let mut program = None;
    let mut url = None;
    if let Some(s) = s {
        let mut sig = verify::signer(sd, s, content.as_deref(), roots);
        timestamps = verify::timestamps(sd, s, roots);
        let (at, at_what) = verify::judged_at(&timestamps);
        verify::finish(&mut sig, at, at_what, oid::EKU_CODE_SIGNING);
        if let Some(info) = s
            .signed_attribute(oid::SPC_SP_OPUS_INFO)
            .and_then(|t| OpusInfo::parse(t).ok())
        {
            program = info.program.filter(|p| !p.is_empty());
            url = info.url.filter(|u| !u.is_empty());
        }
        signer = Some(sig);
    }
    let (status, summary) = summarize(&checks, signer.as_ref(), &timestamps);
    out.push(Signature {
        kind,
        status,
        summary,
        program,
        url,
        file_digest,
        files: None,
        checks,
        signer,
        timestamps,
        certificates: sd.certificates.iter().map(CertInfo::of).collect(),
    });
    // Its nested signatures (another hash, another signer).
    if depth < MAX_NESTING {
        for s in &sd.signers {
            for v in s.unsigned_attributes(oid::SPC_NESTED_SIGNATURE) {
                match SignedData::from_content_info(v) {
                    Ok(nested) => one(
                        pe,
                        &nested,
                        "Authenticode (nested)",
                        depth + 1,
                        roots,
                        hashes,
                        out,
                    ),
                    Err(e) => out.push(unreadable("Authenticode (nested)", e.to_string())),
                }
            }
        }
    }
}

/// A signature's verdict, from its checks: it fails if any check of the
/// file, the signer, or its chain fails; a timestamp's failure, a weak
/// hash, or an untrusted root is a warning.
pub(crate) fn summarize(
    checks: &[Check],
    signer: Option<&Signer>,
    stamps: &[Timestamp],
) -> (Status, String) {
    let signer_checks = signer.map_or(&[][..], |s| &s.checks[..]);
    let all = checks.iter().chain(signer_checks);
    let failed: Vec<&Check> = all.clone().filter(|c| c.status == Status::Fail).collect();
    if let Some(f) = failed.first() {
        return (Status::Fail, format!("{}: {}", f.name, f.detail));
    }
    if signer.is_none() {
        return (Status::Fail, "no signer".into());
    }
    let unknown: Vec<&Check> = all
        .clone()
        .filter(|c| c.status == Status::Unknown)
        .collect();
    if let Some(u) = unknown.first() {
        return (Status::Unknown, format!("{}: {}", u.name, u.detail));
    }
    let who = signer.map_or(String::new(), |s| s.name.clone());
    let stamp_failed = stamps
        .iter()
        .any(|t| t.signer.checks.iter().any(|c| c.status == Status::Fail));
    let warned: Vec<&Check> = all.filter(|c| c.status == Status::Warn).collect();
    if stamp_failed {
        return (
            Status::Warn,
            format!("signed by {who}; a timestamp doesn't check"),
        );
    }
    if let Some(w) = warned.first() {
        return (Status::Warn, format!("signed by {who}; {}", w.detail));
    }
    (
        Status::Pass,
        format!("signed by {who}, trusted, and unchanged"),
    )
}
