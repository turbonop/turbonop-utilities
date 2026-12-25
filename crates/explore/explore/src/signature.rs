//! A binary's code signatures: who signed it, when, and whether it is
//! unchanged and trusted (see [`turbonop_signature`]).

use std::path::{Path, PathBuf};

use serde::{Serialize, Serializer};
use turbonop_image::BytecodeKind;
use turbonop_signature::package::Files;
use turbonop_signature::{
    CertInfo, Chain, Check, CodeSignature, Link, Report, Roots, Signature, Signer, Status,
    Timestamp, roots,
};

use crate::{Error, Session};

/// Which binary, and whom to trust.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The binary: a PE or Mach-O image, a universal file, a JAR, or an
    /// Android package.
    pub image: &'a Path,
    /// Root certificates (DER or PEM) to trust for this answer, beside
    /// those that always are.
    pub roots: &'a [PathBuf],
}

/// The signatures. It serializes as they are, but for the times (ISO 8601)
/// and flags (hexadecimal text).
#[derive(Clone, Debug)]
pub struct Response {
    /// The binary, as it was given.
    pub path: String,
    /// Its signatures, checked.
    pub report: Report,
}

impl Response {
    /// Whether it is signed, and each signature of it holds: none fails,
    /// or couldn't be checked. (A warning, of an unknown root or ad hoc
    /// signing say, isn't a failure.)
    pub fn verified(&self) -> bool {
        self.report.signed()
            && self
                .statuses()
                .all(|s| matches!(s, Status::Pass | Status::Warn))
    }

    fn statuses(&self) -> impl Iterator<Item = Status> {
        let authenticode = self.report.authenticode.iter().map(|s| s.status);
        let packages = self.report.packages.iter().map(|s| s.status);
        authenticode
            .chain(self.report.apple.iter().map(|s| s.status))
            .chain(packages)
    }

    /// How the worst signature came out; `unsigned`, if there is none.
    fn status(&self) -> &'static str {
        let rank = |s: &Status| match s {
            Status::Pass => 0,
            Status::Warn => 1,
            Status::Unknown => 2,
            Status::Fail => 3,
        };
        self.statuses()
            .max_by_key(rank)
            .map_or("unsigned", Status::key)
    }
}

/// Reads and verifies the signatures of `request`'s binary.
///
/// # Errors
///
/// A binary that can't be read; [`Error::Request`], if a root isn't a
/// certificate, or can't be read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let mut roots = Roots::default();
    for path in request.roots {
        std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|data| roots.add(&data))
            .map_err(|e| Error::Request(format!("the root {}: {e}", path.display())))?;
    }
    let path = request.image;
    let data = turbonop_member::open(path).map_err(turbonop_program::Error::io(path))?;
    let mut report = turbonop_signature::of_file(&data, &roots)
        .map_err(|why| Error::NotFound(format!("{}: {why}", path.display())))?;
    // (An archive's format is its kind's; the crate knows of two.)
    if matches!(report.format, "jar" | "apk")
        && let Some(kind) = BytecodeKind::of(&data)
    {
        report.format = kind.word();
    }
    Ok(Response {
        path: path.display().to_string(),
        report,
    })
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let r = &self.report;
        ReportForm {
            path: &self.path,
            format: r.format,
            status: self.status(),
            info: r
                .info
                .iter()
                .map(|(name, value)| Detail { name, value })
                .collect(),
            authenticode: r.authenticode.iter().map(signature).collect(),
            apple: r.apple.iter().map(apple).collect(),
            packages: r.packages.iter().map(signature).collect(),
            root_count: roots::bundled_names().count(),
        }
        .serialize(serializer)
    }
}

// The serialized form.

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportForm<'r> {
    path: &'r str,
    format: &'static str,
    status: &'static str,
    info: Vec<Detail<'r>>,
    authenticode: Vec<SignatureForm<'r>>,
    apple: Vec<AppleForm<'r>>,
    packages: Vec<SignatureForm<'r>>,
    root_count: usize,
}

#[derive(Serialize)]
struct Detail<'r> {
    name: &'r str,
    value: &'r str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignatureForm<'r> {
    name: &'static str,
    status: &'static str,
    summary: &'r str,
    program: Option<&'r str>,
    url: Option<&'r str>,
    file_digest: Option<DigestForm<'r>>,
    signed_contents: Option<ContentsForm<'r>>,
    checks: Vec<CheckForm<'r>>,
    signer: Option<SignerForm<'r>>,
    timestamps: Vec<TimestampForm<'r>>,
    certificates: Vec<CertificateForm<'r>>,
}

#[derive(Serialize)]
struct DigestForm<'r> {
    algorithm: &'r str,
    signed: &'r str,
    computed: Option<&'r str>,
}

/// What a signature says of an archive's files.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ContentsForm<'r> {
    unchanged_count: usize,
    changed_files: &'r [String],
    unsigned_files: &'r [String],
    missing_files: &'r [String],
}

#[derive(Serialize)]
struct CheckForm<'r> {
    name: &'static str,
    status: &'static str,
    detail: &'r str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignerForm<'r> {
    name: &'r str,
    digest_algorithm: &'r str,
    signature_algorithm: &'r str,
    signing_time: Option<String>,
    checks: Vec<CheckForm<'r>>,
    certificate_chain: Option<ChainForm<'r>>,
}

#[derive(Serialize)]
struct ChainForm<'r> {
    trusted: Option<&'r str>,
    links: Vec<LinkForm<'r>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkForm<'r> {
    certificate: CertificateForm<'r>,
    from_roots: bool,
    /// `pass`, or why its issuer's signature on it doesn't check.
    signed: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertificateForm<'r> {
    name: &'r str,
    subject: &'r str,
    issuer: &'r str,
    serial: &'r str,
    not_before: String,
    not_after: String,
    key: &'r str,
    signature_algorithm: &'r str,
    sha1: &'r str,
    sha256: &'r str,
    usages: Option<&'r [String]>,
    key_usage: Option<&'r [&'static str]>,
    ca: bool,
    self_signed: bool,
    certificate_version: i64,
}

#[derive(Serialize)]
struct TimestampForm<'r> {
    name: &'static str,
    time: Option<String>,
    signer: SignerForm<'r>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppleForm<'r> {
    arch: &'r str,
    status: &'static str,
    summary: &'r str,
    identifier: &'r str,
    team: Option<&'r str>,
    flags: String,
    flag_names: &'r [&'static str],
    directory_version: String,
    platform: u8,
    runtime: Option<&'r str>,
    exec_segment: &'r [&'static str],
    adhoc: bool,
    linker_signed: bool,
    directories: Vec<DirectoryForm<'r>>,
    requirements: &'r [String],
    entitlements: Option<&'r str>,
    checks: Vec<CheckForm<'r>>,
    signature: Option<SignatureForm<'r>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryForm<'r> {
    hash: &'r str,
    page_size: u64,
    code_slots: u32,
    special_slots: u32,
    code_limit: u64,
    cdhash: &'r str,
}

fn checks(checks: &[Check]) -> Vec<CheckForm<'_>> {
    checks
        .iter()
        .map(|c| CheckForm {
            name: c.name,
            status: c.status.key(),
            detail: &c.detail,
        })
        .collect()
}

fn signature(s: &Signature) -> SignatureForm<'_> {
    SignatureForm {
        name: s.kind,
        status: s.status.key(),
        summary: &s.summary,
        program: s.program.as_deref(),
        url: s.url.as_deref(),
        file_digest: s
            .file_digest
            .as_ref()
            .map(|(algorithm, signed, file)| DigestForm {
                algorithm,
                signed,
                computed: file.as_deref(),
            }),
        signed_contents: s.files.as_ref().map(contents),
        checks: checks(&s.checks),
        signer: s.signer.as_ref().map(signer),
        timestamps: s.timestamps.iter().map(timestamp).collect(),
        certificates: s.certificates.iter().map(certificate).collect(),
    }
}

fn contents(f: &Files) -> ContentsForm<'_> {
    ContentsForm {
        unchanged_count: f.signed,
        changed_files: &f.changed,
        unsigned_files: &f.unsigned,
        missing_files: &f.missing,
    }
}

fn signer(s: &Signer) -> SignerForm<'_> {
    SignerForm {
        name: &s.name,
        digest_algorithm: &s.digest_algorithm,
        signature_algorithm: &s.signature_algorithm,
        signing_time: s.signing_time.map(|t| t.to_string()),
        checks: checks(&s.checks),
        certificate_chain: s.chain.as_ref().map(chain),
    }
}

fn chain(c: &Chain) -> ChainForm<'_> {
    let signed = |l: &Link| match l.signed.as_ref()? {
        Ok(()) => Some("pass".to_string()),
        Err(why) => Some(why.to_string()),
    };
    ChainForm {
        trusted: c.trusted.as_deref(),
        links: c
            .links
            .iter()
            .map(|l| LinkForm {
                certificate: certificate(&l.certificate),
                from_roots: l.from_roots,
                signed: signed(l),
            })
            .collect(),
    }
}

fn certificate(c: &CertInfo) -> CertificateForm<'_> {
    CertificateForm {
        name: &c.name,
        subject: &c.subject,
        issuer: &c.issuer,
        serial: &c.serial,
        not_before: c.not_before.to_string(),
        not_after: c.not_after.to_string(),
        key: &c.key,
        signature_algorithm: &c.signature_algorithm,
        sha1: &c.sha1,
        sha256: &c.sha256,
        usages: c.usages.as_deref(),
        key_usage: c.key_usage.as_deref(),
        ca: c.ca,
        self_signed: c.self_signed,
        certificate_version: c.version,
    }
}

fn timestamp(t: &Timestamp) -> TimestampForm<'_> {
    TimestampForm {
        name: t.kind,
        time: t.time.map(|t| t.to_string()),
        signer: signer(&t.signer),
    }
}

fn apple(c: &CodeSignature) -> AppleForm<'_> {
    AppleForm {
        arch: &c.arch,
        status: c.status.key(),
        summary: &c.summary,
        identifier: &c.identifier,
        team: c.team.as_deref(),
        flags: format!("{:#x}", c.flags),
        flag_names: &c.flag_names,
        directory_version: format!("{:#x}", c.version),
        platform: c.platform,
        runtime: c.runtime.as_deref(),
        exec_segment: &c.exec_segment,
        adhoc: c.adhoc,
        linker_signed: c.linker_signed,
        directories: c
            .directories
            .iter()
            .map(|d| DirectoryForm {
                hash: &d.hash,
                page_size: d.page_size,
                code_slots: d.code_slots,
                special_slots: d.special_slots,
                code_limit: d.code_limit,
                cdhash: &d.cdhash,
            })
            .collect(),
        requirements: &c.requirements,
        entitlements: c.entitlements.as_deref(),
        checks: checks(&c.checks),
        signature: c.signature.as_ref().map(signature),
    }
}
