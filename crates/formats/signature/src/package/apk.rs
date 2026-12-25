//! The APK Signature Schemes v2 and v3 (as Android's documentation has
//! them): signers in a block before the ZIP archive's central directory,
//! each of whom signs digests of all else in the file.

use turbonop_android::signing::{self, SigningBlock, id};
use turbonop_zip::Archive;

use super::{unreadable_scheme, verdict};
use crate::authenticode::Signature;
use crate::crypto::{self, Failure, Hash, Scheme};
use crate::roots::Roots;
use crate::verify::{self, CertInfo, Check, Signer, Status, check};
use crate::x509::{Certificate, hex};

/// The most signers of a scheme checked (Android takes no more than ten).
const MAX_SIGNERS: usize = 10;

/// A digest is of digests: of each run of so many bytes.
const CHUNK: usize = 1 << 20;

/// A tree's leaves are of runs of so many bytes, as its nodes are.
const BLOCK: usize = 4096;

/// A v2 signer's attribute: the package is signed by a newer scheme too.
const STRIPPING_PROTECTION: u32 = 0xBEEF_F00D;
/// A v3 signer's: a newer key signs the package by scheme v3.1, for the
/// systems from the one it says.
const ROTATION_FROM: u32 = 0x559F_8B02;

const SCHEMES: [(u32, &str); 3] = [
    (id::V3_1, "APK Signature Scheme v3.1"),
    (id::V3, "APK Signature Scheme v3"),
    (id::V2, "APK Signature Scheme v2"),
];

/// How an algorithm's number says the file is digested and signed.
struct Algorithm {
    digest: Digest,
    scheme: Option<Scheme>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Digest {
    /// Of digests of chunks.
    Chunks(Hash),
    /// The root of a tree of SHA-256 digests, as fs-verity makes one, and
    /// the size of what it is of.
    Tree,
}

impl Digest {
    fn name(self) -> String {
        match self {
            Self::Chunks(hash) => hash.name().into(),
            Self::Tree => format!("{} hash tree", Hash::Sha256.name()),
        }
    }
}

fn algorithm(number: u32) -> Option<Algorithm> {
    use Hash::{Sha256, Sha512};
    let (digest, scheme) = match number {
        0x0101 => (Digest::Chunks(Sha256), Some(Scheme::RsaPss(Sha256, 32))),
        0x0102 => (Digest::Chunks(Sha512), Some(Scheme::RsaPss(Sha512, 64))),
        0x0103 => (Digest::Chunks(Sha256), Some(Scheme::RsaPkcs1(Sha256))),
        0x0104 => (Digest::Chunks(Sha512), Some(Scheme::RsaPkcs1(Sha512))),
        0x0201 => (Digest::Chunks(Sha256), Some(Scheme::Ecdsa(Sha256))),
        0x0202 => (Digest::Chunks(Sha512), Some(Scheme::Ecdsa(Sha512))),
        0x0301 => (Digest::Chunks(Sha256), Some(Scheme::Dsa(Sha256))),
        0x0421 => (Digest::Tree, Some(Scheme::RsaPkcs1(Sha256))),
        0x0423 => (Digest::Tree, Some(Scheme::Ecdsa(Sha256))),
        0x0425 => (Digest::Tree, Some(Scheme::Dsa(Sha256))),
        _ => return None,
    };
    Some(Algorithm { digest, scheme })
}

fn name(number: u32) -> String {
    signing::algorithm_name(number).map_or_else(|| format!("algorithm {number:#x}"), Into::into)
}

/// What the schemes sign: the entries, the central directory, and what
/// follows it, as if the block weren't there.
struct Signed<'d> {
    parts: [&'d [u8]; 2],
    end: Vec<u8>,
}

impl<'d> Signed<'d> {
    fn of(data: &'d [u8], block: &SigningBlock<'_>, archive: &Archive<'_>) -> Option<Self> {
        let at = |v: u64| usize::try_from(v).ok();
        let (start, end) = (at(block.range.start)?, at(block.range.end)?);
        let directory = archive.central_directory();
        let directory_end = at(directory.end)?;
        let mut last = data.get(directory_end..)?.to_vec();
        // (Its record of where the directory is: where the block is.)
        let place = last.get_mut(16..20)?;
        place.copy_from_slice(&u32::try_from(start).ok()?.to_le_bytes());
        Some(Self {
            parts: [data.get(..start)?, data.get(end..directory_end)?],
            end: last,
        })
    }

    /// The digest of the kind `kind`.
    fn digest_as(&self, kind: Digest) -> Vec<u8> {
        match kind {
            Digest::Chunks(hash) => self.digest(hash),
            Digest::Tree => self.tree(),
        }
    }

    /// The root of its tree, and its size: each block's digest (of eight
    /// zeros and it, the last filled up with zeros), the digests in blocks
    /// of their own, those blocks' digests, and so on, to one block.
    fn tree(&self) -> Vec<u8> {
        let parts = [self.parts[0], self.parts[1], self.end.as_slice()];
        let size: usize = parts.iter().map(|p| p.len()).sum();
        // (Blocks go on from one part to the next.)
        let block = |index: usize| {
            let mut out = [0; BLOCK];
            let (mut from, mut filled) = (index * BLOCK, 0);
            for p in parts {
                if let Some(rest) = p.get(from..) {
                    let count = rest.len().min(BLOCK - filled);
                    out[filled..filled + count].copy_from_slice(&rest[..count]);
                    filled += count;
                    from = 0;
                } else {
                    from -= p.len();
                }
            }
            out
        };
        let digest = |block: &[u8; BLOCK]| {
            let mut h = Hash::Sha256.hasher();
            h.update(&[0; 8]);
            h.update(block);
            h.finish()
        };
        let runs: Vec<usize> = (0..size.div_ceil(BLOCK)).step_by(256).collect();
        let leaves = turbonop_par::map(&runs, 1, |&first| {
            let all = first..(first + 256).min(size.div_ceil(BLOCK));
            all.flat_map(|i| digest(&block(i))).collect::<Vec<u8>>()
        });
        let mut level = leaves.concat();
        let node = |of: &[u8]| {
            let mut block = [0; BLOCK];
            block[..of.len()].copy_from_slice(of);
            digest(&block)
        };
        while level.len() > BLOCK {
            level = level.chunks(BLOCK).flat_map(node).collect();
        }
        let mut out = node(&level);
        out.extend((size as u64).to_le_bytes());
        out
    }

    /// Its digest: of a byte, how many chunks there are, and each's own
    /// (of another byte, its size, and it).
    fn digest(&self, hash: Hash) -> Vec<u8> {
        let parts = self.parts.iter().copied().chain([self.end.as_slice()]);
        let chunks: Vec<&[u8]> = parts.flat_map(|p| p.chunks(CHUNK)).collect();
        let size = |n: usize| u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes();
        let digests = turbonop_par::map(&chunks, 1, |chunk| {
            let mut h = hash.hasher();
            h.update(&[0xA5]);
            h.update(&size(chunk.len()));
            h.update(chunk);
            h.finish()
        });
        let mut all = hash.hasher();
        all.update(&[0x5A]);
        all.update(&size(chunks.len()));
        for d in digests {
            all.update(&d);
        }
        all.finish()
    }
}

/// Adds every signer's signature by the schemes, the newest first.
pub(super) fn signatures(
    data: &[u8],
    archive: &Archive<'_>,
    out: &mut Vec<Signature>,
    roots: &Roots,
) {
    let directory = archive.central_directory().start;
    let block = match SigningBlock::find(data, directory) {
        Ok(Some(block)) => block,
        Ok(None) => return,
        Err(why) => {
            out.push(unreadable_scheme("APK Signature Scheme", why));
            return;
        }
    };
    let signed = Signed::of(data, &block, archive);
    let mut digests: Vec<(Digest, Vec<u8>)> = Vec::new();
    let has = |id: u32| block.part(id).is_some();
    for (id, kind) in SCHEMES {
        if !has(id) {
            continue;
        }
        let signers = match block.signers(id) {
            Ok(signers) if signers.is_empty() => {
                out.push(unreadable_scheme(kind, "it has no signer"));
                continue;
            }
            Ok(signers) => signers,
            Err(why) => {
                out.push(unreadable_scheme(kind, why));
                continue;
            }
        };
        for signer in signers.iter().take(MAX_SIGNERS) {
            let mut computed = |kind: Digest| {
                let signed = signed.as_ref()?;
                if let Some((_, known)) = digests.iter().find(|d| d.0 == kind) {
                    return Some(known.clone());
                }
                let digest = signed.digest_as(kind);
                digests.push((kind, digest.clone()));
                Some(digest)
            };
            out.push(one(kind, signer, &mut computed, &has, roots));
        }
    }
}

/// A signer's signature, checked.
fn one(
    kind: &'static str,
    signer: &signing::Signer<'_>,
    computed: &mut dyn FnMut(Digest) -> Option<Vec<u8>>,
    has: &dyn Fn(u32) -> bool,
    roots: &Roots,
) -> Signature {
    let mut checks = Vec::new();
    let certificates: Vec<Certificate<'_>> = signer
        .certificates
        .iter()
        .filter_map(|c| Certificate::from_der(c).ok())
        .collect();
    let own = signer.certificates.first();
    let own = own.and_then(|c| Certificate::from_der(c).ok());
    // The file, by each digest.
    let mut file_digest = None;
    for &(number, signed) in &signer.digests {
        let Some(Algorithm { digest, .. }) = algorithm(number) else {
            continue;
        };
        let Some(found) = computed(digest) else {
            checks.push(check(
                "File hash",
                Status::Fail,
                "the archive's end doesn't let it be hashed",
            ));
            continue;
        };
        // (Signed values may be longer than theirs: compared whole.)
        checks.push(if found == signed {
            check(
                "File hash",
                Status::Pass,
                format!(
                    "the file's {} matches the signed hash: it hasn't changed since it was signed",
                    digest.name()
                ),
            )
        } else {
            check(
                "File hash",
                Status::Fail,
                format!(
                    "the file's {} isn't the signed hash: it was changed after it was signed",
                    digest.name()
                ),
            )
        });
        file_digest = Some((digest.name(), hex(signed), Some(hex(&found))));
    }
    if file_digest.is_none() && checks.is_empty() {
        checks.push(check(
            "File hash",
            Status::Unknown,
            "no digest of a kind that is known",
        ));
    }
    let numbers = |list: &[(u32, &[u8])]| list.iter().map(|d| d.0).collect::<Vec<_>>();
    if numbers(&signer.digests) != numbers(&signer.signatures) {
        checks.push(check(
            "Algorithms",
            Status::Fail,
            "the digests' algorithms aren't the signatures'",
        ));
    }
    checks.extend(attributes(signer, own.as_ref(), has));
    let signed_by = Signer {
        name: own
            .as_ref()
            .map_or_else(|| "(unknown)".to_string(), |c| c.subject.short()),
        digest_algorithm: file_digest
            .as_ref()
            .map_or_else(String::new, |d: &(String, String, Option<String>)| {
                d.0.clone()
            }),
        signature_algorithm: signer
            .signatures
            .iter()
            .map(|s| name(s.0))
            .collect::<Vec<_>>()
            .join("; "),
        signing_time: None,
        chain: own.as_ref().map(|c| verify::chain(c, &certificates, roots)),
        checks: signature_checks(signer, own.as_ref()),
    };
    let (status, summary) = verdict(&checks, &signed_by);
    Signature {
        file_digest,
        checks,
        signer: Some(signed_by),
        certificates: certificates.iter().map(CertInfo::of).collect(),
        ..Signature::new(kind, status, summary)
    }
}

/// The signatures of what is signed, by the key given, which is to be the
/// certificate's.
fn signature_checks(signer: &signing::Signer<'_>, own: Option<&Certificate<'_>>) -> Vec<Check> {
    let mut checks = Vec::new();
    let Some(own) = own else {
        return vec![check(
            "Signature",
            Status::Fail,
            "the signer has no certificate that can be read",
        )];
    };
    if own.public_key.raw != signer.public_key {
        checks.push(check(
            "Signature",
            Status::Fail,
            "the key isn't the certificate's",
        ));
    }
    let (mut failed, mut unsupported, mut passed) = (Vec::new(), Vec::new(), Vec::new());
    for &(number, signature) in &signer.signatures {
        let scheme = algorithm(number).and_then(|a| a.scheme);
        let found = match scheme {
            Some(scheme) => {
                crypto::verify_scheme(&own.public_key, scheme, signer.signed, signature)
            }
            None => Err(Failure::Unsupported(name(number))),
        };
        match found {
            Ok(()) => passed.push(name(number)),
            Err(Failure::Invalid) => failed.push(name(number)),
            Err(Failure::Unsupported(why)) => unsupported.push(why),
        }
    }
    let who = format!("{} ({})", own.subject.short(), own.public_key.describe());
    checks.push(if !failed.is_empty() {
        check(
            "Signature",
            Status::Fail,
            format!(
                "the signature doesn't match its certificate's key ({})",
                failed.join("; ")
            ),
        )
    } else if passed.is_empty() {
        let why = if unsupported.is_empty() {
            "it has none".to_string()
        } else {
            format!("can't check: {}", unsupported.join("; "))
        };
        let status = if unsupported.is_empty() {
            Status::Fail
        } else {
            Status::Unknown
        };
        check("Signature", status, why)
    } else {
        check("Signature", Status::Pass, format!("signed by {who}"))
    });
    checks
}

/// What else a signer signed: that newer schemes sign the package too, and
/// the keys before its own.
fn attributes(
    signer: &signing::Signer<'_>,
    own: Option<&Certificate<'_>>,
    has: &dyn Fn(u32) -> bool,
) -> Vec<Check> {
    let mut checks = Vec::new();
    if let Some((first, last)) = signer.sdks {
        let detail = match last {
            0x7FFF_FFFF => format!("for Android's API level {first} and later"),
            _ => format!("for Android's API levels {first} to {last}"),
        };
        checks.push(check("Systems", Status::Pass, detail));
    }
    // (Else who takes the newer signature out could change what only it
    // would tell.)
    let gone = |scheme: &str| {
        let detail = format!("it says the package is signed by scheme {scheme} too, and it isn't");
        check("Other schemes", Status::Fail, detail)
    };
    for &(attribute, value) in &signer.attributes {
        match attribute {
            STRIPPING_PROTECTION if value.starts_with(&[3, 0, 0, 0]) && !has(id::V3) => {
                checks.push(gone("v3"));
            }
            ROTATION_FROM if !has(id::V3_1) => checks.push(gone("v3.1")),
            signing::ROTATION => checks.push(earlier_keys(value, own)),
            _ => {}
        }
    }
    checks
}

/// Whether each key before a signer's own agreed to the one after it.
fn earlier_keys(value: &[u8], own: Option<&Certificate<'_>>) -> Check {
    const NAME: &str = "Earlier keys";
    let failed = |why: &str| check(NAME, Status::Fail, why);
    let Ok(keys) = signing::rotation(value) else {
        return failed("the list of earlier keys is damaged");
    };
    if keys.last().map(|k| k.certificate) != own.map(|c| c.raw) {
        return failed("the list of earlier keys doesn't end with the signer's");
    }
    let mut names = Vec::new();
    for pair in keys.windows(2) {
        let [before, after] = pair else { continue };
        let Ok(certificate) = Certificate::from_der(before.certificate) else {
            return failed("an earlier key's certificate can't be read");
        };
        // (Which algorithm it is, both say: what is signed, too.)
        let scheme = algorithm(after.algorithm).and_then(|a| a.scheme);
        let found = match scheme {
            _ if before.next_algorithm != after.algorithm => Err(Failure::Invalid),
            Some(s) => {
                crypto::verify_scheme(&certificate.public_key, s, after.signed, after.signature)
            }
            None => Err(Failure::Unsupported(name(after.algorithm))),
        };
        let who = certificate.subject.short();
        match found {
            Ok(()) => names.push(who),
            Err(Failure::Invalid) => {
                return failed(&format!("{who} didn't sign the key that took its place"));
            }
            Err(why) => return check(NAME, Status::Unknown, why.to_string()),
        }
    }
    let detail = match names.len() {
        0 => "none".to_string(),
        _ => format!(
            "took the place of {}; each signed the next",
            names.join(", ")
        ),
    };
    check(NAME, Status::Pass, detail)
}
