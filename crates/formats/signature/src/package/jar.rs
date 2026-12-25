//! A signed JAR (the JAR File Specification's "Signed JAR File"; an Android
//! package's scheme v1): `META-INF/MANIFEST.MF` has each file's digests, a
//! signature file (`*.SF`) those of the manifest, and a signature block
//! (`*.RSA`, `*.EC`, `*.DSA`) the signer's signature of that.

use std::collections::{BTreeMap, BTreeSet};

use turbonop_java::manifest::{Manifest, Section};
use turbonop_zip::Archive;

use super::{Files, android_summary};
use crate::authenticode::{Signature, summarize, unreadable};
use crate::cms::SignedData;
use crate::crypto::Hash;
use crate::roots::{Roots, decode_base64};
use crate::verify::{self, CertInfo, Check, Status};
use crate::{oid, verify::check};

const KIND: &str = "JAR signature";
const ANDROID_KIND: &str = "APK Signature Scheme v1 (JAR signature)";
const MANIFEST: &str = "META-INF/MANIFEST.MF";

/// The most signers checked.
const MAX_SIGNERS: usize = 32;

/// What became of a file that the manifest has digests of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Same,
    Changed,
    /// It has no digest that can be computed.
    Unknown,
}

/// The digests that attributes ending in `suffix` have, each by its hash:
/// `SHA-256-Digest: ...`.
fn digests(section: &Section, suffix: &str) -> Vec<(Hash, Option<Vec<u8>>)> {
    let of = |(name, value): &(String, String)| {
        let cut = name.len().checked_sub(suffix.len())?;
        let (algorithm, end) = (name.get(..cut)?, name.get(cut..)?);
        let hash = Hash::named(algorithm).filter(|_| end.eq_ignore_ascii_case(suffix))?;
        Some((hash, decode_base64(value)))
    };
    section.attributes.iter().filter_map(of).collect()
}

/// Whether `data` is what the digests say; none, if there are none.
fn matches(digests: &[(Hash, Option<Vec<u8>>)], data: &[u8]) -> Option<bool> {
    let same = |(hash, signed): &(Hash, Option<Vec<u8>>)| {
        signed.as_ref().is_some_and(|s| *s == hash.digest(data))
    };
    (!digests.is_empty()).then(|| digests.iter().all(same))
}

/// A section's bytes in the manifest `data`, to the end of the blank line
/// after it.
fn section_bytes<'d>(data: &'d [u8], section: &Section) -> &'d [u8] {
    let rest = data.get(section.offset..).unwrap_or_default();
    let mut at = 0;
    loop {
        let line = &rest[at..];
        let end = line.iter().position(|b| matches!(b, b'\r' | b'\n'));
        let Some(end) = end else { return rest };
        let ending = if line[end..].starts_with(b"\r\n") {
            2
        } else {
            1
        };
        at += end + ending;
        if end == 0 {
            return &rest[..at];
        }
    }
}

/// Whether an entry is one of a signature's own files, which nothing signs.
fn is_signature_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let Some(file) = upper.strip_prefix("META-INF/") else {
        return false;
    };
    let ends = [".SF", ".RSA", ".DSA", ".EC"];
    !file.contains('/')
        && (file == "MANIFEST.MF"
            || file.starts_with("SIG-")
            || ends.iter().any(|e| file.ends_with(e)))
}

/// Every signer's signature of the archive, checked, `roots` trusted (of an
/// Android package, none is asked for); and which newer schemes each says
/// the package is signed by too.
pub(crate) fn signatures(
    archive: &Archive<'_>,
    is_android: bool,
    roots: &Roots,
) -> (Vec<Signature>, BTreeSet<u32>) {
    let kind = if is_android { ANDROID_KIND } else { KIND };
    let (mut out, mut schemes) = (Vec::new(), BTreeSet::new());
    let names: Vec<String> = archive
        .entries()
        .iter()
        .map(|e| super::name_of(e).into_owned())
        .collect();
    let blocks: Vec<&String> = names
        .iter()
        .filter(|n| {
            let upper = n.to_ascii_uppercase();
            let of_block = [".RSA", ".DSA", ".EC"].iter().any(|e| upper.ends_with(e));
            is_signature_file(n) && of_block && !upper.starts_with("META-INF/SIG-")
        })
        .collect();
    if blocks.is_empty() {
        return (out, schemes);
    }
    let read = |name: &str| match archive.read_by_name(name) {
        Some(Ok(data)) => Ok(data.into_owned()),
        Some(Err(e)) => Err(format!("{name}: {e}")),
        None => Err(format!("the archive has no {name}")),
    };
    let manifest = read(MANIFEST).and_then(|data| {
        let manifest = Manifest::parse(&data).map_err(|e| format!("{MANIFEST}: {e}"))?;
        Ok((data, manifest))
    });
    let (data, manifest) = match manifest {
        Ok(m) => m,
        Err(why) => return (vec![unreadable(kind, why)], schemes),
    };
    let states = states(archive, &manifest);
    for block in blocks.into_iter().take(MAX_SIGNERS) {
        let stem = block.rsplit_once('.').map_or(block.as_str(), |s| s.0);
        let list = names.iter().find(|n| {
            let of = n.rsplit_once('.');
            of.is_some_and(|(s, e)| s == stem && e.eq_ignore_ascii_case("sf"))
        });
        let parts = list
            .ok_or_else(|| format!("{block} signs a file {stem}.SF, which isn't here"))
            .and_then(|list| Ok((read(list)?, read(block)?)));
        let one = parts.and_then(|(list, block)| {
            let signed = Manifest::parse(&list).map_err(|e| e.to_string())?;
            let says = signed.main.get("X-Android-APK-Signed").unwrap_or_default();
            schemes.extend(says.split(',').filter_map(|s| s.trim().parse::<u32>().ok()));
            let block = SignedData::from_der(&block).map_err(|e| e.to_string())?;
            let files = Signed {
                list: &list,
                signed: &signed,
                data: &data,
                manifest: &manifest,
                states: &states,
                names: &names,
            };
            Ok(files.check(kind, &block, is_android, roots))
        });
        out.push(one.unwrap_or_else(|why| unreadable(kind, why)));
    }
    (out, schemes)
}

/// Each file the manifest has digests of, and whether it is what they say:
/// every entry of its name. (Read on every core.)
fn states(archive: &Archive<'_>, manifest: &Manifest) -> BTreeMap<String, State> {
    let of: BTreeMap<&str, &Section> = manifest
        .entries
        .iter()
        .filter_map(|s| Some((s.name()?, s)))
        .collect();
    let found = archive.par_map(|entry| {
        let name = super::name_of(entry);
        let section = of.get(&*name)?;
        let digests = digests(section, "-Digest");
        let state = if digests.is_empty() {
            State::Unknown
        } else {
            match archive.read(entry) {
                Ok(data) if matches(&digests, &data) == Some(true) => State::Same,
                _ => State::Changed,
            }
        };
        Some((name.into_owned(), state))
    });
    let mut out = BTreeMap::new();
    for (name, state) in found.into_iter().flatten() {
        let known = out.entry(name).or_insert(state);
        if state != State::Same {
            *known = state;
        }
    }
    out
}

/// What a signer signed, and what is there.
struct Signed<'s> {
    /// The signature file, and as read.
    list: &'s [u8],
    signed: &'s Manifest,
    /// The manifest, and as read.
    data: &'s [u8],
    manifest: &'s Manifest,
    states: &'s BTreeMap<String, State>,
    /// Every entry's name.
    names: &'s [String],
}

impl Signed<'_> {
    fn check(
        &self,
        kind: &'static str,
        block: &SignedData<'_>,
        is_android: bool,
        roots: &Roots,
    ) -> Signature {
        let mut checks = Vec::new();
        let signed = self.signed_sections(&mut checks);
        let files = self.files(&signed, is_android, &mut checks);
        let mut signer = None;
        let mut timestamps = Vec::new();
        if let Some(s) = block.signers.first() {
            // (What it signs is beside it, or, rarely, in it: the same.)
            let content = block.content.as_ref().map(crate::cms::Content::digested);
            if content.is_some_and(|c| *c != *self.list) {
                checks.push(check(
                    "Content",
                    Status::Fail,
                    "the block has another text than the signature file's",
                ));
            }
            let mut sig = verify::signer(block, s, Some(self.list), roots);
            timestamps = verify::timestamps(block, s, roots);
            if !is_android {
                let (at, at_what) = verify::judged_at(&timestamps);
                verify::finish(&mut sig, at, at_what, oid::EKU_CODE_SIGNING);
            }
            signer = Some(sig);
        }
        let (status, summary) = summarize(&checks, signer.as_ref(), &timestamps);
        let summary = if is_android && status == Status::Pass {
            android_summary(signer.as_ref())
        } else {
            summary
        };
        Signature {
            files: Some(files),
            checks,
            signer,
            timestamps,
            certificates: block.certificates.iter().map(CertInfo::of).collect(),
            ..Signature::new(kind, status, summary)
        }
    }

    /// The names of the manifest's sections that are as they were signed:
    /// all, if the manifest is.
    fn signed_sections(&self, checks: &mut Vec<Check>) -> BTreeSet<&str> {
        let named = |s: &&Section| s.name().is_some();
        let listed = self.signed.entries.iter().filter(named);
        let whole = matches(&digests(&self.signed.main, "-Digest-Manifest"), self.data);
        if whole == Some(true) {
            checks.push(check(
                "Manifest",
                Status::Pass,
                "the manifest's digest is the signed one",
            ));
            return listed.filter_map(Section::name).collect();
        }
        // (A manifest may have more since, another signer's: then each
        // section has a digest of its own.)
        let main = section_bytes(self.data, &self.manifest.main);
        let of_main = digests(&self.signed.main, "-Digest-Manifest-Main-Attributes");
        let sections: BTreeMap<&str, &Section> = self
            .manifest
            .entries
            .iter()
            .filter_map(|s| Some((s.name()?, s)))
            .collect();
        let (mut same, mut changed) = (BTreeSet::new(), Vec::new());
        for s in listed {
            let Some(name) = s.name() else { continue };
            let is_same = sections.get(name).is_some_and(|section| {
                let bytes = section_bytes(self.data, section);
                matches(&digests(s, "-Digest"), bytes) == Some(true)
            });
            if is_same {
                same.insert(name);
            } else {
                changed.push(name);
            }
        }
        checks.push(if matches(&of_main, main) == Some(false) {
            check(
                "Manifest",
                Status::Fail,
                "the manifest's main attributes aren't the signed ones",
            )
        } else if let Some(first) = changed.first() {
            let more = match changed.len() - 1 {
                0 => String::new(),
                n => format!(", and {n} more"),
            };
            check(
                "Manifest",
                Status::Fail,
                format!("what the manifest says of {first}{more} isn't what was signed"),
            )
        } else if same.is_empty() && whole.is_none() {
            check(
                "Manifest",
                Status::Unknown,
                "the signature file has no digest of the manifest that can be computed",
            )
        } else {
            check(
                "Manifest",
                Status::Pass,
                "the manifest has changed, but not what it says of each signed file",
            )
        });
        same
    }

    /// The files, by what the signature says of them.
    fn files(&self, signed: &BTreeSet<&str>, is_android: bool, checks: &mut Vec<Check>) -> Files {
        let mut files = Files::default();
        let mut unknown = 0usize;
        for name in signed {
            match self.states.get(*name) {
                Some(State::Same) => files.signed += 1,
                Some(State::Changed) => files.changed.push((*name).to_string()),
                Some(State::Unknown) => unknown += 1,
                // (A directory's, or a package's attributes, say nothing
                // of a file.)
                None if name.ends_with('/') => {}
                None => files.missing.push((*name).to_string()),
            }
        }
        let unsigned = self
            .names
            .iter()
            .filter(|n| !n.ends_with('/') && !is_signature_file(n) && !signed.contains(n.as_str()));
        files.unsigned = unsigned.cloned().collect();
        let list = |names: &[String]| match names {
            [one] => one.clone(),
            [first, rest @ ..] => format!("{first}, and {} more", rest.len()),
            [] => String::new(),
        };
        checks.push(if !files.changed.is_empty() {
            check(
                "Files",
                Status::Fail,
                format!("changed since they were signed: {}", list(&files.changed)),
            )
        } else if unknown > 0 {
            check(
                "Files",
                Status::Unknown,
                format!("{unknown} have no digest that can be computed"),
            )
        } else {
            let detail = match files.signed {
                1 => "1 file is what was signed".to_string(),
                n => format!("{n} files are what was signed"),
            };
            check("Files", Status::Pass, detail)
        });
        // (Android takes no package with a file that isn't signed, but for
        // META-INF's, nor one that lacks a signed one. Java does.)
        let is_free = |name: &String| name.starts_with("META-INF/");
        let fails = |fails: bool| match fails {
            true => Status::Fail,
            false => Status::Warn,
        };
        if !files.unsigned.is_empty() {
            checks.push(check(
                "Unsigned files",
                fails(is_android && !files.unsigned.iter().all(is_free)),
                format!("not signed: {}", list(&files.unsigned)),
            ));
        }
        if !files.missing.is_empty() {
            checks.push(check(
                "Missing files",
                fails(is_android),
                format!("signed, but not here: {}", list(&files.missing)),
            ));
        }
        files
    }
}
