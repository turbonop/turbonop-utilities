//! The signatures of archives of Java's and Android's: a JAR's ([`jar`]),
//! and an Android package's of the APK Signature Schemes v2 and v3
//! ([`apk`]).
//!
//! Android trusts no authority: a package's certificate says only that
//! another of the same is by the same signer, so its chain isn't judged.

mod apk;
mod jar;

use std::borrow::Cow;

use turbonop_zip::{Archive, Entry};

use crate::Report;
use crate::authenticode::{Signature, summarize, unreadable};
use crate::roots::Roots;
use crate::verify::{Check, Signer, Status, check};

/// What a JAR's signature says of the archive's files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Files {
    /// How many are what was signed.
    pub signed: usize,
    /// Those that have changed since.
    pub changed: Vec<String>,
    /// Those that it doesn't sign.
    pub unsigned: Vec<String>,
    /// Those signed that aren't in the archive.
    pub missing: Vec<String>,
}

/// The signatures of the archive `data`, checked, `roots` trusted.
pub(crate) fn of_archive(data: &[u8], roots: &Roots) -> Result<Report, String> {
    let archive = Archive::parse(data).map_err(|e| e.to_string())?;
    let mut schemes = Vec::new();
    apk::signatures(data, &archive, &mut schemes, roots);
    // (One of a damaged name too: only a package is signed by a scheme.)
    let is_android = !schemes.is_empty() || archive.find("AndroidManifest.xml").is_some();
    let (mut signatures, promised) = jar::signatures(&archive, is_android, roots);
    // (Else who takes the newer ones out could change what only they sign.)
    let has = |scheme: u32| {
        let name = format!("APK Signature Scheme v{scheme}");
        schemes.iter().any(|s: &Signature| s.kind == name)
    };
    let gone: Vec<u32> = promised
        .into_iter()
        .filter(|&s| matches!(s, 2 | 3) && !has(s))
        .collect();
    if is_android && let Some(scheme) = gone.first() {
        for s in &mut signatures {
            s.checks.push(check(
                "Other schemes",
                Status::Fail,
                format!("it says the package is signed by scheme v{scheme} too, and it isn't"),
            ));
            (s.status, s.summary) = summarize(&s.checks, s.signer.as_ref(), &s.timestamps);
        }
    }
    schemes.extend(signatures);
    Ok(Report {
        format: if is_android { "apk" } else { "jar" },
        packages: schemes,
        ..Report::default()
    })
}

/// An entry's name as Java and Android read it: UTF-8, whether or not the
/// entry says so.
fn name_of<'d>(entry: &Entry<'d>) -> Cow<'d, str> {
    std::str::from_utf8(entry.raw_name).map_or_else(|_| entry.name(), Cow::Borrowed)
}

/// The verdict of a package's signature that holds.
fn android_summary(signer: Option<&Signer>) -> String {
    let who = signer.map_or("(unknown)", |s| s.name.as_str());
    format!("signed by {who}, and unchanged (Android asks for no authority's word)")
}

/// A check's part of a verdict: whether any fails, or warns.
fn verdict(checks: &[Check], signer: &Signer) -> (Status, String) {
    let (status, summary) = summarize(checks, Some(signer), &[]);
    match status {
        Status::Pass => (status, android_summary(Some(signer))),
        _ => (status, summary),
    }
}

fn unreadable_scheme(kind: &'static str, why: impl std::fmt::Display) -> Signature {
    unreadable(kind, why.to_string())
}
