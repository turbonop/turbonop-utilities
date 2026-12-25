//! `hexcavator signature`: a binary's code signatures (Authenticode, Apple code
//! signing, a signed JAR's, an Android package's), read and verified here, whatever the platform: who signed it,
//! when, with what, and whether it's unchanged and trusted.

use std::fmt::Write as _;
use std::path::PathBuf;

use turbonop_explore::Session;
use turbonop_explore::signature::{self, Request, Response};
use turbonop_signature::{Signature, Status};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
Reads and verifies a PE image's Authenticode signatures (and those nested in
them), a Mach-O image's code signature (each architecture's), a JAR's
signatures, or an Android package's (APK Signature Schemes v1, v2, v3, and
v3.1), on any platform: the file's hash, the signer's signature, the
certificate chain, the timestamps, (for Mach-O) each page of code, the
entitlements, and the requirements, and (for a JAR, and scheme v1) each
file's digest, and which files aren't signed.

Trust is hexcavator's own list of roots (Microsoft's, Apple's, and the
public code signing authorities), not the machine's; --root adds one.
Android asks for no authority's word, so an Android package's certificate
isn't held against them.
Revocation isn't checked, nor signatures kept outside the file (a Windows
catalog's, a notarization ticket, an APK's .idsig).

Exit status: 0 if every file is signed and verifies, 1 if one doesn't.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["root"],
        "<cert>",
        "a root certificate (DER or PEM) to trust too (any number)",
    )
    .repeated(),
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let roots: Vec<PathBuf> = args.values("root").map(PathBuf::from).collect();
    crate::out::answers(
        args,
        "signature",
        |image| {
            let request = Request {
                image,
                roots: &roots,
            };
            signature::compute(session, &request)
        },
        Response::verified,
        shown,
    )
}

fn mark(s: Status) -> &'static str {
    match s {
        Status::Pass => "ok  ",
        Status::Fail => "FAIL",
        Status::Warn => "warn",
        Status::Unknown => "?   ",
    }
}

fn verdict(s: Status) -> &'static str {
    match s {
        Status::Pass => "Verified",
        Status::Fail => "NOT VERIFIED",
        Status::Warn => "Verified, with warnings",
        Status::Unknown => "Couldn't verify",
    }
}

fn shown(found: &Response) -> String {
    let mut text = String::new();
    let (r, out) = (&found.report, &mut text);
    let _ = writeln!(out, "{}:", found.path);
    // What it says it is (as sigcheck shows it, before its signature).
    for (k, v) in &r.info {
        let _ = writeln!(out, "  {k:<26}{v}");
    }
    if !r.info.is_empty() {
        out.push('\n');
    }
    if !r.signed() {
        let _ = writeln!(
            out,
            "  Unsigned{}\n",
            if r.format == "pe" {
                " (no embedded signature; a Windows file may be signed in a catalog)"
            } else {
                ""
            }
        );
        return text;
    }
    for s in &r.authenticode {
        signature_text(s, "  ", out);
    }
    for s in &r.packages {
        signature_text(s, "  ", out);
        out.push('\n');
    }
    for c in &r.apple {
        let _ = writeln!(out, "  {} ({}): {}", verdict(c.status), c.arch, c.summary);
        let field = |out: &mut String, k: &str, v: &str| {
            if !v.is_empty() {
                let _ = writeln!(out, "    {k:<16}{v}");
            }
        };
        field(out, "Identifier", &c.identifier);
        field(out, "Team ID", c.team.as_deref().unwrap_or(""));
        field(
            out,
            "Flags",
            &format!("{:#x} ({})", c.flags, c.flag_names.join(", ")),
        );
        field(out, "Runtime", c.runtime.as_deref().unwrap_or(""));
        field(out, "Exec segment", &c.exec_segment.join(", "));
        for d in &c.directories {
            field(
                out,
                "Code directory",
                &format!(
                    "{}, {} pages of {} bytes, {} special slots; CDHash {}",
                    d.hash, d.code_slots, d.page_size, d.special_slots, d.cdhash
                ),
            );
        }
        for q in &c.requirements {
            field(out, "Requirement", q);
        }
        if let Some(e) = &c.entitlements {
            field(out, "Entitlements", &format!("{} bytes", e.len()));
        }
        for k in &c.checks {
            let _ = writeln!(out, "    [{}] {}: {}", mark(k.status), k.name, k.detail);
        }
        if let Some(s) = &c.signature {
            signature_text(s, "    ", out);
        }
        out.push('\n');
    }
    text
}

fn signature_text(s: &Signature, pad: &str, out: &mut String) {
    let _ = writeln!(
        out,
        "{pad}{} ({}): {}",
        verdict(s.status),
        s.kind,
        s.summary
    );
    let field = |out: &mut String, k: &str, v: &str| {
        if !v.is_empty() {
            let _ = writeln!(out, "{pad}  {k:<16}{v}");
        }
    };
    if let Some(sig) = &s.signer {
        field(out, "Signer", &sig.name);
        if let Some(t) = sig.signing_time {
            field(out, "Signing time", &t.to_string());
        }
        field(
            out,
            "Algorithms",
            &format!("{}, {}", sig.digest_algorithm, sig.signature_algorithm),
        );
    }
    field(out, "Program", s.program.as_deref().unwrap_or(""));
    field(out, "URL", s.url.as_deref().unwrap_or(""));
    if let Some((alg, signed, file)) = &s.file_digest {
        field(out, "Signed hash", &format!("{alg} {signed}"));
        if file.as_deref() != Some(signed) {
            field(out, "File's hash", file.as_deref().unwrap_or("?"));
        }
    }
    for k in s
        .checks
        .iter()
        .chain(s.signer.iter().flat_map(|x| x.checks.iter()))
    {
        let _ = writeln!(out, "{pad}  [{}] {}: {}", mark(k.status), k.name, k.detail);
    }
    if let Some(files) = &s.files {
        for (what, names) in [
            ("Changed", &files.changed),
            ("Unsigned", &files.unsigned),
            ("Missing", &files.missing),
        ] {
            for name in names {
                let _ = writeln!(out, "{pad}  {what:<16}{name}");
            }
        }
    }
    if let Some(chain) = s.signer.as_ref().and_then(|x| x.chain.as_ref()) {
        let _ = writeln!(out, "{pad}  Chain:");
        for (i, l) in chain.links.iter().enumerate() {
            let c = &l.certificate;
            let _ = writeln!(
                out,
                "{pad}    {}{}{}  ({}, {} to {}, SHA-1 {})",
                "  ".repeat(i),
                c.name,
                if l.from_roots { " [trusted root]" } else { "" },
                c.key,
                &c.not_before.to_string()[..10],
                &c.not_after.to_string()[..10],
                c.sha1
            );
        }
    }
    for t in &s.timestamps {
        let _ = writeln!(
            out,
            "{pad}  Timestamp ({}): {} by {}",
            t.kind,
            t.time.map_or_else(|| "?".to_string(), |t| t.to_string()),
            t.signer.name
        );
        for k in &t.signer.checks {
            let _ = writeln!(
                out,
                "{pad}    [{}] {}: {}",
                mark(k.status),
                k.name,
                k.detail
            );
        }
    }
}
