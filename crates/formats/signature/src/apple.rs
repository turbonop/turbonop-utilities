//! Apple code signing: a Mach-O image's embedded signature (its
//! LC_CODE_SIGNATURE superblob): its code directories (what's signed, by
//! hash: each page of code, and the other blobs), checked against the
//! file; its requirements and entitlements; and its CMS signature (a
//! Developer ID's, or Apple's), checked as Authenticode's are.

use turbonop_core::{u32_be_at, u64_be_at};
use turbonop_macho::MachO;

use crate::authenticode::{Signature, summarize, unreadable};
use crate::cms::SignedData;
use crate::crypto::Hash;
use crate::oid;
use crate::roots::Roots;
use crate::verify::{self, CertInfo, Check, Status};
use crate::x509::hex;

const CSMAGIC_REQUIREMENTS: u32 = 0xFADE_0C01;
const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
const CSMAGIC_ENTITLEMENTS: u32 = 0xFADE_7171;
const CSMAGIC_DER_ENTITLEMENTS: u32 = 0xFADE_7172;
const CSMAGIC_BLOBWRAPPER: u32 = 0xFADE_0B01;
/// The most parts a signature has (its slots are few).
const MAX_BLOBS: usize = 64;
/// How a signature is aligned: less than this pads what comes before it.
const SIGNATURE_ALIGNMENT: usize = 16;
const CSSLOT_ALTERNATE: u32 = 0x1000;
const CSSLOT_SIGNATURE: u32 = 0x10000;

/// One image's code signature (one architecture's, in a universal file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeSignature {
    pub arch: String,
    pub identifier: String,
    pub team: Option<String>,
    /// The flags (`CS_*`), and their names.
    pub flags: u32,
    pub flag_names: Vec<&'static str>,
    pub version: u32,
    pub platform: u8,
    /// The hardened runtime's version (if it's on).
    pub runtime: Option<String>,
    /// The executable segment's flags, by name.
    pub exec_segment: Vec<&'static str>,
    /// Each code directory: its hash, page size, slots, and cdhash.
    pub directories: Vec<Directory>,
    /// Signed ad hoc (no signer: only its hashes).
    pub adhoc: bool,
    /// Signed by the linker (ad hoc, and only the code).
    pub linker_signed: bool,
    /// Its requirements, as `codesign -d -r-` shows them.
    pub requirements: Vec<String>,
    /// Its entitlements (a property list's XML).
    pub entitlements: Option<String>,
    /// Checks of the hashes: the code pages and the other blobs.
    pub checks: Vec<Check>,
    /// Its CMS signature (none if ad hoc).
    pub signature: Option<Signature>,
    pub status: Status,
    pub summary: String,
}

/// A code directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    pub hash: String,
    pub page_size: u64,
    pub code_slots: u32,
    pub special_slots: u32,
    pub code_limit: u64,
    /// The CDHash (its hash, truncated to 20 bytes), hex.
    pub cdhash: String,
}

/// A code directory's hash, by its kind, and how many of its bytes each
/// slot has.
fn cd_hash(kind: u8) -> Option<(Hash, usize, &'static str)> {
    Some(match kind {
        1 => (Hash::Sha1, 20, "SHA-1"),
        2 => (Hash::Sha256, 32, "SHA-256"),
        3 => (Hash::Sha256, 20, "SHA-256 (truncated)"),
        4 => (Hash::Sha384, 48, "SHA-384"),
        _ => return None,
    })
}

const FLAGS: &[(u32, &str)] = &[
    (0x1, "valid"),
    (0x2, "adhoc"),
    (0x4, "get-task-allow"),
    (0x8, "installer"),
    (0x10, "forced-lv"),
    (0x20, "invalid-allowed"),
    (0x100, "hard"),
    (0x200, "kill"),
    (0x400, "check-expiration"),
    (0x800, "restrict"),
    (0x1000, "enforcement"),
    (0x2000, "library-validation"),
    (0x10000, "runtime"),
    (0x20000, "linker-signed"),
];

const EXEC_FLAGS: &[(u64, &str)] = &[
    (0x1, "main binary"),
    (0x10, "allow unsigned"),
    (0x20, "debugger"),
    (0x40, "jit"),
    (0x80, "skip library validation"),
    (0x100, "can load cdhash"),
    (0x200, "can exec cdhash"),
];

/// The code signature of the Mach-O image `m`, if it has one.
pub fn macho(m: &MachO<'_>, arch: String, roots: &Roots) -> Option<CodeSignature> {
    let lc = m
        .load_commands()
        .iter()
        .find(|c| c.cmd == turbonop_macho::LoadCommandType::CODE_SIGNATURE)?;
    let (off, size) = m.linkedit_data(lc)?;
    let image = m.data();
    let Some(sig) = image.get(off as usize..(off as usize).checked_add(size as usize)?) else {
        return Some(broken(arch, "the signature lies past the end of the file"));
    };
    if u32_be_at(sig, 0) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return Some(broken(arch, "not an embedded signature (its magic)"));
    }
    // (A signature's length is the superblob's; what follows pads it.)
    let sig = match u32_be_at(sig, 4).map(|n| n as usize) {
        Some(n) if n >= 12 && n <= sig.len() => &sig[..n],
        _ => return Some(broken(arch, "it is longer than the space it has")),
    };
    let blobs = match blobs(sig) {
        Ok(b) => b,
        Err(why) => return Some(broken(arch, why)),
    };
    let blob = |slot: u32| blobs.iter().find(|(s, _)| *s == slot).map(|(_, b)| *b);
    let directories: Vec<&[u8]> = blobs
        .iter()
        .filter(|(s, b)| {
            (*s == 0 || (CSSLOT_ALTERNATE..CSSLOT_ALTERNATE + 5).contains(s))
                && u32_be_at(b, 0) == Some(CSMAGIC_CODEDIRECTORY)
        })
        .map(|(_, b)| *b)
        .collect();
    let Some(&primary) = directories.first() else {
        return Some(broken(arch, "no code directory"));
    };
    let mut out = CodeSignature::empty(arch);
    primary_directory(&mut out, primary);
    // Each directory: its pages and special slots, checked.
    for &cd in &directories {
        match directory(cd, image, off as usize, &blobs, &mut out.checks) {
            Ok(d) => out.directories.push(d),
            Err((status, why)) => out.checks.push(Check {
                name: "Code directory",
                status,
                detail: why,
            }),
        }
    }
    // Requirements, entitlements.
    if let Some(r) = blob(2).filter(|b| u32_be_at(b, 0) == Some(CSMAGIC_REQUIREMENTS)) {
        out.requirements = crate::requirement::decode_set(r);
    }
    if let Some(e) = blob(5).filter(|b| u32_be_at(b, 0) == Some(CSMAGIC_ENTITLEMENTS)) {
        out.entitlements = Some(String::from_utf8_lossy(&e[8..]).into_owned());
    } else if blob(7).is_some_and(|b| u32_be_at(b, 0) == Some(CSMAGIC_DER_ENTITLEMENTS)) {
        out.entitlements = Some("(DER entitlements only)".into());
    }
    // The CMS signature: of the primary directory.
    let cms = blob(CSSLOT_SIGNATURE)
        .filter(|b| u32_be_at(b, 0) == Some(CSMAGIC_BLOBWRAPPER) && b.len() > 8);
    match cms {
        Some(b) => {
            let s = cms_signature(&b[8..], primary, &out.directories, roots);
            // (Ad hoc signatures carry an empty CMS; no other may.)
            if s.signer.is_none() && !out.adhoc && s.status != Status::Fail {
                out.checks.push(Check {
                    name: "Signature",
                    status: Status::Fail,
                    detail: "not ad hoc, but no one signed it".into(),
                });
            }
            out.signature = Some(s);
        }
        None => {
            if !out.adhoc {
                out.checks.push(Check {
                    name: "Signature",
                    status: Status::Fail,
                    detail: "not ad hoc, but no CMS signature".into(),
                });
            }
        }
    }
    let (status, summary) = verdict(&out);
    out.status = status;
    out.summary = summary;
    Some(out)
}

impl CodeSignature {
    /// One nothing is known of yet.
    fn empty(arch: String) -> Self {
        Self {
            arch,
            identifier: String::new(),
            team: None,
            flags: 0,
            flag_names: Vec::new(),
            version: 0,
            platform: 0,
            runtime: None,
            exec_segment: Vec::new(),
            directories: Vec::new(),
            adhoc: false,
            linker_signed: false,
            requirements: Vec::new(),
            entitlements: None,
            checks: Vec::new(),
            signature: None,
            status: Status::Unknown,
            summary: String::new(),
        }
    }
}

/// One that can't be read, and why.
fn broken(arch: String, why: &str) -> CodeSignature {
    CodeSignature {
        checks: vec![Check {
            name: "Format",
            status: Status::Fail,
            detail: why.into(),
        }],
        status: Status::Fail,
        summary: format!("unreadable: {why}"),
        ..CodeSignature::empty(arch)
    }
}

/// The blobs of the signature `sig`, by slot: each once, inside the
/// signature, and apart from the others; or what is wrong with them.
fn blobs(sig: &[u8]) -> Result<Vec<(u32, &[u8])>, &'static str> {
    let count = u32_be_at(sig, 8).unwrap_or(0) as usize;
    if count > MAX_BLOBS {
        return Err("it has more parts than any signature");
    }
    let mut blobs: Vec<(u32, &[u8])> = Vec::new();
    let mut taken: Vec<(usize, usize)> = vec![(0, 12 + count * 8)];
    for i in 0..count {
        let blob = || {
            let slot = u32_be_at(sig, 12 + i * 8)?;
            let at = u32_be_at(sig, 16 + i * 8)? as usize;
            let len = u32_be_at(sig, at.checked_add(4)?)? as usize;
            let b = sig.get(at..at.checked_add(len)?)?;
            (b.len() >= 8).then_some((slot, at, b))
        };
        let Some((slot, at, b)) = blob() else {
            return Err("a part of it lies outside it");
        };
        if taken
            .iter()
            .any(|&(from, to)| at < to && from < at + b.len())
        {
            return Err("two parts of it overlap");
        }
        if blobs.iter().any(|(s, _)| *s == slot) {
            return Err("two parts of it are of one kind");
        }
        taken.push((at, at + b.len()));
        blobs.push((slot, b));
    }
    Ok(blobs)
}

/// What the primary directory `cd` says of who signed what, and how.
fn primary_directory(out: &mut CodeSignature, cd: &[u8]) {
    let string = |cd: &[u8], at: u32| -> Option<String> {
        let s = cd.get(at as usize..)?;
        let s = &s[..s.iter().position(|&c| c == 0)?];
        Some(String::from_utf8_lossy(s).into_owned())
    };
    out.version = u32_be_at(cd, 8).unwrap_or(0);
    out.flags = u32_be_at(cd, 12).unwrap_or(0);
    out.flag_names = FLAGS
        .iter()
        .filter(|(b, _)| out.flags & b != 0)
        .map(|(_, n)| *n)
        .collect();
    out.identifier = u32_be_at(cd, 20)
        .and_then(|o| string(cd, o))
        .unwrap_or_default();
    out.platform = cd.get(38).copied().unwrap_or(0);
    if out.version >= 0x20200 {
        out.team = u32_be_at(cd, 48)
            .filter(|&o| o != 0)
            .and_then(|o| string(cd, o));
    }
    if out.version >= 0x20400
        && let Some(f) = u64_be_at(cd, 80)
    {
        out.exec_segment = EXEC_FLAGS
            .iter()
            .filter(|(b, _)| f & b != 0)
            .map(|(_, n)| *n)
            .collect();
    }
    if out.version >= 0x20500
        && out.flags & 0x10000 != 0
        && let Some(r) = u32_be_at(cd, 88)
    {
        out.runtime = Some(format!("{}.{}.{}", r >> 16, (r >> 8) & 0xFF, r & 0xFF));
    }
    out.adhoc = out.flags & 0x2 != 0;
    out.linker_signed = out.flags & 0x20000 != 0;
}

/// A code directory, its hashes checked against the image (whose signature
/// is at `signature`) and the blobs; or how it can't be, and why.
fn directory(
    cd: &[u8],
    image: &[u8],
    signature: usize,
    blobs: &[(u32, &[u8])],
    checks: &mut Vec<Check>,
) -> Result<Directory, (Status, String)> {
    let header = || {
        Some((
            u32_be_at(cd, 8)?,
            u32_be_at(cd, 16)? as usize,
            u32_be_at(cd, 24)?,
            u32_be_at(cd, 28)?,
            u64::from(u32_be_at(cd, 32)?),
            usize::from(*cd.get(36)?),
            *cd.get(37)?,
            *cd.get(39)?,
        ))
    };
    let Some((
        version,
        hash_offset,
        special_slots,
        code_slots,
        mut code_limit,
        hash_size,
        kind,
        page_log,
    )) = header()
    else {
        return Err((Status::Fail, "a code directory is cut short".into()));
    };
    let Some((hash, size, name)) = cd_hash(kind) else {
        let why = format!("a code directory's hashes are of a kind not known ({kind})");
        return Err((Status::Unknown, why));
    };
    // (Fewer bytes of a hash would prove less, and none nothing.)
    if hash_size != size {
        let why = format!("{name}: its hashes are of {hash_size} bytes, not {size}");
        return Err((Status::Fail, why));
    }
    if version >= 0x20300
        && let Some(l) = u64_be_at(cd, 56).filter(|&l| l != 0)
    {
        code_limit = l;
    }
    let page_size = if page_log == 0 || page_log >= 32 {
        0
    } else {
        1u64 << page_log
    };
    let cdhash = hash.digest(cd);
    let d = Directory {
        hash: name.into(),
        page_size,
        code_slots,
        special_slots,
        code_limit,
        cdhash: hex(&cdhash[..20.min(cdhash.len())]),
    };
    let slots = Slots {
        cd,
        offset: hash_offset,
        hash,
        hash_size,
        name,
    };
    slots.pages(&d, image, checks);
    slots.limit(&d, image, signature, checks);
    slots.special(&d, blobs, checks);
    Ok(d)
}

/// A code directory's hashes: the code's, and before them those of the
/// special slots.
struct Slots<'d> {
    cd: &'d [u8],
    /// Where in the directory the first code slot is.
    offset: usize,
    hash: Hash,
    hash_size: usize,
    /// The hash's name.
    name: &'static str,
}

impl<'d> Slots<'d> {
    /// A code slot's hash (page `n`'s), or (`special`) special slot `n`'s,
    /// which lie before the code slots.
    fn slot_hash(&self, special: bool, n: usize) -> Option<&'d [u8]> {
        let step = n.checked_mul(self.hash_size)?;
        let at = if special {
            self.offset.checked_sub(step)?
        } else {
            self.offset.checked_add(step)?
        };
        self.cd.get(at..at.checked_add(self.hash_size)?)
    }

    /// Checks the pages of code.
    fn pages(&self, d: &Directory, image: &[u8], checks: &mut Vec<Check>) {
        let Self {
            hash,
            hash_size,
            name,
            ..
        } = *self;
        let Directory {
            page_size,
            code_slots,
            code_limit,
            ..
        } = *d;
        let wanted = usize::try_from(code_limit).unwrap_or(usize::MAX);
        let limit = wanted.min(image.len());
        let page = usize::try_from(page_size).unwrap_or(usize::MAX);
        let mut bad = Vec::new();
        let pages = if page == 0 { 1 } else { limit.div_ceil(page) };
        if u32::try_from(pages).ok() != Some(code_slots) || limit < wanted {
            checks.push(Check {
                name: "Code pages",
                status: Status::Fail,
                detail: format!("{name}: {code_slots} pages signed, but the file holds {pages}"),
            });
        } else {
            for j in 0..pages.min(1 << 24) {
                let start = j.saturating_mul(page).min(limit);
                let end = if page == 0 {
                    limit
                } else {
                    start.saturating_add(page).min(limit)
                };
                let h = hash.digest(&image[start..end]);
                if self
                    .slot_hash(false, j)
                    .is_none_or(|s| s != &h[..hash_size.min(h.len())])
                {
                    bad.push(j);
                }
            }
            checks.push(if bad.is_empty() {
                Check {
                    name: "Code pages",
                    status: Status::Pass,
                    detail: format!(
                        "{name}: all {pages} pages match (the first {code_limit} bytes)"
                    ),
                }
            } else {
                Check {
                    name: "Code pages",
                    status: Status::Fail,
                    detail: format!(
                        "{name}: {} of {pages} pages changed (the first at {:#x})",
                        bad.len(),
                        bad[0].saturating_mul(page.max(1))
                    ),
                }
            });
        }
    }

    /// Checks that all of the file before its signature is signed, but for
    /// what pads the signature to its alignment.
    fn limit(&self, d: &Directory, image: &[u8], signature: usize, checks: &mut Vec<Check>) {
        let (name, code_limit) = (self.name, d.code_limit);
        let wanted = usize::try_from(code_limit).unwrap_or(usize::MAX);
        let limit = wanted.min(image.len());
        let unsigned = image.get(limit..signature).unwrap_or_default();
        if limit < wanted || code_limit > signature as u64 {
            // (Said above, or its own signature is among what it signs.)
            if limit == wanted {
                checks.push(Check {
                    name: "Code limit",
                    status: Status::Fail,
                    detail: format!(
                        "{name}: it signs {code_limit} bytes, which its signature is in"
                    ),
                });
            }
        } else if unsigned.len() >= SIGNATURE_ALIGNMENT || unsigned.iter().any(|&b| b != 0) {
            checks.push(Check {
                name: "Code limit",
                status: Status::Fail,
                detail: format!(
                    "{name}: the {} bytes before the signature aren't signed",
                    unsigned.len()
                ),
            });
        }
    }

    /// Checks the special slots: the blobs that are here (requirements,
    /// entitlements, DER entitlements), each hashed.
    fn special(&self, d: &Directory, blobs: &[(u32, &[u8])], checks: &mut Vec<Check>) {
        let Self {
            hash,
            hash_size,
            name,
            ..
        } = *self;
        let special_slots = d.special_slots;
        for (slot, what) in [
            (2u32, "requirements"),
            (5, "entitlements"),
            (7, "DER entitlements"),
        ] {
            let present = blobs.iter().find(|(s, _)| *s == slot).map(|(_, b)| *b);
            let expected = (slot <= special_slots).then(|| self.slot_hash(true, slot as usize));
            let Some(expected) = expected else {
                if present.is_some() {
                    checks.push(Check {
                        name: "Special slots",
                        status: Status::Fail,
                        detail: format!("{name}: the {what} aren't signed"),
                    });
                }
                continue;
            };
            let Some(expected) = expected else {
                checks.push(Check {
                    name: "Special slots",
                    status: Status::Fail,
                    detail: format!("{name}: the hash of the {what} lies outside the directory"),
                });
                continue;
            };
            let zero = expected.iter().all(|&b| b == 0);
            match (present, zero) {
                (Some(b), _) => {
                    let h = hash.digest(b);
                    checks.push(if h[..hash_size.min(h.len())] == *expected {
                        Check {
                            name: "Special slots",
                            status: Status::Pass,
                            detail: format!("{name}: the {what} match"),
                        }
                    } else {
                        Check {
                            name: "Special slots",
                            status: Status::Fail,
                            detail: format!("{name}: the {what} changed after signing"),
                        }
                    });
                }
                (None, false) => checks.push(Check {
                    name: "Special slots",
                    status: Status::Fail,
                    detail: format!("{name}: the {what} were signed but are missing"),
                }),
                (None, true) => {}
            }
        }
    }
}

/// The CMS signature of a code signature: it signs the primary code
/// directory (and names every directory's cdhash).
fn cms_signature(
    der: &[u8],
    primary: &[u8],
    directories: &[Directory],
    roots: &Roots,
) -> Signature {
    let sd = match SignedData::from_der(der) {
        Ok(sd) => sd,
        Err(e) => return unreadable("Apple", e.to_string()),
    };
    let mut checks = Vec::new();
    let Some(s) = sd.signers.first() else {
        // (Ad hoc signatures carry an empty CMS.)
        return Signature::new("Apple", Status::Warn, "no signer (ad hoc)".into());
    };
    let mut signer = verify::signer(&sd, s, Some(primary), roots);
    let timestamps = verify::timestamps(&sd, s, roots);
    let (at, at_what) = verify::judged_at(&timestamps);
    verify::finish(&mut signer, at, at_what, oid::EKU_CODE_SIGNING);
    // The cdhashes it names (a property list of them): each directory's.
    if let Some(list) = s.signed_attribute(oid::APPLE_CDHASHES) {
        let text = list
            .octets()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let named: Vec<String> = text
            .split("<data>")
            .skip(1)
            .filter_map(|p| p.split("</data>").next())
            .filter_map(crate::roots::decode_base64)
            .map(|b| hex(&b[..20.min(b.len())]))
            .collect();
        let missing: Vec<&str> = directories
            .iter()
            .filter(|d| !named.contains(&d.cdhash))
            .map(|d| d.hash.as_str())
            .collect();
        checks.push(if missing.is_empty() {
            Check {
                name: "CDHashes",
                status: Status::Pass,
                detail: format!(
                    "it names every code directory's cdhash ({})",
                    directories.len()
                ),
            }
        } else {
            Check {
                name: "CDHashes",
                status: Status::Fail,
                detail: format!(
                    "it doesn't name the {} directory's cdhash",
                    missing.join(", ")
                ),
            }
        });
    } else if directories.len() > 1 {
        // (It signs only the first.)
        checks.push(Check {
            name: "CDHashes",
            status: Status::Warn,
            detail: format!(
                "it signs one code directory, and doesn't name the {} others",
                directories.len() - 1
            ),
        });
    }
    let (status, summary) = summarize(&checks, Some(&signer), &timestamps);
    Signature {
        checks,
        signer: Some(signer),
        timestamps,
        certificates: sd.certificates.iter().map(CertInfo::of).collect(),
        ..Signature::new("Apple", status, summary)
    }
}

/// A code signature's verdict: its hashes, then its CMS signature's.
fn verdict(c: &CodeSignature) -> (Status, String) {
    if let Some(f) = c.checks.iter().find(|x| x.status == Status::Fail) {
        return (Status::Fail, format!("{}: {}", f.name, f.detail));
    }
    if let Some(u) = c.checks.iter().find(|x| x.status == Status::Unknown) {
        return (Status::Unknown, format!("{}: {}", u.name, u.detail));
    }
    match &c.signature {
        Some(s) if s.signer.is_some() => (s.status, s.summary.clone()),
        _ if c.adhoc => (
            Status::Warn,
            if c.linker_signed {
                "signed ad hoc by the linker: its code is unchanged, but no one vouches for it"
                    .into()
            } else {
                "signed ad hoc: unchanged, but no one vouches for it".into()
            },
        ),
        Some(s) => (s.status, s.summary.clone()),
        None => (Status::Fail, "no signature".into()),
    }
}
