//! A macOS process, by Apple's documentation: nothing here was seen by
//! running a loader (dyld runs on macOS only).

use turbonop_image::AnyImage;
use turbonop_macho::{CpuSubtype, CpuType, header_flags, version_string};
use turbonop_macho_image::ImageFile;
use turbonop_macho_image::info::code_flags;

use super::{Judge, Protection, Reason, Requirement, Verdict, lacks, prevents};
use crate::{Loaded, Severity};

const NO_VALIDATION: &str = "com.apple.security.cs.disable-library-validation";

/// How an image is signed.
struct Signature {
    ad_hoc: bool,
    runtime: bool,
    validation: bool,
    team: Option<String>,
}

struct Marks {
    signature: Option<Signature>,
    /// Whether an entitlement turns library validation off.
    unvalidated: bool,
    arm64: bool,
    arm64e: bool,
    flags: u32,
    /// The oldest system it runs on: the platform, and the version.
    system: Option<(String, u32)>,
}

fn marks(image: &ImageFile<'_>) -> Marks {
    let header = image.header();
    let arm64 = header.cputype == CpuType::ARM64;
    Marks {
        signature: image.code_signature().map(|s| {
            let flags = s.directory.as_ref().map_or(0, |d| d.flags);
            Signature {
                ad_hoc: flags & code_flags::ADHOC != 0,
                runtime: flags & code_flags::RUNTIME != 0,
                validation: flags & code_flags::REQUIRE_LV != 0,
                team: s
                    .directory
                    .as_ref()
                    .and_then(|d| d.team)
                    .map(|t| String::from_utf8_lossy(t).into_owned()),
            }
        }),
        unvalidated: image
            .entitlements()
            .is_some_and(|e| String::from_utf8_lossy(e).contains(NO_VALIDATION)),
        arm64,
        arm64e: arm64 && header.cpusubtype.without_capabilities() == CpuSubtype::ARM64E,
        flags: header.flags,
        system: image
            .macho()
            .build_versions()
            .first()
            .map(|b| (b.platform_name(), b.minos)),
    }
}

pub(super) fn judge(j: &mut Judge<'_, '_>) {
    let marks: Vec<(usize, Marks)> = j
        .process
        .startup
        .iter()
        .filter_map(|&m| {
            let image = j.ctx.loaded.get(m)?.as_ref().and_then(Loaded::image)?;
            let marks = image.macho_image().map(marks);
            drop::<AnyImage<'_>>(image);
            Some((m, marks?))
        })
        .collect();
    let Some((0, root)) = marks.first() else {
        return;
    };
    // (Read already: a system library's marks are the system's affair.)
    let libraries: Vec<&(usize, Marks)> = marks
        .iter()
        .filter(|(m, _)| *m != 0 && !j.ctx.graph.modules[*m].system)
        .collect();
    let program = j.process.program;
    library_validation(j, root, &libraries, program);
    pointer_authentication(j, root, &libraries, program);
    if program {
        let executable = root.flags & header_flags::MH_ALLOW_STACK_EXECUTION != 0;
        j.add(Protection {
            key: "no-execute-stack".into(),
            name: "Stack not executable".into(),
            verdict: match (executable, root.arm64) {
                (false, _) => Verdict::Yes,
                (true, false) => Verdict::No,
                (true, true) => Verdict::Unknown,
            },
            why: match (executable, root.arm64) {
                (false, _) => "the program doesn't ask for an executable one, and only it can",
                (true, false) => {
                    "the program asks for an executable one \
                                  (MH_ALLOW_STACK_EXECUTION)"
                }
                (true, true) => {
                    "the program asks for an executable one (MH_ALLOW_STACK_EXECUTION); \
                     whether an ARM64 one gets it isn't known"
                }
            }
            .into(),
            without: if executable {
                vec![prevents(0, "MH_ALLOW_STACK_EXECUTION")]
            } else {
                Vec::new()
            },
            later: None,
        });
        // (Every ARM64 program is position-independent: the system runs no
        // others.)
        let moved = root.flags & header_flags::MH_PIE != 0;
        j.add(Protection {
            key: "address-randomization".into(),
            name: "Address randomization (ASLR)".into(),
            verdict: if moved { Verdict::Yes } else { Verdict::InPart },
            why: if moved {
                "the program is position-independent (MH_PIE), as every library is"
            } else {
                "the program isn't position-independent (no MH_PIE): it is at the address it \
                 was linked for"
            }
            .into(),
            without: if moved {
                Vec::new()
            } else {
                vec![lacks(0, "not MH_PIE")]
            },
            later: None,
        });
    }
    system_version(j, &marks);
}

fn library_validation(
    j: &mut Judge<'_, '_>,
    root: &Marks,
    libraries: &[&(usize, Marks)],
    program: bool,
) {
    const KEY: &str = "library-validation";
    const NAME: &str = "Library validation";
    if !program {
        let what = match &root.signature {
            None => "this library isn't signed: a program with it doesn't load it".to_string(),
            Some(s) if s.ad_hoc => {
                "this library is signed ad hoc, for no team: a program with it doesn't load it"
                    .into()
            }
            Some(s) => match &s.team {
                Some(t) => format!("a program with it loads this library only if it is team {t}'s"),
                None => "this library's signature names no team".into(),
            },
        };
        j.add(Protection {
            key: KEY.into(),
            name: NAME.into(),
            verdict: Verdict::Allowed,
            why: format!("its program's signature decides; {what}"),
            without: Vec::new(),
            later: None,
        });
        return;
    }
    let on = root
        .signature
        .as_ref()
        .is_some_and(|s| s.validation || (s.runtime && !root.unvalidated));
    if !on {
        let why = match &root.signature {
            None => "the program isn't signed",
            Some(s) if s.runtime => {
                "the program has the hardened runtime, but an entitlement turns this off \
                 (disable-library-validation)"
            }
            Some(_) => "the program has neither the hardened runtime nor the flag for it",
        };
        j.add(Protection {
            key: KEY.into(),
            name: NAME.into(),
            verdict: Verdict::No,
            why: format!("{why}: it loads libraries whoever signed them"),
            without: vec![prevents(0, why)],
            later: None,
        });
        return;
    }
    let team = root.signature.as_ref().and_then(|s| s.team.clone());
    let mut refused: Vec<Reason> = Vec::new();
    for (m, k) in libraries {
        let why = match (&k.signature, &team) {
            (None, _) => "isn't signed".to_string(),
            (Some(s), _) if s.ad_hoc => "is signed ad hoc, for no team".into(),
            (Some(s), Some(team)) => match &s.team {
                Some(t) if t == team => continue,
                Some(t) => format!("is signed by team {t}, not the program's, {team}"),
                // (Apple's own name no team.)
                None => continue,
            },
            (Some(_), None) => continue,
        };
        refused.push(lacks(*m, why));
    }
    let (verdict, why) = match &team {
        Some(t) => (
            Verdict::Yes,
            format!(
                "the program loads only libraries signed by its own team, {t}, or by Apple{}",
                if refused.is_empty() {
                    String::new()
                } else {
                    format!(": not {}", j.names(refused.iter().map(|r| r.module)))
                }
            ),
        ),
        None => (
            Verdict::Unknown,
            "the program asks for it, but its signature names no team: which libraries it may \
             load then isn't known"
                .into(),
        ),
    };
    if team.is_some() {
        for r in &refused {
            let message = format!(
                "{} won't load: {} has library validation, and {} {}",
                j.name(r.module),
                j.name(0),
                j.name(r.module),
                r.why
            );
            j.problem(Severity::Error, r.module, message);
        }
    }
    j.add(Protection {
        key: KEY.into(),
        name: NAME.into(),
        verdict,
        why,
        without: refused,
        later: Some(
            "a library of another team, or signed ad hoc or not at all, fails to load".into(),
        ),
    });
}

fn pointer_authentication(
    j: &mut Judge<'_, '_>,
    root: &Marks,
    libraries: &[&(usize, Marks)],
    program: bool,
) {
    if !root.arm64 {
        return;
    }
    let without: Vec<Reason> = libraries
        .iter()
        .filter(|(_, k)| !k.arm64e)
        .map(|(m, _)| lacks(*m, "arm64, not arm64e"))
        .collect();
    let (verdict, why, without) = match (program, root.arm64e) {
        (true, false) => (
            Verdict::No,
            "the program is arm64, not arm64e".to_string(),
            vec![prevents(0, "arm64, not arm64e")],
        ),
        (false, e) => (
            Verdict::Allowed,
            format!(
                "its program decides; this library is {}",
                if e { "arm64e" } else { "arm64, not arm64e" }
            ),
            without,
        ),
        (true, true) if without.is_empty() => (
            Verdict::Yes,
            "the program and every library of its own read are arm64e".into(),
            without,
        ),
        (true, true) => (
            Verdict::Unknown,
            format!(
                "the program is arm64e, but {} not: Apple says every library must be; what the \
                 loader does with one that isn't, isn't known",
                j.names(without.iter().map(|r| r.module))
            ),
            without,
        ),
    };
    j.add(Protection {
        key: "pointer-authentication".into(),
        name: "Pointer authentication (arm64e)".into(),
        verdict,
        why,
        without,
        later: None,
    });
}

fn system_version(j: &mut Judge<'_, '_>, marks: &[(usize, Marks)]) {
    let versions: Vec<(usize, &str, u32)> = marks
        .iter()
        .filter_map(|(m, k)| {
            let (platform, version) = k.system.as_ref()?;
            Some((*m, platform.as_str(), *version))
        })
        .collect();
    let Some(&(first, platform, own)) = versions.first() else {
        return;
    };
    let Some(highest) = versions.iter().map(|(_, _, v)| *v).max() else {
        return;
    };
    let mut why = "the oldest system what it loads says it runs on".to_string();
    if highest > own && first == 0 {
        why.push_str(&format!(
            "; {} itself says {}. Whether an older system refuses the library isn't known",
            j.name(0),
            version_string(own)
        ));
    }
    let requirement = Requirement {
        key: "system-version".into(),
        name: "System".into(),
        needs: format!("{platform} {}", version_string(highest)),
        why,
        by: versions
            .iter()
            .map(|(m, p, v)| lacks(*m, format!("{p} {} or later", version_string(*v))))
            .collect(),
    };
    j.process.requirements.push(requirement);
}
