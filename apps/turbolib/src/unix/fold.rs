//! Folding an `ar` personality's archive (turbolib's `fold` and `compact`
//! options): its members given to `turbonop_fold`'s ELF or Mach-O engine
//! (whichever their objects are), the folded members written in their
//! place and the synthesized ones after them, as the `lib` personality
//! folds COFF libraries. As there:
//!
//! - folding never breaks a build: a panic, an archive that can't be laid
//!   out, or (`verify`) a self-check that finds the folded archive not
//!   equivalent to the unfolded one writes the unfolded archive, with one
//!   warning line (`strict` makes that an error);
//! - the size guard writes the unfolded archive when the folded one
//!   wouldn't be smaller;
//! - without turbolib's options nothing here runs, and the archive is the
//!   tool's, byte for byte.

use std::sync::Arc;

use turbonop_archive::unix::Archiver;
use turbonop_archive::unix::symbols::{self, Format};
use turbonop_mmap::Mmap;

use super::run::{self, Bytes, Fatal, Folded, Item, Plan, Run};
use crate::settings::{self, Fold, Inject, Locals, Verify};

/// The engine's members, folded: each item to write, in order.
fn fold_elf(r: &Run<'_>, plan: &Plan) -> (Vec<Item>, String) {
    use turbonop_fold::elf;
    use turbonop_fold::{Input, Options, Pull};
    let inputs: Vec<Input<'_>> = plan
        .members
        .iter()
        .map(|m| Input {
            name: m.name.as_bytes(),
            data: m.data(),
        })
        .collect();
    let options = Options {
        pull: match r.settings.pull {
            settings::Pull::Preserve => Pull::Preserve,
            settings::Pull::Relaxed => Pull::Relaxed,
        },
        sections: r.settings.sections(),
        ..Options::DEFAULT
    };
    let (outs, report) = turbonop_fold::fold::<turbonop_fold::Elf>(&inputs, &options);
    let archiver = r.archiver();
    let mut items = Vec::with_capacity(outs.len());
    for o in outs {
        let base = o.input.map(|i| plan.members[i].clone());
        let item = match (base, o.written, o.data) {
            (Some(b), Some(w), _) => {
                // (A GCC LTO object's index, GNU ar's from its LTO symbol
                // table, is read from its bytes.)
                let symbols = w
                    .index
                    .as_ref()
                    .filter(|ix| !(ix.lto && archiver == Archiver::GnuAr))
                    .map(|ix| {
                        ix.symbols
                            .iter()
                            .filter(|s| {
                                symbols::lists(
                                    archiver,
                                    turbonop_object::ObjectFormat::Elf,
                                    &s.view(),
                                )
                            })
                            .map(|s| s.name.clone())
                            .collect()
                    });
                let pieces = w
                    .parts
                    .iter()
                    .map(|p| match *p {
                        elf::Part::Input { start, len } => (None, start, len),
                        elf::Part::Made { buffer, start, len } => (Some(buffer), start, len),
                    })
                    .collect();
                Item {
                    folded: Some(Arc::new(Folded {
                        made: w.made,
                        pieces,
                        size: w.size,
                        symbols,
                    })),
                    ..b
                }
            }
            (Some(b), None, Some(data)) => rewritten(b, data),
            (Some(b), None, None) => b,
            (None, _, data) => synthesized(r, plan, o.name, data.unwrap_or_default()),
        };
        items.push(item);
    }
    let stats = format!(
        "turbolib: folded {} of {} units ({} copies) into {} synthesized members, {} bytes removed",
        report.folded, report.units, report.copies, report.synthesized, report.removed_bytes
    );
    (items, stats)
}

fn fold_macho(r: &Run<'_>, output: &str, plan: &Plan) -> (Vec<Item>, String) {
    use turbonop_fold::macho::DebugTypes;
    use turbonop_fold::{Input, Options, Pull};
    let inputs: Vec<Input<'_>> = plan
        .members
        .iter()
        .map(|m| Input {
            name: m.name.as_bytes(),
            data: m.data(),
        })
        .collect();
    let library_name = run::base_name(output).as_bytes().to_vec();
    let options = Options {
        pull: match r.settings.pull {
            settings::Pull::Preserve => Pull::Preserve,
            settings::Pull::Relaxed => Pull::Relaxed,
        },
        library_name: &library_name,
        debug_types: match r.settings.debug_types {
            settings::DebugTypes::Complete => DebugTypes::Complete,
            settings::DebugTypes::Shared => DebugTypes::Shared,
        },
        sections: r.settings.sections(),
        ..Options::DEFAULT
    };
    let (outs, report) = turbonop_fold::fold::<turbonop_fold::MachO>(&inputs, &options);
    let mut items = Vec::with_capacity(outs.len());
    for o in outs {
        let item = match (o.input.map(|i| plan.members[i].clone()), o.data) {
            (Some(b), Some(data)) => rewritten(b, data),
            (Some(b), None) => b,
            (None, data) => synthesized(r, plan, o.name, data.unwrap_or_default()),
        };
        items.push(item);
    }
    let stats = format!(
        "turbolib: folded {} of {} units ({} copies) into {} synthesized members, {} bytes removed",
        report.folded, report.units, report.copies, report.synthesized, report.removed_bytes
    );
    (items, stats)
}

/// A member folding rewrote whole.
fn rewritten(b: Item, data: Vec<u8>) -> Item {
    let size = data.len() as u64;
    Item {
        folded: Some(Arc::new(Folded {
            pieces: vec![(Some(0), 0, data.len())],
            made: vec![data],
            size,
            symbols: None,
        })),
        ..b
    }
}

/// A member folding made.
fn synthesized(r: &Run<'_>, plan: &Plan, name: Vec<u8>, data: Vec<u8>) -> Item {
    let fields = if plan.deterministic {
        run::deterministic_fields()
    } else {
        run::fields(&r.env.now().to_string(), "0", "0", "644")
    };
    let size = data.len() as u64;
    Item {
        name: String::from_utf8_lossy(&name).into_owned(),
        origin: None,
        fields,
        size,
        bytes: Some(Bytes::all(Arc::new(Mmap::from(data)))),
        folded: None,
    }
}

/// The self-check's options: the modes folding used.
fn verify_options(s: &settings::Settings) -> turbonop_verify::Options<'_> {
    use turbonop_verify as v;
    v::Options {
        pull: match s.pull {
            settings::Pull::Preserve => v::Pull::Preserve,
            settings::Pull::Relaxed => v::Pull::Relaxed,
        },
        fold: v::Fold::Identical,
        locals: false,
        depth: v::Depth::Full,
        sections: s.sections(),
        moved_names: turbonop_fold::MovedNames::Aliases,
    }
}

/// `plan`'s archive in memory.
fn bytes(r: &mut Run<'_>, output: &str, plan: &Plan) -> Result<Vec<u8>, String> {
    let l = run::lay_out_as_is(r, output, plan).map_err(|Fatal(t)| t)?;
    let gathered: Vec<std::borrow::Cow<'_, [u8]>> =
        plan.members.iter().map(Item::gathered).collect();
    Ok(l.to_vec(|i| &gathered[i]))
}

/// `plan` folded, if turbolib's options say so (see the module's
/// documentation); else as it is.
pub fn fold(r: &mut Run<'_>, output: &str, plan: Plan) -> Result<Plan, Fatal> {
    let s = r.settings.clone();
    if s.fold == Fold::None || plan.thin || plan.members.is_empty() {
        return Ok(plan);
    }
    let (elf, macho, coff) = plan.members.iter().fold((0, 0, 0), |(e, m, c), i| {
        match symbols::format_of(i.data()) {
            Format::Elf => (e + 1, m, c),
            Format::MachO => (e, m + 1, c),
            Format::Coff => (e, m, c + 1),
            Format::CoffImport | Format::Bitcode | Format::Wasm | Format::Other => (e, m, c),
        }
    });
    if elf == 0 && macho == 0 {
        if coff == 0 {
            return Ok(plan);
        }
        // COFF objects (an `.rlib`, `llvm-ar --format=coff`'s archives):
        // the COFF engine runs in the `lib` personality, which writes these
        // archives as `lib.exe` and `llvm-ar` do. Said, not silently
        // skipped: the archive is written unfolded, as a failed fold is.
        let why = "COFF objects are folded by the lib personality (turbolib lib /TURBOLIB:compact)";
        if s.strict {
            return Err(Fatal(format!(
                "{}: turbolib: folding failed: {why}",
                r.prog
            )));
        }
        r.line(&format!(
            "turbolib: warning: {output} was written unfolded: {why}"
        ));
        return Ok(plan);
    }
    let format = if macho > elf {
        settings::Format::MachO
    } else {
        settings::Format::Elf
    };
    let unsupported = (s.fold == Fold::SelectAny || s.locals != Locals::Keep)
        .then_some("fold=select-any and locals=copy or merge are COFF's only");
    let attempt = |r: &mut Run<'_>| -> Result<Option<(Plan, String)>, String> {
        if let Some(why) = unsupported {
            return Err(why.into());
        }
        let folded = crate::guard::catch(|| {
            if s.inject == Some(Inject::Panic) {
                let items = [0u8; 4];
                turbonop_par::map(&items, 1, |_| -> u8 { panic!("injected panic") });
            }
            match format {
                settings::Format::MachO => fold_macho(r, output, &plan),
                // (Not COFF: the format is ELF's or Mach-O's, above.)
                settings::Format::Elf | settings::Format::Coff => fold_elf(r, &plan),
            }
        })?;
        let (members, stats) = folded;
        let unchanged = members.len() == plan.members.len()
            && members
                .iter()
                .zip(&plan.members)
                .all(|(a, b)| a.folded.is_none() && a.name == b.name && a.size == b.size);
        if unchanged {
            return Ok(None);
        }
        if s.inject == Some(Inject::Layout) {
            return Err("injected layout failure".into());
        }
        let folded = Plan {
            members,
            ..plan.clone()
        };
        Ok(Some((folded, stats)))
    };
    let result = attempt(r);
    let fall_back = |r: &mut Run<'_>, why: String, plan: Plan| -> Result<Plan, Fatal> {
        if s.strict {
            return Err(Fatal(format!(
                "{}: turbolib: folding failed: {why}",
                r.prog
            )));
        }
        r.line(&format!(
            "turbolib: warning: folding {output} failed, so it was written unfolded: {why}"
        ));
        Ok(plan)
    };
    let (folded, stats) = match result {
        Ok(None) => return Ok(plan),
        Ok(Some(x)) => x,
        Err(why) => return fall_back(r, why, plan),
    };
    if s.stats {
        r.line(&stats);
    }
    let guard = s.size_guard(format);
    if guard || s.verify != Verify::Off {
        // (An unfolded archive that can't be written: the folded one is.)
        let Ok(original) = bytes(r, output, &plan) else {
            return Ok(folded);
        };
        let new = match bytes(r, output, &folded) {
            Ok(b) => b,
            Err(why) => {
                return fall_back(
                    r,
                    format!("the folded archive can't be laid out: {why}"),
                    plan,
                );
            }
        };
        if guard && new.len() >= original.len() {
            if s.stats {
                r.line(&format!(
                    "turbolib: size guard: the folded archive ({} bytes) wouldn't be smaller than the unfolded one ({} bytes), so it was written unfolded",
                    new.len(),
                    original.len()
                ));
            }
            return Ok(plan);
        }
        if s.verify != Verify::Off {
            let options = verify_options(&s);
            let checked = match format {
                settings::Format::MachO => {
                    turbonop_verify::macho::library::verify(&original, &new, &options)
                }
                // (Not COFF: the format is ELF's or Mach-O's, above.)
                settings::Format::Elf | settings::Format::Coff => {
                    turbonop_verify::elf::library::verify(&original, &new, &options)
                }
            };
            let failure = match checked {
                Err(e) => Some(e),
                Ok(report) if !report.passed() => report
                    .findings()
                    .find(|(sev, _, _)| *sev == turbonop_verify::report::Severity::Failure)
                    .map(|(_, c, f)| format!("{c} ({})", f.count)),
                Ok(_) => None,
            };
            let failure = failure
                .or_else(|| (s.inject == Some(Inject::Verify)).then(|| "injected failure".into()));
            if let Some(why) = failure {
                return fall_back(r, format!("the self-check failed: {why}"), plan);
            }
        }
        if s.stats {
            r.line(&format!(
                "turbolib: size: {} bytes folded, {} bytes unfolded",
                new.len(),
                original.len()
            ));
        }
    }
    Ok(folded)
}
