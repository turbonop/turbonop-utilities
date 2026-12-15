//! A link's start: what the options name is read (the `.def` file, `/BASE`'s,
//! `/STUB`'s), and the image and the files beside it are named.

use super::{Outcome, Stage, Stopped};
use crate::config::{Config, Machine};
use crate::diagnostic::{Code, Diagnostic};
use crate::exports;
use crate::output_paths::output_path;
use crate::paths::{InputKind, input_kind};
use crate::resolve;
use std::path::PathBuf;

/// Reads the `.def` file, which sets options, and names the image: its path.
pub(super) fn begin(config: &mut Config, out: &mut Outcome) -> Stage<PathBuf> {
    let beside = output_path(config);
    read_def_file(config);
    let no_objects = check_inputs(config, out)?;
    let path = name_image(config, beside, out)?;
    // (An EXE of no objects has no entry point: LNK1561, as link.exe.)
    if no_objects && !config.dll && config.entry == crate::config::Entry::Inferred {
        out.diagnostics.push(Diagnostic::error(
            Code::NO_ENTRY_POINT,
            "no entry point: give /ENTRY",
        ));
        return Err(Stopped);
    }
    Ok(path)
}

/// Reads the files whose contents are part of the options: `/BASE:@`'s and
/// `/STUB`'s.
pub(super) fn read_option_files(config: &mut Config, out: &mut Outcome) -> Stage {
    if !crate::base_address::read_file(config, &mut out.diagnostics) {
        return Err(Stopped);
    }
    read_stub(config, out)
}

fn read_def_file(config: &mut Config) {
    // The `.def` file (named in messages as given): read now (it sets
    // options), its messages said in the exports pass, first, as link.exe
    // reads it there: LNK1104 if it can't be read; its own (see
    // [`exports::parse_def`]), a fatal one ending the link there, after
    // the objects' own messages.
    let mut def_messages = Vec::new();
    let def_name = config.def.as_ref().map(|d| d.display().to_string());
    if let (Some(def), Some(shown)) = (config.def.clone(), &def_name) {
        match std::fs::read(&def) {
            Err(_) => def_messages.push(Diagnostic::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{shown}'"),
            )),
            Ok(b) => {
                let (d, messages) = exports::parse_def(&crate::args::decode_text(&b), shown);
                if messages.iter().all(|m| !m.is_error()) {
                    exports::apply_def(config, &d);
                }
                def_messages.extend(messages);
                config.def_file.contents = Some(b);
            }
        }
    }
    // (Said in the exports pass: the .def file's, then the command line's
    // /EXPORTs' own, then theirs given again.)
    let (def_repeated, options_repeated) = exports::settle(config, def_name.as_deref());
    def_messages.extend(def_repeated);
    def_messages.append(&mut config.unsaid.exports);
    def_messages.extend(options_repeated);
    config.unsaid.exports = def_messages;
}

/// Whether none of the inputs is an object, said as link.exe does.
fn check_inputs(config: &Config, out: &mut Outcome) -> Stage<bool> {
    // No object to link (none given, or only libraries): link.exe's LNK4001,
    // and without /MACHINE, LNK4068 (the linker's own, as no object says
    // otherwise; with resources alone too); the link goes on. (Not where /WHOLEARCHIVE takes
    // a library's objects.)
    let takes_whole =
        (config.whole_archive.iter()).any(|library| library.is_some() || !config.inputs.is_empty());
    let no_objects = config
        .inputs
        .iter()
        .all(|p| input_kind(p) == InputKind::Library);
    if no_objects {
        // (One that can't be opened is all link.exe says.)
        let directories = resolve::library_directories();
        let missing =
            |path: &&String| !resolve::find_input(path, &config.lib_paths, &directories).is_file();
        if let Some(path) = config.inputs.iter().find(missing) {
            out.diagnostics.push(Diagnostic::error(
                Code::CANNOT_OPEN_INPUT,
                format!("cannot open input file '{path}'"),
            ));
            return Err(Stopped);
        }
        if !takes_whole {
            out.diagnostics.push(Diagnostic::warning(
                Code::ONLY_LIBRARIES,
                "only libraries given, no objects",
            ));
        }
    }
    if config.machine.is_none()
        && !takes_whole
        && config
            .inputs
            .iter()
            .all(|p| matches!(input_kind(p), InputKind::Library | InputKind::Resources))
    {
        out.diagnostics.push(Diagnostic::warning(
            Code::MACHINE_ASSUMED,
            format!(
                "no /MACHINE given, and nothing to tell it from: {} assumed",
                Machine::DEFAULT.name()
            ),
        ));
    }
    Ok(no_objects)
}

/// The image's path; `beside`: what it was before the `.def` file was read.
fn name_image(config: &mut Config, beside: Option<PathBuf>, out: &mut Outcome) -> Stage<PathBuf> {
    // The output's name: `/OUT`'s, the `.def` file's, or the first object's;
    // the files beside it are named for the object, whatever the `.def` file
    // says.
    let path = match (beside, output_path(config)) {
        (Some(beside), Some(path)) => {
            if path.file_stem() != beside.file_stem() {
                config.found.implib_inferred = config.implib.is_none();
                for (file, extension) in [
                    (&mut config.implib, "lib"),
                    (&mut config.pdb, "pdb"),
                    (&mut config.ilk, "ilk"),
                ] {
                    file.get_or_insert_with(|| beside.with_extension(extension));
                }
            }
            path
        }
        _ => {
            out.diagnostics.push(Diagnostic::error(
                Code::NO_OUTPUT_NAME,
                "the output file has no name: give /OUT",
            ));
            return Err(Stopped);
        }
    };
    config.found.image = Some(path.clone());
    Ok(path)
}

fn read_stub(config: &mut Config, out: &mut Outcome) -> Stage {
    // `/STUB`: an MS-DOS program of at least a DOS header's 64 bytes, "MZ"
    // first (LNK1132); a header whose relocations start before 0x40 isn't
    // a full one (LNK4060). Each about the file, as given.
    if let Some(path) = config.stub.clone() {
        let shown = path.display().to_string();
        match std::fs::read(&path) {
            Err(_) => {
                out.diagnostics.push(
                    Diagnostic::error(
                        Code::CANNOT_OPEN_FILE,
                        format!("cannot open file '{shown}'"),
                    )
                    .about_as_given(&shown),
                );
                return Err(Stopped);
            }
            Ok(b) if b.len() < 0x40 || !b.starts_with(b"MZ") => {
                out.diagnostics.push(
                    Diagnostic::error(
                        Code::BAD_STUB,
                        format!("not an MS-DOS program that can be the stub: '{shown}'"),
                    )
                    .about_as_given(&shown),
                );
                return Err(Stopped);
            }
            Ok(mut b) => {
                if u16::from_le_bytes([b[0x18], b[0x19]]) < 0x40 {
                    out.diagnostics.push(
                        Diagnostic::warning(
                            Code::SHORT_STUB,
                            "the stub program's MS-DOS header is shorter than 64 bytes",
                        )
                        .about_as_given(&shown),
                    );
                }
                b.resize(b.len().next_multiple_of(8), 0);
                config.found.stub_image = Some(b);
            }
        }
    }
    Ok(())
}
