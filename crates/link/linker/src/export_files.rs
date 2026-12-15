//! A DLL's import library and export object.

use std::path::PathBuf;

use crate::diagnostic::{Code, Diagnostic};
use crate::output_paths::export_object_path;
use crate::{exports, implib};

/// Writes the import library (unless /NOIMPLIB) and the export object
/// (unless /NOEXP) of export table `t`, for the image at `path`: link.exe's
/// line about them ("   Creating library ..."), or LNK1104. Each file
/// written is added to `files`.
pub(crate) fn write_export_files(
    c: &crate::config::Config,
    t: &exports::ExportTable,
    path: &std::path::Path,
    files: &mut Vec<PathBuf>,
) -> Result<Option<String>, Diagnostic> {
    let lib_path = c
        .implib
        .clone()
        .unwrap_or_else(|| path.with_extension("lib"));
    let machine = c.machine.unwrap_or(crate::config::Machine::DEFAULT);
    let mut hints = vec![0u16; t.directory.exports.len()];
    for (k, (_, i)) in t.directory.names.iter().enumerate() {
        hints[*i] = u16::try_from(k).unwrap_or(0);
    }
    // (Not with /NOIMPLIB; the export object still, as link.exe.)
    let lib = (!c.no_implib).then(|| {
        implib::write(
            &t.dll_name,
            machine.coff(),
            &t.directory.exports,
            &hints,
            &ordinals_given(c),
            &c.found.export_holes,
        )
    });
    if let Some(lib) = lib.transpose()? {
        if let Err(e) = crate::output::write_whole(&lib_path, &lib) {
            return Err(Diagnostic::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}': {e}", lib_path.display()),
            ));
        }
        files.push(lib_path);
    }
    let note = creating_library(c, path);
    // The export object beside it (link.exe's .exp), unless /NOEXP.
    if !c.no_exp {
        let exp_path = export_object_path(c, path);
        let exp = with_export_object(c, t, path, |x| crate::exp::write(&t.directory, x));
        if let Err(e) = crate::output::write_whole(&exp_path, &exp) {
            return Err(Diagnostic::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}': {e}", exp_path.display()),
            ));
        }
        files.push(exp_path);
    }
    Ok(note)
}

/// link.exe's LNK4070, said after its line about the import library: the
/// export object it makes names the .def file's `LIBRARY` or `NAME` (its
/// extension added) as its `/OUT:`, which, when it isn't the image's file
/// name (in any case), it ignores.
pub(crate) fn export_object_out_differs(
    c: &crate::config::Config,
    path: &std::path::Path,
) -> Option<Diagnostic> {
    let name = c.def_file.library_name.as_ref()?;
    let file = path.file_name()?.to_string_lossy();
    if name.eq_ignore_ascii_case(&file) {
        return None;
    }
    let exp = export_object_path(c, path);
    Some(
        Diagnostic::warning(Code::OTHER_OUTPUT_NAME,
            format!(
                "the export file was made for {name}, but the output is '{}'; its /OUT is not followed",
                path.display()
            ),
        )
        .about(&exp.display().to_string()),
    )
}

/// What `with` makes of what the export object of table `t`, for the image
/// at `path`, says besides the exports.
pub(crate) fn with_export_object<R>(
    c: &crate::config::Config,
    t: &exports::ExportTable,
    path: &std::path::Path,
    with: impl FnOnce(&crate::exp::Inputs<'_>) -> R,
) -> R {
    let directory = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let exe = std::env::current_exe()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let def_path = c
        .def
        .as_ref()
        .map(|d| std::path::absolute(d).unwrap_or_else(|_| d.clone()));
    with(&crate::exp::Inputs {
        path: &export_object_path(c, path),
        dll_name: &t.dll_name,
        directives: c.def_file.directives.as_deref(),
        machine: c.machine.unwrap_or(crate::config::Machine::DEFAULT).coff(),
        def: def_path.as_deref().zip(c.def_file.contents.as_deref()),
        cwd: &directory,
        exe: &exe,
        ordinals_given: &ordinals_given(c),
    })
}

/// The exports given an ordinal (`@n`), by exported name: imported by it,
/// and so marked in the export object.
fn ordinals_given(c: &crate::config::Config) -> turbonop_hash::Set<&str> {
    c.exports
        .iter()
        .filter(|e| e.ordinal.is_some())
        .map(crate::exports::exported_name)
        .collect()
}

fn creating_library(c: &crate::config::Config, path: &std::path::Path) -> Option<String> {
    let lib_path = c
        .implib
        .clone()
        .unwrap_or_else(|| path.with_extension("lib"));
    match (!c.no_implib, !c.no_exp) {
        (true, true) => Some(format!(
            "   Creating library {} and object {}",
            lib_path.display(),
            lib_path.with_extension("exp").display()
        )),
        (true, false) => Some(format!("   Creating library {}", lib_path.display())),
        (false, true) => Some(format!(
            "   Creating object {}",
            lib_path.with_extension("exp").display()
        )),
        (false, false) => None,
    }
}
