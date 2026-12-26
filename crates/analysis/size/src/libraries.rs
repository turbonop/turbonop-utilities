//! The libraries a program's own debug information shows its objects to be
//! of, where the linker's words on it (a PDB, a map, a debug map) are
//! missing: a Rust unit's is its crate, which it names; that of C or C++ in
//! a package's directory is, most likely, that package's.

use turbonop_debuginfo::DebugInfo;
use turbonop_hash::Map as HashMap;
use turbonop_image::AnyImage;
use turbonop_program_model::Model;
use turbonop_program_model::libraries::{self, Known};

use crate::crates::{Crates, units};

/// Names the libraries of `model`'s compilands (`debug`'s, in its order)
/// that aren't known, as far as `debug` shows them: a crate's by its name
/// and version (`semver 1.0.27`), as the `crates` source has it. (An
/// incremental build's units don't name theirs: it is the one whose root
/// they have, by the names in `image` of the code there.)
pub fn name_from_units(model: &mut Model, image: &AnyImage<'_>, debug: &DebugInfo<'_>) {
    // (Only a Rust program's say anything of it.)
    if !debug.has_rust() || model.compilands.iter().all(|c| c.library_known.is_known()) {
        return;
    }
    let Ok(options) = debug.compile_options() else {
        return;
    };
    if options.len() != model.compilands.len() {
        return;
    }
    let units = units(&options);
    let unnamed = |i: usize| {
        !units
            .get(i)
            .is_some_and(|u| u.as_ref().is_some_and(|u| u.named))
            && options.get(i).is_some_and(|o| o.language == "Rust")
    };
    let crates = (0..options.len())
        .any(unnamed)
        .then(|| Crates::read(image, Some(debug)));
    // Crates of one name whose versions aren't said are told apart by ID.
    let mut ids: HashMap<&str, Vec<u64>> = HashMap::default();
    for u in units.iter().flatten().filter(|u| u.version.is_none()) {
        let all = ids.entry(&u.name).or_default();
        if let Some(id) = u.id.filter(|id| !all.contains(id)) {
            all.push(id);
        }
    }
    libraries::name(model, |i| {
        if let Some(crates) = crates.as_ref().filter(|_| unnamed(i))
            && let Some(of) = crates.of_unit(i)
        {
            return Some((crates.crate_label(of), Known::Crate));
        }
        let u = units.get(i)?.as_ref()?;
        let known = if u.named {
            Known::Crate
        } else {
            Known::Sources
        };
        let name = match (&u.version, u.id) {
            (Some(version), _) => format!("{} {version}", u.name),
            (None, Some(id)) if ids.get(u.name.as_str()).is_some_and(|all| all.len() > 1) => {
                format!("{} [{id:016x}]", u.name)
            }
            _ => u.name.clone(),
        };
        Some((name, known))
    });
}
