//! What is in an object, and in a universal file: the LLVM bitcode a
//! compiler puts in an object's section, and the file for each
//! architecture.

use std::borrow::Cow;
use std::io;

use turbonop_llvm_bitcode_embedded::{Container, Embedded};

/// The sections that bitcode is in, by the names they have in a path.
const BITCODE_SECTIONS: &[&str] = &[".llvmbc", ".llvm.lto", "__LLVM,__bitcode"];

/// The file of the universal file `data` for the architecture that `name`
/// names, as Apple's tools do (`arm64`, `x86_64`); none, if `data` isn't
/// one.
pub(crate) fn architecture<'a>(data: &'a [u8], name: &str) -> Option<io::Result<Cow<'a, [u8]>>> {
    let architectures = turbonop_macho::fat_archs(data)?;
    let mut names = Vec::new();
    for a in &architectures {
        let own = a.cputype.arch_name(a.cpusubtype);
        if own != name {
            names.push(own);
            continue;
        }
        let bytes = usize::try_from(a.offset).ok().and_then(|start| {
            let end = start.checked_add(usize::try_from(a.size).ok()?)?;
            data.get(start..end)
        });
        return Some(bytes.map(Cow::Borrowed).ok_or_else(|| {
            let what = format!("the universal file ends before its {name} file does");
            io::Error::new(io::ErrorKind::InvalidData, what)
        }));
    }
    let what = format!(
        "the universal file has nothing for {name}: only for {}",
        names.join(", ")
    );
    Some(Err(io::Error::new(io::ErrorKind::NotFound, what)))
}

/// The bitcode in the section `name` of the object (or image) `data`; with
/// `#n` after it, the `n`th of several, as a linker leaves them. None, if no
/// bitcode is ever in a section of that name.
pub(crate) fn bitcode<'a>(data: &'a [u8], name: &str) -> Option<io::Result<Cow<'a, [u8]>>> {
    let (section, number) = match name.rsplit_once('#') {
        Some((section, number)) => (section, Some(number.parse::<usize>().ok()?)),
        None => (name, None),
    };
    if !BITCODE_SECTIONS.contains(&section) {
        return None;
    }
    let all = turbonop_llvm_bitcode_embedded::find(data);
    let is_own = |e: &&Embedded<'a>| {
        e.container != Container::File && e.section.as_deref() == Some(section.as_bytes())
    };
    let found: Vec<&Embedded<'a>> = all.iter().filter(is_own).collect();
    let error = |kind, what: String| Some(Err(io::Error::new(kind, what)));
    let index = match (found.len(), number) {
        (0, _) => {
            let what = format!("no LLVM bitcode in a section {section}");
            return error(io::ErrorKind::NotFound, what);
        }
        (1, None) => 0,
        (count, None) => {
            let what = format!(
                "{count} files of LLVM bitcode in {section}: give one of {section}#1 to \
                 {section}#{count}"
            );
            return error(io::ErrorKind::InvalidInput, what);
        }
        (_, Some(number)) => number.wrapping_sub(1),
    };
    let Some(one) = found.get(index) else {
        let what = format!("no {name}: the last is {section}#{}", found.len());
        return error(io::ErrorKind::NotFound, what);
    };
    Some(Ok(Cow::Borrowed(one.data)))
}
