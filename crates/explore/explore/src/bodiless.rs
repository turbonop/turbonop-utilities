//! A method of Java's or Android's with no bytecode, and why: it is
//! abstract; or native, and which of the libraries that come with it
//! defines it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Serialize;
use turbonop_debuginfo::bytecode_backend::{BytecodeInfo, Method};
use turbonop_image::{AnyImage, BytecodeKind, ImageView as _};
use turbonop_java::access;
use turbonop_java::jni::native_names;

/// A native method's definition in a native library.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeDefinition {
    /// The library: its path in the package, or a runtime's file.
    pub library: String,
    /// What it exports the method as: `Java_a_b_C_f`.
    pub symbol: String,
}

/// Why a method has no bytecode.
pub(crate) struct Bodiless {
    /// That, as text: `declared abstract, which needs no code`.
    pub reason: String,
    /// The libraries that define it, if it is native.
    pub definitions: Vec<NativeDefinition>,
}

/// Why `method` has no bytecode, as its declaration says alone.
pub(crate) fn declared(method: &Method) -> &'static str {
    let is = |flag: u16| method.access & u32::from(flag) != 0;
    if is(access::ABSTRACT) {
        "declared abstract, which needs no code"
    } else if is(access::NATIVE) {
        "declared native: its code is a native library's"
    } else {
        "declared with no bytecode"
    }
}

/// Why `method` of the file at `path` has no bytecode: if it is native, which
/// of the package's libraries, or the runtime's, define it.
pub(crate) fn explained(path: &Path, info: &BytecodeInfo<'_>, method: &Method) -> Bodiless {
    if method.access & u32::from(access::NATIVE) == 0 {
        return Bodiless {
            reason: declared(method).to_string(),
            definitions: Vec::new(),
        };
    }
    let class = &info.contents().classes[method.class as usize].internal;
    let names = native_names(class, &method.simple, &method.descriptor);
    let libraries = libraries(path, info);
    let found = turbonop_par::map(&libraries, 1, |(shown, file)| {
        let symbol = defined(file, &names)?;
        Some(symbol.map(|symbol| NativeDefinition {
            library: shown.clone(),
            symbol,
        }))
    });
    let unread = found.iter().filter(|f| f.is_none()).count();
    let definitions: Vec<NativeDefinition> = found.into_iter().flatten().flatten().collect();
    let [short, long] = names;
    let reason = if !definitions.is_empty() {
        let each: Vec<String> = definitions
            .iter()
            .map(|d| format!("{} ({})", d.library, d.symbol))
            .collect();
        format!("declared native, and defined by {}", each.join(", "))
    } else if libraries.is_empty() {
        format!(
            "declared native: a native library defines it, as {short} or {long}, or registers it \
             as it runs (RegisterNatives)"
        )
    } else {
        let searched = match libraries.len() {
            1 => "the native library here doesn't export".to_string(),
            n => format!("none of the {n} native libraries here exports"),
        };
        let unread = match unread {
            0 => String::new(),
            n => format!("; {n} of them can't be read"),
        };
        format!(
            "declared native, but {searched} {short} or {long}: one may register it as it runs \
             (RegisterNatives), or it is another's{unread}"
        )
    };
    Bodiless {
        reason,
        definitions,
    }
}

/// The native libraries that come with the file at `path`: what each is
/// shown as, and where it is.
fn libraries(path: &Path, info: &BytecodeInfo<'_>) -> Vec<(String, PathBuf)> {
    if info.kind() == BytecodeKind::RuntimeImage {
        return beside(path);
    }
    let inside = |library: &str| {
        let mut whole = OsString::from(path);
        whole.push(turbonop_member::SEPARATOR);
        whole.push(library);
        PathBuf::from(whole)
    };
    let all = info.contents().native_libraries.iter();
    all.map(|l| (l.path.clone(), inside(&l.path))).collect()
}

/// The libraries of the runtime whose image is at `path`, its `lib/modules`:
/// those in its `bin` (on Windows) and `lib`, by name.
fn beside(path: &Path) -> Vec<(String, PathBuf)> {
    let Some(lib) = path.parent() else {
        return Vec::new();
    };
    let mut all = Vec::new();
    for directory in [lib.join("../bin"), lib.to_path_buf()] {
        let files = std::fs::read_dir(directory).into_iter().flatten().flatten();
        all.extend(files.map(|f| f.path()).filter_map(|file| {
            let extension = file.extension()?.to_str()?.to_ascii_lowercase();
            let is_library = matches!(extension.as_str(), "dll" | "so" | "dylib");
            let name = file.file_name()?.to_string_lossy().into_owned();
            is_library.then_some((name, file))
        }));
    }
    all.sort();
    all
}

/// Which of `names` the library at `path` exports, the first if several; none
/// if it can't be read.
fn defined(path: &Path, names: &[String; 2]) -> Option<Option<String>> {
    let data = turbonop_member::open(path).ok()?;
    let image = AnyImage::parse(&data).ok()?;
    let mut found = [false; 2];
    for export in image.exports() {
        let Some(name) = &export.name else { continue };
        for (name_found, wanted) in found.iter_mut().zip(names) {
            *name_found |= is_named(name, wanted);
        }
    }
    let first = found.into_iter().zip(names).find(|(is, _)| *is);
    Some(first.map(|(_, name)| name.clone()))
}

/// Whether the symbol `symbol` is `name`, as C's names are decorated: after
/// an underscore (Mach-O's), and before `@` and its arguments' size
/// (Windows' `__stdcall`, on x86).
fn is_named(symbol: &[u8], name: &str) -> bool {
    let symbol = symbol.strip_prefix(b"_").unwrap_or(symbol);
    let rest = symbol.strip_prefix(name.as_bytes());
    rest.is_some_and(|rest| {
        let size = rest.strip_prefix(b"@");
        rest.is_empty() || size.is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
    })
}

#[cfg(test)]
mod tests {
    use super::is_named;

    #[test]
    fn decorated_names() {
        for symbol in ["Java_A_f", "_Java_A_f", "_Java_A_f@8", "Java_A_f@12"] {
            assert!(is_named(symbol.as_bytes(), "Java_A_f"), "{symbol}");
        }
        for symbol in ["Java_A_f__I", "Java_A_f@", "Java_A_g", "__Java_A_f", ""] {
            assert!(!is_named(symbol.as_bytes(), "Java_A_f"), "{symbol}");
        }
    }
}
