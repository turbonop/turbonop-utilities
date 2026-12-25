//! An object's thread-local variables.

use std::collections::HashSet;

use turbonop_debuginfo::Symbol as DebugSymbol;
use turbonop_image::{AnyImage, FileType, Format, ImageView};

/// Takes the thread-local variables an object defines as any others. A linked
/// image's are offsets in what each thread copies, and no addresses; but an
/// object's sections of them (`.tdata`, `.tls$`) are laid out as its others
/// are, and its relocations have placed what its debug information says there.
/// (Mach-O's says where a variable's descriptor is, which its symbol names,
/// and is as large as.)
pub(super) fn take_objects(image: &AnyImage<'_>, symbols: &mut [DebugSymbol]) {
    let object = matches!(image, AnyImage::StaticLibrary(_)) || image.kind() == FileType::Object;
    if !object || image.format() == Format::MachO || !symbols.iter().any(|s| s.thread_local) {
        return;
    }
    // (Only where one of its own symbols is: a relocation that isn't read
    // leaves an offset.)
    let defined: HashSet<u64> = image.symbols().iter().map(|s| s.address).collect();
    for s in symbols.iter_mut().filter(|s| defined.contains(&s.addr)) {
        s.thread_local = false;
    }
}
