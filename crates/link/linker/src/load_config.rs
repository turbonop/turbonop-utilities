//! The load configuration (`_load_config_used`), which an object defines and
//! Windows reads as it loads the image: what link.exe 14.52 wants of it
//! before it makes the image.

use crate::config::{Config, WINDOWS_8};
use crate::diagnostic::{Code, Diagnostic};
use crate::object::Section;
use crate::resolve::{Def, FileKind, Resolved};
use turbonop_pe_image::load_config::{Field, field};

/// x86's `SEHandlerTable` and `SEHandlerCount`: where each is, and the
/// linker's symbol whose address it must have.
const HANDLER_FIELDS: [(u16, &[u8]); 2] = [
    (field::SE_HANDLER_TABLE.0, b"___safe_se_handler_table"),
    (field::SE_HANDLER_COUNT.0, b"___safe_se_handler_count"),
];

/// Where the fields the linker's options are about end: each option's last.
struct Ends {
    /// `DependentLoadFlags` (`/DEPENDENTLOADFLAG`).
    dependent_load_flags: usize,
    /// `GuardFlags` (any of `/GUARD`'s kinds).
    guard_flags: usize,
    /// `GuardAddressTakenIatEntryCount` (`/GUARD:CF`).
    address_taken_count: usize,
    /// `GuardLongJumpTargetCount` (`/GUARD:LONGJMP`).
    long_jump_count: usize,
    /// `GuardEHContinuationCount` (`/GUARD:EHCONT`).
    continuation_count: usize,
}

/// Where `field` ends, in a 64-bit image's load configuration or a 32-bit
/// one's.
const fn end(field: Field, is_64: bool) -> usize {
    let (at_32, at_64, width) = field;
    let at = if is_64 { at_64 } else { at_32 };
    let width = match (width, is_64) {
        (0, true) => 8,
        (0, false) => 4,
        (width, _) => width,
    };
    at as usize + width as usize
}

const fn ends(is_64: bool) -> Ends {
    Ends {
        dependent_load_flags: end(field::DEPENDENT_LOAD_FLAGS, is_64),
        guard_flags: end(field::GUARD_FLAGS, is_64),
        address_taken_count: end(field::GUARD_ADDRESS_TAKEN_IAT_ENTRY_COUNT, is_64),
        long_jump_count: end(field::GUARD_LONG_JUMP_TARGET_COUNT, is_64),
        continuation_count: end(field::GUARD_EH_CONTINUATION_COUNT, is_64),
    }
}

impl Ends {
    /// How much of the load configuration `config`'s options need.
    fn needed(&self, config: &Config) -> usize {
        [
            (
                config.dependent_load_flag.is_some_and(|flags| flags != 0),
                self.dependent_load_flags,
            ),
            (config.guarded(), self.guard_flags),
            (config.guard_cf, self.address_taken_count),
            (config.guard_longjmp, self.long_jump_count),
            (config.guard_ehcont, self.continuation_count),
        ]
        .into_iter()
        .filter_map(|(given, end)| given.then_some(end))
        .max()
        .unwrap_or(0)
    }
}

/// The section `_load_config_used` is in: its file, the section, and where
/// in it. `None` if no object's section has it.
fn place(r: &Resolved) -> Option<(u32, &Section, u32)> {
    let mut g = r.names.get(&r.config.symbol(b"_load_config_used")[..])?;
    // (Through aliases, to what defines it.)
    for _ in 0..64 {
        match r.globals[g as usize].def {
            Def::Alias(next) => g = next,
            Def::Section {
                file,
                section,
                value,
            } => {
                let FileKind::Object { object, .. } = &r.files[file as usize].kind else {
                    return None;
                };
                return Some((file, &object.sections[section as usize], value));
            }
            _ => return None,
        }
    }
    None
}

/// LNK1329, about the object, if its load configuration can't be one: its
/// data, from the symbol to the end of the section, hasn't all the fields
/// the options are about, or its `Size` isn't the size of any of that data.
/// (The `Size` of an x86 image's doesn't matter before Windows 8, which
/// takes it as 0x40.)
pub(crate) fn refused(r: &Resolved) -> Option<Diagnostic> {
    let (file, section, value) = place(r)?;
    let FileKind::Object { object, .. } = &r.files[file as usize].kind else {
        return None;
    };
    let data = section.data(object).get(value as usize..).unwrap_or(&[]);
    let x86 = r.config.target_machine().is_x86();
    let ends = ends(!x86);
    let windows_8 = r.config.app_container
        || (r.config.subsystem_version).is_some_and(|version| version >= WINDOWS_8);
    let size = data
        .first_chunk()
        .map_or(0, |size| u32::from_le_bytes(*size) as usize);
    let size_is_right = (4..=data.len()).contains(&size) || (x86 && !windows_8);
    if size_is_right && data.len() >= ends.needed(&r.config) {
        return None;
    }
    let message = format!(
        "its _load_config_used says it has {size} bytes: it has {}, and the options given need {}",
        data.len(),
        ends.needed(&r.config).max(4)
    );
    Some(
        Diagnostic::error(Code::BAD_LOAD_CONFIGURATION, message)
            .about(&r.files[file as usize].name),
    )
}

/// The file that defines x86's load configuration, if its fields for the
/// SafeSEH handlers aren't the addresses of the linker's table and count
/// (whatever its `Size` says): link.exe makes no SafeSEH image with it.
pub(crate) fn without_handlers(r: &Resolved) -> Option<u32> {
    let (file, section, value) = place(r)?;
    let FileKind::Object { object, .. } = &r.files[file as usize].kind else {
        return None;
    };
    let relocations = section.relocations(object);
    let refers = |&(field, name): &(u16, &[u8])| {
        relocations.iter().any(|relocation| {
            relocation.virtual_address.get() == value + u32::from(field)
                && object
                    .symbols
                    .get(relocation.symbol_table_index.get() as usize)
                    .is_some_and(|symbol| symbol.name(object) == name)
        })
    };
    (!HANDLER_FIELDS.iter().all(refers)).then_some(file)
}
