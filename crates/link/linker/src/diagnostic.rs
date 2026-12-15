//! What the linker says: errors, warnings, and notes, as `link.exe` numbers
//! and writes them. Everything that has something to say makes a
//! [`Diagnostic`]; what becomes of it (`/WX`, `/IGNORE`, the exit code) is
//! decided by what is here and [`crate::config::Config::makes_an_error_of`].

use std::fmt;

/// The number `link.exe` gives a message (`LNK2019`'s is 2019).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Code(u16);

/// How bad something is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Severity {
    /// The link fails.
    #[default]
    Error,
    /// An error that `/FORCE` lets through: said as one, and the link goes
    /// on.
    Forced,
    /// The link goes on.
    Warning,
    /// Not a message about the link, but a line of its output ("Creating
    /// library ..."), written as it is.
    Note,
}

/// Something the linker says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diagnostic {
    /// `link.exe`'s number for it; none for what only turbonop-link says.
    pub code: Option<Code>,
    pub severity: Severity,
    /// What went wrong.
    pub message: String,
    /// What it is about, as link.exe names it before the colon (`a.obj`,
    /// `x.lib(member.obj)`, the output `a.exe`); none for the link itself
    /// (`LINK`).
    pub source: Option<String>,
}

impl Diagnostic {
    fn new(severity: Severity, code: Option<Code>, message: String) -> Diagnostic {
        Diagnostic {
            code,
            severity,
            message,
            source: None,
        }
    }

    /// An error: the link fails. (Without a number: `None`.)
    pub fn error(code: impl Into<Option<Code>>, message: impl Into<String>) -> Diagnostic {
        Diagnostic::new(Severity::Error, code.into(), message.into())
    }

    /// A warning. (Without a number: `None`.)
    pub fn warning(code: impl Into<Option<Code>>, message: impl Into<String>) -> Diagnostic {
        Diagnostic::new(Severity::Warning, code.into(), message.into())
    }

    /// A line of the link's output.
    pub fn note(line: String) -> Diagnostic {
        Diagnostic::new(Severity::Note, None, line)
    }

    /// The same, but let through if `forced` (by `/FORCE`).
    #[must_use]
    pub fn forced_if(mut self, forced: bool) -> Diagnostic {
        if forced && self.severity == Severity::Error {
            self.severity = Severity::Forced;
        }
        self
    }

    /// About file `name` (as the link names it: `path`, or
    /// `library(member)`), shown as link.exe shows it.
    #[must_use]
    pub fn about(self, name: &str) -> Diagnostic {
        self.about_as_given(&shown_name(name))
    }

    /// About `name`, shown as it is (a `.def` file as the command line gave
    /// it, its directory too).
    #[must_use]
    pub fn about_as_given(mut self, name: &str) -> Diagnostic {
        self.source = Some(name.to_owned());
        self
    }

    /// About `name`, shown as it is; about the link itself if there is none.
    #[must_use]
    pub fn about_maybe(mut self, name: Option<String>) -> Diagnostic {
        self.source = name;
        self
    }

    /// Its number, 0 if it has none.
    pub fn number(&self) -> u32 {
        self.code.map_or(0, Code::number)
    }

    /// Whether the link fails for it.
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }

    /// Whether it is only a line of the link's output.
    pub fn is_note(&self) -> bool {
        self.severity == Severity::Note
    }

    /// Whether the link goes on although something is wrong: what `/WX` and
    /// `/IGNORE` are for.
    pub fn is_let_through(&self) -> bool {
        matches!(self.severity, Severity::Warning | Severity::Forced)
    }

    /// Whether link.exe stops at it.
    pub fn is_fatal(&self) -> bool {
        self.is_error() && self.code.is_some_and(Code::is_fatal)
    }

    /// The exit code of a link that it ends: its number, or 1.
    pub fn exit_code(&self) -> i32 {
        self.code.map_or(1, |code| i32::from(code.0))
    }

    /// As link.exe writes it: `source : kind LNKnnnn: message`, the kind by
    /// the number (an undefined symbol that `/FORCE` lets through is still
    /// an error).
    pub fn line(&self) -> String {
        if self.is_note() {
            return self.message.clone();
        }
        let source = self.source.as_deref().unwrap_or("LINK");
        let message = &self.message;
        match self.code {
            Some(code) => format!("{source} : {} {code}: {message}", code.kind()),
            None if self.severity == Severity::Warning => {
                format!("{source} : warning: {message}")
            }
            None => format!("{source} : error: {message}"),
        }
    }
}

/// File `name` (`path`, or `library(member)`) as link.exe names it in a
/// message: its file name, a library's member as `x.lib(member.obj)`.
pub fn shown_name(name: &str) -> String {
    let base = |s: &str| s.rsplit(['\\', '/']).next().unwrap_or(s).to_owned();
    match member_name(name) {
        Some(member) => {
            let library = &name[..name.len() - member.len() - 2];
            format!("{}({})", base(library), base(member))
        }
        None => base(name),
    }
}

/// The archive member's name in a library member's file name
/// (`x.lib(KERNEL32.dll)`: `KERNEL32.dll`): what is in the last
/// parentheses (a library's path may have its own: `Program Files (x86)`).
pub fn member_name(name: &str) -> Option<&str> {
    library_and_member(name).map(|(_, member)| member)
}

/// The library's name and the member's in a library member's file name (as
/// [`member_name`] tells them apart).
pub fn library_and_member(name: &str) -> Option<(&str, &str)> {
    let n = name.strip_suffix(')')?;
    let mut depth = 0usize;
    n.char_indices().rev().find_map(|(i, c)| match c {
        ')' => {
            depth += 1;
            None
        }
        '(' if depth == 0 => Some((&n[..i], &n[i + 1..])),
        '(' => {
            depth -= 1;
            None
        }
        _ => None,
    })
}

impl Code {
    /// The warning `number`, as `/WX` and `/IGNORE` name one (4000 to 4999).
    pub fn warning(number: u32) -> Option<Code> {
        (4000..=4999)
            .contains(&number)
            .then(|| u16::try_from(number).ok().map(Code))
            .flatten()
    }

    pub fn number(self) -> u32 {
        u32::from(self.0)
    }

    /// Whether link.exe stops at an error of this number: from 1000 to 1999,
    /// or LNK4319, which is one for all its number.
    fn is_fatal(self) -> bool {
        matches!(self.0, 1000..=1999) || self == Code::NAME_TOO_LONG
    }

    /// Whether `/IGNORE` can leave a warning of this number unsaid. (Of those
    /// it can't, each was tried on link.exe 14.52.)
    pub fn can_be_ignored(self) -> bool {
        const ALWAYS_SAID: [Code; 7] = [
            Code::STATEMENT_NOT_FOR_MACHINE,
            Code::UNKNOWN_OPTION,
            Code::ENTRY_POINT_NOT_STDCALL,
            Code::FORCED_IMAGE,
            Code::OLD_OPTION,
            Code::BAD_DIRECTIVE,
            Code::STATEMENT_OUT_OF_ORDER,
        ];
        !ALWAYS_SAID.contains(&self)
    }

    /// What link.exe calls a message of this number.
    fn kind(self) -> &'static str {
        match self.0 {
            _ if self == Code::WARNING_AS_ERROR => "error",
            _ if self.is_fatal() => "fatal error",
            4000..=4999 => "warning",
            _ => "error",
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LNK{}", self.0)
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The numbers, by what they are for here (link.exe's own text for one may
/// put it otherwise).
impl Code {
    /// Something the linker did wrong.
    pub const INTERNAL_ERROR: Code = Code(1000);
    /// An object's debug information makes no sense.
    pub const BAD_DEBUG_INFORMATION: Code = Code(1103);
    /// A file can't be opened.
    pub const CANNOT_OPEN_FILE: Code = Code(1104);
    /// A file's parts are said to be past its end.
    pub const DAMAGED_FILE: Code = Code(1106);
    /// A file ends before something in it does.
    pub const CUT_OFF_FILE: Code = Code(1107);
    /// `/BASE`'s value can't be one.
    pub const BAD_BASE: Code = Code(1111);
    /// An object is for another machine than the link.
    pub const OTHER_MACHINE: Code = Code(1112);
    /// A library is for a machine that isn't known.
    pub const BAD_MACHINE: Code = Code(1113);
    /// An option's value can't be read.
    pub const OPTION_SYNTAX: Code = Code(1117);
    /// A `.def` statement can't be read.
    pub const STATEMENT_SYNTAX: Code = Code(1118);
    /// An export's ordinal can't be one.
    pub const BAD_ORDINAL: Code = Code(1119);
    /// How many symbols are undefined: no image.
    pub const UNDEFINED_SYMBOLS: Code = Code(1120);
    /// Two exports have one ordinal.
    pub const ORDINAL_TWICE: Code = Code(1121);
    /// A file can't be made an object (cvtres's, for resources).
    pub const CANNOT_CONVERT_TO_OBJECT: Code = Code(1123);
    /// `/STUB`'s file isn't an MS-DOS program.
    pub const BAD_STUB: Code = Code(1132);
    /// A file isn't of a kind a link takes, or is damaged.
    pub const UNKNOWN_FILE_KIND: Code = Code(1136);
    /// `/SECTION` doesn't take an attribute.
    pub const BAD_SECTION_ATTRIBUTE: Code = Code(1137);
    /// The PDB would be larger than a PDB may be (in blocks of its size).
    pub const PDB_TOO_LARGE: Code = Code(1140);
    /// A COMDAT section has no symbol.
    pub const COMDAT_WITHOUT_SYMBOL: Code = Code(1143);
    /// The directory `LINK_REPRO` names can't be opened.
    pub const CANNOT_OPEN_REPRO_DIRECTORY: Code = Code(1144);
    /// The `/MERGE` options go round in a circle.
    pub const MERGES_IN_A_CIRCLE: Code = Code(1145);
    /// An option has no value and needs one.
    pub const MISSING_VALUE: Code = Code(1146);
    /// An option's number can't be read.
    pub const BAD_NUMBER: Code = Code(1147);
    /// More than one symbol matches an undecorated name.
    pub const NAME_NOT_UNIQUE: Code = Code(1152);
    /// A program the link needs couldn't be run.
    pub const CANNOT_RUN_PROGRAM: Code = Code(1158);
    /// The output has no name.
    pub const NO_OUTPUT_NAME: Code = Code(1159);
    /// An export can't be read.
    pub const BAD_EXPORT: Code = Code(1161);
    /// A COMDAT's selection isn't one known.
    pub const UNKNOWN_SELECTION: Code = Code(1163);
    /// A section's alignment is more than `/ALIGN`'s.
    pub const SECTION_ALIGNMENT_TOO_LARGE: Code = Code(1164);
    /// Relocations can't be applied: no image.
    pub const BAD_FIXUPS: Code = Code(1165);
    /// Symbols are defined more than once: no image.
    pub const DUPLICATE_SYMBOLS: Code = Code(1169);
    /// An input can't be opened.
    pub const CANNOT_OPEN_INPUT: Code = Code(1181);
    /// A name can't be a section's.
    pub const BAD_SECTION_NAME: Code = Code(1184);
    /// An import library would have too many objects.
    pub const TOO_MANY_LIBRARY_OBJECTS: Code = Code(1189);
    /// A relocation's type isn't one known.
    pub const UNKNOWN_FIXUP_TYPE: Code = Code(1190);
    /// The PDB can't be written.
    pub const CANNOT_WRITE_PDB: Code = Code(1201);
    /// Another program has the PDB open.
    pub const PDB_IN_USE: Code = Code(1212);
    /// A warning `/WX` makes an error: no image.
    pub const WARNING_AS_ERROR: Code = Code(1218);
    /// An option needs another.
    pub const NEEDS_OTHER_OPTION: Code = Code(1220);
    /// The subsystem can't be told.
    pub const UNKNOWN_SUBSYSTEM: Code = Code(1221);
    /// An object's function table is damaged or out of order.
    pub const BAD_FUNCTION_TABLE: Code = Code(1223);
    /// The image can't be at a base.
    pub const BAD_IMAGE_BASE: Code = Code(1224);
    /// More memory is committed than reserved.
    pub const COMMIT_ABOVE_RESERVE: Code = Code(1229);
    /// An object's symbol table is damaged.
    pub const BAD_SYMBOL_TABLE: Code = Code(1235);
    /// A COMDAT section is associated with a later one.
    pub const ASSOCIATED_WITH_LATER_SECTION: Code = Code(1243);
    /// An option isn't for the machine.
    pub const OPTION_NOT_FOR_MACHINE: Code = Code(1246);
    /// The image is larger than one can be.
    pub const IMAGE_TOO_LARGE: Code = Code(1248);
    /// The image goes past the end of the address space.
    pub const IMAGE_PAST_ADDRESS_SPACE: Code = Code(1249);
    /// The back end made no code.
    pub const CODE_GENERATION_FAILED: Code = Code(1257);
    /// A section can't be merged.
    pub const CANNOT_MERGE: Code = Code(1272);
    /// An object can't be in an image of `/SAFESEH`.
    pub const SAFE_SEH_REFUSED: Code = Code(1280);
    /// `/SAFESEH` can't be honored: no image.
    pub const NO_SAFE_SEH_IMAGE: Code = Code(1281);
    /// An image of the subsystem can't export anything.
    pub const SUBSYSTEM_CANNOT_EXPORT: Code = Code(1294);
    /// Two options can't be given together.
    pub const OPTIONS_CONFLICT: Code = Code(1295);
    /// An option is for managed code.
    pub const NOT_MANAGED: Code = Code(1309);
    /// A PDB can't have so many modules.
    pub const TOO_MANY_MODULES: Code = Code(1318);
    /// How many `/FAILIFMISMATCH` keys differ: no image.
    pub const MISMATCHES: Code = Code(1319);
    /// `/NOENTRY` is for a DLL.
    pub const NO_ENTRY_IS_FOR_DLLS: Code = Code(1325);
    /// The manifest tool failed.
    pub const MANIFEST_TOOL_FAILED: Code = Code(1327);
    /// An object has long names and no string table.
    pub const NO_STRING_TABLE: Code = Code(1328);
    /// The load configuration is too small or damaged.
    pub const BAD_LOAD_CONFIGURATION: Code = Code(1329);
    /// The base is lower than an ARM64 image's may be.
    pub const IMAGE_BASE_TOO_LOW: Code = Code(1355);
    /// `/WHOLEARCHIVE` names no library of the link.
    pub const WHOLE_ARCHIVE_NOT_FOUND: Code = Code(1356);
    /// `/HOTPATCHCOMPATIBLE` needs more padding.
    pub const HOT_PATCH_NEEDS_PADDING: Code = Code(1367);
    /// `/GUARD:EHCONT` can't be honored: no image.
    pub const NO_EH_CONTINUATION_IMAGE: Code = Code(1386);
    /// An object needs an ARM64EC or ARM64X image.
    pub const NEEDS_ARM64EC: Code = Code(1392);
    /// A PDB can't have pages of a size.
    pub const BAD_PDB_PAGE_SIZE: Code = Code(1399);
    /// The image's machine isn't one this linker makes images for.
    pub const MACHINE_NOT_SUPPORTED: Code = Code(1423);
    /// A relocation is past the end of its section.
    pub const FIXUP_PAST_SECTION: Code = Code(1430);
    /// The entry point isn't given and can't be told.
    pub const NO_ENTRY_POINT: Code = Code(1561);
    /// A symbol is undefined.
    pub const UNDEFINED_SYMBOL: Code = Code(2001);
    /// A symbol is defined already.
    pub const DUPLICATE_SYMBOL: Code = Code(2005);
    /// A branch's target isn't on an instruction.
    pub const MISALIGNED_BRANCH: Code = Code(2008);
    /// The object of an object's precompiled header isn't in the link.
    pub const PRECOMPILED_HEADER_NOT_LINKED: Code = Code(2011);
    /// A relocation's target is too far from it.
    pub const FIXUP_OUT_OF_REACH: Code = Code(2013);
    /// An offset in a section is more than the relocation's field holds.
    pub const SECTION_OFFSET_TOO_LARGE: Code = Code(2014);
    /// A relocation needs an address that moves with the image.
    pub const FIXUP_TO_ABSOLUTE: Code = Code(2016);
    /// A 32-bit address is in an image that may be past 2 GB.
    pub const FIXUP_NEEDS_LOW_ADDRESS: Code = Code(2017);
    /// A symbol is undefined, and a function uses it.
    pub const UNDEFINED_SYMBOL_IN_FUNCTION: Code = Code(2019);
    /// An object has no list of safe exception handlers.
    pub const NO_SAFE_SEH: Code = Code(2026);
    /// `/FAILIFMISMATCH`: two objects give a key other values.
    pub const MISMATCH: Code = Code(2038);
    /// A relocation is on an instruction it isn't for.
    pub const FIXUP_ON_OTHER_INSTRUCTION: Code = Code(2040);
    /// An object says nothing of where its exceptions continue.
    pub const NO_EH_CONTINUATION: Code = Code(2047);
    /// A target isn't as aligned as its access needs.
    pub const MISALIGNED_TARGET: Code = Code(2048);
    /// Only libraries are given.
    pub const ONLY_LIBRARIES: Code = Code(4001);
    /// Where one of the symbols that match is defined.
    pub const DEFINED_IN: Code = Code(4002);
    /// A symbol is defined already: the first definition is used.
    pub const DUPLICATE_IGNORED: Code = Code(4006);
    /// The subsystem's version is too low.
    pub const BAD_SUBSYSTEM_VERSION: Code = Code(4010);
    /// `/MACHINE`'s value isn't known.
    pub const UNKNOWN_MACHINE: Code = Code(4012);
    /// The image is larger than `/BASE` allows.
    pub const IMAGE_ABOVE_SIZE: Code = Code(4013);
    /// A `.def` statement means nothing for the machine.
    pub const STATEMENT_NOT_FOR_MACHINE: Code = Code(4017);
    /// More than one symbol matches.
    pub const SEVERAL_SYMBOLS_MATCH: Code = Code(4022);
    /// No subsystem is given: the console's is used.
    pub const CONSOLE_ASSUMED: Code = Code(4031);
    /// `/ORDER` names what isn't in the link.
    pub const ORDERED_NAME_NOT_FOUND: Code = Code(4037);
    /// `/SECTION` names what isn't in the image.
    pub const SECTION_NOT_FOUND: Code = Code(4039);
    /// An object is given more than once.
    pub const OBJECT_TWICE: Code = Code(4042);
    /// A value isn't a power of 2.
    pub const NOT_A_POWER_OF_TWO: Code = Code(4043);
    /// An option isn't known.
    pub const UNKNOWN_OPTION: Code = Code(4044);
    /// `LINK_REPRO` is empty.
    pub const EMPTY_REPRO_VARIABLE: Code = Code(4046);
    /// `/EXPORT`'s value has a comma too many.
    pub const EXTRA_COMMA: Code = Code(4051);
    /// An option has more values than it takes.
    pub const EXTRA_VALUES: Code = Code(4056);
    /// `/STUB`'s program has a short header.
    pub const SHORT_STUB: Code = Code(4060);
    /// `/ORDER` names what can't be moved.
    pub const ORDERED_NAME_CANNOT_MOVE: Code = Code(4065);
    /// More than one entry point is possible.
    pub const SEVERAL_ENTRY_POINTS: Code = Code(4067);
    /// No machine is given: x64 is assumed.
    pub const MACHINE_ASSUMED: Code = Code(4068);
    /// An export file was made for another output.
    pub const OTHER_OUTPUT_NAME: Code = Code(4070);
    /// An option has no effect, for another.
    pub const OPTION_WITHOUT_EFFECT: Code = Code(4075);
    /// The image has more sections than Windows may load.
    pub const MANY_SECTIONS: Code = Code(4072);
    /// Sections of one name have other attributes.
    pub const SECTION_ATTRIBUTES_DIFFER: Code = Code(4078);
    /// The entry point's decoration isn't what is called.
    pub const ENTRY_POINT_NOT_STDCALL: Code = Code(4086);
    /// `CONSTANT` is now `DATA`.
    pub const CONSTANT_IS_OLD: Code = Code(4087);
    /// The image was made in spite of errors.
    pub const FORCED_IMAGE: Code = Code(4088);
    /// A shared, writable section has relocations.
    pub const SHARED_SECTION_WITH_FIXUPS: Code = Code(4092);
    /// A name in a `.def` file has a directory.
    pub const DIRECTORY_IN_NAME: Code = Code(4093);
    /// A default library is another kind of C runtime.
    pub const DEFAULT_LIBRARY_CLASH: Code = Code(4098);
    /// A PDB an object names isn't there.
    pub const PDB_NOT_FOUND: Code = Code(4099);
    /// A deleting destructor is exported.
    pub const DELETING_DESTRUCTOR_EXPORTED: Code = Code(4102);
    /// An alignment is for drivers.
    pub const ALIGNMENT_WITHOUT_DRIVER: Code = Code(4108);
    /// A DLL can't be delay-loaded.
    pub const CANNOT_DELAY_LOAD: Code = Code(4194);
    /// An export is given twice.
    pub const EXPORTED_TWICE: Code = Code(4197);
    /// `/BASE`'s file has no line for the key.
    pub const NO_BASE_FOR_KEY: Code = Code(4198);
    /// Nothing is imported from a delay-loaded DLL.
    pub const DELAY_LOAD_UNUSED: Code = Code(4199);
    /// A PDB an object names can't be read.
    pub const CANNOT_READ_PDB: Code = Code(4203);
    /// A PDB has no types for the object that names it.
    pub const PDB_WITHOUT_TYPES: Code = Code(4204);
    /// A PDB has other types than the object that names it.
    pub const PDB_WITH_OTHER_TYPES: Code = Code(4205);
    /// A precompiled header's types can't be found.
    pub const PRECOMPILED_TYPES_NOT_FOUND: Code = Code(4206);
    /// An object's debug information is damaged.
    pub const DAMAGED_DEBUG_INFORMATION: Code = Code(4209);
    /// Constructors' pointers are in a section that isn't merged.
    pub const CRT_SECTION_STAYS: Code = Code(4210);
    /// The entry point is exported.
    pub const ENTRY_POINT_EXPORTED: Code = Code(4216);
    /// A function imports a symbol that is in the image.
    pub const LOCAL_SYMBOL_IMPORTED_IN_FUNCTION: Code = Code(4217);
    /// `/TLBID`'s value can't be one.
    pub const BAD_TLB_ID: Code = Code(4220);
    /// A shared section can't be written to.
    pub const SHARED_SECTION_READ_ONLY: Code = Code(4223);
    /// An option is out of date.
    pub const OLD_OPTION: Code = Code(4224);
    /// An alignment is more than a page.
    pub const ALIGNMENT_ABOVE_PAGE: Code = Code(4226);
    /// A directive's value can't be read.
    pub const BAD_DIRECTIVE: Code = Code(4229);
    /// A native image imports from a Windows DLL.
    pub const NATIVE_IMPORTS_WIN32: Code = Code(4237);
    /// The imports are in a shared section.
    pub const SHARED_IMPORTS: Code = Code(4238);
    /// An object's handlers aren't known: the image has no list.
    pub const NO_SAFE_HANDLER_LIST: Code = Code(4239);
    /// A section is merged already.
    pub const MERGED_ALREADY: Code = Code(4253);
    /// A section is merged into one of other attributes.
    pub const MERGE_ATTRIBUTES_DIFFER: Code = Code(4254);
    /// An object wasn't compiled with `/kernel`.
    pub const NOT_FOR_KERNEL: Code = Code(4257);
    /// A directive conflicts with what was given before.
    pub const DIRECTIVE_CONFLICTS: Code = Code(4258);
    /// There is no load configuration for an option.
    pub const NO_LOAD_CONFIGURATION: Code = Code(4266);
    /// `/CGTHREADS`'s value can't be one.
    pub const BAD_THREAD_COUNT: Code = Code(4271);
    /// A library is for another machine.
    pub const LIBRARY_FOR_OTHER_MACHINE: Code = Code(4272);
    /// The import addresses can be written to.
    pub const WRITABLE_IMPORT_ADDRESSES: Code = Code(4274);
    /// A `.def` statement comes too late.
    pub const STATEMENT_OUT_OF_ORDER: Code = Code(4275);
    /// An x64 image's base is below 4 GB.
    pub const LOW_IMAGE_BASE: Code = Code(4281);
    /// An object imports a symbol that is in the image.
    pub const LOCAL_SYMBOL_IMPORTED: Code = Code(4286);
    /// Where an object's exceptions continue isn't known: anywhere is allowed.
    pub const EH_CONTINUATION_UNKNOWN: Code = Code(4291);
    /// `/DEBUG:FASTLINK` isn't available.
    pub const NO_FASTLINK: Code = Code(4315);
    /// A symbol's name is long for debuggers.
    pub const LONG_NAME: Code = Code(4318);
    /// A symbol's name is too long for a PDB (an error, for all its number).
    pub const NAME_TOO_LONG: Code = Code(4319);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_as_link_exe_writes_them() {
        let line = |d: Diagnostic| d.line();
        assert_eq!(
            line(Diagnostic::error(Code::CANNOT_OPEN_FILE, "m")),
            "LINK : fatal error LNK1104: m"
        );
        assert_eq!(
            line(Diagnostic::error(Code::UNDEFINED_SYMBOL, "m").about(r"d\x.lib(d\a.obj)")),
            "x.lib(a.obj) : error LNK2001: m"
        );
        // (Let through by `/FORCE`, still an error.)
        assert_eq!(
            line(Diagnostic::error(Code::UNDEFINED_SYMBOL, "m").forced_if(true)),
            "LINK : error LNK2001: m"
        );
        assert_eq!(
            line(Diagnostic::warning(Code::UNKNOWN_OPTION, "m").about_as_given(r"d\a.def")),
            r"d\a.def : warning LNK4044: m"
        );
        assert_eq!(
            line(Diagnostic::error(Code::NAME_TOO_LONG, "m")),
            "LINK : fatal error LNK4319: m"
        );
        assert_eq!(
            line(Diagnostic::error(Code::WARNING_AS_ERROR, "m")),
            "LINK : error LNK1218: m"
        );
        assert_eq!(line(Diagnostic::error(None, "m")), "LINK : error: m");
        assert_eq!(line(Diagnostic::warning(None, "m")), "LINK : warning: m");
        assert_eq!(line(Diagnostic::note("as it is".to_owned())), "as it is");
    }

    #[test]
    fn only_warnings_are_named_by_options() {
        assert_eq!(Code::warning(4044), Some(Code::UNKNOWN_OPTION));
        for other in [0, 1104, 3999, 5000, 65536 + 4044] {
            assert_eq!(Code::warning(other), None, "{other}");
        }
    }
}
