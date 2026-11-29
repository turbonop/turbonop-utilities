//! The texts each tool prints for help and usage errors, byte for byte as
//! docs/clean-room/ar-commands.md gives them (H-G1, H-G2, H-L1, H-L2),
//! `{prog}` and `{stem}` filled in; and turbolib's own version banner in
//! place of the tools' (H-G3, H-L3).

/// GNU `ar`'s targets, as this build of binutils lists them.
const GNU_TARGETS: &str = "elf64-x86-64 elf32-i386 elf32-iamcu elf32-x86-64 pei-i386 pe-x86-64 pei-x86-64 elf64-little elf64-big elf32-little elf32-big pe-bigobj-x86-64 pe-i386 pe-bigobj-i386 pdb srec symbolsrec verilog tekhex binary ihex plugin";

/// H-G1: GNU `ar`'s usage (`@P@` is the program's name). The line
/// ` emulation options: ` ends with a space (`@SP@`, which an editor
/// can't trim).
const GNU_AR_USAGE: &str = "Usage: @P@ [emulation options] [-]{dmpqrstx}[abcDfilMNoOPsSTuvV] [--plugin <name>] [member-name] [count] archive-file file...
       @P@ -M [<mri-script]
 commands:
  d            - delete file(s) from the archive
  m[ab]        - move file(s) in the archive
  p            - print file(s) found in the archive
  q[f]         - quick append file(s) to the archive
  r[ab][f][u]  - replace existing or insert new file(s) into the archive
  s            - act as ranlib
  t[O][v]      - display contents of the archive
  x[o]         - extract file(s) from the archive
 command specific modifiers:
  [a]          - put file(s) after [member-name]
  [b]          - put file(s) before [member-name] (same as [i])
  [D]          - use zero for timestamps and uids/gids (default)
  [U]          - use actual timestamps and uids/gids
  [N]          - use instance [count] of name
  [f]          - truncate inserted file names
  [P]          - use full path names when matching
  [o]          - preserve original dates
  [O]          - display offsets of files in the archive
  [u]          - only replace files that are newer than current archive contents
 generic modifiers:
  [c]          - do not warn if the library had to be created
  [s]          - create an archive index (cf. ranlib)
  [l <text> ]  - specify the dependencies of this library
  [S]          - do not build a symbol table
  [T]          - deprecated, use --thin instead
  [v]          - be verbose
  [V]          - display the version number
  @<file>      - read options from <file>
  --target=BFDNAME - specify the target object format as BFDNAME
  --output=DIRNAME - specify the output directory for extraction operations
  --record-libdeps=<text> - specify the dependencies of this library
  --thin       - make a thin archive
 optional:
  --plugin <p> - load the specified plugin
 emulation options:@SP@
  No emulation specific options
@P@: supported targets: ";

/// H-G2: GNU `ranlib`'s usage.
const GNU_RANLIB_USAGE: &str = "Usage: @P@ [options] archive
 Generate an index to speed access to archives
 The options are:
  @<file>                      Read options from <file>
  --plugin <name>              Load the specified plugin
  -D                           Use zero for symbol map timestamp (default)
  -U                           Use an actual symbol map timestamp
  -t                           Update the archive's symbol map timestamp
  -h --help                    Print this help message
  -v --version                 Print version information
@P@: supported targets: ";

/// What follows GNU's help (but not its usage errors): GNU's line, but
/// naming turbolib's issues, not GNU's bugzilla.
pub const REPORT_BUGS: &str =
    "Report bugs to <https://github.com/turbonop/turbonop-utilities/issues>\n";

/// H-G1 for `prog`.
pub fn gnu_ar_usage(prog: &str) -> String {
    format!(
        "{}{GNU_TARGETS}\n",
        GNU_AR_USAGE.replace("@P@", prog).replace("@SP@", " ")
    )
}

/// H-G2 for `prog`.
pub fn gnu_ranlib_usage(prog: &str) -> String {
    format!("{}{GNU_TARGETS}\n", GNU_RANLIB_USAGE.replace("@P@", prog))
}

/// What `--version` prints for `tool` (`ar`, `ranlib`, `llvm-ar` or
/// `llvm-ranlib`): turbolib's own banner, as its other personalities print
/// theirs, in place of the real tool's text (H-G3, H-L3). turbolib behaves
/// like those tools but doesn't claim to be one of them.
pub fn version(tool: &str) -> String {
    let what = if tool.ends_with("ranlib") {
        "an archive indexer"
    } else {
        "an archiver"
    };
    let tool = match tool {
        "ar" | "ranlib" => format!("GNU {tool}"),
        _ => tool.to_owned(),
    };
    format!(
        "turbolib {} (TurboNOP), {what} compatible with {tool}\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// H-L1 (`@S@` is the program's stem).
const LLVM_AR_HELP: &str = "OVERVIEW: LLVM Archiver

USAGE: @S@ [options] [-]<operation>[modifiers] [relpos] [count] <archive> [files]
       @S@ -M [< mri-script]

OPTIONS:
  --format              - archive format to create
    =default            -   default
    =gnu                -   gnu
    =darwin             -   darwin
    =bsd                -   bsd
    =bigarchive         -   big archive (AIX OS)
    =zos                -   zos archive (z/OS OS)
    =coff               -   coff
  --plugin=<string>     - ignored for compatibility
  -h --help             - display this help and exit
  --output              - the directory to extract archive members to
  --rsp-quoting         - quoting style for response files
    =posix              -   posix
    =windows            -   windows
  --thin                - create a thin archive
  --version             - print the version and exit
  -X{32|64|32_64|any}   - object mode (only for AIX OS)
  @<file>               - read options from <file>

OPERATIONS:
  d - delete [files] from the archive
  m - move [files] in the archive
  p - print contents of [files] found in the archive
  q - quick append [files] to the archive
  r - replace or insert [files] into the archive
  s - act as ranlib
  t - display list of files in archive
  x - extract [files] from the archive

MODIFIERS:
  [a] - put [files] after [relpos]
  [b] - put [files] before [relpos] (same as [i])
  [c] - do not warn if archive had to be created
  [D] - use zero for timestamps and uids/gids (default)
  [h] - display this help and exit
  [i] - put [files] before [relpos] (same as [b])
  [l] - ignored for compatibility
  [L] - add archive's contents
  [N] - use instance [count] of name
  [o] - preserve original dates
  [O] - display member offsets
  [P] - use full names when matching (implied for thin archives)
  [s] - create an archive index (cf. ranlib)
  [S] - do not build a symbol table
  [T] - deprecated, use --thin instead
  [u] - update only [files] newer than archive contents
  [U] - use actual timestamps and uids/gids
  [v] - be verbose about actions taken
  [V] - display the version and exit
";

/// H-L2.
const LLVM_RANLIB_HELP: &str = "OVERVIEW: LLVM ranlib

Generate an index for archives

USAGE: @S@ archive...

OPTIONS:
  -h --help             - Display available options
  -V --version          - Display the version of this program
  -D                    - Use zero for timestamps and uids/gids (default)
  -U                    - Use actual timestamps and uids/gids
  -X{32|64|32_64|any}   - Specify which archive symbol tables should be generated if they do not already exist (AIX OS only)
";

/// `llvm-ar`'s help for the program whose stem is `stem`: H-L2 if the stem
/// holds `ranlib`, H-L1 if `ar` (any case), else nothing
/// (`printHelpMessage`).
pub fn llvm_help(stem: &str) -> String {
    let lower = stem.to_ascii_lowercase();
    if lower.contains("ranlib") {
        LLVM_RANLIB_HELP.replace("@S@", stem)
    } else if lower.contains("ar") {
        LLVM_AR_HELP.replace("@S@", stem)
    } else {
        String::new()
    }
}

/// A program name's stem: its file name, without directory or extension
/// (`sys::path::stem`).
pub fn stem(prog: &str) -> &str {
    let file = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
    if file == "." || file == ".." {
        return file;
    }
    match file.rfind('.') {
        None => file,
        Some(i) => &file[..i],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        let u = gnu_ar_usage("ar");
        assert!(u.starts_with("Usage: ar [emulation options] [-]{dmpqrstx}"));
        assert!(u.contains(" emulation options: \n"));
        assert!(u.ends_with("ihex plugin\n"));
        assert!(
            gnu_ranlib_usage("/usr/bin/ranlib")
                .contains("Usage: /usr/bin/ranlib [options] archive\n")
        );
        assert_eq!(stem("/x/y/llvm-ar.exe"), "llvm-ar");
        assert_eq!(stem("llvm-ranlib"), "llvm-ranlib");
        assert!(llvm_help("llvm-ar").contains("USAGE: llvm-ar [options]"));
        assert!(llvm_help("llvm-ranlib").starts_with("OVERVIEW: LLVM ranlib"));
        assert_eq!(llvm_help("frob"), "");
    }
}
