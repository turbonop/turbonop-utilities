//! What turbonop-lib prints for help, usage errors, and its version as `ar`,
//! `ranlib`, `llvm-ar`, and `llvm-ranlib`: its own texts, in their places
//! (docs/clean-room/ar-commands.md, C8 to C12). turbonop-lib behaves like those
//! tools but doesn't claim to be one of them, and doesn't reproduce their
//! texts.

/// Help and usage errors for `ar` (`@P@` is the program's name).
const AR_HELP: &str =
    "Usage: @P@ [-]<operation>[modifiers] [options] [member] [count] archive [file...]
       @P@ -M [< script]
Makes, changes, and reads static libraries, as GNU ar does (turbonop-lib's ar).

Operations (exactly one):
  d       delete the files' members
  m       move the files' members (to the end, or as a, b, or i say)
  p       print the members' contents (all, or the files')
  q       append the files, whether or not the archive has them already
  r       replace the files' members, adding those it lacks
  s       write the archive's symbol index (as ranlib does)
  t       list the members (all, or the files')
  x       extract the members (all, or the files')

Modifiers:
  a       put new members after the one named by member
  b, i    put new members before the one named by member
  c       create the archive without saying so
  D       zero dates, owners, and groups (the default)
  U       keep the files' dates, owners, and groups
  f       truncate long member names
  l       record the next argument's text in __.LIBDEP
  N       act on the count-th member of a name
  o       extract with the members' dates
  O       list each member's offset in the archive
  P       match members by their full paths
  s       write a symbol index
  S       write no symbol index
  T       make a thin archive (as --thin)
  u       replace only members older than their files
  v       say what is done
  V       print the version

Options:
  --thin                  make a thin archive: paths to the files, not copies
  --output=DIR            extract into DIR
  --record-libdeps=TEXT   record TEXT in __.LIBDEP (as l)
  --target=NAME           accepted if GNU ar knows NAME; otherwise an error
  --plugin NAME           accepted and ignored
  @FILE                   read more arguments from FILE
  -h, --help              print this help
  --version               print the version

turbonop-lib's own options (--compact, --fold, -j N, and the others) may come
anywhere before a --.
";

/// Help and usage errors for `ranlib`.
const RANLIB_HELP: &str = "Usage: @P@ [options] archive...
Writes each archive's symbol index, as GNU ranlib does (turbonop-lib's ranlib).

Options:
  -D                      zero the index's date (the default)
  -U                      give the index a real date, not zero
  -t                      update the index's date
  --plugin NAME           accepted and ignored
  @FILE                   read more arguments from FILE
  -h, --help              print this help
  -v, -V, --version       print the version
";

/// What follows `ar`'s and `ranlib`'s help (but not their usage errors).
pub const REPORT_BUGS: &str =
    "Report bugs to <https://github.com/turbonop/turbonop-utilities/issues>\n";

/// Help for `llvm-ar` (`@S@` is the program's stem).
const LLVM_AR_HELP: &str =
    "Usage: @S@ [options] [-]<operation>[modifiers] [relpos] [count] archive [file...]
       @S@ -M [< script]
Makes, changes, and reads static libraries, as llvm-ar does (turbonop-lib's llvm-ar).

Operations (exactly one):
  d       delete the files' members
  m       move the files' members (to the end, or as a, b, or i say)
  p       print the members' contents (all, or the files')
  q       append the files, whether or not the archive has them already
  r       replace the files' members, adding those it lacks
  s       write the archive's symbol index (as ranlib does)
  t       list the members (all, or the files')
  x       extract the members (all, or the files')

Modifiers:
  a       put new members after relpos
  b, i    put new members before relpos
  c       create the archive without a warning
  D       zero dates, owners, and groups (the default)
  U       keep the files' dates, owners, and groups
  h       print this help
  l       accepted and ignored
  L       with q, add an archive's members rather than the archive
  N       act on the count-th member of a name
  o       extract with the members' dates
  O       list each member's offset in the archive
  P       match members by their full paths (always, in thin archives)
  s       write a symbol index
  S       write no symbol index
  T       make a thin archive (as --thin)
  u       replace only members older than their files
  v       say what is done
  V       print the version

Options:
  --format=FORMAT         a new archive's format: default, gnu, bsd, darwin, coff
  --thin                  make a thin archive: paths to the files, not copies
  --output=DIR            extract into DIR
  --rsp-quoting=STYLE     response files' quoting: posix or windows
  --plugin=NAME           accepted and ignored
  @FILE                   read more arguments from FILE
  -h, --help              print this help
  --version               print the version

turbonop-lib's own options (--compact, --fold, -j N, and the others) may come
anywhere before a --.
";

/// Help for `llvm-ranlib`.
const LLVM_RANLIB_HELP: &str = "Usage: @S@ [options] archive...
Writes each archive's symbol index, as llvm-ranlib does (turbonop-lib's llvm-ranlib).

Options:
  -D                      zero dates, owners, and groups (the default)
  -U                      keep the members' dates, owners, and groups
  @FILE                   read more arguments from FILE
  -h, --help              print this help
  -V, --version           print the version
";

/// `ar`'s help, which its usage errors also print, for `prog`.
pub fn gnu_ar_usage(prog: &str) -> String {
    AR_HELP.replace("@P@", prog)
}

/// `ranlib`'s help, which its usage errors also print, for `prog`.
pub fn gnu_ranlib_usage(prog: &str) -> String {
    RANLIB_HELP.replace("@P@", prog)
}

/// What `--version` prints for `tool` (`ar`, `ranlib`, `llvm-ar` or
/// `llvm-ranlib`): turbonop-lib's own banner, as its other personalities print
/// theirs.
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
        "turbonop-lib {} (TurboNOP), {what} compatible with {tool}\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// The help for the LLVM-style program whose stem is `stem`: `llvm-ranlib`'s
/// if the stem holds `ranlib`, `llvm-ar`'s if `ar` (any case), else nothing
/// (C11, C12).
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
        assert!(u.starts_with("Usage: ar [-]<operation>[modifiers]"));
        assert!(u.contains("\n       ar -M [< script]\n"));
        assert!(
            gnu_ranlib_usage("/usr/bin/ranlib")
                .starts_with("Usage: /usr/bin/ranlib [options] archive...\n")
        );
        assert_eq!(stem("/x/y/llvm-ar.exe"), "llvm-ar");
        assert_eq!(stem("llvm-ranlib"), "llvm-ranlib");
        assert!(llvm_help("llvm-ar").starts_with("Usage: llvm-ar [options]"));
        assert!(llvm_help("llvm-ranlib").starts_with("Usage: llvm-ranlib [options] archive...\n"));
        assert_eq!(llvm_help("frob"), "");
        // None of the real tools' texts.
        for t in [
            gnu_ar_usage("ar"),
            gnu_ranlib_usage("ranlib"),
            llvm_help("llvm-ar"),
            llvm_help("llvm-ranlib"),
            version("ar"),
            version("llvm-ar"),
        ] {
            for theirs in [
                "Free Software",
                "General Public",
                "sourceware",
                "OVERVIEW: LLVM",
                "emulation options",
            ] {
                assert!(!t.contains(theirs), "{theirs}");
            }
        }
    }
}
