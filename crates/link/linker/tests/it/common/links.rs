//! Links run by the tests, and what they said.

use std::path::{Path, PathBuf};
use turbonop_linker::diagnostic::Diagnostic;
use turbonop_linker::{args, config, link};

/// A scratch directory of its own for test `name`.
pub fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("turbonop-link-rules-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The command line's name for file `name` in `dir`: a relative path (an
/// absolute one starting with `/` would be an option).
pub fn input(dir: &Path, name: &str) -> String {
    let cwd = std::env::current_dir().unwrap();
    let path = dir.join(name);
    // Up from the current directory to what it shares with the path, then
    // down (on Windows, another drive: the path itself, which has no `/`).
    let (mut up, mut rest) = (PathBuf::new(), path.as_path());
    for a in cwd.ancestors() {
        if let Ok(r) = path.strip_prefix(a) {
            rest = r;
            break;
        }
        up.push("..");
    }
    up.join(rest).display().to_string()
}

/// What a link of `words` did.
pub struct Linked {
    /// What it said: of the command line, then of the link.
    pub messages: Vec<Diagnostic>,
    /// The image, if it was written.
    pub image: Option<Vec<u8>>,
    /// Whether a patch relink did it (`/TURBONOP:incremental`'s).
    pub patched: bool,
}

impl Linked {
    pub fn codes(&self, warnings: bool) -> Vec<u32> {
        let all = self.messages.iter();
        all.filter(|m| !m.is_error() == warnings && !m.is_note())
            .map(Diagnostic::number)
            .collect()
    }

    /// The image, or the errors' codes.
    pub fn image_or_errors(self) -> Result<Vec<u8>, Vec<u32>> {
        let errors = self.codes(false);
        match self.image {
            Some(image) if errors.is_empty() => Ok(image),
            _ => Err(errors),
        }
    }

    /// Fails if it warned of anything but `named`: what a test doesn't ask
    /// for, it doesn't get.
    pub fn warning_only(self, named: &[u32]) -> Linked {
        let warned: Vec<String> = (self.messages.iter())
            .filter(|m| !m.is_error() && !m.is_note() && !named.contains(&m.number()))
            .map(Diagnostic::line)
            .collect();
        assert!(
            warned.is_empty(),
            "warnings the test doesn't name: {warned:#?}"
        );
        self
    }
}

/// Links `words` (a command line) in `dir` to `name` there, as the program
/// does: an error of the command line's is the end of it.
pub fn link_to(dir: &Path, words: &[&str], name: &str) -> Linked {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            (*w).to_owned()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    let mut messages: Vec<Diagnostic> = diags
        .iter()
        .filter_map(config::OptionProblem::message)
        .collect();
    if messages
        .iter()
        .any(turbonop_linker::diagnostic::Diagnostic::is_error)
    {
        return Linked {
            messages,
            image: None,
            patched: false,
        };
    }
    let out = dir.join(name);
    config.out = Some(out.clone());
    let outcome = link::link(config);
    messages.extend(outcome.diagnostics);
    Linked {
        messages,
        image: outcome.written.then(|| std::fs::read(out).unwrap()),
        patched: outcome.times.iter().any(|t| t.0 == "patch"),
    }
}

/// Links `words` in `dir`: the image's bytes, or the errors' codes. It
/// mustn't warn ([`run_warning`], [`run_with_warnings`]).
pub fn run(dir: &Path, words: &[&str]) -> Result<Vec<u8>, Vec<u32>> {
    run_warning(&[], dir, words)
}

/// [`run`], for links that may warn of `named`, whatever else the test is
/// about.
pub fn run_warning(named: &[u32], dir: &Path, words: &[&str]) -> Result<Vec<u8>, Vec<u32>> {
    link_to(dir, words, "out.img")
        .warning_only(named)
        .image_or_errors()
}

/// Links `words` in `dir`: the image (or the errors' codes), and the
/// warnings' codes.
pub fn run_with_warnings(dir: &Path, words: &[&str]) -> (Result<Vec<u8>, Vec<u32>>, Vec<u32>) {
    let linked = link_to(dir, words, "out.img");
    let warnings = linked.codes(true);
    (linked.image_or_errors(), warnings)
}

/// Links `words` in `dir` (to `dir/out.img`, or `dir/out.dll` with
/// `/DLL`): its output's lines, as link.exe would write them.
pub fn output_lines(dir: &Path, words: &[&str]) -> Vec<String> {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            (*w).to_owned()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    let mut messages: Vec<Diagnostic> = diags
        .iter()
        .filter_map(config::OptionProblem::message)
        .collect();
    if messages.iter().all(|m| !m.is_error()) {
        let name = if config.dll { "out.dll" } else { "out.img" };
        config.out = Some(PathBuf::from(input(dir, name)));
        messages.extend(link::link(config).diagnostics);
    }
    messages.iter().map(Diagnostic::line).collect()
}

/// Links `words` (options as given; other words inputs, named as [`input`]
/// names them): the outcome, with a repro case's lines.
pub fn link_outcome(dir: &Path, words: &[String]) -> link::Outcome {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            w.clone()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let config = config::parse(&words, &mut diags);
    assert!(diags.is_empty(), "{diags:?}");
    link::link(config)
}

/// `link.rsp`'s lines, from its bytes: UTF-16LE with a byte-order mark,
/// each argument quoted on a line ending CR LF (link.exe's form, checked
/// whole).
#[cfg(windows)]
pub fn response_lines(bytes: &[u8]) -> Vec<String> {
    assert_eq!(bytes[..2], [0xFF, 0xFE], "a byte-order mark");
    let units: Vec<u16> = bytes[2..]
        .chunks(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    let text = String::from_utf16(&units).unwrap();
    let lines: Vec<String> = text
        .strip_suffix("\r\n")
        .unwrap()
        .split("\r\n")
        .map(|l| {
            l.strip_prefix('"')
                .and_then(|l| l.strip_suffix('"'))
                .unwrap_or_else(|| panic!("quoted: {l}"))
                .to_owned()
        })
        .collect();
    let mut again = vec![0xFF, 0xFE];
    for u in lines
        .iter()
        .map(|l| format!("\"{l}\"\r\n"))
        .collect::<String>()
        .encode_utf16()
    {
        again.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(again, bytes);
    lines
}

/// Links `words` in `dir` in a process of its own, without errors: whether
/// a patch relink did it.
pub fn patched_apart(dir: &Path, words: &[&str]) -> bool {
    let said = linked_apart(dir, words);
    assert!(said.contains("errors=[]"), "{said}");
    assert!(said.contains("warnings=[]"), "{said}");
    said.contains("patch=true")
}

/// Links `words` in `dir` in a process of its own: what it said (its
/// errors' codes too, `errors=[...]`).
pub fn linked_apart(dir: &Path, words: &[&str]) -> String {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "relink::link_in_a_process_of_its_own",
            "--ignored",
            "--nocapture",
        ])
        .env("TURBONOP_RULES_DIR", dir)
        .env("TURBONOP_RULES_WORDS", words.join("\n"))
        .output()
        .unwrap();
    // (Its errors too: why a relink wasn't a patch, say.)
    String::from_utf8_lossy(&[child.stdout, child.stderr].concat()).into_owned()
}

/// [`debug_link`]'s words in the incremental layout, nothing unreferenced
/// left out.
pub fn incremental_link<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut all = debug_link(&["/OPT:NOREF", "/TURBONOP:incremental"]);
    all.extend_from_slice(words);
    all
}

/// `bytes` written to `path`, as a file of ten seconds ago: one whose time
/// a relink trusts.
pub fn write_aged(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(then)
        .unwrap();
}

/// Links `words` in `dir`: the codes of what it says, errors and warnings,
/// in order, and the image if one was made.
pub fn said(dir: &Path, words: &[&str]) -> (Vec<u32>, Option<Vec<u8>>) {
    let (image, warnings) = run_with_warnings(dir, words);
    match image {
        Ok(image) => (warnings, Some(image)),
        Err(errors) => (warnings.into_iter().chain(errors).collect(), None),
    }
}

/// Writes `objects` in `dir`.
pub fn write_all(dir: &Path, objects: &[(&str, Vec<u8>)]) {
    for (name, bytes) in objects {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

pub const START: [&str; 3] = ["/NODEFAULTLIB", "/ENTRY:start", "/SUBSYSTEM:CONSOLE"];

/// Links `inputs` with [`START`].
pub fn started(dir: &Path, inputs: &[&str]) -> (Vec<u32>, Option<Vec<u8>>) {
    said(dir, &[&START[..], inputs].concat())
}

/// `words`, a link to a console image with a PDB whose entry is `main`,
/// without libraries.
pub fn debug_link<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut all = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
    ];
    all.extend_from_slice(words);
    all
}

/// The diagnostics' lines, without what `/MERGE` says of attributes.
pub fn lines_but_merges(dir: &Path, words: &[&str]) -> Vec<String> {
    let mut lines = output_lines(dir, words);
    lines.retain(|l| !l.contains("LNK4254"));
    lines
}
