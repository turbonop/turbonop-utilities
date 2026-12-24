//! Members of static libraries (`.lib`, `.a`, `.rlib`).

use std::borrow::Cow;
use std::io;
use std::path::Path;

use turbonop_archive::{Archive, Member};

/// How many names an error lists.
const LISTED: usize = 8;

/// The data of the member that `name` names, of the library `data`, which
/// is the file at `path`, if it is one.
pub(crate) fn read<'a>(
    data: &'a [u8],
    path: Option<&Path>,
    name: &str,
) -> io::Result<Cow<'a, [u8]>> {
    let library = Archive::parse(data)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let member = find(&library, name)?;
    if !library.is_thin() {
        return Ok(Cow::Borrowed(member.data));
    }
    let library = path.and_then(Path::to_str).ok_or_else(|| {
        let what = "a thin library in an archive: where its files are isn't known";
        io::Error::new(io::ErrorKind::InvalidData, what)
    })?;
    let file = Archive::thin_member_path(library, &member.name);
    let read = std::fs::read(&file);
    let bytes = read.map_err(|e| io::Error::new(e.kind(), format!("{file}: {e}")))?;
    // (A member of another library, which its own names.)
    match member.origin {
        None => Ok(Cow::Owned(bytes)),
        Some(offset) => {
            let found = Archive::parse(&bytes)
                .ok()
                .and_then(|a| a.member_at_offset(offset).map(|m| m.data.to_vec()));
            found.map(Cow::Owned).ok_or_else(|| {
                let what = format!("{file} has no member at {offset:#x}");
                io::Error::new(io::ErrorKind::InvalidData, what)
            })
        }
    }
}

/// The member that `name` names: the one of that name; else the one whose
/// file name it is; with `#n` after it, the `n`th of several.
fn find<'a>(library: &Archive<'a>, name: &str) -> io::Result<Member<'a>> {
    let missing = |what: String| io::Error::new(io::ErrorKind::NotFound, what);
    if let Some(member) = one(library, name)? {
        return Ok(member);
    }
    if let Some((base, number)) = name.rsplit_once('#')
        && let Ok(number) = number.parse::<usize>()
        && number > 0
    {
        let named = matching(library, base);
        let count = named.len();
        if let Some(member) = named.into_iter().nth(number - 1) {
            return Ok(member);
        }
        if count > 0 {
            let what = format!("the library has {count} members {base}, not {number}");
            return Err(missing(what));
        }
    }
    Err(missing(format!("the library has no member {name}")))
}

/// The only member that `name` names, if there is one.
fn one<'a>(library: &Archive<'a>, name: &str) -> io::Result<Option<Member<'a>>> {
    let mut named = matching(library, name);
    if named.len() <= 1 {
        return Ok(named.pop());
    }
    let count = named.len();
    // By their whole names, if those tell them apart.
    let mut whole: Vec<String> = named.iter().map(|m| slashed(&m.name)).collect();
    whole.sort_unstable();
    whole.dedup();
    let choices: Vec<String> = if whole.len() == count {
        whole
    } else {
        (1..=count).map(|n| format!("{name}#{n}")).collect()
    };
    let more = if count > LISTED { ", ..." } else { "" };
    let choices = choices[..count.min(LISTED)].join(", ");
    let what = format!("the library has {count} members {name}: give one of {choices}{more}");
    Err(io::Error::new(io::ErrorKind::InvalidInput, what))
}

/// The members of that name; if there are none, those of that file name.
fn matching<'a>(library: &Archive<'a>, name: &str) -> Vec<Member<'a>> {
    let name = slashed(name.as_bytes());
    let mut whole = Vec::new();
    let mut last = Vec::new();
    for member in library.files() {
        let own = slashed(&member.name);
        if own == name {
            whole.push(member);
        } else if own.rsplit('/').next() == Some(name.as_str()) {
            last.push(member);
        }
    }
    if whole.is_empty() { last } else { whole }
}

/// A member's name with `/` for every separator: `lib.exe` names objects
/// by the paths it was given.
fn slashed(name: &[u8]) -> String {
    String::from_utf8_lossy(name).replace('\\', "/")
}
