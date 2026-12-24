//! glibc's log of what its loader does (`LD_DEBUG=files,libs`, as `ld.so`'s
//! manual has it), a line for each thing, after the process's ID and a tab.
//! What each line looks like was seen with programs of our own (glibc 2.43).

use std::path::{Path, PathBuf};

use crate::{Asker, Event, Events, How, Loaded};

/// What the log says.
#[derive(Default)]
pub(crate) struct Read {
    pub(crate) events: Events,
    /// Whether the loader is known to have let the program begin.
    pub(crate) begun: bool,
}

/// A library asked for, of which it isn't known yet what came.
struct Asked {
    name: String,
    by: PathBuf,
    how: How,
    /// The last file tried, and whether it was no good.
    tried: Option<(String, bool)>,
}

/// Reads `log`. A relative path in it is from `directory`, where the program
/// was started.
pub(crate) fn read(log: &str, directory: &Path) -> Read {
    let mut out = Read::default();
    let mut asked: Option<Asked> = None;
    // (Of the last library, whose address the next line has.)
    let mut last: Option<Loaded> = None;
    let place = |text: &str| {
        // (With no `/`, it is a name, not a path.)
        if text.contains('/') {
            directory.join(text.strip_prefix("./").unwrap_or(text))
        } else {
            PathBuf::from(text)
        }
    };
    for line in log.lines() {
        let Some((_, line)) = line.split_once('\t') else {
            continue;
        };
        if let Some(mut loaded) = last.take() {
            loaded.base = line
                .split_once("base: 0x")
                .and_then(|(_, t)| t.split_whitespace().next())
                .and_then(|t| u64::from_str_radix(t, 16).ok());
            out.events.push(Event::Loaded(loaded));
        }
        if let Some((name, what)) = line
            .strip_prefix("file=")
            .and_then(|rest| rest.split_once("];  "))
        {
            let name = unnumbered(name);
            let wanted = [
                ("needed by ", How::Linked),
                ("dynamically loaded by ", How::Name),
            ];
            if let Some((by, how)) = wanted
                .into_iter()
                .find_map(|(t, how)| Some((what.strip_prefix(t)?, how)))
            {
                failed(asked.take(), &mut out.events);
                out.begun |= how == How::Name;
                asked = Some(Asked {
                    name: name.to_string(),
                    by: place(unnumbered(by.trim_end_matches(']'))),
                    how,
                    tried: None,
                });
            } else if what.starts_with("generating link map") {
                let asked = asked.take();
                let tried = asked.as_ref().and_then(|a| a.tried.as_ref());
                last = Some(Loaded {
                    path: place(tried.map_or(name, |t| &t.0)),
                    base: None,
                    how: asked.as_ref().map_or(How::Unknown, |a| a.how),
                    by: asked.map(|a| asker(a.by)),
                    during: None,
                });
            } else if what.starts_with("destroying link map") {
                out.events.push(Event::Unloaded(place(name)));
            }
        } else if let Some(path) = line.trim_start().strip_prefix("trying file=") {
            if let Some(a) = &mut asked {
                a.tried = Some((path.to_string(), false));
            }
        } else if line.starts_with("    (") {
            if let Some(t) = asked.as_mut().and_then(|a| a.tried.as_mut()) {
                t.1 = true;
            }
        } else if line.starts_with("opening file=") {
            // (One that was loaded already, by another name.)
            asked = None;
        } else if line.starts_with("calling init: ") {
            failed(asked.take(), &mut out.events);
        } else if line.starts_with("transferring control: ") {
            failed(asked.take(), &mut out.events);
            out.begun = true;
        } else if let Some((object, what)) = line.split_once(": error: ")
            && let Some((_, symbol)) = what.split_once("undefined symbol: ")
        {
            let symbol = symbol
                .strip_suffix(" (fatal)")
                .or_else(|| symbol.strip_suffix(" (continued)"))
                .unwrap_or(symbol);
            out.events.push(Event::LookupFailed {
                symbol: symbol.to_string(),
                library: Some(object.rsplit('/').next().unwrap_or(object).to_string()),
                by: None,
            });
        }
    }
    if let Some(loaded) = last {
        out.events.push(Event::Loaded(loaded));
    }
    failed(asked, &mut out.events);
    out
}

/// `name [0]`, or `name [0`, without its namespace's number.
fn unnumbered(text: &str) -> &str {
    text.rsplit_once(" [").map_or(text, |(name, _)| name)
}

fn asker(module: PathBuf) -> Asker {
    Asker {
        module,
        rva: None,
        certain: true,
    }
}

/// Notes a library asked for that nothing came of.
fn failed(asked: Option<Asked>, events: &mut Events) {
    let Some(asked) = asked else { return };
    let why = match &asked.tried {
        Some((path, false)) => Some(format!("{path} is there, but wasn't loaded")),
        Some((_, true)) => Some("not found".to_string()),
        // (A path, not a name to look for: whether the file is there isn't
        // said.)
        None => None,
    };
    events.push(Event::LoadFailed {
        name: asked.name,
        by: Some(asker(asked.by)),
        why,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "
file=libone.so [0];  needed by ./run [0]
find library=libone.so [0]; searching
 search path=/x:/y\t\t(RUNPATH from file ./run)
  trying file=/x/libone.so
    (no such file)
  trying file=/y/libone.so

file=libone.so [0];  generating link map
  dynamic: 0x00007dae469f5e28  base: 0x00007dae469f2000   size: 0x0000000000004010
    entry: 0x00007dae469f2000  phdr: 0x00007dae469f2040  phnum:                  9

calling init: /y/libone.so
transferring control: ./run
file=./libtwo.so [0];  dynamically loaded by /y/libone.so [0]
file=./libtwo.so [0];  generating link map
  dynamic: 0x00007dae469f0e28  base: 0x00007dae469ed000   size: 0x0000000000004010
opening file=./libtwo.so [0]; direct_opencount=1
file=./text.so [0];  dynamically loaded by ./run [0]
file=text.so [0];  dynamically loaded by ./run [0]
find library=text.so [0]; searching
  trying file=/y/text.so
file=liblink.so [0];  dynamically loaded by ./run [0]
find library=liblink.so [0]; searching
  trying file=/y/liblink.so
opening file=/y/libone.so [0]; direct_opencount=2
./libtwo.so: error: symbol lookup error: undefined symbol: no_v, version V1 (fatal)
file=./libtwo.so [0];  destroying link map
file=libgone.so [0];  dynamically loaded by ./run [0]
  trying file=/y/libgone.so
    (no such file)
";

    fn log() -> String {
        LOG.lines()
            .map(|l| format!("      713:\t{l}\n"))
            .collect::<String>()
    }

    #[test]
    fn each_line() {
        let read = read(&log(), Path::new("/d"));
        assert!(read.begun && !read.events.more);
        let by = |m: &str| Some(asker(m.into()));
        let failed = |name: &str, why: Option<&str>| Event::LoadFailed {
            name: name.into(),
            by: by("/d/run"),
            why: why.map(str::to_string),
        };
        let loaded = |path: &str, base, how, from| {
            Event::Loaded(Loaded {
                path: path.into(),
                base: Some(base),
                how,
                by: by(from),
                during: None,
            })
        };
        let expected = [
            loaded("/y/libone.so", 0x7dae_469f_2000, How::Linked, "/d/run"),
            loaded("/d/libtwo.so", 0x7dae_469e_d000, How::Name, "/y/libone.so"),
            failed("./text.so", None),
            failed("text.so", Some("/y/text.so is there, but wasn't loaded")),
            Event::LookupFailed {
                symbol: "no_v, version V1".into(),
                library: Some("libtwo.so".into()),
                by: None,
            },
            Event::Unloaded("/d/libtwo.so".into()),
            failed("libgone.so", Some("not found")),
        ];
        // (Joined paths are compared by their parts, on every platform.)
        assert_eq!(read.events.list, expected);
    }

    /// Cut short anywhere, it is read as far as it goes.
    #[test]
    fn cut_short() {
        let log = log();
        for end in 0..log.len() {
            let cut = read(&log[..end], Path::new("/d"));
            assert!(cut.events.list.len() <= 8);
        }
    }
}
