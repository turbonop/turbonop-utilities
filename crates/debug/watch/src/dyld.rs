//! What dyld prints of what it loads (`DYLD_PRINT_LIBRARIES`, as its manual
//! has it): a line for each library, `dyld[<pid>]: <<uuid>> <path>`, or, of
//! older ones, `dyld: loaded: <<uuid>> <path>`. (By its manual and what is
//! published of its output: not run by whoever wrote this.)

use std::path::Path;

use crate::{Event, Events, How, Loaded};

/// Reads `log`, of `program`.
pub(crate) fn read(log: &str, program: &Path) -> Events {
    let mut events = Events::default();
    for line in log.lines() {
        if !line.starts_with("dyld") {
            continue;
        }
        let Some((_, rest)) = line.split_once(": ") else {
            continue;
        };
        let rest = rest.strip_prefix("loaded: ").unwrap_or(rest);
        let path = match rest.strip_prefix('<') {
            Some(rest) => match rest.split_once("> ") {
                Some((_, path)) => path,
                None => continue,
            },
            None => rest,
        };
        let path = path.trim_end();
        if path.starts_with('/') && Path::new(path) != program {
            events.push(Event::Loaded(Loaded {
                path: path.into(),
                base: None,
                how: How::Unknown,
                by: None,
                during: None,
            }));
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_line() {
        let log = "dyld[41]: <0A1B> /x/run\n\
                   dyld[41]: <0A1C> /usr/lib/lib a.dylib\n\
                   dyld: loaded: <0A1D> /b.dylib\n\
                   dyld: loaded: /c.dylib\n\
                   dyld[41]: <0A1E\n\
                   dyld[41]: something else\n\
                   mine: /d.dylib\n";
        let read = read(log, Path::new("/x/run"));
        let paths: Vec<_> = read
            .list
            .iter()
            .map(|e| match e {
                Event::Loaded(l) => l.path.to_str().unwrap(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(paths, ["/usr/lib/lib a.dylib", "/b.dylib", "/c.dylib"]);
    }
}
