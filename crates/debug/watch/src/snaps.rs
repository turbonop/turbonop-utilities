//! What Windows' loader says to a debugger of what it does ("loader snaps"),
//! read by its shape: which of the loader's functions says it, of what kind it
//! is, the names it quotes, and the numbers. Its wording, which isn't
//! documented and has changed from one Windows to another, isn't relied on.
//!
//! ```text
//! <pid>:<tid> @ <ticks> - <function> - <kind>: <what>
//! ```

/// Something the loader said that matters here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Said {
    /// It begins to load a library, by this name.
    Loading {
        name: String,
        /// Whether this is what programs call, and not a step of it (which
        /// delay loading begins with).
        outermost: bool,
    },
    /// It has loaded the library it began to last, or not: a status.
    Returned { status: u32, outermost: bool },
    /// A library that `parent` needs can't be loaded. (No parent: it is what
    /// was asked for.)
    Unable {
        name: String,
        parent: Option<String>,
        status: Option<u32>,
    },
    /// The library at `base` has no symbol of this name.
    NotIn { symbol: String, base: u64 },
    /// A symbol wasn't found: one that `importer`'s file names, or that code
    /// looked up.
    NoSymbol {
        symbol: String,
        importer: Option<String>,
    },
    /// The initializer of the library at this path failed.
    InitializerFailed(String),
    /// Something else.
    Other,
}

/// What `text`, a string that a process gave its debugger, says, if it is of
/// its loader.
pub(crate) fn read(text: &str) -> Option<Said> {
    let text = text.trim_end_matches(['\r', '\n']);
    let (head, rest) = text.split_once(" - ")?;
    let (ids, ticks) = head.split_once(" @ ")?;
    let (pid, tid) = ids.split_once(':')?;
    let hexadecimal = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit());
    if !hexadecimal(pid) || !hexadecimal(tid) || !hexadecimal(ticks) {
        return None;
    }
    let (function, rest) = rest.split_once(" - ")?;
    if !function.starts_with("Ldr") {
        return None;
    }
    let (kind, what) = rest.split_once(": ")?;
    Some(said(function, kind, what).unwrap_or(Said::Other))
}

fn said(function: &str, kind: &str, what: &str) -> Option<Said> {
    let failed = matches!(kind, "ERROR" | "WARNING");
    // (Each function that loads says what it does twice: labelled, `DLL name:
    // x`, and not. The first will do.)
    let outermost = function == "LdrLoadDll";
    let loads = outermost || function == "LdrpLoadDllInternal";
    Some(match kind {
        "ENTER" if loads => {
            let (_, name) = what.split_once(": ")?;
            // (Older ones go on with the path that is searched.)
            let name = name.split(" DLL path: ").next().unwrap_or(name).trim();
            Said::Loading {
                name: name.to_string(),
                outermost,
            }
        }
        "RETURN" if loads => {
            let (_, status) = what.split_once(": ")?;
            Said::Returned {
                status: numbers(status).next()?.try_into().ok()?,
                outermost,
            }
        }
        _ if !failed => return None,
        _ => {
            let mut quoted = what.split('"').skip(1).step_by(2);
            let named = |t: &str| (!matches!(t, "" | "(null)" | "Unknown")).then(|| t.to_string());
            match function {
                "LdrpProcessWork" => Said::Unable {
                    name: named(quoted.next()?)?,
                    parent: quoted.next().and_then(named),
                    status: numbers(what).last().and_then(|n| n.try_into().ok()),
                },
                "LdrpNameToOrdinal" => Said::NotIn {
                    symbol: named(quoted.next()?)?,
                    base: numbers(what).last()?,
                },
                "LdrpReportError" => Said::NoSymbol {
                    symbol: named(quoted.next()?)?,
                    importer: quoted.next().and_then(named),
                },
                "LdrpInitializeNode" => Said::InitializerFailed(named(quoted.last()?)?),
                _ => return None,
            }
        }
    })
}

/// The numbers written `0x...` in `text`, but for those it quotes.
fn numbers(text: &str) -> impl Iterator<Item = u64> + '_ {
    text.split('"').step_by(2).flat_map(|part| {
        part.split("0x").skip(1).filter_map(|t| {
            let end = t
                .bytes()
                .position(|b| !b.is_ascii_hexdigit())
                .unwrap_or(t.len());
            u64::from_str_radix(&t[..end], 16).ok()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(rest: &str) -> Option<Said> {
        read(&format!("1a2b:3c4d @ 0123456789 - {rest}\n"))
    }

    /// Each kind, in words that aren't Windows': only its shape is read.
    #[test]
    fn by_its_shape() {
        let loading = |name: &str, outermost| {
            Some(Said::Loading {
                name: name.into(),
                outermost,
            })
        };
        assert_eq!(
            of("LdrLoadDll - ENTER: which: a b.dll"),
            loading("a b.dll", true)
        );
        assert_eq!(
            of("LdrpLoadDllInternal - ENTER: which: C:\\x\\a.dll DLL path: C:\\y"),
            loading("C:\\x\\a.dll", false)
        );
        // (The same again, without its label.)
        assert_eq!(of("LdrLoadDll - ENTER: C:\\x\\a.dll"), Some(Said::Other));
        assert_eq!(
            of("LdrLoadDll - RETURN: gave: 0xc0000135"),
            Some(Said::Returned {
                status: 0xc000_0135,
                outermost: true
            })
        );
        let unable = |parent: Option<&str>| {
            Some(Said::Unable {
                name: "gone.dll".into(),
                parent: parent.map(str::to_string),
                status: Some(0xc000_0135),
            })
        };
        assert_eq!(
            of("LdrpProcessWork - ERROR: no \"gone.dll\", for \"(null)\", 0xc0000135"),
            unable(None)
        );
        assert_eq!(
            of("LdrpProcessWork - ERROR: no \"gone.dll\", for \"C:\\0x1.dll\", 0xc0000135"),
            unable(Some("C:\\0x1.dll"))
        );
        assert_eq!(
            of("LdrpNameToOrdinal - WARNING: no \"f\" in 0x00007FF600010000."),
            Some(Said::NotIn {
                symbol: "f".into(),
                base: 0x7ff6_0001_0000
            })
        );
        assert_eq!(
            of("LdrpReportError - WARNING: no \"f\" of \"Unknown\", 0xc0000139."),
            Some(Said::NoSymbol {
                symbol: "f".into(),
                importer: None
            })
        );
        assert_eq!(
            of("LdrpInitializeNode - ERROR: 00007FF600011000 of \"C:\\a.dll\" didn't"),
            Some(Said::InitializerFailed("C:\\a.dll".into()))
        );
        assert_eq!(
            of("LdrpInitializeNode - INFO: runs 0 of \"C:\\a.dll\""),
            Some(Said::Other)
        );
    }

    /// A program's own strings, and messages cut short or without what is
    /// looked for, are nothing; and none panics.
    #[test]
    fn what_is_not_the_loaders() {
        for text in [
            "",
            "hello",
            "a - b - c: d",
            "1:2 @ 3 - Mine - ENTER: DLL name: x",
            "1:2 @ x - LdrLoadDll - ENTER: DLL name: x",
            "1:2 @ 3 - LdrLoadDll",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
        for rest in [
            "LdrLoadDll - RETURN: gave: nothing",
            "LdrLoadDll - RETURN: gave: 0x1ffffffff",
            "LdrpProcessWork - ERROR: ",
            "LdrpProcessWork - ERROR: \"",
            "LdrpNameToOrdinal - WARNING: \"f\"",
            "LdrpReportError - ERROR: \"\"",
            "LdrpInitializeNode - ERROR: nothing",
        ] {
            assert_eq!(of(rest), Some(Said::Other), "{rest}");
        }
        let whole = "1:2 @ 3 - LdrpProcessWork - ERROR: \"\u{e9}\" \"b\" 0x\u{e9}";
        for (end, _) in whole.char_indices() {
            let _ = read(&whole[..end]);
        }
    }
}
