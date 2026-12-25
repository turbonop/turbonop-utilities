//! Where the symbols a report names are.

use std::collections::HashMap;

use serde::Serialize;
use turbonop_image::{Format, ImageView as _};
use turbonop_program::maps::{Counting, Files};
use turbonop_size::sources::Source;

use super::{DataSource, Images, Noted, Reader};
use crate::{Address, Error, Session};

/// Where each symbol is, as a report names them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Addresses {
    /// Them, a name once, in the order of their (first) addresses.
    pub names: Vec<NameAddresses>,
}

/// Where the symbols of a name are.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NameAddresses {
    /// The name.
    pub name: String,
    /// Where each symbol of that name begins (several statics may share
    /// one), the lowest first.
    pub addresses: Vec<Address>,
}

/// The addresses of an image's symbols, by the names that those of
/// `sources` that name symbols give them (the `symbols` source's, if none
/// does). A report counts more as a symbol's than what is at its address
/// (its name's bytes, say, or its unwind information): only that is here.
///
/// # Errors
///
/// (An object's symbols have no addresses yet: none is listed.) If the file
/// or its debug information can't be read; or `session` was cancelled.
pub fn addresses(
    session: &Session,
    images: &Images<'_>,
    sources: &[DataSource],
) -> Result<Noted<Addresses>, Error> {
    let mut sources: Vec<DataSource> = sources
        .iter()
        .filter(|s| s.source.is_symbols() && s.custom.is_none())
        .cloned()
        .collect();
    if sources.is_empty() {
        sources.push(Source::Symbols.into());
    }
    let files = images.image;
    let opened = session.open_or_infer(files.image, files.debug)?;
    let program = opened.program()?;
    let symbols = program.symbols()?;
    // (As the names are the same whether stripped or not.)
    let whole = Images {
        counting: Counting::default(),
        ..*images
    };
    let mut reader = Reader::new(session, &whole);
    let maps = reader.maps(&Files { map: None, ..files }, &sources)?;
    // (A WebAssembly module's bytes are labeled by where they are in the
    // file: its code has no addresses in its memory.)
    let module = program.image.format() == Format::Wasm;
    let mut names: Vec<NameAddresses> = Vec::new();
    let mut index = HashMap::new();
    // The range the last symbol was in, and where that one was, by source.
    let mut last = vec![None; maps.sources.len()];
    for symbol in symbols {
        let at = match module {
            true => program.image.address_to_offset(symbol.addr),
            false => Some(symbol.addr),
        };
        let Some(at) = at else { continue };
        for ((_, map), last) in maps.sources.iter().zip(&mut last) {
            let map = if module { &map.file } else { &map.vm };
            let Some(range) = map.get(at) else {
                continue;
            };
            // Not what is only within a symbol: a label in a function. (A
            // module's function has its body's size before it, which is
            // labeled as its: it is the first in its range.)
            if last.is_none_or(|(start, _)| start != range.start) {
                *last = Some((range.start, at));
            }
            let begins = range.start == at || module && *last == Some((range.start, at));
            if !begins {
                continue;
            }
            let name = maps.labels.name(range.label);
            if name.starts_with('[') {
                continue;
            }
            let i = *index.entry(range.label).or_insert_with(|| {
                names.push(NameAddresses {
                    name: name.to_string(),
                    addresses: Vec::new(),
                });
                names.len() - 1
            });
            let address = Address(program.image.shown_address(symbol.addr));
            // (Symbols folded together are at one address.)
            let all = &mut names[i].addresses;
            if !all.contains(&address) {
                all.push(address);
            }
        }
    }
    for n in &mut names {
        n.addresses.sort_unstable();
    }
    names.sort_by(|a, b| (&a.addresses, &a.name).cmp(&(&b.addresses, &b.name)));
    Ok(Noted {
        answer: Addresses { names },
        notes: reader.notes,
    })
}
