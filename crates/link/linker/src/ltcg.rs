//! Link-time code generation (`/LTCG`, for `/GL` objects), as link.exe does
//! it (docs/turbonop-link-c2.md). Symbol resolution drives it (`resolve.rs`'s
//! [`Ltcg`]), through [`Host`]:
//!
//! 1. Each `/GL` object, on the command line or a library's member, is
//!    opened by the back end (`c2.dll`, loaded for the first one) as it
//!    loads. Its publics (with what each definition refers to) and its
//!    directives come back, and a stand-in COFF object with its definitions,
//!    references and directives takes its place while symbols are resolved,
//!    so that the libraries load as they will.
//! 2. Once the libraries are searched, the back end generates code for the
//!    program from three lists of its handles ([`lists`]): the IL
//!    definitions something outside the IL refers to (the roots), the IL's
//!    references that are imports called directly, and (with `/OPT:REF`)
//!    the IL's COMDATs and data nothing reaches.
//! 3. The generated object replaces the stand-ins, and the link goes on.
//!
//! Still a first version: the back end's code-generation switches are
//! `-GA` or `-GD`, and `-ThrowingNew`; no incremental LTCG, no PGO.

mod lists;

use crate::coff_records::{SECTION_HEADER, Section, Strings};
use crate::diagnostic::{Code, Diagnostic};
use crate::object::scn;
use std::path::{Path, PathBuf};

use turbonop_coff::StorageClass;
use turbonop_coff::raw::{BigObjHeader, SymbolEx};
use turbonop_core::as_bytes;
use turbonop_hash::Map;

use crate::c2::{Backend, IlObject, kind};
use crate::config::Config;
use crate::resolve::{GeneratedCode, Ltcg, LtcgView, NONE};
use lists::lists;

/// Where the back end is: `/TURBONOP:c2=<path>`, else `c2.dll` beside the
/// `link.exe` (or `cl.exe`) found on `PATH`.
pub fn find_backend(config: &Config) -> Option<PathBuf> {
    if let Some(p) = &config.turbonop.c2 {
        return Some(p.clone());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let c2 = dir.join("c2.dll");
        (c2.is_file() && (dir.join("link.exe").is_file() || dir.join("cl.exe").is_file()))
            .then_some(c2)
    })
}

/// The switches link.exe initializes the back end with, in its order:
/// `/CGTHREADS`'s, `/D2`'s and `/LTCGASMLIST`'s, as given; `-optref` with `/OPT:REF`;
/// `-guardcompat4` with `/GUARD:CF` or `/GUARD:EHCONT`; `-msilDebug` with `/DEBUG`.
pub fn init_switches(config: &Config) -> Vec<&str> {
    let mut s: Vec<&str> = (config.back_end_switches.iter())
        .map(String::as_str)
        .collect();
    if config.gc_sections() {
        s.push("-optref");
    }
    if config.guard_cf || config.guard_ehcont {
        s.push("-guardcompat4");
    }
    if config.debug != crate::config::Debug::None {
        s.push("-msilDebug");
    }
    s
}

/// A `/GL` object the back end opened, as the link has it.
struct Opened {
    /// Its file in the link (its stand-in's).
    place: u32,
    /// Its publics and directives.
    object: IlObject,
    /// Its definitions (indices into its publics), in its stand-in's order:
    /// section `i + 1` (0-based) is definition `i`'s.
    defs: Vec<usize>,
}

/// The link's link-time code generation: the back end, loaded for the
/// first `/GL` object, and the objects it opened.
#[derive(Default)]
pub struct Host {
    backend: Option<Backend>,
    opened: Vec<Opened>,
}

impl Host {
    /// No back end yet: it's loaded when a `/GL` object first needs it.
    pub fn new() -> Host {
        Host::default()
    }
}

fn leak(bytes: Vec<u8>) -> &'static [u8] {
    Box::leak(bytes.into_boxed_slice())
}

impl Ltcg for Host {
    fn open(
        &mut self,
        config: &Config,
        place: u32,
        path: &Path,
        offset: u64,
        data: &'static [u8],
    ) -> Result<&'static [u8], String> {
        if self.backend.is_none() {
            let c2 = find_backend(config).ok_or(
                "link-time code generation needs the compiler's back end, c2.dll: not found (give /TURBONOP:c2=<path>, or run from a Visual C++ developer prompt)",
            )?;
            self.backend = Some(Backend::load(&c2, &init_switches(config))?);
        }
        let backend = self.backend.as_mut().ok_or("no back end")?;
        let too_big = || format!("{}: too big for the back end", path.display());
        let offset = u32::try_from(offset).map_err(|_| too_big())?;
        let size = u32::try_from(data.len()).map_err(|_| too_big())?;
        // (link.exe gives the machine once it knows it: after the link's
        // first file, or with /MACHINE.)
        let machine_known = place > 0 || config.machine.is_some();
        let object = backend.open(path, offset, size, machine_known)?;
        let defs = (0..object.publics.len())
            .filter(|&i| is_definition(object.publics[i].kind))
            .collect();
        let bytes = leak(stand_in(&object).ok_or_else(too_big)?);
        self.opened.push(Opened {
            place,
            object,
            defs,
        });
        Ok(bytes)
    }

    fn generate(&mut self, link: &LtcgView<'_>) -> Result<GeneratedCode, Vec<Diagnostic>> {
        let err = |m: String| vec![Diagnostic::error(Code::CODE_GENERATION_FAILED, m)];
        let lists = lists(&self.opened, link);
        let backend = self
            .backend
            .as_mut()
            .ok_or_else(|| err("no back end".into()))?;
        // (-ThrowingNew when a loaded object asked for it, as the CRT's
        // operator new does with its /THROWINGNEW directive: then a
        // program's `new` never returns null.)
        let mut switches: Vec<&str> = vec![if link.config.dll { "-GD" } else { "-GA" }];
        if link.config.throwing_new {
            switches.push("-ThrowingNew");
        }
        // (Said where link.exe says it, on the link's output; with
        // /LTCG:STATUS too: its progress meter isn't drawn.)
        crate::say("Compiling the /GL objects");
        let mut generated = backend.generate(&switches, &lists).map_err(err)?;
        crate::say("Compiled the /GL objects");
        if let Some(p) = &link.config.turbonop.ltcg_keep_raw {
            // (The generated object as the back end gives it, before its
            // sections are put in link.exe's order: for study.)
            let _ = std::fs::write(p, &generated.coff);
        }
        let new_number = order_code(&mut generated.coff, &generated.code_order);
        if let Some(p) = &link.config.turbonop.ltcg_keep {
            // (The generated object, kept for study.)
            let _ = std::fs::write(p, &generated.coff);
        }
        // The sections whose address is taken, by their new numbers.
        let mut address_taken = vec![false; new_number.len().saturating_sub(1)];
        for &s in &generated.address_taken {
            if let Some(&n) = new_number.get(s as usize)
                && let Some(t) = n.checked_sub(1).and_then(|i| address_taken.get_mut(i))
            {
                *t = true;
            }
        }
        let place: Map<u64, u32> = self
            .opened
            .iter()
            .map(|o| (o.object.token, o.place))
            .collect();
        let places = generated
            .files
            .iter()
            .map(|t| place.get(t).copied().unwrap_or(NONE))
            .collect();
        Ok(GeneratedCode {
            coff: leak(generated.coff),
            places,
            address_taken,
        })
    }
}

/// Puts the generated object's code in link.exe's order: the order the
/// back end gives (`CodeGen6`'s first output, `code_order`: each `/GL`
/// object's code in its source's order), an associative section with the
/// one it is associated with. Data keeps the back end's order, as does
/// code it doesn't list. Only the section table is reordered (and the
/// symbols' section numbers with it): the contents stay. Returns each
/// section's new number, by its old one (both 1-based).
fn order_code(coff: &mut [u8], code_order: &[u32]) -> Vec<usize> {
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    if coff.len() < 20 {
        return Vec::new();
    }
    // A /bigobj object (as the generated code is written: 20-byte symbol
    // records, 32-bit section numbers) or a regular one.
    let bigobj = coff.len() >= 56
        && coff[..4] == [0, 0, 0xFF, 0xFF]
        && coff[12..28] == turbonop_coff::BIGOBJ_CLASS_ID;
    let (nsec, symbols_at, nsyms, headers_at, stride) = if bigobj {
        (
            u32_at(coff, 44) as usize,
            u32_at(coff, 48) as usize,
            u32_at(coff, 52) as usize,
            56,
            20,
        )
    } else {
        (
            usize::from(u16_at(coff, 2)),
            u32_at(coff, 8) as usize,
            u32_at(coff, 12) as usize,
            20 + usize::from(u16_at(coff, 16)),
            18,
        )
    };
    // A record's section number (unsigned: a regular object may have up to
    // 65,279 sections; the reserved numbers are past any section), storage
    // class and auxiliary count; an associative section definition's
    // section (a /bigobj's high half at 16).
    let section_of = |coff: &[u8], at: usize| -> usize {
        if bigobj {
            u32_at(coff, at + 12) as usize
        } else {
            usize::from(u16_at(coff, at + 12))
        }
    };
    let class_at = stride - 2;
    let associated = |coff: &[u8], aux: usize| -> usize {
        let low = usize::from(u16_at(coff, aux + 12));
        if bigobj {
            low | usize::from(u16_at(coff, aux + 16)) << 16
        } else {
            low
        }
    };
    let strings_at = symbols_at + stride * nsyms;
    if nsec < 2 || headers_at + 40 * nsec > coff.len() || strings_at > coff.len() {
        return (0..=nsec).collect();
    }
    // For an associative section, the section it goes with (1-based).
    let mut parent = vec![0usize; nsec + 1];
    let mut i = 0;
    while i < nsyms {
        let at = symbols_at + stride * i;
        let s = section_of(coff, at);
        let class = coff[at + class_at];
        let naux = usize::from(coff[at + class_at + 1]);
        // A section's definition: its selection, and with 5 the section it
        // is associated with.
        if (1..=nsec).contains(&s) && naux > 0 && class == 3 && i + 1 < nsyms {
            let aux = at + stride;
            if coff[aux + 14] == 5 {
                parent[s] = associated(coff, aux);
            }
        }
        i += 1 + naux;
    }
    // Each code section's place in the back end's order.
    let mut ordered: Vec<Option<usize>> = vec![None; nsec + 1];
    for (j, &s) in code_order.iter().enumerate() {
        if let Some(o) = ordered.get_mut(s as usize)
            && o.is_none()
        {
            *o = Some(j);
        }
    }
    let key_of = |s: usize| ordered.get(s).copied().flatten();
    // (Only code moves: link.exe keeps the back end's order for data, across
    // the whole generated object.)
    let is_code = |s: usize| u32_at(coff, headers_at + 40 * (s - 1) + 36) & scn::CNT_CODE != 0;
    let keys: Vec<Option<usize>> = (0..=nsec)
        .map(|s| {
            let owner = if parent[s] != 0 && parent[s] != s {
                parent[s]
            } else {
                s
            };
            if s == 0 || !(1..=nsec).contains(&owner) || !is_code(owner) {
                None
            } else {
                key_of(owner)
            }
        })
        .collect();
    let placed: Vec<usize> = (1..=nsec).filter(|&s| keys[s].is_some()).collect();
    let mut sorted = placed.clone();
    sorted.sort_by_key(|&s| (keys[s], s));
    if sorted == placed {
        return (0..=nsec).collect();
    }
    // new_number[old] = new; the table rewritten.
    let mut new_number: Vec<usize> = (0..=nsec).collect();
    for (&slot, &s) in placed.iter().zip(&sorted) {
        new_number[s] = slot;
    }
    let old: Vec<u8> = coff[headers_at..headers_at + 40 * nsec].to_vec();
    for s in 1..=nsec {
        let to = headers_at + 40 * (new_number[s] - 1);
        coff[to..to + 40].copy_from_slice(&old[40 * (s - 1)..40 * s]);
    }
    // (Each number written back in its record's own width: a /bigobj's
    // section numbers in 32 bits, an associative definition's in two
    // 16-bit halves.)
    let mut i = 0;
    while i < nsyms {
        let at = symbols_at + stride * i;
        let s = section_of(coff, at);
        let class = coff[at + class_at];
        let naux = usize::from(coff[at + class_at + 1]);
        if (1..=nsec).contains(&s) {
            let n = new_number[s];
            if bigobj {
                let n = u32::try_from(n).unwrap_or(0);
                coff[at + 12..at + 16].copy_from_slice(&n.to_le_bytes());
            } else {
                let n = u16::try_from(n).unwrap_or(0);
                coff[at + 12..at + 14].copy_from_slice(&n.to_le_bytes());
            }
            if naux > 0 && class == 3 && i + 1 < nsyms && coff[at + stride + 14] == 5 {
                let aux = at + stride;
                let p = associated(coff, aux);
                if (1..=nsec).contains(&p) {
                    let n = u32::try_from(new_number[p]).unwrap_or(0);
                    let [a, b, c, d] = n.to_le_bytes();
                    coff[aux + 12..aux + 14].copy_from_slice(&[a, b]);
                    if bigobj {
                        coff[aux + 16..aux + 18].copy_from_slice(&[c, d]);
                    }
                }
            }
        }
        i += 1 + naux;
    }
    new_number
}

/// Whether a public of kind (`SymType`) `kind` is a definition its stand-in
/// has: an external definition or data.
fn is_definition(kind: u32) -> bool {
    matches!(kind, kind::DEFINITION | kind::DATA)
}

/// A COFF object standing in for a `/GL` object during the first
/// resolution: its directives, each definition in a section of its own (a
/// COMDAT as the IL's is), each reference undefined. (A `/bigobj` object's
/// form, whose section numbers are 32 bits: one object's definitions can be
/// more than 16 bits number.) `None` if it would be larger than 4 GB.
pub fn stand_in(object: &crate::c2::IlObject) -> Option<Vec<u8>> {
    let defs: Vec<&crate::c2::Public> = object
        .publics
        .iter()
        .filter(|p| is_definition(p.kind))
        .collect();
    let refs: Vec<&crate::c2::Public> = object
        .publics
        .iter()
        .filter(|p| p.kind == kind::REFERENCE)
        .collect();
    let nsec = 1 + defs.len();
    let mut strings = Strings::new();
    let mut symbols: Vec<u8> = Vec::new();
    let put = |name: [u8; 8], section: usize, class: StorageClass, aux: u8, out: &mut Vec<u8>| {
        out.extend_from_slice(as_bytes(&SymbolEx {
            name,
            value: 0.into(),
            section_number: i32::try_from(section).unwrap_or(i32::MAX).into(),
            kind: 0.into(),
            storage_class: class.0,
            number_of_aux_symbols: aux,
        }));
    };
    // The directives' section, then one per definition (its section symbol
    // and its definition).
    let mut headers = Vec::new();
    let headers_size = size_of::<BigObjHeader>() + SECTION_HEADER * nsec;
    let header = |name: &[u8; 8], size: u32, at: u32, characteristics: u32, out: &mut Vec<u8>| {
        Section {
            name: *name,
            size,
            at,
            relocations_at: 0,
            relocations: 0,
            characteristics,
        }
        .write(out);
    };
    header(
        b".drectve",
        u32::try_from(object.directives.len()).ok()?,
        u32::try_from(headers_size).ok()?,
        scn::LNK_INFO | scn::LNK_REMOVE | scn::aligned(1),
        &mut headers,
    );
    for (k, d) in defs.iter().enumerate() {
        let section = k + 2;
        let chars = if d.comdat.is_some() {
            scn::CODE | scn::LNK_COMDAT | scn::aligned(16)
        } else {
            scn::CODE | scn::aligned(16)
        };
        header(b".text$mn", 0, 0, chars, &mut headers);
        if let Some(selection) = d.comdat {
            put(
                strings.name(b".text$mn"),
                section,
                StorageClass::STATIC,
                1,
                &mut symbols,
            );
            let mut aux = [0u8; size_of::<SymbolEx>()];
            // (No selection, or an associative section's, which names
            // another section that the stand-in hasn't: any copy.)
            aux[14] = if matches!(selection, 0 | 5) {
                2
            } else {
                selection
            };
            symbols.extend_from_slice(&aux);
        }
        put(
            strings.name(&d.name),
            section,
            StorageClass::EXTERNAL,
            0,
            &mut symbols,
        );
    }
    for r in &refs {
        put(
            strings.name(&r.name),
            0,
            StorageClass::EXTERNAL,
            0,
            &mut symbols,
        );
    }
    let strings = strings.finish()?;
    let symbols_at = headers_size + object.directives.len();
    let mut o = Vec::with_capacity(symbols_at + symbols.len() + strings.len());
    o.extend_from_slice(as_bytes(&BigObjHeader {
        sig1: 0.into(),
        sig2: 0xFFFF.into(),
        version: 2.into(),
        machine: turbonop_coff::Machine::AMD64.0.into(),
        time_date_stamp: 0.into(),
        class_id: turbonop_coff::BIGOBJ_CLASS_ID,
        size_of_data: 0.into(),
        flags: 0.into(),
        meta_data_size: 0.into(),
        meta_data_offset: 0.into(),
        number_of_sections: u32::try_from(nsec).ok()?.into(),
        pointer_to_symbol_table: u32::try_from(symbols_at).ok()?.into(),
        number_of_symbols: u32::try_from(symbols.len() / size_of::<SymbolEx>())
            .ok()?
            .into(),
    }));
    o.extend_from_slice(&headers);
    o.extend_from_slice(&object.directives);
    o.extend_from_slice(&symbols);
    o.extend_from_slice(&strings);
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2::Public;
    use crate::object::{Object, SymbolKind};

    /// The back end's switches for the options that give it any, as
    /// link.exe 14.52 gives them.
    #[test]
    fn the_back_ends_switches_are_link_exes() {
        let switches = |line: &str| -> String {
            let argv = line.split(' ').map(str::to_owned);
            let words = crate::args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
            init_switches(&crate::config::parse(&words, &mut Vec::new())).join(" ")
        };
        for (options, expected) in [
            ("/LTCG", "-optref"),
            ("/OPT:NOREF", ""),
            ("/DEBUG", "-msilDebug"),
            ("/PROFILE", "-optref -msilDebug"),
            ("/GUARD:CF /DEBUG", "-guardcompat4 -msilDebug"),
            ("/GUARD:EHCONT", "-optref -guardcompat4"),
            ("/GUARD:LONGJMP", "-optref"),
            ("/GUARD:MEMCPY", "-optref"),
            ("/D2:-a /CGTHREADS:4 /D2:-b", "-a -cgthreads4 -b -optref"),
            ("/CGTHREADS:0", "-optref"),
        ] {
            assert_eq!(switches(options), expected, "{options}");
        }
    }

    /// A stand-in has each definition in a section of its own, in order, a
    /// COMDAT as the IL's is, however many there are; and its references
    /// and directives.
    #[test]
    fn a_stand_in_has_a_section_for_each_definition() {
        let public = |name: String, kind, comdat| Public {
            name: name.into_bytes(),
            kind,
            handle: 0,
            comdat,
            refs: Vec::new(),
            size: 0,
            default: None,
        };
        // (More than 16 bits number: 65,535.)
        for n in [3usize, 40_000, 70_000] {
            let mut publics = vec![public("reference".to_owned(), 1, None)];
            publics.extend((0..n).map(|i| {
                // (Any; and associative, whose other section isn't here.)
                let comdat = (i % 2 == 1).then_some(if i % 4 == 1 { 2 } else { 5 });
                public(format!("definition{i}"), 2, comdat)
            }));
            let bytes = leak(
                stand_in(&IlObject {
                    publics,
                    directives: b"/INCLUDE:x".to_vec(),
                    token: 0,
                })
                .unwrap(),
            );
            let object = Object::parse(bytes).expect("an object");
            assert_eq!(object.sections.len(), 1 + n);
            assert_eq!(object.directives.len(), 1);
            let mut next = 0usize;
            for s in &object.symbols {
                let name = String::from_utf8_lossy(s.name(&object)).into_owned();
                match s.kind {
                    SymbolKind::Defined { section, .. } => {
                        assert_eq!(name, format!("definition{next}"));
                        assert_eq!(section as usize, 1 + next);
                        let comdat = object.sections[section as usize].comdat;
                        assert_eq!(comdat.is_some(), next % 2 == 1);
                        next += 1;
                    }
                    SymbolKind::Undefined => assert_eq!(name, "reference"),
                    _ => {}
                }
            }
            assert_eq!(next, n);
        }
    }
}
