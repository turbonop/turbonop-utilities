//! What is at an address of an image: the function, the source line, and
//! the functions inlined there, from its debug information, or its own
//! symbols; and text (a log, a stack trace) with that added after each
//! address in it.
//!
//! ```no_run
//! # fn f() -> Result<(), Box<dyn std::error::Error>> {
//! use turbonop_program::addresses::{self, ImageAt, Misread};
//! let images = [ImageAt::parse("app.exe@0x7ff6a1b20000")?];
//! let slice = turbonop_macho::SliceChoice::Host;
//! let text = addresses::with_symbolizer(&images, None, slice, |symbolizer| {
//!     let place = symbolizer.resolve("app.exe+0x1043", false)?;
//!     let frames = symbolizer.frames(place, false);
//!     Ok::<_, Misread>(frames.iter().map(|f| f.function()).collect::<Vec<_>>().join(" < "))
//! })??;
//! # Ok(())
//! # }
//! ```

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use turbonop_debuginfo::{DebugInfo, Locator};
use turbonop_image::{AnyImage, ImageSymbol, ImageView};
use turbonop_macho::SliceChoice;
use turbonop_mmap::Mmap;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use crate::Error;

/// Why text doesn't say what address, or what image, is meant.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Misread {
    /// What follows an image's `@` isn't an address.
    Base(String),
    /// It isn't an address: neither a number nor `image+offset`.
    Address(String),
    /// It is in an image that wasn't given.
    NoImage {
        /// The address, as written.
        address: String,
        /// The image it names.
        name: String,
    },
}

impl std::fmt::Display for Misread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Misread::Base(base) => write!(f, "'{base}' is not a base address"),
            Misread::Address(address) => write!(f, "'{address}' is not an address"),
            Misread::NoImage { address, name } => {
                write!(f, "{address}: no image named '{name}' was given")
            }
        }
    }
}

impl std::error::Error for Misread {}

/// An image, and where it was loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageAt {
    /// Its file.
    pub path: PathBuf,
    /// Its address in memory; without one, addresses are those its tools
    /// show.
    pub base: Option<u64>,
}

impl ImageAt {
    /// The image `text` names: its path, or `path@base`, unless the whole
    /// of it names a file.
    pub fn parse(text: &str) -> Result<ImageAt, Misread> {
        if let Some((path, base)) = text.rsplit_once('@')
            && !Path::new(text).exists()
        {
            let base = hexadecimal(base).ok_or_else(|| Misread::Base(base.to_string()))?;
            return Ok(ImageAt {
                path: path.into(),
                base: Some(base),
            });
        }
        Ok(ImageAt {
            path: text.into(),
            base: None,
        })
    }
}

/// A hexadecimal number (`0x` optional).
pub fn hexadecimal(s: &str) -> Option<u64> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
        .replace('`', "");
    // (`from_str_radix` would take a sign.)
    if digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(&digits, 16).ok()
}

/// Whether [`Symbolizer::resolve`] reads `s` as an address: a hexadecimal
/// number, or name+0xoffset.
pub fn is_address(s: &str) -> bool {
    hexadecimal(s).is_some()
        || s.rsplit_once('+')
            .is_some_and(|(name, off)| !name.is_empty() && hexadecimal(off).is_some())
}

/// An image opened: with its debug information, or without.
enum File {
    Debug(Box<crate::Opened>),
    Plain(Mmap),
}

impl File {
    fn data(&self) -> &[u8] {
        match self {
            File::Debug(o) => o.data(),
            File::Plain(m) => m,
        }
    }
}

/// An image to find addresses in.
struct Module<'a> {
    /// Its file name.
    name: String,
    image: AnyImage<'a>,
    /// Its extent in memory (as its tools have addresses), if it has one.
    extent: Option<(u64, u64)>,
    /// Where it was loaded.
    base: Option<u64>,
    locator: Option<Locator<'a, 'a>>,
    /// Its own symbols (read when first needed).
    symbols: Option<Vec<ImageSymbol<'a>>>,
    /// What finds its functions with no debug information, if it has none.
    program: Option<crate::Program<'a>>,
}

impl Module<'_> {
    /// Its extent as loaded (or as its tools have it, without a base).
    fn loaded(&self) -> Option<(u64, u64)> {
        let (start, end) = self.extent?;
        match self.base {
            Some(b) => Some((b, b.checked_add(end - start)?)),
            None => Some((start, end)),
        }
    }

    /// Whether `name` names it: its file name, or that without its
    /// extension (case aside).
    fn named(&self, name: &str) -> bool {
        let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let own = &self.name;
        let stem = own.rsplit_once('.').map_or(own.as_str(), |(s, _)| s);
        name.eq_ignore_ascii_case(own) || name.eq_ignore_ascii_case(stem)
    }

    /// The address its debug information (and the image crate) has for
    /// the address `at`, which is `offset`s from its start, or as loaded.
    fn address(&self, at: Address) -> Option<u64> {
        let (start, _) = self.extent?;
        let va = match at {
            Address::Offset(o) => start.checked_add(o)?,
            Address::Loaded(a) => match self.base {
                Some(b) => a.checked_sub(b)?.checked_add(start)?,
                None => a,
            },
        };
        va.checked_sub(self.image.image_base())
    }
}

/// An address given: an offset from an image's start, or an address (as
/// loaded, if the image was given a base).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Address {
    Offset(u64),
    Loaded(u64),
}

/// An address in one of a symbolizer's images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    module: usize,
    at: Address,
}

/// A function at an address: the one whose code it is, or one inlined
/// there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Its name, demangled (`??` if it has none).
    pub name: String,
    /// How far into it the address is (none for one inlined).
    pub offset: Option<u64>,
    /// The source file, if it is known.
    pub file: Option<String>,
    /// The line in it; 0 if it isn't known.
    pub line: u32,
    /// Whether the next frame's function has it inlined.
    pub inlined: bool,
    /// Whether nothing names it: the function was found by its unwind data,
    /// or what calls it, and `name` is made of its address.
    pub inferred: bool,
}

impl Frame {
    /// `name+0x12` (or the name alone, at the function's start or inlined).
    pub fn function(&self) -> String {
        match self.offset {
            Some(o) if o > 0 => format!("{}+{o:#x}", self.name),
            _ => self.name.clone(),
        }
    }

    /// `file:line`, or the file alone if the line isn't known.
    pub fn source(&self) -> Option<String> {
        let file = self.file.as_deref().filter(|f| !f.is_empty())?;
        Some(match self.line {
            0 => file.to_string(),
            n => format!("{file}:{n}"),
        })
    }
}

/// Finds what is at addresses of images (see [`with_symbolizer`]).
pub struct Symbolizer<'a> {
    modules: Vec<Module<'a>>,
    demangler: turbonop_demangle::Demangler,
}

/// Opens `images` (each with its debug information, if it is found; the
/// first's is `debug`, if that is given) and runs `f` with what finds
/// addresses in them.
pub fn with_symbolizer<R>(
    images: &[ImageAt],
    debug: Option<&Path>,
    slice: SliceChoice,
    f: impl FnOnce(&mut Symbolizer<'_>) -> R,
) -> Result<R, Error> {
    let mut opened = Vec::with_capacity(images.len());
    for (i, ImageAt { path, .. }) in images.iter().enumerate() {
        let debug = debug.filter(|_| i == 0);
        opened.push(match crate::Opened::open_or_infer(path, debug, slice) {
            Ok(x) => File::Debug(Box::new(x)),
            Err(e) if debug.is_some() => return Err(e),
            Err(_) => File::Plain(turbonop_member::open(path).map_err(Error::io(path))?),
        });
    }
    let debug: Vec<Option<DebugInfo<'_>>> = opened
        .iter()
        .map(|x| match x {
            File::Debug(d) if d.missing_debug().is_some() => None,
            File::Debug(d) => d.debug_info().ok(),
            File::Plain(_) => None,
        })
        .collect();
    let mut modules = Vec::with_capacity(opened.len());
    for ((x, d), ImageAt { path, base }) in opened.iter().zip(&debug).zip(images) {
        let image = AnyImage::parse_with(x.data(), slice).map_err(Error::format(path))?;
        let name = path.file_name().unwrap_or(path.as_os_str());
        modules.push(Module {
            name: name.to_string_lossy().into_owned(),
            extent: image.extent(),
            image,
            base: *base,
            locator: d.as_ref().map(DebugInfo::locator),
            symbols: None,
            program: match x {
                File::Debug(d) if d.missing_debug().is_some() => d.program().ok(),
                _ => None,
            },
        });
    }
    Ok(f(&mut Symbolizer {
        modules,
        demangler: turbonop_demangle::Demangler::default(),
    }))
}

impl Symbolizer<'_> {
    /// How many images there are.
    pub fn images(&self) -> usize {
        self.modules.len()
    }

    /// The file name of the image `place` is in.
    pub fn image_name(&self, place: Place) -> &str {
        &self.modules[place.module].name
    }

    /// What orders places so that each image's, and each unit's in it, come
    /// together: looked up so, each is read once, however many are in it.
    pub fn order(&self, place: Place) -> (usize, Option<u64>) {
        (place.module, self.modules[place.module].address(place.at))
    }

    /// Where the address `arg` is (see [`is_address`]). `offset`: a number
    /// is an offset from the first image's start.
    pub fn resolve(&self, arg: &str, offset: bool) -> Result<Place, Misread> {
        if let Some(v) = hexadecimal(arg) {
            if offset {
                return Ok(Place {
                    module: 0,
                    at: Address::Offset(v),
                });
            }
            // The image it is in; else the first.
            return Ok(Place {
                module: self.loaded_at(v).unwrap_or(0),
                at: Address::Loaded(v),
            });
        }
        let misread = || Misread::Address(arg.to_string());
        let (name, off) = arg.rsplit_once('+').ok_or_else(misread)?;
        let off = hexadecimal(off).ok_or_else(misread)?;
        let module = self.named(name).ok_or_else(|| Misread::NoImage {
            address: arg.to_string(),
            name: name.to_string(),
        })?;
        Ok(Place {
            module,
            at: Address::Offset(off),
        })
    }

    /// The image that has the address `v`, as loaded.
    fn loaded_at(&self, v: u64) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.loaded().is_some_and(|(s, e)| v >= s && v < e))
    }

    /// The image `name` names.
    fn named(&self, name: &str) -> Option<usize> {
        self.modules.iter().position(|m| m.named(name))
    }

    /// The functions at `place`, innermost first: none if nothing is known
    /// to be there. `returned`: it is a return address, and what is wanted
    /// is the call before it (the address less one is looked up).
    pub fn frames(&mut self, place: Place, returned: bool) -> Vec<Frame> {
        let m = &mut self.modules[place.module];
        let Some(addr) = m.address(place.at) else {
            return Vec::new();
        };
        let look = if returned {
            addr.saturating_sub(1)
        } else {
            addr
        };
        // Where the debug information has nothing (assembly code, say), the
        // image's own symbols; but not a PE image's with a PDB, whose public
        // symbols are those (and padding between functions isn't theirs).
        let mut frames = m
            .locator
            .as_mut()
            .map(|l| l.frames(look))
            .unwrap_or_default();
        if frames.is_empty() && !(m.locator.is_some() && m.image.coff().is_some()) {
            // (Its line may be known, if not what function it is.)
            let line = m.locator.as_mut().and_then(|l| l.line(look));
            let (file, line) = line.map_or((None, 0), |(f, l)| (Some(f), l));
            let named = image_symbol(m, look);
            frames.extend(named.map(|f| turbonop_debuginfo::Frame { file, line, ..f }));
        }
        if frames.is_empty()
            && let Some(f) = inferred_function(m, look)
        {
            return vec![Frame {
                name: f.name.clone(),
                offset: addr.checked_sub(f.addr),
                file: None,
                line: 0,
                inlined: false,
                inferred: f.kind == SymbolKind::Inferred,
            }];
        }
        frames
            .into_iter()
            .map(|f| {
                let name = if f.function.is_empty() {
                    "??".to_string()
                } else if f.decorated {
                    // (A Microsoft C++ name's qualified name, another's in
                    // full; a C name as is, without the `_` a Mach-O one
                    // has.)
                    self.demangler.source_name(
                        &f.function,
                        turbonop_demangle::msvc::flags::NAME_ONLY,
                        m.image.symbol_prefix(),
                    )
                } else {
                    f.function
                };
                Frame {
                    name,
                    offset: f
                        .start
                        .filter(|_| !f.inlined)
                        .and_then(|s| addr.checked_sub(s)),
                    file: f.file,
                    line: f.line,
                    inlined: f.inlined,
                    inferred: false,
                }
            })
            .collect()
    }

    /// Copies `input` to `out`, a line at a time, with each address in it
    /// followed by where it is: a number in an image (as loaded), or
    /// followed by an image's name and less than its size (an offset:
    /// Android's `pc 4a7b8 libc.so`); name+0xoffset, and glibc's
    /// name(+0xoffset). `returned`: see [`Symbolizer::frames`].
    pub fn annotate(
        &mut self,
        mut input: impl BufRead,
        out: &mut impl Write,
        returned: bool,
    ) -> io::Result<()> {
        let tokens = regex::Regex::new(concat!(
            // name+0xoffset, and glibc's name(+0xoffset)
            r"(?P<name>[A-Za-z0-9_.\-]+)(?:\+0x(?P<off>[0-9A-Fa-f]{1,16})\b|\(\+0x(?P<goff>[0-9A-Fa-f]{1,16})\))",
            // a number (0x optional; WinDbg's ` too)
            r"|\b(?P<num>(?:0[xX])?[0-9A-Fa-f]{1,8}(?:`?[0-9A-Fa-f]{8})?)\b",
            // and what follows it: whitespace and a path
            r"(?P<after>\s+[^\s()\[\]]+)?",
        ))
        .map_err(io::Error::other)?;
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = io::Read::take(&mut input, MAX_LINE as u64).read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&line);
            if n == MAX_LINE && !line.ends_with(b"\n") {
                out.write_all(&line)?;
                continue;
            }
            out.write_all(self.annotate_line(&text, &tokens, returned).as_bytes())?;
            // (A log being followed: each line as it comes.)
            out.flush()?;
        }
        out.flush()
    }

    /// `line` with where each address in it is added after it.
    fn annotate_line(&mut self, line: &str, tokens: &regex::Regex, returned: bool) -> String {
        let mut out = String::with_capacity(line.len() + 64);
        let mut copied = 0;
        for c in tokens.captures_iter(line) {
            let found = if let Some(name) = c.name("name") {
                let off = c
                    .name("off")
                    .or(c.name("goff"))
                    .and_then(|o| hexadecimal(o.as_str()));
                let m = self.named(name.as_str());
                m.zip(off)
                    .map(|(m, o)| (m, Address::Offset(o), c.get(0).map_or(0, |x| x.end())))
            } else if let Some(num) = c.name("num") {
                let v = hexadecimal(num.as_str());
                let after = c.name("after").map(|a| a.as_str().trim());
                v.and_then(|v| {
                    // In an image as loaded; or an offset, before its name.
                    if let Some(m) = self.loaded_at(v) {
                        return Some((m, Address::Loaded(v), num.end()));
                    }
                    let m = self.named(after?)?;
                    let (s, e) = self.modules[m].extent?;
                    (v < e - s).then_some((m, Address::Offset(v), num.end()))
                })
            } else {
                None
            };
            let Some((module, at, end)) = found else {
                continue;
            };
            let shown = self.frames(Place { module, at }, returned);
            if shown.is_empty() {
                continue;
            }
            out.push_str(&line[copied..end]);
            copied = end;
            let several = self.modules.len() > 1;
            let parts: Vec<String> = shown
                .iter()
                .map(|s| {
                    let f = if several && !s.inlined {
                        format!("{}!{}", self.modules[module].name, s.function())
                    } else {
                        s.function()
                    };
                    match s.source() {
                        Some(p) => format!("{f} ({p})"),
                        None => f,
                    }
                })
                .collect();
            let _ = write!(out, " [{}]", parts.join(", inlined in "));
        }
        out.push_str(&line[copied..]);
        out
    }
}

/// The image's own symbol at `addr` (the last at or before it, if `addr`
/// is within its size, or, without one, before the next symbol in the same
/// section).
fn image_symbol(m: &mut Module<'_>, addr: u64) -> Option<turbonop_debuginfo::Frame> {
    let image = &m.image;
    let symbols = m.symbols.get_or_insert_with(|| image.symbols());
    let i = symbols.partition_point(|s| s.address <= addr);
    let s = symbols.get(i.checked_sub(1)?)?;
    let within = match s.size {
        Some(n) => addr - s.address < n,
        None => {
            let sections = image.sections();
            let section = |a: u64| {
                sections
                    .iter()
                    .position(|x| x.vm_size > 0 && a >= x.address && a - x.address < x.vm_size)
            };
            let next = symbols.get(i).map(|n| n.address);
            section(addr).is_some()
                && section(addr) == section(s.address)
                && next.is_none_or(|n| addr < n)
        }
    };
    within.then(|| turbonop_debuginfo::Frame {
        function: String::from_utf8_lossy(s.name).into_owned(),
        decorated: true,
        start: Some(s.address),
        ..turbonop_debuginfo::Frame::default()
    })
}

/// The function (or export) at `addr` of an image with no debug
/// information, found by what else the image says
/// ([`turbonop_program_model::inferred`]).
fn inferred_function<'m>(m: &'m Module<'_>, addr: u64) -> Option<&'m Symbol> {
    let symbols = m.program.as_ref()?.symbols().ok()?;
    let past = symbols.partition_point(|s| s.addr <= addr);
    // (Or an export: a Mach-O image's names are only in a tree of them.)
    let is_place = |s: &&Symbol| matches!(s.kind, SymbolKind::Inferred | SymbolKind::Public);
    let found = symbols[..past].iter().rev().find(is_place)?;
    (addr - found.addr < found.size.vm.max(found.size.file)).then_some(found)
}

/// The longest line read whole: longer ones are copied unannotated.
const MAX_LINE: usize = 1 << 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexadecimal_numbers() {
        assert_eq!(hexadecimal("0x1F"), Some(0x1F));
        assert_eq!(hexadecimal("0X1f"), Some(0x1F));
        assert_eq!(hexadecimal("00007ff6`12340000"), Some(0x7FF6_1234_0000));
        assert_eq!(hexadecimal("ffffffffffffffff"), Some(u64::MAX));
        // (Nor with a sign, which `from_str_radix` takes.)
        for bad in [
            "",
            "0x",
            "`",
            "+5",
            "0x+5",
            "-5",
            "5 ",
            "g",
            "10000000000000000",
        ] {
            assert_eq!(hexadecimal(bad), None, "{bad}");
        }
    }

    /// Text that is no address, or of no image given, is quoted in the
    /// error.
    #[test]
    fn misread_addresses() {
        assert_eq!(
            ImageAt::parse("no-such.exe@here"),
            Err(Misread::Base("here".into()))
        );
        let image = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/four-formats/shop.exe"
        );
        let images = [ImageAt::parse(image).unwrap()];
        with_symbolizer(&images, None, SliceChoice::Host, |s| {
            assert!(s.resolve("shop.exe+0x1000", false).is_ok());
            for bad in ["shop", "shop.exe+zz"] {
                let e = s.resolve(bad, false).err().unwrap();
                assert_eq!(e, Misread::Address(bad.into()));
                assert_eq!(e.to_string(), format!("'{bad}' is not an address"));
            }
            assert_eq!(
                s.resolve("other.dll+0x10", false).err().unwrap(),
                Misread::NoImage {
                    address: "other.dll+0x10".into(),
                    name: "other.dll".into()
                }
            );
        })
        .unwrap();
    }
}
