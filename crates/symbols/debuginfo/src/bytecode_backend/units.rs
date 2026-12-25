//! The class files and DEX files a file holds, wherever they are in it: in
//! it, in an archive that it is, in an archive in that; and what is in
//! archives in archives, mapped to the file.

use std::borrow::Cow;

use turbonop_java::runtime_image::Header;

use super::contents::{Contents, Owner, is_bracketed};
use super::{index, share};

/// Where data that are in a file, compressed or not, are in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Place {
    /// Where they start.
    pub start: u64,
    /// Their size there.
    pub packed: u64,
    /// Their size.
    pub whole: u64,
}

impl Place {
    /// Data that are the whole file.
    pub fn whole(len: u64) -> Self {
        Self {
            start: 0,
            packed: len,
            whole: len,
        }
    }

    /// Where the data's `offset` is.
    pub fn of(&self, offset: u64) -> u64 {
        let at = share(offset.min(self.whole), self.packed, self.whole);
        self.start.saturating_add(at)
    }

    /// Where the `size` bytes at `offset` are: the runs of data laid end to
    /// end are laid so here too.
    pub fn run(&self, offset: u64, size: u64) -> (u64, u64) {
        let start = self.of(offset);
        (start, self.of(offset.saturating_add(size)) - start)
    }

    fn is_shared(&self) -> bool {
        self.packed != self.whole
    }
}

/// Where an entry's data are: a run of a blob, compressed or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stored {
    /// Which blob: the file itself (0), or one that was unpacked (from 1).
    pub blob: u32,
    pub start: usize,
    pub end: usize,
    pub packing: Option<Packing>,
}

/// How an entry is compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Packing {
    /// As a ZIP archive's: how, its size, and its CRC-32.
    Zip(u16, u64, u32),
    /// As a resource of a runtime image is, which the file is; its size.
    RuntimeImage(u64),
}

/// A class file, or a DEX file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Unit {
    pub stored: Stored,
    /// A DEX file's place in its data (a container's have several).
    pub dex: Option<usize>,
    /// What it takes in the file, and its size.
    pub packed: u64,
    pub whole: u64,
}

/// What was found in a file, or in an archive in it.
#[derive(Clone, Debug, Default)]
pub(super) struct Found {
    pub contents: Contents,
    pub units: Vec<Unit>,
    /// What was unpacked, and is kept: DEX files, and archives.
    pub blobs: Vec<Vec<u8>>,
    /// Whether classes' own sizes are shares, not what is recorded: some
    /// are in an archive or a DEX file that is compressed whole.
    pub shares_classes: bool,
}

/// How an entry that holds others is in the archive that it is in.
pub(super) enum Holder {
    /// As it is, so many bytes into the archive's own blob.
    Within(usize),
    /// Unpacked.
    Unpacked(Vec<u8>),
}

impl Found {
    /// Adds what an entry holds: all of it at `place` in this archive, its
    /// data held as `holder` says, and its classes from `origin`, the
    /// entry's name.
    pub fn append(&mut self, one: Found, place: &Place, holder: Holder, origin: Option<&str>) {
        let classes = index(self.contents.classes.len());
        let methods = index(self.contents.methods.len());
        let fields = index(self.contents.fields.len());
        let units = index(self.units.len());
        self.shares_classes |= one.shares_classes;
        if origin.is_some() && !one.contents.classes.is_empty() {
            self.shares_classes |= place.is_shared();
        }
        // (Its own blob is this one's, or a new one, which its others are
        // after.)
        let (own, moved) = match holder {
            Holder::Within(at) => (0, at),
            Holder::Unpacked(data) => {
                self.blobs.push(data);
                (index(self.blobs.len()), 0)
            }
        };
        let blobs = index(self.blobs.len());
        self.blobs.extend(one.blobs);
        self.units.extend(one.units.into_iter().map(|mut u| {
            let s = &mut u.stored;
            if s.blob == 0 {
                s.blob = own;
                s.start = s.start.saturating_add(moved);
                s.end = s.end.saturating_add(moved);
            } else {
                s.blob = s.blob.saturating_add(blobs);
            }
            // (Of what it takes there, what that takes here.)
            u.packed = share(u.packed, place.packed, place.whole);
            u
        }));
        let c = one.contents;
        let within = |name: Option<String>| match (origin, name) {
            (Some(o), Some(n)) => Some(format!("{o}!/{n}")),
            (o, n) => o.map(str::to_string).or(n),
        };
        let all = &mut self.contents;
        all.classes.extend(c.classes.into_iter().map(|mut c| {
            c.unit = c.unit.saturating_add(units);
            c.origin = within(c.origin);
            c
        }));
        all.methods.extend(c.methods.into_iter().map(|mut m| {
            m.class += classes;
            m.unit = m.unit.saturating_add(units);
            m.code = place.of(m.code);
            (m.addr, m.size) = place.run(m.addr, m.size);
            m
        }));
        all.fields.extend(c.fields.into_iter().map(|mut f| {
            f.class += classes;
            (f.addr, f.size) = place.run(f.addr, f.size);
            f
        }));
        all.native_libraries
            .extend(c.native_libraries.into_iter().map(|mut l| {
                (l.addr, l.size) = place.run(l.addr, l.size);
                l.path = within(Some(l.path)).unwrap_or_default();
                l
            }));
        // (What isn't a file, by its name in brackets, is one with others
        // of its name.)
        let others: Vec<Owner> = c
            .others
            .into_iter()
            .map(|o| match origin {
                Some(origin) if !is_bracketed(&o.name) => {
                    all.other(o.group, &format!("{origin}!/{}", o.name))
                }
                _ => all.other(o.group, &o.name),
            })
            .collect();
        for (to, from) in [
            (&mut all.unread, c.unread),
            (&mut all.uncharged, c.uncharged),
        ] {
            to.extend(from.into_iter().map(|why| match origin {
                Some(origin) => format!("{origin}!/{why}"),
                None => why,
            }));
        }
        all.parts.extend(c.parts.into_iter().filter_map(|mut p| {
            (p.addr, p.size) = place.run(p.addr, p.size);
            if p.size == 0 {
                return None;
            }
            p.owner = match p.owner {
                Owner::Class(i) => Owner::Class(i + classes),
                Owner::Code(i) => Owner::Code(i + methods),
                Owner::Method(i) => Owner::Method(i + methods),
                Owner::Field(i) => Owner::Field(i + fields),
                Owner::Other(i) => others[i as usize],
            };
            Some(p)
        }));
    }

    /// The bytes of `unit`, unpacked if need be; `file` is the file itself.
    pub fn data<'a>(&'a self, file: &'a [u8], unit: u32) -> Option<(Cow<'a, [u8]>, &'a Unit)> {
        let unit = self.units.get(unit as usize)?;
        let s = &unit.stored;
        let blob = match s.blob.checked_sub(1) {
            None => file,
            Some(i) => self.blobs.get(i as usize)?,
        };
        let raw = blob.get(s.start..s.end)?;
        let data = match s.packing {
            None => Cow::Borrowed(raw),
            Some(Packing::Zip(method, size, crc32)) => {
                turbonop_zip::unpack(method, raw, size, crc32, s.start as u64).ok()?
            }
            Some(Packing::RuntimeImage(size)) => {
                let image = Header::parse(blob).ok()?;
                let stored = raw.len() as u64;
                image.read(s.start as u64, stored, Some(size)).ok()?
            }
        };
        Some((data, unit))
    }
}
