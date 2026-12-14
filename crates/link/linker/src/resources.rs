//! Resources: `.res` files (what `rc.exe` compiles), turned into the
//! image's `.rsrc` section as `link.exe` does (through `cvtres`): a tree of
//! directories (type, then name, then language), each level's named
//! entries before its numbered ones and each kind sorted (the loader
//! searches them by halves), then the data entries, the names, and the
//! data.

use crate::address::Rva;

/// A resource's type or name: a number, or a string (UTF-16).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Id {
    /// A string, as UTF-16 code units (sorted before numbers).
    Name(Vec<u16>),
    /// A number.
    Number(u16),
}

/// One resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    /// Its type (`RT_VERSION` is 16, `RT_MANIFEST` 24).
    pub ty: Id,
    /// Its name.
    pub name: Id,
    /// Its language.
    pub language: u16,
    /// Its data.
    pub data: &'static [u8],
    /// The `.res` file it's from (its index among the link's).
    pub source: u32,
    /// Where its data is in the resources' data, which stays in the order
    /// of the `.res` files as cvtres converts them (each on 8 bytes): what
    /// its `$R` symbol is named for.
    pub converted: u32,
}

/// Reads one `.res` file's resources (the empty entry that starts every
/// file is skipped).
pub fn parse_res(data: &'static [u8]) -> Result<Vec<Resource>, String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let u32_at = |o: usize| -> Result<u32, String> {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "a resource header past the end".to_owned())
    };
    let u16_at = |o: usize| -> Result<u16, String> {
        data.get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| "a resource header past the end".to_owned())
    };
    let id_at = |o: &mut usize| -> Result<Id, String> {
        if u16_at(*o)? == 0xFFFF {
            let n = u16_at(*o + 2)?;
            *o += 4;
            return Ok(Id::Number(n));
        }
        let mut s = Vec::new();
        loop {
            let c = u16_at(*o)?;
            *o += 2;
            if c == 0 {
                break;
            }
            s.push(c);
        }
        Ok(Id::Name(s))
    };
    while at < data.len() {
        let size = u32_at(at)? as usize;
        // (The header's size: nothing but 0 matters, as cvtres reads it.
        // The data is after what the header holds, whatever it says.)
        if u32_at(at + 4)? == 0 {
            return Err("a resource without a header".to_owned());
        }
        let mut o = at + 8;
        let ty = id_at(&mut o)?;
        let name = id_at(&mut o)?;
        o = (o + 3) & !3;
        // DataVersion, MemoryFlags, LanguageId, Version, Characteristics.
        let language = u16_at(o + 6)?;
        let start = o + 16;
        let body = data
            .get(start..start + size)
            .ok_or("a resource's data past the end")?;
        let empty = size == 0 && ty == Id::Number(0) && name == Id::Number(0);
        if !empty {
            out.push(Resource {
                ty,
                name,
                language,
                data: body,
                source: 0,
                converted: 0,
            });
        }
        at = (start + size + 3) & !3;
    }
    Ok(out)
}

/// The `.rsrc` section's plan: the resources sorted, and the section's
/// size.
#[derive(Clone, Debug)]
pub struct Rsrc {
    /// By type, name, language.
    resources: Vec<Resource>,
    /// The types' and names' strings, each once.
    strings: Strings,
    /// The size of the section.
    pub size: u32,
    /// The directory's size (with its strings, to 16 bytes): where the
    /// data starts (link.exe's `.rsrc$01` group, the data `.rsrc$02`).
    pub directory_size: u32,
    /// How many `.res` files they come from (an embedded manifest one of
    /// them), but the one: the Rich header counts these.
    pub files_merged: u32,
}

/// Plans `.rsrc` for `resources`, in each directory by [`Id`]'s order
/// (names by their code units as they are, two that differ in case apart,
/// as link.exe has them). An error for two of one type, name, and language,
/// which `link.exe` refuses (CVT1100), and for what a section can't hold.
/// A resource without data isn't one, as cvtres has it (with no other, the
/// section is an empty directory).
pub fn plan(mut resources: Vec<Resource>) -> Result<Rsrc, String> {
    /// The most entries of a kind in a directory, and the longest name.
    const MOST: usize = 0xFFFF;
    let long = |id: &Id| matches!(id, Id::Name(s) if s.len() > MOST);
    if resources.iter().any(|r| long(&r.ty) || long(&r.name)) {
        return Err(format!("a resource's name is over {MOST} characters long"));
    }
    // (The directory's share, at most: three tables and entries, two names.)
    let total: u64 = resources
        .iter()
        .map(|r| {
            let name = |id: &Id| match id {
                Id::Name(s) => 2 + 2 * s.len() as u64,
                Id::Number(_) => 0,
            };
            3 * (16 + 8) + 16 + name(&r.ty) + name(&r.name) + r.data.len() as u64 + 16
        })
        .sum();
    if total > u64::from(u32::MAX) {
        return Err("the resources are over 4 GB together".to_owned());
    }
    resources.retain(|r| !r.data.is_empty());
    let mut strings = Strings::default();
    let mut at = 0u32;
    for r in &mut resources {
        for id in [&r.ty, &r.name] {
            if let Id::Name(s) = id {
                strings.add(s);
            }
        }
        r.converted = at;
        at = (at + crate::n32(r.data.len()) + 7) & !7;
    }
    resources.sort_by(|a, b| (&a.ty, &a.name, a.language).cmp(&(&b.ty, &b.name, b.language)));
    for w in resources.windows(2) {
        if w[0].ty == w[1].ty && w[0].name == w[1].name && w[0].language == w[1].language {
            return Err(format!(
                "duplicate resource: type {:?}, name {:?}, language {:#x}",
                w[0].ty, w[0].name, w[0].language
            ));
        }
    }
    let t = Tree::of(&resources, &strings);
    let full = |ids: &mut dyn Iterator<Item = &Id>| {
        let (names, numbers): (Vec<&Id>, Vec<&Id>) = ids.partition(|i| matches!(i, Id::Name(_)));
        names.len().max(numbers.len()) > MOST
    };
    if full(&mut t.types.iter().map(|x| &x.0))
        || t.types
            .iter()
            .any(|(_, names)| full(&mut names.iter().map(|x| &x.0)))
    {
        return Err(format!("a resource directory has over {MOST} entries"));
    }
    let directory_size = t.data_start();
    let size = directory_size + at;
    Ok(Rsrc {
        resources,
        strings,
        size,
        directory_size,
        files_merged: 0,
    })
}

/// Strings after one another, each once and after its length, in the order
/// they are first added: as cvtres writes the types and names of the `.res`
/// files, type before name.
#[derive(Clone, Debug, Default)]
struct Strings {
    all: Vec<Vec<u16>>,
    /// Where each is, from the first.
    at: turbonop_hash::Map<Vec<u16>, u32>,
    /// Their size together.
    size: u32,
}

impl Strings {
    fn add(&mut self, s: &[u16]) {
        if !self.at.contains_key(s) {
            self.at.insert(s.to_vec(), self.size);
            self.all.push(s.to_vec());
            self.size += 2 + 2 * crate::n32(s.len());
        }
    }
}

/// A type's names, each with the indices of its languages' resources.
type Names = Vec<(Id, Vec<usize>)>;

/// Where each part of the tree goes.
struct Tree {
    /// Per type: its name directories; per name: the indices (into the
    /// sorted resources) of its languages.
    types: Vec<(Id, Names)>,
    /// Where each kind ends: the directories, the data entries, the
    /// strings (then the data).
    directories: u32,
    entries: u32,
    strings: u32,
}

impl Tree {
    fn of(resources: &[Resource], strings: &Strings) -> Tree {
        let mut types: Vec<(Id, Names)> = Vec::new();
        for (i, r) in resources.iter().enumerate() {
            if types.last().is_none_or(|t| t.0 != r.ty) {
                types.push((r.ty.clone(), Vec::new()));
            }
            let names = &mut types.last_mut().expect("just pushed").1;
            if names.last().is_none_or(|n| n.0 != r.name) {
                names.push((r.name.clone(), Vec::new()));
            }
            names.last_mut().expect("just pushed").1.push(i);
        }
        let table = |n: usize| 16 + 8 * crate::n32(n);
        let mut directories = table(types.len());
        for (_, names) in &types {
            directories += table(names.len());
            for (_, langs) in names {
                directories += table(langs.len());
            }
        }
        let entries = directories + 16 * crate::n32(resources.len());
        Tree {
            types,
            directories,
            entries,
            strings: entries + strings.size,
        }
    }

    /// Where the data starts: after the directory, on 16 bytes (as
    /// link.exe places it; each resource's data then on 8).
    fn data_start(&self) -> u32 {
        (self.strings + 15) & !15
    }
}

impl Rsrc {
    /// The `$R` symbols cvtres gives the resources' data (`$R` and where
    /// the data was in its object, six hex digits), each with where the
    /// data is in the section and its `.res` file.
    pub fn symbols(&self) -> Vec<(String, u32, u32)> {
        self.resources
            .iter()
            .map(|r| {
                let here = self.directory_size + r.converted;
                (format!("$R{:06X}", r.converted), here, r.source)
            })
            .collect()
    }

    /// Writes the resources' data, which follow the directory, into `out`.
    pub fn write_data(&self, out: &mut [u8]) {
        for r in &self.resources {
            let at = r.converted as usize;
            out[at..at + r.data.len()].copy_from_slice(r.data);
        }
    }

    /// Writes the directory (at `rva`, its data right after) into `out`.
    pub fn write_directory(&self, out: &mut [u8], rva: Rva) {
        let t = Tree::of(&self.resources, &self.strings);
        let put32 = |out: &mut [u8], at: u32, v: u32| {
            out[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
        };
        let put16 = |out: &mut [u8], at: u32, v: u16| {
            out[at as usize..at as usize + 2].copy_from_slice(&v.to_le_bytes());
        };
        let mut at = t.entries;
        for s in &self.strings.all {
            put16(out, at, crate::n16(s.len()));
            for (k, &c) in s.iter().enumerate() {
                put16(out, at + 2 + 2 * crate::n32(k), c);
            }
            at += 2 + 2 * crate::n32(s.len());
        }
        // A directory table at `at` with `ids`; returns where each entry's
        // offset field is.
        let table = |out: &mut [u8], at: u32, ids: &[&Id]| -> Vec<u32> {
            let named = ids.iter().filter(|i| matches!(i, Id::Name(_))).count();
            put16(out, at + 12, crate::n16(named));
            put16(out, at + 14, crate::n16(ids.len() - named));
            let mut fields = Vec::with_capacity(ids.len());
            for (k, id) in ids.iter().enumerate() {
                let e = at + 16 + 8 * crate::n32(k);
                let name = match id {
                    Id::Number(n) => u32::from(*n),
                    Id::Name(s) => 0x8000_0000 | (t.entries + self.strings.at[s]),
                };
                put32(out, e, name);
                fields.push(e + 4);
            }
            fields
        };
        // Breadth first: the types' table, then each type's names' table,
        // then each name's languages' table.
        let ty_ids: Vec<&Id> = t.types.iter().map(|x| &x.0).collect();
        let type_fields = table(out, 0, &ty_ids);
        let mut at = 16 + 8 * crate::n32(t.types.len());
        let mut name_tables = Vec::new();
        for ((_, names), field) in t.types.iter().zip(&type_fields) {
            put32(out, *field, 0x8000_0000 | at);
            let ids: Vec<&Id> = names.iter().map(|x| &x.0).collect();
            name_tables.push((at, table(out, at, &ids)));
            at += 16 + 8 * crate::n32(names.len());
        }
        let mut entry = 0u32;
        for ((_, names), (_, fields)) in t.types.iter().zip(&name_tables) {
            for ((_, langs), field) in names.iter().zip(fields) {
                put32(out, *field, 0x8000_0000 | at);
                let lang_ids: Vec<Id> = langs
                    .iter()
                    .map(|&i| Id::Number(self.resources[i].language))
                    .collect();
                let refs: Vec<&Id> = lang_ids.iter().collect();
                let lang_fields = table(out, at, &refs);
                at += 16 + 8 * crate::n32(langs.len());
                for (&i, lf) in langs.iter().zip(&lang_fields) {
                    let r = &self.resources[i];
                    let e = t.directories + 16 * entry;
                    entry += 1;
                    put32(out, *lf, e);
                    let data_at = self.directory_size + r.converted;
                    put32(out, e, (rva + data_at).raw());
                    put32(out, e + 4, crate::n32(r.data.len()));
                }
            }
        }
        debug_assert_eq!(at, t.directories);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes the section (at `rva`) into `out`: the directory, then the data.
    fn write(r: &Rsrc, out: &mut [u8], rva: Rva) {
        let (directory, data) = out.split_at_mut(r.directory_size as usize);
        r.write_directory(directory, rva);
        r.write_data(data);
    }

    /// A `.res` entry.
    fn entry(out: &mut Vec<u8>, ty: &Id, name: &Id, lang: u16, data: &[u8]) {
        let mut h = Vec::new();
        for id in [ty, name] {
            match id {
                Id::Number(n) => {
                    h.extend_from_slice(&0xFFFFu16.to_le_bytes());
                    h.extend_from_slice(&n.to_le_bytes());
                }
                Id::Name(s) => {
                    for c in s {
                        h.extend_from_slice(&c.to_le_bytes());
                    }
                    h.extend_from_slice(&0u16.to_le_bytes());
                }
            }
        }
        while (8 + h.len()) % 4 != 0 {
            h.push(0);
        }
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&0x30u16.to_le_bytes());
        h.extend_from_slice(&lang.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(crate::n32(data.len())).to_le_bytes());
        out.extend_from_slice(&(crate::n32(8 + h.len())).to_le_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn name(s: &str) -> Id {
        Id::Name(s.encode_utf16().collect())
    }

    /// Names that differ in case are apart, each with all its languages, by
    /// their code units as they are: as link.exe 14.52 has them.
    #[test]
    fn names_are_in_the_order_of_their_code_units() {
        let resource = |n: &str, language: u16| Resource {
            ty: Id::Number(10),
            name: name(n),
            language,
            data: b"data",
            source: 0,
            converted: 0,
        };
        let plan = plan(vec![
            resource("a", 1031),
            resource("a", 1036),
            resource("A", 1033),
            resource("b", 1033),
            resource("Z", 1033),
        ])
        .unwrap();
        let names: Vec<_> = Tree::of(&plan.resources, &plan.strings).types[0]
            .1
            .iter()
            .map(|(n, languages)| (n.clone(), languages.len()))
            .collect();
        let expected = [("A", 1), ("Z", 1), ("a", 2), ("b", 1)];
        assert_eq!(names, expected.map(|(n, count)| (name(n), count)));
    }

    #[test]
    fn a_name_too_long_is_refused() {
        let long = Resource {
            ty: Id::Number(10),
            name: Id::Name(vec![0x61; 0x1_0000]),
            language: 0,
            data: b"",
            source: 0,
            converted: 0,
        };
        assert!(plan(vec![long]).is_err());
    }

    /// The strings and the data are in the order of the `.res` file, type
    /// before name; what has no data isn't there, and is nobody's
    /// duplicate; nothing else there, the directory is empty: as link.exe
    /// 14.52 writes them.
    #[test]
    fn strings_and_data_stay_in_the_files_order() {
        let resource = |ty: &str, n: &str, data: &'static [u8]| Resource {
            ty: name(ty),
            name: name(n),
            language: 1033,
            data,
            source: 0,
            converted: 0,
        };
        let r = plan(vec![
            resource("T", "Z", b"first"),
            resource("T", "E", b""),
            resource("S", "Z", b"second"),
            resource("T", "A", b"third"),
            resource("T", "A", b""),
        ])
        .unwrap();
        let mut out = vec![0; r.size as usize];
        write(&r, &mut out, Rva::new(0x2000));
        let strings = [1u16, 0x54, 1, 0x5A, 1, 0x53, 1, 0x41].map(u16::to_le_bytes);
        let at = out.len() - 24 - 16;
        assert_eq!(out[at..at + 16], *strings.as_flattened());
        assert_eq!(out[at + 16..], *b"first\0\0\0second\0\0third\0\0\0");
        let empty = plan(vec![resource("T", "E", b"")]).unwrap();
        assert_eq!(empty.size, 16);
    }

    /// A file cut short, or an entry that says it has no header, is an
    /// error (and ends: each entry moves on); the header's size otherwise
    /// means nothing, as cvtres 14.52 reads it.
    #[test]
    fn damaged_res_files_are_refused() {
        let parse = |data: &[u8]| parse_res(Box::leak(data.to_vec().into_boxed_slice()));
        let mut good = Vec::new();
        entry(&mut good, &Id::Number(0), &Id::Number(0), 0, b"");
        let first = good.len();
        entry(&mut good, &Id::Number(10), &Id::Number(1), 0x409, b"abcd");
        let resources = parse(&good).unwrap();
        assert_eq!(resources.len(), 1);
        // Cut anywhere but between the two.
        for n in (1..good.len()).filter(|&n| n != first) {
            assert!(parse(&good[..n]).is_err(), "its first {n} bytes");
        }
        // No header: zeros after it, few or many.
        for zeros in [8, 12, 64] {
            let data = [&good[..], &vec![0; zeros]].concat();
            assert!(parse(&data).is_err(), "{zeros} zeros after it");
        }
        let with = |at: usize, v: u32| {
            let mut data = good.clone();
            data[first + at..first + at + 4].copy_from_slice(&v.to_le_bytes());
            parse(&data)
        };
        for header in [8, 28, 36, u32::MAX] {
            assert_eq!(with(4, header).unwrap(), resources, "header {header}");
        }
        for size in [5, 400, 0xFFFF_FFF0, u32::MAX] {
            assert!(with(0, size).is_err(), "size {size:#x}");
        }
    }

    #[test]
    fn res_files_to_a_tree() {
        let mut res = Vec::new();
        entry(&mut res, &Id::Number(0), &Id::Number(0), 0, b"");
        entry(
            &mut res,
            &Id::Number(16),
            &Id::Number(1),
            0x409,
            b"version!",
        );
        entry(&mut res, &name("MYTYPE"), &name("b"), 0x409, b"bee");
        entry(&mut res, &name("MYTYPE"), &Id::Number(5), 0x409, b"five");
        entry(&mut res, &name("MYTYPE"), &name("A"), 0x407, b"a-de");
        entry(&mut res, &name("MYTYPE"), &name("A"), 0x409, b"a-us");
        let res: &'static [u8] = Box::leak(res.into_boxed_slice());
        let parsed = parse_res(res).unwrap();
        assert_eq!(parsed.len(), 5);
        let r = plan(parsed.clone()).unwrap();
        let mut out = vec![0u8; r.size as usize];
        write(&r, &mut out, Rva::new(0x9000));
        let u16_at = |o: u32| u16::from_le_bytes([out[o as usize], out[o as usize + 1]]);
        let u32_at =
            |o: u32| u32::from_le_bytes(out[o as usize..o as usize + 4].try_into().unwrap());
        // The root: one named type (MYTYPE), one numbered (16).
        assert_eq!((u16_at(12), u16_at(14)), (1, 1));
        assert_eq!(u32_at(16 + 8), 16, "RT_VERSION's ID");
        // MYTYPE's names: "A", "b" (by upper case), then 5.
        let mytype = u32_at(16 + 4) & 0x7FFF_FFFF;
        assert_eq!((u16_at(mytype + 12), u16_at(mytype + 14)), (2, 1));
        let s = u32_at(mytype + 16) & 0x7FFF_FFFF;
        assert_eq!((u16_at(s), u16_at(s + 2)), (1, u16::from(b'A')));
        // A's languages: 0x407, then 0x409; the latter's data is "a-us".
        let a = u32_at(mytype + 16 + 4) & 0x7FFF_FFFF;
        assert_eq!(u32_at(a + 16 + 8), 0x409);
        let e = u32_at(a + 16 + 8 + 4);
        let data = u32_at(e) - 0x9000;
        assert_eq!(&out[data as usize..data as usize + 4], b"a-us");
        assert_eq!(u32_at(e + 4), 4);
        assert_eq!(data % 8, 0);
        // A duplicate is refused.
        let mut twice = parsed.clone();
        twice.push(parsed[0].clone());
        assert!(plan(twice).is_err());
    }
}
