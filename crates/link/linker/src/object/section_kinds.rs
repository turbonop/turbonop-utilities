//! The kinds of sections an object has.

use super::{SECTION_ATTRIBUTES_IGNORED, scn, with_contents};
use turbonop_hash::Set;

/// Nearly every object has a few names and kinds, found soonest by looking
/// at each; one of more has them hashed.
const FEW: usize = 32;

/// An object's sections' names and kinds, each once, in order.
#[derive(Default)]
pub(super) struct SectionKinds {
    /// [`Object::section_kinds`](super::Object::section_kinds).
    pub kinds: Vec<(&'static [u8], u32, u32)>,
    /// [`Object::section_names`](super::Object::section_names).
    pub names: Vec<(&'static [u8], u32)>,
    /// The first sections that weren't met before, as their headers have
    /// them: their names' eight bytes, and what matters here of their
    /// characteristics. Nearly every section is like one of these, known
    /// without a look at its name.
    met: Vec<(u64, u32)>,
    /// The kinds, once they're not few.
    many_kinds: Set<(&'static [u8], u32)>,
    /// The names, once they're not few.
    many_names: Set<&'static [u8]>,
}

impl SectionKinds {
    /// Adds a section: its name as its header has it (`field`: the same in
    /// one object for the same name), and its whole name.
    #[inline]
    pub fn add(&mut self, field: [u8; 8], name: &'static [u8], characteristics: u32) {
        const MATTERS: u32 = !SECTION_ATTRIBUTES_IGNORED | scn::LNK_REMOVE;
        let section = (u64::from_le_bytes(field), characteristics & MATTERS);
        if !self.met.contains(&section) {
            if self.met.len() < FEW {
                self.met.push(section);
            }
            self.add_new(name, characteristics);
        }
    }

    /// Adds a section that isn't like the first ones.
    fn add_new(&mut self, name: &'static [u8], characteristics: u32) {
        let base = name.split(|&b| b == b'$').next().unwrap_or(name);
        if characteristics & scn::LNK_REMOVE != 0 {
            self.add_name(base, characteristics);
            return;
        }
        let attributes = with_contents(characteristics & !SECTION_ATTRIBUTES_IGNORED);
        let is_met = if self.kinds.len() >= FEW {
            if self.many_kinds.is_empty() {
                let kinds = self.kinds.iter().map(|k| (k.0, k.1));
                self.many_kinds.extend(kinds);
            }
            !self.many_kinds.insert((base, attributes))
        } else {
            // (The attributes compared first: they differ more cheaply.)
            let same = |k: &(&[u8], u32, u32)| k.1 == attributes && k.0 == base;
            self.kinds.iter().any(same)
        };
        if !is_met {
            self.kinds.push((base, attributes, characteristics));
            // (A section of a kind met has a name met.)
            self.add_name(base, characteristics);
        }
    }

    fn add_name(&mut self, base: &'static [u8], characteristics: u32) {
        if self.names.len() >= FEW {
            if self.many_names.is_empty() {
                self.many_names.extend(self.names.iter().map(|n| n.0));
            }
            if !self.many_names.insert(base) {
                return;
            }
        } else if self.names.iter().any(|n| n.0 == base) {
            return;
        }
        self.names.push((base, characteristics));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kinds and names of `sections`, worked out the plain way.
    type Plain = (Vec<(&'static [u8], u32, u32)>, Vec<(&'static [u8], u32)>);

    fn plain(sections: &[(&'static [u8], u32)]) -> Plain {
        let (mut kinds, mut names) = (Vec::new(), Vec::<(&[u8], u32)>::new());
        for &(name, characteristics) in sections {
            let base = name.split(|&b| b == b'$').next().unwrap();
            if characteristics & scn::LNK_REMOVE == 0 {
                let attributes = with_contents(characteristics & !SECTION_ATTRIBUTES_IGNORED);
                if !kinds
                    .iter()
                    .any(|k: &(&[u8], u32, u32)| (k.0, k.1) == (base, attributes))
                {
                    kinds.push((base, attributes, characteristics));
                }
            }
            if !names.iter().any(|n| n.0 == base) {
                names.push((base, characteristics));
            }
        }
        (kinds, names)
    }

    /// Each name and kind once, by its first section, however many there
    /// are, and whatever differs of them.
    #[test]
    fn each_kind_is_listed_once() {
        for distinct in [1u32, 5, 31, 32, 33, 40, 200] {
            let mut sections: Vec<(&'static [u8], u32)> = Vec::new();
            for i in 0..1000u32 {
                let k = i.wrapping_mul(7919) % distinct;
                let suffix = ["", "$a", "$bc"][(i % 3) as usize];
                let name: &'static str = format!(".s{k}{suffix}").leak();
                let ignored = [0, scn::ALIGN_MASK & 0x0030_0000, scn::LNK_COMDAT];
                let contents = [scn::CNT_CODE, 0, scn::CNT_INITIALIZED_DATA];
                let removed = if i % 11 == 0 { scn::LNK_REMOVE } else { 0 };
                let characteristics = ignored[(i / 3 % 3) as usize]
                    | contents[(i / 9 % 3) as usize]
                    | removed
                    | scn::MEM_READ;
                sections.push((name.as_bytes(), characteristics));
            }
            let mut found = SectionKinds::default();
            let mut fields: Vec<&[u8]> = Vec::new();
            for &(name, characteristics) in &sections {
                // (A long name's field: where it is.)
                let mut field = [0; 8];
                if name.len() <= 8 {
                    field[..name.len()].copy_from_slice(name);
                } else {
                    let at = fields.iter().position(|f| *f == name);
                    let at = at.unwrap_or_else(|| {
                        fields.push(name);
                        fields.len() - 1
                    });
                    field = format!("/{at:07}").into_bytes().try_into().unwrap();
                }
                found.add(field, name, characteristics);
            }
            assert_eq!((found.kinds, found.names), plain(&sections), "{distinct}");
        }
    }
}
