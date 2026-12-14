//! The image's groups: the pieces of input sections of one name and one
//! set of characteristics, which the output sections are made of.

use super::chunk::{Chunk, ChunkKind};
use super::section_names::{base_name, output_name};
use crate::merge::{Plan, output_characteristics};
use crate::object::scn;
use turbonop_hash::{Map, Names};

/// The chunks of one input section name and one set of characteristics.
pub(super) struct Group {
    /// The output section it goes to.
    pub output: Vec<u8>,
    /// Its name: its input sections'.
    pub name: Vec<u8>,
    /// Its characteristics.
    pub characteristics: u32,
    /// Its chunks, in input order.
    pub chunks: Vec<u32>,
}

impl Group {
    /// Whether it is its output section's own (they have one name, `$`
    /// suffix aside), not merged into it.
    pub fn is_own(&self) -> bool {
        base_name(&self.name) == self.output
    }

    /// What the groups are sorted by: their output sections, then their
    /// names.
    pub fn key(&self) -> (&[u8], &[u8], u32) {
        (&self.output, &self.name, self.characteristics)
    }
}

/// The groups as they are put together, and the chunks in them.
pub(super) struct Groups<'a> {
    /// Every chunk.
    pub chunks: Vec<Chunk>,
    /// The groups, as each was first met.
    pub list: Vec<Group>,
    /// Where the output sections' names come from.
    plan: &'a Plan,
    /// `/MERGE`'s sections.
    user_merges: Vec<&'a [u8]>,
    /// Whether the image has `/GUARD`'s tables.
    guard_tables: bool,
    x86: bool,
    /// Each (input name, characteristics)'s group: the names are the
    /// inputs' own bytes, so finding one copies nothing; the output name is
    /// worked out once per distinct one.
    index: Map<(&'static [u8], u32), usize>,
    /// The groups of the input sections, by their names' hashes, which are
    /// found in parallel: each name's, by characteristics.
    hashed: Names<'static, Vec<(u32, usize)>>,
    /// Each name's first characteristics (`$` suffix aside): a `/MERGE`
    /// moves only the first section of its name, as link.exe does it; the
    /// name's groups of other characteristics stay a section of their own.
    first_characteristics: Map<Vec<u8>, u32>,
}

impl<'a> Groups<'a> {
    /// No groups yet.
    pub fn new(config: &'a crate::config::Config, plan: &'a Plan) -> Groups<'a> {
        Groups {
            chunks: Vec::new(),
            list: Vec::new(),
            plan,
            user_merges: config.merges.iter().map(|m| m.from.as_bytes()).collect(),
            guard_tables: config.guard_tables(),
            x86: config.target_machine().is_x86(),
            index: Map::default(),
            hashed: Names::default(),
            first_characteristics: Map::default(),
        }
    }

    /// Adds `chunk` to the group of `name` and `characteristics`: the
    /// chunk's index.
    pub fn add(&mut self, name: &'static [u8], characteristics: u32, chunk: Chunk) -> u32 {
        let characteristics = output_characteristics(name, characteristics, self.x86);
        let c = self.push(chunk);
        let g = self.group(name, characteristics);
        self.list[g].chunks.push(c);
        c
    }

    /// [`Groups::add`], with the name's hash ([`turbonop_hash::name_hash`]).
    pub fn add_hashed(
        &mut self,
        hash: u32,
        name: &'static [u8],
        characteristics: u32,
        chunk: Chunk,
    ) -> u32 {
        let characteristics = output_characteristics(name, characteristics, self.x86);
        let c = self.push(chunk);
        let found = self
            .hashed
            .get_hashed(hash, name)
            .and_then(|v| v.iter().find(|e| e.0 == characteristics));
        let g = match found {
            Some(&(_, g)) => g,
            None => {
                let g = self.group(name, characteristics);
                self.hashed
                    .get_mut_or_insert_with(hash, name, Vec::new)
                    .push((characteristics, g));
                g
            }
        };
        self.list[g].chunks.push(c);
        c
    }

    fn push(&mut self, chunk: Chunk) -> u32 {
        let c = u32::try_from(self.chunks.len()).expect("fewer than 4 billion chunks");
        self.chunks.push(chunk);
        c
    }

    /// The group of `name` and `characteristics`, made if there is none.
    fn group(&mut self, name: &'static [u8], characteristics: u32) -> usize {
        if let Some(&g) = self.index.get(&(name, characteristics)) {
            return g;
        }
        let output = self.output_of(name, characteristics);
        self.new_group(output, name, characteristics, Vec::new())
    }

    fn new_group(
        &mut self,
        output: Vec<u8>,
        name: &'static [u8],
        characteristics: u32,
        chunks: Vec<u32>,
    ) -> usize {
        self.index.insert((name, characteristics), self.list.len());
        self.list.push(Group {
            output,
            name: name.to_vec(),
            characteristics,
            chunks,
        });
        self.list.len() - 1
    }

    /// The output section the group of `name` and `characteristics` goes to.
    fn output_of(&mut self, name: &[u8], characteristics: u32) -> Vec<u8> {
        let merges = &self.plan.merges;
        // (A delay-load address table, written to as its DLL loads, goes to
        // .data as link.exe puts it, the rest of .didat to .rdata.)
        if name.starts_with(b".didat") && characteristics & scn::MEM_WRITE != 0 {
            // (With /GUARD's tables, in a section of its own, which the
            // loader can protect once the DLLs load.)
            return if self.guard_tables {
                b".didat".to_vec()
            } else {
                output_name(b".data", merges)
            };
        }
        if name.starts_with(b".idata$") {
            if characteristics & scn::MEM_WRITE == 0 {
                // (An object's, read-only: not the imports' section, which
                // link.exe makes writable, so not placed as that is.)
                return b".idata".to_vec();
            }
            if let Some(directory) = &self.plan.import_directory
                && name != b".idata$5"
            {
                return output_name(directory, merges);
            }
        }
        let base = base_name(name);
        let first = *self
            .first_characteristics
            .entry(base.to_vec())
            .or_insert(characteristics);
        if first != characteristics && self.user_merges.contains(&base) {
            base.to_vec()
        } else {
            output_name(name, merges)
        }
    }

    /// What `/OPT:REF` discarded (each name and characteristics, and the
    /// largest alignment): the groups only discarded sections were in, empty;
    /// and the groups with a discarded section aligned more than what stays
    /// still start at that alignment, as link.exe places them (LIBCMTD's
    /// .rdata on 32 bytes though nothing kept in it wants more than 16).
    pub fn add_discarded(&mut self, discarded: Discarded) {
        let mut emptied = Discarded::default();
        let mut aligned: Map<usize, u32> = Map::default();
        for ((name, characteristics), align) in discarded.0 {
            let characteristics = output_characteristics(name, characteristics, self.x86);
            match self.index.get(&(name, characteristics)) {
                Some(&g) => {
                    let a = aligned.entry(g).or_insert(1);
                    *a = (*a).max(align);
                }
                None => emptied.add(name, characteristics, align),
            }
        }
        let empty = |align, characteristics: u32| Chunk {
            uninitialized: characteristics & scn::CNT_UNINITIALIZED_DATA != 0,
            ..Chunk::new(ChunkKind::Empty, align, 0)
        };
        let mut aligned: Vec<_> = aligned.into_iter().collect();
        aligned.sort_unstable();
        for (g, align) in aligned {
            let most = self.list[g]
                .chunks
                .iter()
                .map(|&c| self.chunks[c as usize].align)
                .max()
                .unwrap_or(1);
            if align > most {
                let c = self.push(empty(align, self.list[g].characteristics));
                self.list[g].chunks.insert(0, c);
            }
        }
        let mut emptied: Vec<_> = emptied.0.into_iter().collect();
        emptied.sort_unstable();
        for ((name, characteristics), align) in emptied {
            let c = self.push(empty(align, characteristics));
            let output = output_name(name, &self.plan.merges);
            self.new_group(output, name, characteristics, vec![c]);
        }
    }

    /// A group that is listed, if with nothing in it.
    pub fn add_listed(&mut self, name: &'static [u8], characteristics: u32) {
        let characteristics = output_characteristics(name, characteristics, self.x86);
        if !self.index.contains_key(&(name, characteristics)) {
            let output = output_name(name, &self.plan.merges);
            self.new_group(output, name, characteristics, Vec::new());
        }
    }
}

/// The sections that aren't in the image: each name and characteristics'
/// largest alignment.
#[derive(Default)]
pub(super) struct Discarded(Map<(&'static [u8], u32), u32>);

impl Discarded {
    /// A section of `name` and `characteristics` on `align` isn't in the
    /// image.
    pub fn add(&mut self, name: &'static [u8], characteristics: u32, align: u32) {
        let a = self.0.entry((name, characteristics)).or_insert(1);
        *a = (*a).max(align);
    }

    /// `other`'s sections too.
    pub fn extend(&mut self, other: Discarded) {
        for ((name, characteristics), align) in other.0 {
            self.add(name, characteristics, align);
        }
    }
}
