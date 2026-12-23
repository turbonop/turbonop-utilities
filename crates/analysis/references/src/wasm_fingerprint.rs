//! Fingerprints of WebAssembly functions: their instructions, with the
//! functions they call and the data whose addresses they hold as
//! references, not as the numbers a link gives them. (Adding a function
//! renumbers those after it; that alone changes nothing about what calls
//! them.)

use rustc_hash::FxHashMap;
use turbonop_fingerprint::Item;
use turbonop_image::WASM_MEMORY;
use turbonop_wasm_isa::code::{self, BlockType, Imm};
use turbonop_xref::Graph;

/// Where a function's references lead, as whoever reads it numbers places.
pub trait Places {
    /// The place of the function whose body is at `address`.
    fn function(&self, address: u64) -> Option<u32>;
    /// The place `address`, in memory, is in, and how far into it.
    fn data(&self, address: u64) -> Option<(u32, u64)>;
}

/// (A graph's: its nodes.)
impl Places for Graph {
    fn function(&self, address: u64) -> Option<u32> {
        self.node_starting_at(address)
    }

    fn data(&self, address: u64) -> Option<(u32, u64)> {
        let n = self.node_at(address)?;
        let node = self.nodes()[n as usize];
        (!node.code).then_some((n, address - node.start))
    }
}

/// What a module's indices mean.
pub struct Module<'d> {
    /// The address of each function it defines, by index.
    functions: FxHashMap<u32, u64>,
    /// Its functions' names (its imported ones' among them), by index.
    names: FxHashMap<u32, &'d [u8]>,
    /// Its function types, each as encoded.
    types: Vec<&'d [u8]>,
    /// The type of each function it defines, by its address.
    types_at: FxHashMap<u64, u32>,
}

impl<'d> Module<'d> {
    /// Reads what `m`'s indices mean.
    pub fn new(m: &turbonop_wasm::Module<'d>) -> Self {
        let code_at = m
            .sections()
            .iter()
            .find(|s| s.id == turbonop_wasm::SECTION_CODE)
            .map_or(0, |s| s.contents_offset);
        let functions: FxHashMap<u32, u64> = m
            .functions()
            .iter()
            .filter_map(|p| Some((p.index, m.body(p)?.0.checked_sub(code_at)?)))
            .collect();
        let first = m.imported_functions();
        let types_at = (first..)
            .zip(m.function_type_indices())
            .filter_map(|(f, ty)| Some((*functions.get(&f)?, ty)))
            .collect();
        Module {
            functions,
            types_at,
            names: m.names(1).iter().map(|n| (n.index, n.name)).collect(),
            types: m.function_types(),
        }
    }

    /// The fingerprint of the function whose `body` is at `address`: what
    /// it is of [`Module::code`], and its type.
    pub fn code_at(&self, address: u64, body: &[u8], places: &impl Places) -> Item {
        let mut item = self.code(body, places);
        if let Some(&ty) = self.types_at.get(&address) {
            let mut own = item.local.to_le_bytes().to_vec();
            self.function_type(&mut own, ty);
            item.local = turbonop_fingerprint::data(&own, own.len() as u64, &[]).local;
        }
        item
    }

    /// The fingerprint of a function's `body` (its locals, then its
    /// instructions).
    pub fn code(&self, body: &[u8], places: &impl Places) -> Item {
        let start = code::locals(body).map_or(0, |l| l.code_start);
        // Its bytes, each reference's replaced by what kind it is.
        let mut own: Vec<u8> = body.get(..start).unwrap_or(&[]).to_vec();
        let mut refs = Vec::new();
        let mut refer = |own: &mut Vec<u8>, node: u32, into: u64| {
            own.push(b'r');
            own.extend_from_slice(&into.to_le_bytes());
            refs.push(node);
        };
        let instructions = body.get(start..).unwrap_or(&[]);
        for (at, instruction) in code::instructions(instructions) {
            let Ok(i) = instruction else {
                // (What isn't code: as it is.)
                own.extend_from_slice(instructions.get(at..).unwrap_or(&[]));
                break;
            };
            let opcode = i.opcode();
            let imm = i.immediates();
            own.push(opcode.prefix());
            own.extend_from_slice(&opcode.code().to_le_bytes());
            let memory = |v: u64| {
                let at = WASM_MEMORY.checked_add(v).filter(|_| v != 0)?;
                places.data(at)
            };
            // (Asked once of each number: whoever numbers places may count.)
            let held = match imm {
                Imm::I32(v) => memory(u64::from(v.cast_unsigned())),
                Imm::I64(v) => memory(v.cast_unsigned()),
                Imm::MemArg(a) => memory(a.offset),
                _ => None,
            };
            match imm {
                // call, return_call, ref.func
                Imm::Index(f)
                    if opcode.prefix() == 0 && matches!(opcode.code(), 0x10 | 0x12 | 0xD2) =>
                {
                    let node = (self.functions.get(&f)).and_then(|&a| places.function(a));
                    match (node, self.names.get(&f)) {
                        (Some(n), _) => refer(&mut own, n, 0),
                        (None, Some(name)) => {
                            own.push(b'n');
                            own.extend_from_slice(name);
                            own.push(0);
                        }
                        (None, None) => own.extend_from_slice(&f.to_le_bytes()),
                    }
                }
                // call_indirect, return_call_indirect
                Imm::Two(ty, table)
                    if opcode.prefix() == 0 && matches!(opcode.code(), 0x11 | 0x13) =>
                {
                    self.function_type(&mut own, ty);
                    own.extend_from_slice(&table.to_le_bytes());
                }
                Imm::Block(BlockType::Index(ty)) => self.function_type(&mut own, ty),
                Imm::I32(_) | Imm::I64(_) if let Some((n, into)) = held => {
                    refer(&mut own, n, into);
                }
                Imm::MemArg(a) if let Some((n, into)) = held => {
                    own.extend_from_slice(&a.align.to_le_bytes());
                    own.extend_from_slice(&a.memory.to_le_bytes());
                    refer(&mut own, n, into);
                }
                _ => {
                    let end = at.saturating_add(i.len());
                    own.extend_from_slice(instructions.get(at..end).unwrap_or(&[]));
                }
            }
        }
        let mut item = turbonop_fingerprint::data(&own, own.len() as u64, &[]);
        item.refs = refs;
        item
    }

    /// A function type: what it is, if it can be read, not which.
    fn function_type(&self, own: &mut Vec<u8>, index: u32) {
        match self.types.get(index as usize) {
            Some(ty) => {
                own.push(b't');
                own.extend_from_slice(ty);
            }
            None => {
                own.push(b'i');
                own.extend_from_slice(&index.to_le_bytes());
            }
        }
    }
}
