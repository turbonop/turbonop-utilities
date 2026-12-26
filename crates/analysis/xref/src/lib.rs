//! Cross-references: a graph of what each function and datum of an image
//! refers to, and why each is reachable.
//!
//! The nodes are address ranges (functions, data, tables), given by the
//! caller from symbols. The edges come from the code ([`scan`]: direct
//! calls and branches, and the addresses operands compute), from pointers
//! in data (an image's relocations say where they are), and from what the
//! caller knows about the format (a function owns its unwind data, unwind
//! data names its handler). [`Graph::reach`] walks the edges from roots
//! (entry points, exports, initializer tables); [`Reach::chain`] is the
//! shortest path to a node, which says why it is there.
//!
//! A virtual function needs no special case: a vtable points to it, and a
//! constructor or destructor (which store the vtable's address in the
//! object) refers to the vtable, so the chain to it runs through whoever
//! constructs or destroys an object of the class.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

mod generic;
mod scan;
mod sweep;

pub use scan::{
    Arch, CodeRef, Held, Memory, Mode, Part, Via, scan, scan_absolute, scan_held, scan_image,
    scan_parts, scan_with,
};

/// One node: `[start, end)`, and whether it is code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    /// Where it starts.
    pub start: u64,
    /// Where it ends (exclusive).
    pub end: u64,
    /// Whether it is code (its references are found by disassembly).
    pub code: bool,
}

/// Why one node refers to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Edge {
    /// Its code calls the other.
    Call,
    /// Its code branches to the other (a tail call, or a jump table's
    /// target).
    Jump,
    /// Its code computes or accesses the other's address.
    Address,
    /// It holds a pointer to the other (a vtable's slot, a table of
    /// functions, an initializer list).
    Pointer,
    /// The other overrides it: a virtual call of it may come to the other.
    Overridden,
    /// The other belongs to it (a function's unwind data, exception
    /// handling tables, a vtable's RTTI).
    Attached,
}

impl Edge {
    /// How the edge reads in a chain: "`a` calls `b`".
    pub fn verb(self) -> &'static str {
        match self {
            Edge::Call => "calls",
            Edge::Jump => "jumps to",
            Edge::Address => "refers to",
            Edge::Pointer => "points to",
            Edge::Overridden => "is overridden by",
            Edge::Attached => "owns",
        }
    }
}

/// A node's index, from its position ([`Builder::new`] holds the count
/// below `u32::MAX - 1`, which the reach markers use).
fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// How far before a node of data an address in no node may be and still mean
/// it.
pub const NEAR: u64 = 16;

/// Builds a [`Graph`] from nodes, then edges given by address.
pub struct Builder {
    nodes: Vec<Node>,
    edges: Vec<(u32, u32, Edge)>,
    refs: Vec<CodeRef>,
    image_base: Option<u64>,
    /// See [`Builder::absolute_bias`].
    bias: u64,
    /// See [`Builder::mode`].
    mode: Mode,
    /// See [`Builder::through`].
    through: std::collections::BTreeMap<u64, u64>,
    /// See [`Builder::forward`].
    forwards: Forwards,
    /// See [`Builder::a32`].
    a32: turbonop_hash::Set<u64>,
    /// The references to addresses in no node (and the node of each).
    missed: Vec<(u32, CodeRef)>,
    /// Which nodes to split where they are referred to (empty: none).
    split: Vec<bool>,
    /// The edges to or from a node to split, by address.
    addressed: Vec<Addressed>,
    /// See [`Builder::begins`].
    begins: turbonop_hash::Map<u64, u64>,
}

/// Jumps in no node, and where each goes (see [`Builder::forward`]).
type Forwards = turbonop_hash::Map<u64, u64>;

/// An edge to or from a node to split: from (and its address), to (and its
/// address), and its kind.
type Addressed = (u32, u64, u32, u64, Edge);

/// The nodes after splitting, each one's origin, and each builder node's
/// pieces (first, count).
type Pieces = (Vec<Node>, Vec<u32>, Vec<(u32, u32)>);

impl Builder {
    /// A builder of the graph of `nodes`, which are sorted by start, outer
    /// before inner (by [`Builder::new`]); a node's index is its position in
    /// that order. Empty nodes are kept (as places a name points), but
    /// nothing is inside them.
    ///
    /// # Panics
    ///
    /// If there are `u32::MAX` nodes or more (indexes are `u32`).
    pub fn new(mut nodes: Vec<Node>) -> Self {
        assert!(
            u32::try_from(nodes.len()).is_ok_and(|n| n < u32::MAX - 1),
            "too many nodes"
        );
        nodes.sort_by_key(|n| (n.start, std::cmp::Reverse(n.end)));
        Builder {
            nodes,
            edges: Vec::new(),
            refs: Vec::new(),
            image_base: None,
            bias: 0,
            mode: Mode::default(),
            through: std::collections::BTreeMap::new(),
            forwards: Forwards::default(),
            a32: turbonop_hash::Set::default(),
            missed: Vec::new(),
            split: Vec::new(),
            addressed: Vec::new(),
            begins: turbonop_hash::Map::default(),
        }
    }

    /// Splits node `node` (unlabeled data, say, which may hold several
    /// objects) where it is referred to: each address an edge reaches in it
    /// starts a piece, which runs to the next. Edges from it come from the
    /// piece holding their address. Call it before adding edges.
    pub fn split(&mut self, node: u32) {
        if self.split.is_empty() {
            self.split = vec![false; self.nodes.len()];
        }
        self.split[node as usize] = true;
    }

    /// In a node to split, `at` is inside the object that begins at `start`
    /// (a C++ vtable, whose objects point past its first two words): what
    /// refers to `at` refers to that object, and doesn't cut it in two.
    /// Call it before adding edges.
    pub fn begins(&mut self, at: u64, start: u64) {
        self.begins.insert(at, start);
    }

    fn is_split(&self, node: u32) -> bool {
        self.split.get(node as usize).copied().unwrap_or(false)
    }

    /// Adds an edge from `from` (at `from_at`) to `to` (at `to_at`); the
    /// addresses matter only for nodes to split.
    fn add(&mut self, from: u32, from_at: u64, to: u32, to_at: u64, kind: Edge) {
        if self.is_split(from) || self.is_split(to) {
            let within = |start: &u64| self.nodes[to as usize].start <= *start;
            let begins = self.begins.get(&to_at).copied().filter(within);
            let to_at = if self.is_split(to) {
                begins.unwrap_or(to_at)
            } else {
                to_at
            };
            self.addressed.push((from, from_at, to, to_at, kind));
        } else if from != to {
            self.edges.push((from, to, kind));
        }
    }

    /// Where the image starts, in the nodes' address space, for references
    /// relative to it (see [`scan_image`]).
    pub fn image_base(&mut self, base: u64) {
        self.image_base = Some(base);
    }

    /// What absolute addresses code builds less the nodes' are (a PE
    /// image's preferred base: see [`scan_absolute`]).
    pub fn absolute_bias(&mut self, bias: u64) {
        self.bias = bias;
    }

    /// How the code is read (its words' byte order, MIPS's image's flags:
    /// see [`scan_image`]).
    pub fn mode(&mut self, mode: Mode) {
        self.mode = mode;
    }

    /// Where, in the nodes to split, something refers to so far: by address,
    /// each once.
    pub fn starts_referred_to(&self) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .addressed
            .iter()
            .filter(|a| self.is_split(a.2))
            .map(|a| a.3)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// How the code is read, as set.
    pub fn code_mode(&self) -> Mode {
        self.mode
    }

    /// Which nodes (by start) of a 32-bit ARM image are A32 code: the rest
    /// is read as T32. Call it before scanning code.
    pub fn a32(&mut self, starts: turbonop_hash::Set<u64>) {
        self.a32 = starts;
    }

    /// The word at `slot` (a GOT's entry) holds `to`: code that loads it
    /// refers to `to`, not to the GOT (as PIC code reaches its data and
    /// functions, MIPS's and others' whose linker didn't relax the load).
    /// Call it before scanning code.
    pub fn through(&mut self, slot: u64, to: u64) {
        self.through.insert(slot, to);
    }

    /// The code at `at`, in no node, only jumps to `to` (an incremental
    /// link's table of jumps, a linker's thunk): what refers to `at` means
    /// the node there. Call it before adding edges.
    pub fn forward(&mut self, at: u64, to: u64) {
        self.forwards.insert(at, to);
    }

    /// Each jump given to [`Builder::forward`], and where it goes.
    pub fn forwards(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.forwards.iter().map(|(&at, &to)| (at, to))
    }

    /// The references code makes to addresses in no node: what a caller may
    /// find nodes for ([`Builder::insert`]).
    pub fn missed(&self) -> impl Iterator<Item = CodeRef> + '_ {
        self.missed.iter().map(|m| m.1)
    }

    /// Adds nodes (each sorted by start, apart from one another and from
    /// every node here), and the edges of the references that missed them.
    /// Every node's index after is by its place among them all: each added
    /// one's is returned, and the others keep their order.
    pub fn insert(&mut self, arch: Arch, added: &[Node]) -> Vec<u32> {
        self.insert_as(arch, added, false)
    }

    /// [`Builder::insert`], of nodes to split where they are referred to (see
    /// [`Builder::split`]).
    pub fn insert_split(&mut self, arch: Arch, added: &[Node]) -> Vec<u32> {
        self.insert_as(arch, added, true)
    }

    fn insert_as(&mut self, arch: Arch, added: &[Node], to_split: bool) -> Vec<u32> {
        if added.is_empty() {
            return Vec::new();
        }
        assert!(
            u32::try_from(self.nodes.len() + added.len()).is_ok_and(|n| n < u32::MAX - 1),
            "too many nodes"
        );
        let old = std::mem::take(&mut self.nodes);
        let split = std::mem::take(&mut self.split);
        let mut nodes = Vec::with_capacity(old.len() + added.len());
        let mut moved = Vec::with_capacity(old.len());
        let mut placed = Vec::with_capacity(added.len());
        let mut new = added.iter().copied().peekable();
        for node in old {
            while let Some(n) = new.next_if(|n| n.start < node.start) {
                placed.push(index(nodes.len()));
                nodes.push(n);
            }
            moved.push(index(nodes.len()));
            nodes.push(node);
        }
        for n in new {
            placed.push(index(nodes.len()));
            nodes.push(n);
        }
        if !split.is_empty() {
            self.split = vec![false; nodes.len()];
            for (i, s) in split.into_iter().enumerate() {
                self.split[moved[i] as usize] = s;
            }
        }
        self.nodes = nodes;
        if to_split {
            for &n in &placed {
                self.split(n);
            }
        }
        for e in &mut self.edges {
            (e.0, e.1) = (moved[e.0 as usize], moved[e.1 as usize]);
        }
        for a in &mut self.addressed {
            (a.0, a.2) = (moved[a.0 as usize], moved[a.2 as usize]);
        }
        for (from, r) in std::mem::take(&mut self.missed) {
            self.apply(moved[from as usize], arch, &[r]);
        }
        placed
    }

    /// The nodes, in the builder's order.
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// The node `address` is in: the last starting at or before it that
    /// extends past it; or, of a jump in none, the node it goes to (see
    /// [`Builder::forward`]).
    pub fn node_at(&self, address: u64) -> Option<u32> {
        node_at(&self.nodes, address)
            .or_else(|| node_at(&self.nodes, *self.forwards.get(&address)?))
    }

    /// The node starting at `address` (or that a jump there goes to).
    pub fn node_starting_at(&self, address: u64) -> Option<u32> {
        node_starting_at(&self.nodes, address)
            .or_else(|| node_starting_at(&self.nodes, *self.forwards.get(&address)?))
    }

    /// The data starting at most [`NEAR`] bytes after `address`: what code
    /// means by an address just before it (compilers fold a constant offset
    /// into an address, `table - 1` for a table indexed from 1). Never a
    /// function: one is called at its start.
    fn node_just_after(&self, address: u64) -> Option<u32> {
        let i = self.nodes.partition_point(|n| n.start <= address);
        let n = self.nodes.get(i)?;
        (!n.code && n.start - address <= NEAR).then_some(index(i))
    }

    /// Adds an edge from node `from` to node `to`. An edge from a node to
    /// itself is dropped.
    pub fn edge(&mut self, from: u32, to: u32, kind: Edge) {
        let (f, t) = (
            self.nodes[from as usize].start,
            self.nodes[to as usize].start,
        );
        self.add(from, f, to, t, kind);
    }

    /// Adds an edge from the node containing `from` to the node containing
    /// `to`, if both are in nodes. A pointer to the first byte past a node
    /// (a table's end) is not to it.
    pub fn edge_at(&mut self, from: u64, to: u64, kind: Edge) {
        if let (Some(f), Some(t)) = (self.node_at(from), self.node_at(to)) {
            self.add(f, from, t, to, kind);
        }
    }

    /// Scans the code of node `node` (`code`, its bytes) and adds the edges
    /// it makes. A call or branch counts only to the start of a node (to
    /// within one, it is the node's own control flow, or a decoding of data
    /// as code), or, on 64-bit PowerPC, to a function's local entry point
    /// (ELFv2's: 4, 8, 16, 32, or 64 bytes in, past where its global entry
    /// computes its TOC pointer); an address counts anywhere in a node, or in no node but
    /// just before data (see [`NEAR`]), and a computed one ([`Via::AddressOf`])
    /// just before data counts for it too, even inside another (`table - 1`
    /// where tables are packed back to back).
    pub fn code(&mut self, node: u32, arch: Arch, code: &[u8]) {
        self.code_with(node, arch, code, &|_| None);
    }

    /// [`Builder::code`], knowing the code's literals (`literal`: the word
    /// at an address in code's sections), and the GOT's entries (see
    /// [`Builder::through`]; [`scan_with`]).
    pub fn code_with(
        &mut self,
        node: u32,
        arch: Arch,
        code: &[u8],
        literal: &dyn Fn(u64) -> Option<u64>,
    ) {
        let mut refs = std::mem::take(&mut self.refs);
        refs.clear();
        self.scan_into(node, arch, code, literal, &mut refs);
        self.apply(node, arch, &refs);
        self.refs = refs;
    }

    /// [`Builder::code_with`] of each `(node, code)`: scanned on every
    /// core, then added in order (the graph is as if each were added in
    /// turn).
    pub fn code_all(
        &mut self,
        arch: Arch,
        code: &[(u32, &[u8])],
        literal: &(dyn Fn(u64) -> Option<u64> + Sync),
    ) {
        // (Scanned and resolved to nodes on every core, then added.)
        let this = &*self;
        let resolved: Vec<(Vec<Addition>, Vec<Missed>)> =
            turbonop_par::map_balanced(code, 256, |&(node, bytes)| {
                let mut refs = Vec::new();
                this.scan_into(node, arch, bytes, literal, &mut refs);
                let mut adds = Vec::with_capacity(refs.len());
                let mut missed = Vec::new();
                this.resolve(node, arch, &refs, &mut adds, &mut missed);
                (adds, missed)
            });
        for (adds, missed) in resolved {
            self.missed.extend(missed);
            for (f, fa, t, ta, k) in adds {
                self.add(f, fa, t, ta, k);
            }
        }
    }

    /// The references `node`'s code makes, into `refs`.
    fn scan_into(
        &self,
        node: u32,
        arch: Arch,
        code: &[u8],
        literal: &dyn Fn(u64) -> Option<u64>,
        refs: &mut Vec<CodeRef>,
    ) {
        let start = self.nodes[node as usize].start;
        let start = start | u64::from(arch == Arch::Arm && !self.a32.contains(&start));
        let through = &self.through;
        let got = |at: u64| through.get(&at).copied();
        scan_with(
            arch,
            self.mode,
            code,
            start,
            self.image_base,
            self.bias,
            &Memory { got: &got, literal },
            refs,
        );
    }

    /// Adds the edges of `refs`, references from `node`'s code.
    fn apply(&mut self, node: u32, arch: Arch, refs: &[CodeRef]) {
        let mut adds = Vec::new();
        let mut missed = std::mem::take(&mut self.missed);
        self.resolve(node, arch, refs, &mut adds, &mut missed);
        self.missed = missed;
        for (f, fa, t, ta, k) in adds {
            self.add(f, fa, t, ta, k);
        }
    }

    /// The edges `refs` (references from `node`'s code) make, to add in
    /// order: (from, its address, to, its address, kind); and those to
    /// addresses in no node (see [`Builder::missed`]).
    fn resolve(
        &self,
        node: u32,
        arch: Arch,
        refs: &[CodeRef],
        out: &mut Vec<Addition>,
        missed: &mut Vec<(u32, CodeRef)>,
    ) {
        let own = self.nodes[node as usize];
        for r in refs {
            // (A load of a GOT's entry: of what it points to.)
            let through = (r.via == Via::Address)
                .then(|| self.through.get(&r.to).copied())
                .flatten();
            let r = &CodeRef {
                from: r.from,
                to: through.unwrap_or(r.to),
                via: if through.is_some() {
                    Via::AddressOf
                } else {
                    r.via
                },
            };
            // (32-bit ARM's T32 code's address, its low bit set to say so:
            // the function's.)
            let thumb = arch == Arch::Arm
                && r.to & 1 == 1
                && self
                    .node_at(r.to)
                    .is_some_and(|n| self.nodes[n as usize].code);
            let r = &CodeRef {
                to: r.to - u64::from(thumb),
                ..*r
            };
            let (to, kind) = match r.via {
                Via::Call | Via::Jump => {
                    let local = || {
                        (arch == Arch::PowerPc64)
                            .then(|| local_entry_of(&self.nodes, r.to))
                            .flatten()
                    };
                    let Some(to) = self.node_starting_at(r.to).or_else(local) else {
                        // (Most are the node's own branches.)
                        if !(own.start..own.end).contains(&r.to) && self.node_at(r.to).is_none() {
                            missed.push((node, *r));
                        }
                        continue;
                    };
                    (
                        to,
                        if r.via == Via::Call {
                            Edge::Call
                        } else {
                            Edge::Jump
                        },
                    )
                }
                Via::Address | Via::AddressOf => {
                    // A computed address just before a node may mean it
                    // even inside another (tables packed back to back).
                    let next = self.node_just_after(r.to);
                    let at = self.node_at(r.to);
                    // (Not when the address is its own node's start: that
                    // is the node it means.)
                    if r.via == Via::AddressOf
                        && let (Some(a), Some(n)) = (at, next)
                        && a != n
                        && r.to != self.nodes[a as usize].start
                    {
                        out.push((
                            node,
                            self.nodes[node as usize].start,
                            n,
                            self.nodes[n as usize].start,
                            Edge::Address,
                        ));
                    }
                    let Some(to) = at.or(next) else {
                        missed.push((node, *r));
                        continue;
                    };
                    (to, Edge::Address)
                }
            };
            // (An address just before a node is its start.)
            let at = r.to.max(self.nodes[to as usize].start);
            out.push((node, r.from, to, at, kind));
        }
    }

    /// The graph: edges deduplicated, keeping the first kind (in [`Edge`]'s
    /// order) of each pair's.
    pub fn finish(mut self) -> Graph {
        let (nodes, origin, pieces) = self.pieces();
        let mut edges = std::mem::take(&mut self.edges);
        if !self.split.is_empty() {
            // Renumber: a node not split is one piece; edges by address go
            // to and from the piece holding the address.
            for e in &mut edges {
                e.0 = pieces[e.0 as usize].0;
                e.1 = pieces[e.1 as usize].0;
            }
            let piece = |old: u32, at: u64| {
                let (first, count) = pieces[old as usize];
                let run = &nodes[first as usize..(first + count) as usize];
                first + index(run.partition_point(|n| n.start <= at).max(1) - 1)
            };
            for &(f, fa, t, ta, k) in &self.addressed {
                let (f, t) = (piece(f, fa), piece(t, ta));
                if f != t {
                    edges.push((f, t, k));
                }
            }
        }
        // (Whole edges: a total order, sorted on every core.)
        turbonop_par::sort_by(&mut edges, Ord::cmp);
        edges.dedup_by_key(|e| (e.0, e.1));
        let n = nodes.len();
        let out = Csr::new(n, edges.iter().map(|&(f, t, k)| (f, t, k)));
        let inn = Csr::new(n, edges.iter().map(|&(f, t, k)| (t, f, k)));
        Graph {
            nodes,
            origin,
            pieces,
            out,
            inn,
            forwards: self.forwards,
            through: self.through,
        }
    }

    /// The nodes after splitting, each one's origin (the builder's index),
    /// and each builder node's pieces (first, count), which are contiguous
    /// (nothing is inside a node to split).
    fn pieces(&mut self) -> Pieces {
        let n = self.nodes.len();
        if self.split.is_empty() {
            let ids = (0..n).map(index).collect();
            let pieces = (0..n).map(|i| (index(i), 1)).collect();
            return (std::mem::take(&mut self.nodes), ids, pieces);
        }
        // Where each node to split is cut: its start, and every address an
        // edge reaches in it.
        let mut cuts: Vec<(u32, u64)> = (0..n)
            .filter(|&i| self.split[i])
            .map(|i| (index(i), self.nodes[i].start))
            .collect();
        cuts.extend(
            self.addressed
                .iter()
                .filter(|e| self.split[e.2 as usize])
                .map(|e| (e.2, e.3)),
        );
        cuts.sort_unstable();
        cuts.dedup();
        let mut out: Vec<(Node, u32)> = Vec::with_capacity(n + cuts.len());
        let mut c = 0;
        for (i, &node) in self.nodes.iter().enumerate() {
            let start = c;
            while c < cuts.len() && cuts[c].0 as usize == i {
                c += 1;
            }
            if !self.split[i] {
                out.push((node, index(i)));
                continue;
            }
            let at = &cuts[start..c];
            for (k, &(_, from)) in at.iter().enumerate() {
                let to = at.get(k + 1).map_or(node.end, |x| x.1);
                out.push((
                    Node {
                        start: from,
                        end: to.max(from),
                        code: node.code,
                    },
                    index(i),
                ));
            }
        }
        out.sort_by_key(|(n, o)| (n.start, std::cmp::Reverse(n.end), *o));
        assert!(index(out.len()) < u32::MAX - 1, "too many nodes");
        let mut pieces = vec![(0u32, 0u32); n];
        for (j, &(_, o)) in out.iter().enumerate() {
            let p = &mut pieces[o as usize];
            if p.1 == 0 {
                p.0 = index(j);
            }
            p.1 += 1;
        }
        let (nodes, origin): (Vec<Node>, Vec<u32>) = out.into_iter().unzip();
        (nodes, origin, pieces)
    }
}

/// An edge to add: (from, its address, to, its address, kind).
type Addition = (u32, u64, u32, u64, Edge);

/// A node, and a reference of its code's to an address in no node.
type Missed = (u32, CodeRef);

/// See [`Graph::local_entry_of`].
fn local_entry_of(nodes: &[Node], address: u64) -> Option<u32> {
    [4u64, 8, 16, 32, 64].into_iter().find_map(|off| {
        let n = node_starting_at(nodes, address.checked_sub(off)?)?;
        let node = nodes[n as usize];
        (node.code && address < node.end).then_some(n)
    })
}

/// The node starting at `address` (the outermost, if several do).
fn node_starting_at(nodes: &[Node], address: u64) -> Option<u32> {
    let i = nodes.partition_point(|n| n.start < address);
    (nodes.get(i)?.start == address).then_some(index(i))
}

fn node_at(nodes: &[Node], address: u64) -> Option<u32> {
    let i = nodes.partition_point(|n| n.start <= address);
    // The nearest starts at or before the address; a nested node (one
    // inside another) starts later than its container, so it is found
    // first. Look back past empty and ended nodes a little way.
    nodes[..i]
        .iter()
        .enumerate()
        .rev()
        .take(8)
        .find(|(_, n)| address < n.end)
        .map(|(j, _)| index(j))
}

/// Adjacency in compressed rows: each node's edges, contiguous.
struct Csr {
    start: Vec<u32>,
    edges: Vec<(u32, Edge)>,
}

impl Csr {
    fn new(n: usize, edges: impl Iterator<Item = (u32, u32, Edge)> + Clone) -> Csr {
        let mut start = vec![0u32; n + 1];
        for (f, _, _) in edges.clone() {
            start[f as usize + 1] += 1;
        }
        for i in 0..n {
            start[i + 1] += start[i];
        }
        let mut fill = start.clone();
        let mut out = vec![(0u32, Edge::Call); start[n] as usize];
        for (f, t, k) in edges {
            let slot = &mut fill[f as usize];
            out[*slot as usize] = (t, k);
            *slot += 1;
        }
        // Each node's edges in order of target, then kind.
        for i in 0..n {
            out[start[i] as usize..start[i + 1] as usize].sort_unstable();
        }
        Csr { start, edges: out }
    }

    fn of(&self, node: u32) -> &[(u32, Edge)] {
        &self.edges[self.start[node as usize] as usize..self.start[node as usize + 1] as usize]
    }
}

/// The reference graph of an image.
pub struct Graph {
    nodes: Vec<Node>,
    /// Each node's index in the builder (they differ where nodes split).
    origin: Vec<u32>,
    /// Each builder node's pieces: (first, count), contiguous.
    pieces: Vec<(u32, u32)>,
    out: Csr,
    inn: Csr,
    /// See [`Builder::forward`].
    forwards: Forwards,
    /// See [`Builder::through`].
    through: std::collections::BTreeMap<u64, u64>,
}

impl Graph {
    /// The code node whose ELFv2 local entry point (64-bit PowerPC's)
    /// `address` may be: one starting 4, 8, 16, 32, or 64 bytes before it.
    pub fn local_entry_of(&self, address: u64) -> Option<u32> {
        local_entry_of(&self.nodes, address)
    }

    /// What the GOT's entry at `slot` points to, if there is one there (see
    /// [`Builder::through`]).
    pub fn through(&self, slot: u64) -> Option<u64> {
        self.through.get(&slot).copied()
    }

    /// The nodes, by index.
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// The builder's index of the node `node` is (or is a piece of).
    pub fn origin(&self, node: u32) -> u32 {
        self.origin[node as usize]
    }

    /// The nodes the builder's node `node` became: itself, or its pieces.
    pub fn pieces(&self, node: u32) -> std::ops::Range<u32> {
        let (first, count) = self.pieces[node as usize];
        first..first + count
    }

    /// The node `address` is in (see [`Builder::node_at`]).
    pub fn node_at(&self, address: u64) -> Option<u32> {
        node_at(&self.nodes, address)
            .or_else(|| node_at(&self.nodes, *self.forwards.get(&address)?))
    }

    /// The node starting at `address` (the outermost, if several do), or
    /// that a jump there goes to (see [`Builder::forward`]).
    pub fn node_starting_at(&self, address: u64) -> Option<u32> {
        node_starting_at(&self.nodes, address)
            .or_else(|| node_starting_at(&self.nodes, *self.forwards.get(&address)?))
    }

    /// Where the jump at `address`, in no node, goes, if one is there (see
    /// [`Builder::forward`]).
    pub fn forwarded(&self, address: u64) -> Option<u64> {
        self.forwards.get(&address).copied()
    }

    /// What `node` refers to: (node, how), by node.
    pub fn references(&self, node: u32) -> &[(u32, Edge)] {
        self.out.of(node)
    }

    /// What refers to `node`: (node, how), by node.
    pub fn referrers(&self, node: u32) -> &[(u32, Edge)] {
        self.inn.of(node)
    }

    /// The edge count.
    pub fn edge_count(&self) -> usize {
        self.out.edges.len()
    }

    /// Which nodes `roots` reach, each by a shortest chain (breadth first;
    /// among a node's referrers at the same depth, the first found, which
    /// is the earliest root's).
    pub fn reach(&self, roots: &[u32]) -> Reach {
        let n = self.nodes.len();
        let mut parent = vec![UNREACHED; n];
        let mut via = vec![Edge::Call; n];
        let mut queue = std::collections::VecDeque::new();
        for &r in roots {
            if parent[r as usize] == UNREACHED {
                parent[r as usize] = ROOT;
                queue.push_back(r);
            }
        }
        while let Some(f) = queue.pop_front() {
            for &(t, k) in self.out.of(f) {
                if parent[t as usize] == UNREACHED {
                    parent[t as usize] = f;
                    via[t as usize] = k;
                    queue.push_back(t);
                }
            }
        }
        Reach { parent, via }
    }
}

const UNREACHED: u32 = u32::MAX;
const ROOT: u32 = u32::MAX - 1;

/// What [`Graph::reach`] found.
pub struct Reach {
    parent: Vec<u32>,
    via: Vec<Edge>,
}

impl Reach {
    /// Whether a root reaches `node` (or it is one).
    pub fn is_reached(&self, node: u32) -> bool {
        self.parent[node as usize] != UNREACHED
    }

    /// Whether `node` is a root.
    pub fn is_root(&self, node: u32) -> bool {
        self.parent[node as usize] == ROOT
    }

    /// The root [`Reach::chain`] starts from. `None` if `node` is
    /// unreached.
    pub fn root_of(&self, node: u32) -> Option<u32> {
        let mut at = node;
        loop {
            match self.parent[at as usize] {
                UNREACHED => return None,
                ROOT => return Some(at),
                parent => at = parent,
            }
        }
    }

    /// The chain from a root to `node`: the root, then each node with the
    /// edge that reached it. `None` if `node` is unreached.
    pub fn chain(&self, node: u32) -> Option<(u32, Vec<(Edge, u32)>)> {
        if !self.is_reached(node) {
            return None;
        }
        let mut steps = Vec::new();
        let mut at = node;
        while self.parent[at as usize] != ROOT {
            steps.push((self.via[at as usize], at));
            at = self.parent[at as usize];
        }
        steps.reverse();
        Some((at, steps))
    }
}

#[cfg(test)]
mod tests;
