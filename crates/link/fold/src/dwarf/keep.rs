//! Which DIEs of a unit a synthesized member keeps, and how ([`Keep`]).

use super::read::*;
use super::*;

/// The DIEs of one unit to keep: 2 whole, 1 as a skeleton (the DIE and its
/// kept children), 3 as a declaration (its name, and its kept children).
pub(super) struct Keep<'c> {
    /// The marks of the DIEs kept (a map: a synthesized member keeps a few
    /// DIEs of a unit that may have millions, and a member's unit gives
    /// DIEs to many synthesized members).
    pub(super) mark: HashMap<usize, u8>,
    pub(super) work: Vec<usize>,
    /// Whether each DIE is a named class, structure, or union a debugger
    /// can find the definition of by its name (in named scopes only): the
    /// unit's, worked out once.
    pub(super) declarable: &'c [bool],
    /// Mach-O: classes the moved code names, and those it is a member of,
    /// whole (see [`Source::complete`]).
    pub(super) complete: bool,
    /// The type DIEs (pointers, references, qualifiers, typedefs, arrays,
    /// function types) kept for the moved code: what they name, the code
    /// names too.
    pub(super) via_code: HashSet<usize>,
    /// Mach-O: whether a class the moved code names is defined, in every
    /// link that loads the synthesized member, by its givers (see
    /// [`build`]): then it is a declaration, as any other.
    pub(super) supplied: Option<&'c dyn Fn(usize) -> bool>,
}

pub(super) const SKELETON: u8 = 1;
pub(super) const WHOLE: u8 = 2;
pub(super) const DECLARATION: u8 = 3;

/// Whether each DIE is a named class, structure, or union a debugger can
/// find the definition of by its name (in named scopes only).
pub(super) fn declarable(dies: &[Die]) -> Vec<bool> {
    // Whether names inside each DIE can be looked up from anywhere.
    let mut open = vec![false; dies.len()];
    let mut declarable = vec![false; dies.len()];
    for (i, d) in dies.iter().enumerate() {
        let parent_open = d.parent == u32::MAX || open[d.parent as usize];
        let aggregate = matches!(
            d.tag,
            DW_TAG_CLASS_TYPE | DW_TAG_STRUCTURE_TYPE | DW_TAG_UNION_TYPE
        );
        declarable[i] = aggregate && d.named && d.parent != u32::MAX && parent_open;
        open[i] = match d.tag {
            DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT => true,
            DW_TAG_NAMESPACE => d.named && parent_open,
            _ => declarable[i],
        };
    }
    declarable
}

impl<'c> Keep<'c> {
    pub(super) fn new(declarable: &'c [bool]) -> Self {
        Keep {
            mark: HashMap::default(),
            work: Vec::new(),
            declarable,
            complete: false,
            via_code: HashSet::default(),
            supplied: None,
        }
    }

    /// Whether class `i` (one a debugger finds by name) is kept whole when
    /// the moved code names it.
    fn whole_class(&self, i: usize) -> bool {
        self.complete && !self.supplied.is_some_and(|f| f(i))
    }

    pub(super) fn mark(&self, i: usize) -> u8 {
        self.mark.get(&i).copied().unwrap_or(0)
    }

    /// Keeps the ancestors of a kept DIE (from `i`, its parent): scopes
    /// (units, namespaces, subprograms, blocks) as skeletons, classes a
    /// debugger finds by name as declarations, the rest whole (an anonymous
    /// or local class is kept with all its members, so that its definition
    /// is the original's).
    pub(super) fn skeleton(&mut self, dies: &[Die], i: usize) {
        let mut at = i;
        loop {
            if self.mark(at) != 0 {
                return;
            }
            if self.declarable[at] && self.whole_class(at) {
                self.whole(dies, at);
                return;
            } else if self.declarable[at] {
                self.mark.insert(at, DECLARATION);
            } else if is_scope(dies[at].tag)
                || matches!(
                    dies[at].tag,
                    DW_TAG_SUBPROGRAM | DW_TAG_LEXICAL_BLOCK | DW_TAG_INLINED_SUBROUTINE
                )
            {
                self.mark.insert(at, SKELETON);
                self.work.push(at);
            } else {
                self.whole(dies, at);
                return;
            }
            let p = dies[at].parent;
            if p == u32::MAX {
                return;
            }
            at = p as usize;
        }
    }

    pub(super) fn whole(&mut self, dies: &[Die], i: usize) {
        if self.mark(i) == WHOLE {
            return;
        }
        let end = dies[i].end;
        let mut j = i;
        while j < dies.len() && (j == i || dies[j].offset < end) {
            let m = self.mark(j);
            if m != WHOLE {
                if m != SKELETON {
                    self.work.push(j);
                }
                self.mark.insert(j, WHOLE);
            }
            j += 1;
        }
        let p = dies[i].parent;
        if p != u32::MAX {
            self.skeleton(dies, p as usize);
        }
    }

    /// Keeps what a kept DIE refers to: a scope as a skeleton, a class a
    /// debugger finds by name as a declaration (its definition is in the
    /// givers' units, which a link that loads this member loads), the rest
    /// whole.
    pub(super) fn refer(&mut self, dies: &[Die], i: usize, from_code: bool) {
        if is_scope(dies[i].tag) {
            self.skeleton(dies, i);
        } else if self.declarable[i] && !(from_code && self.whole_class(i)) {
            if self.mark(i) == 0 {
                self.mark.insert(i, DECLARATION);
                let p = dies[i].parent;
                if p != u32::MAX {
                    self.skeleton(dies, p as usize);
                }
            }
        } else {
            if self.complete
                && from_code
                && matches!(
                    dies[i].tag,
                    DW_TAG_POINTER_TYPE
                        | DW_TAG_REFERENCE_TYPE
                        | DW_TAG_RVALUE_REFERENCE_TYPE
                        | DW_TAG_CONST_TYPE
                        | DW_TAG_VOLATILE_TYPE
                        | DW_TAG_RESTRICT_TYPE
                        | DW_TAG_TYPEDEF
                        | DW_TAG_ARRAY_TYPE
                        | DW_TAG_SUBROUTINE_TYPE
                        | DW_TAG_PTR_TO_MEMBER_TYPE
                )
                && self.mark(i) != WHOLE
            {
                self.via_code.insert(i);
            }
            self.whole(dies, i);
        }
    }
}

/// Mach-O: the key ([`key::of`]) of DIE `i` of `cu`, a class a debugger
/// finds by name (or a scope of one), as `macho::reach` keys the givers'
/// (`None` if a DIE of its chain doesn't read).
pub(super) fn type_key(
    cu: &CompileUnit,
    unit: &Unit<'_>,
    i: usize,
    memo: &mut HashMap<usize, Option<u128>>,
) -> Option<u128> {
    if let Some(&k) = memo.get(&i) {
        return k;
    }
    let d = cu.dies[i];
    let p = d.parent;
    if p == u32::MAX {
        return None;
    }
    let pk = if matches!(
        cu.dies[p as usize].tag,
        DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT
    ) {
        Some(key::ROOT)
    } else {
        type_key(cu, unit, p as usize, memo)
    };
    let k = pk.and_then(|pk| {
        let (_, attrs) = read_die(unit, &cu.abbrevs, d.offset).ok()?;
        let (mut name, mut linkage) = (None, None);
        let (mut size, mut file, mut line) = (None, 0u64, 0u64);
        for a in &attrs {
            match a.name {
                DW_AT_NAME => name = unit.string(&a.value).map(|s| s.bytes),
                DW_AT_LINKAGE_NAME | DW_AT_MIPS_LINKAGE_NAME => {
                    linkage = unit.string(&a.value).map(|s| s.bytes);
                }
                DW_AT_BYTE_SIZE => size = unit.uint(&a.value),
                DW_AT_DECL_FILE => file = unit.uint(&a.value).unwrap_or(0),
                DW_AT_DECL_LINE => line = unit.uint(&a.value).unwrap_or(0),
                _ => {}
            }
        }
        let name = linkage.or(Some(name?))?;
        if d.tag == DW_TAG_NAMESPACE {
            return Some(key::of(pk, d.tag, name, None, 0, 0));
        }
        let f = usize::try_from(file)
            .ok()
            .and_then(|f| cu.file_keys.get(f))
            .copied()
            .unwrap_or(0);
        Some(key::of(pk, d.tag, name, size, f, line))
    });
    memo.insert(i, k);
    k
}
