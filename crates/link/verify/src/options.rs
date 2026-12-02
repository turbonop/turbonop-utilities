//! What a check was told of how the library was folded, and how much it
//! proves: one set of options for every format's check.

/// What `--pull` promised about which members a link loads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Pull {
    /// Nothing about loading changes: every symbol of the original's index
    /// still sends to the same member.
    #[default]
    Preserve,
    /// Loading may change; definers that changed are reported, not failed.
    Relaxed,
}

/// What `--fold` allowed: which copies may stand for each other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fold {
    /// Only identical copies.
    #[default]
    Identical,
    /// Any copy of the same name, selection, and environment, by the
    /// selection's rule: `SAME_SIZE` copies of the same size, `EXACT_MATCH`
    /// ones of the same size and checksum, `LARGEST` ones no larger than
    /// the copy kept.
    SelectAny,
}

/// How much a check proves (turbolib's `verify=full` and `verify=links`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Depth {
    /// Every check in the module's documentation: units and sections are
    /// compared by their fingerprints, a hash of their whole canonical form
    /// (bytes and relocations included; see COFF's `coff::library::member`).
    #[default]
    Full,
    /// Every check, but units and sections are compared by their shape
    /// alone: each non-debug section's name, characteristics, size, and
    /// recorded COMDAT checksum (the field of its section definition, as
    /// the compiler wrote it, not computed here), and a unit's selection.
    /// Bytes and relocations aren't read (but `.voltbl`'s, whose entries
    /// are relocations), so it proves the same names are defined, with
    /// their kinds, referred to, indexed, and loaded, and that each moved
    /// COMDAT is held by an anchored copy of the same shape; not that the
    /// copy is identical to the one it stands for, nor that what each
    /// member keeps is unchanged byte for byte. Under
    /// [`Options::locals`], whose units are keyed by content, the check is
    /// [`Full`](Depth::Full) whatever this says.
    Links,
}

/// The options of a check.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    pub pull: Pull,
    pub fold: Fold,
    /// `--locals=copy` or `merge`: units are compared with the static
    /// symbols they reach by content (see `coff::library::member`), and
    /// local units (static COMDATs) may be copied into any number of
    /// synthesized members.
    pub locals: bool,
    pub depth: Depth,
    /// The sections the user declared (`--sections`), as folding took
    /// them: what turbolib has no rule for. A COFF member's sections
    /// declared `initializers` outside COMDATs are side effects, as
    /// `.CRT$X*`'s are; a COMDAT holding one, or a section of a kind
    /// neither known nor declared, must not move (nor must any COMDAT of a
    /// member with such a section).
    pub sections: turbonop_fold::Sections<'a>,
    /// How folding kept the moved names in the members that gave them up
    /// (`--moved-names`). Under `copies`, a COMDAT of selection `largest`
    /// is read as `any` (the synthesized members' copies are `largest`),
    /// and an original member's one-byte copy of a COMDAT it gave up stands
    /// for the moved COMDAT, as an alias would; under `commons`, a common
    /// symbol of a moved name does.
    pub moved_names: turbonop_fold::MovedNames,
}

impl Options<'_> {
    /// Whether units and sections are fingerprinted by their contents
    /// ([`Depth::Full`], or [`Options::locals`]).
    pub fn contents(&self) -> bool {
        self.depth == Depth::Full || self.locals
    }
}
