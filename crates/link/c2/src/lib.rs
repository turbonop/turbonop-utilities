//! The Visual C++ compiler's back end (`c2.dll`), driven for link-time code
//! generation through the interface `link.exe` uses
//! (docs/turbonop-link-c2.md): it opens each `/GL` object and says what its
//! publics and directives are ([`Backend::open`]), then generates the whole
//! program's code ([`Backend::generate`]), which comes back as an object's
//! sections and symbols ([`Generated`]) and can be written as a COFF one
//! ([`Generated::to_coff`]).
//!
//! # The modules
//!
//! - `generated`: the generated object, the order link.exe gives its code,
//!   and its COFF file. Plain data; no back end is needed.
//! - `interface::com`: a pointer to one of the back end's objects, and the
//!   macro that makes a table of an interface's methods into functions.
//! - `interface::tables`: those tables: each method's slot, parameters and
//!   name, a line each. All that's assumed of the back end's binary
//!   interface is there.
//! - `interface::ours`: the objects the back end calls on the linker's
//!   behalf.
//! - `interface::backend`: what link.exe calls, in its order.
//!
//! Calling a DLL's objects through their vtables is unsafe code, all of it in
//! `interface`. Windows x64 only: elsewhere [`Backend::load`] says so.
//!
//! # Nothing is given back
//!
//! Objects of the back end's are let go where link.exe lets them go, and
//! only there: what its later answers hold depends on the calls made before
//! (docs/turbonop-link-c2.md). The back end itself stays loaded.

mod error;
mod generated;

#[cfg(all(windows, target_arch = "x86_64"))]
#[allow(unsafe_code)]
mod interface;
#[cfg(not(all(windows, target_arch = "x86_64")))]
mod unavailable;

#[cfg(test)]
use turbonop_global_alloc as _;

use turbonop_coff::ComdatSelection;

pub use error::Error;
pub use generated::{Auxiliary, Generated, Section, Symbol};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use interface::Backend;
#[cfg(not(all(windows, target_arch = "x86_64")))]
pub use unavailable::Backend;

/// The back end's handle for a public: what its lists of them hold. Unique
/// within an object, not across them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Handle(pub u64);

impl Handle {
    /// No public.
    pub const NONE: Handle = Handle(0);
}

/// What an object was opened with: the generated code's symbols name the
/// object they come from by it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Token(pub u64);

impl Token {
    /// No object.
    pub const NONE: Token = Token(0);
}

/// What a public is (`SymType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PublicKind {
    /// A reference (1).
    Reference,
    /// An external definition (2).
    Definition,
    /// Data (4).
    Data,
    /// A weak alias (6): `??_E`, a vector deleting destructor, for its
    /// `??_G`.
    WeakAlias,
    /// A static (8).
    Static,
    /// A number not seen yet.
    Other(u32),
}

impl From<u32> for PublicKind {
    fn from(number: u32) -> PublicKind {
        match number {
            1 => PublicKind::Reference,
            2 => PublicKind::Definition,
            4 => PublicKind::Data,
            6 => PublicKind::WeakAlias,
            8 => PublicKind::Static,
            other => PublicKind::Other(other),
        }
    }
}

/// One public of a `/GL` object.
#[derive(Clone, Debug)]
pub struct Public {
    /// Its name.
    pub name: Vec<u8>,
    /// What it is.
    pub kind: PublicKind,
    /// The back end's handle for it.
    pub handle: Handle,
    /// If it's a COMDAT, its selection.
    pub comdat: Option<ComdatSelection>,
    /// What a definition refers to: publics of its object, definitions and
    /// references (none for a reference; [`Handle::NONE`] where there is
    /// nothing).
    pub references: Vec<Handle>,
    /// Its size in bytes (0 for a reference).
    pub size: u32,
    /// A weak alias's default.
    pub default: Option<Vec<u8>>,
}

/// A `/GL` object the back end opened.
#[derive(Clone, Debug)]
pub struct IlObject {
    /// Its publics.
    pub publics: Vec<Public>,
    /// Its linker directives (`.drectve`'s text).
    pub directives: Vec<u8>,
    /// What it was opened with.
    pub token: Token,
}

/// The three lists code generation takes, as link.exe makes them
/// (docs/turbonop-link-c2.md).
#[derive(Clone, Debug, Default)]
pub struct Lists {
    /// The IL definitions something outside the IL refers to.
    pub roots: Vec<Handle>,
    /// The IL's references that are imports called directly (a thunk's
    /// name, not `__imp_`): the back end calls them through the import
    /// address table instead.
    pub imports: Vec<Handle>,
    /// With `/OPT:REF`, the IL's COMDAT definitions nothing reaches: the
    /// back end leaves them out.
    pub dead: Vec<Handle>,
}

/// What to do with what the back end says as it goes.
#[derive(Clone, Copy, Debug)]
pub struct Events {
    /// A message of its own (a warning, an error, an internal compiler
    /// error), as it comes: the back end may not return after it.
    pub message: fn(&str),
    /// After the message of an error that ends the link, which ends it: the
    /// back end, returned to, would say it again and end the process itself.
    pub fatal: fn() -> !,
}
