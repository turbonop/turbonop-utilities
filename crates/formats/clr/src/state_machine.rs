//! State machines: the types that a compiler makes of async methods and
//! iterators. Such a method's IL only starts its machine; what the source
//! says is in the machine's `MoveNext`.

use crate::metadata::Metadata;
use crate::reader::decode_compressed_u32;
use crate::tables::{MethodDefRow, TableId, Token, TypeDefRow};

/// What a state machine is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StateMachineKind {
    /// An `async` method.
    Async,
    /// A method that `yield`s.
    Iterator,
    /// An `async` method that `yield`s.
    AsyncIterator,
}

impl StateMachineKind {
    /// The attribute that says so of a method.
    const ATTRIBUTES: [(Self, &str); 3] = [
        (
            Self::Async,
            "System.Runtime.CompilerServices.AsyncStateMachineAttribute",
        ),
        (
            Self::Iterator,
            "System.Runtime.CompilerServices.IteratorStateMachineAttribute",
        ),
        (
            Self::AsyncIterator,
            "System.Runtime.CompilerServices.AsyncIteratorStateMachineAttribute",
        ),
    ];

    /// What such a method is: `async method`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Async => "async method",
            Self::Iterator => "iterator",
            Self::AsyncIterator => "async iterator",
        }
    }
}

/// A method that is a state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateMachine {
    /// What it is made of.
    pub kind: StateMachineKind,
    /// The method the source has, which starts it: a MethodDef row.
    pub kickoff: u32,
    /// The method that has the source's code: a MethodDef row.
    pub move_next: u32,
}

impl Metadata<'_> {
    /// The state machine that method `kickoff` starts, if its attributes
    /// name one.
    pub fn state_machine_of(&self, kickoff: u32) -> Option<StateMachine> {
        let method = Token::new(TableId::MethodDef, kickoff);
        let attributes = StateMachineKind::ATTRIBUTES.iter();
        let (kind, value) = attributes
            .filter_map(|&(kind, name)| Some((kind, self.attributes_named(method, name).next()?)))
            .next()?;
        // (Its prolog, then the type's name: `Ns.Outer+<Name>d__1`.)
        let (length, at) = decode_compressed_u32(value.get(2..)?)?;
        let start = at.checked_add(2)?;
        let name = value.get(start..start.checked_add(length as usize)?)?;
        let name = name.rsplit(|&b| b == b'+').next()?;
        let its = |ty: &u32| {
            let row = self.row::<TypeDefRow>(*ty);
            row.is_some_and(|row| self.string(row.type_name).as_bytes() == name)
        };
        let machine = self.nested_types(self.method_owner(kickoff)?);
        let machine = machine.into_iter().find(its)?;
        let move_next = self.type_methods(machine).find(|&m| self.is_move_next(m))?;
        Some(StateMachine {
            kind,
            kickoff,
            move_next,
        })
    }

    /// The state machine whose code method `move_next` has, if it is one's.
    pub fn state_machine_in(&self, move_next: u32) -> Option<StateMachine> {
        if !self.is_move_next(move_next) {
            return None;
        }
        let outer = self.enclosing_type(self.method_owner(move_next)?)?;
        let mut machines = self
            .type_methods(outer)
            .filter_map(|m| self.state_machine_of(m));
        machines.find(|m| m.move_next == move_next)
    }

    fn is_move_next(&self, method: u32) -> bool {
        let row = self.row::<MethodDefRow>(method);
        row.is_some_and(|row| self.string(row.name) == "MoveNext")
    }
}
