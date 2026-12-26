//! ReadyToRun's debug information: where a method's variables are, over
//! which of its native code.

use std::ops::Range;

use turbonop_coff::Machine;
use turbonop_core::{Error, ErrorKind, Result};

use super::debug;
use super::image::ReadyToRun;
use super::native::Nibbles;

/// A variable of a method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Variable {
    /// The IL's: its arguments (`this` first), then its locals.
    Numbered(u32),
    /// The handle of its variable arguments.
    VariableArguments,
    /// Where to write what it returns.
    ReturnBuffer,
    /// What says the type arguments of an instance whose code several share.
    TypeContext,
    /// Where an asynchronous method goes on from.
    AsyncContinuation,
    /// What the call at this IL offset returned.
    Returned(u32),
    /// One that isn't said.
    Unknown,
}

/// A register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Register {
    /// A general one, by its number in instructions (of x86 and x64, eax is
    /// 0, ecx 1, edx 2, ebx 3).
    General(u32),
    /// A floating-point or vector one, from the first.
    Float(u32),
    /// The stack pointer as the method's prolog leaves it, whatever it
    /// pushes after that (only x86's code does).
    Stack,
    /// One whose number, this, isn't known to be which.
    Unknown(u32),
}

/// Where a variable is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Place {
    /// In a register.
    Register(Register),
    /// Where a register points.
    At(Register),
    /// In memory, at an offset from a register.
    Memory {
        /// The register.
        base: Register,
        /// The offset.
        offset: i32,
    },
    /// Where the pointer in memory at an offset from a register points.
    AtMemory {
        /// The register.
        base: Register,
        /// The offset.
        offset: i32,
    },
    /// Its first half in one register, its second in another.
    Registers(Register, Register),
    /// Its first half in a register, its second in memory.
    RegisterThenMemory {
        /// The first half's register.
        register: Register,
        /// The register the second half's place is from.
        base: Register,
        /// The offset from it.
        offset: i32,
    },
    /// Its first half in memory, its second in a register.
    MemoryThenRegister {
        /// The register the first half's place is from.
        base: Register,
        /// The offset from it.
        offset: i32,
        /// The second half's register.
        register: Register,
    },
    /// On x87's stack of registers, this deep.
    FloatStack(u32),
    /// Among a method's variable arguments, at this offset.
    VariableArgument(u32),
}

/// Where a variable is over some of its method's code.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Location {
    /// Which it is.
    pub variable: Variable,
    /// Over which code: from the start of the method's.
    pub code: Range<u32>,
    /// Where it is.
    pub place: Place,
}

/// Where each variable of the method whose first runtime function is
/// `function` is: none, if the image doesn't say.
///
/// # Errors
///
/// If what it says is damaged.
pub fn locations(image: &ReadyToRun<'_>, function: u32) -> Result<Vec<Location>> {
    let Some(entry) = debug::entry(image, function)? else {
        return Ok(Vec::new());
    };
    if entry.variables.is_empty() {
        return Ok(Vec::new());
    }
    read(
        entry.variables,
        image.header().major_version,
        image.target().0,
    )
}

/// How a version of .NET's compiler for a machine writes places.
#[derive(Clone, Copy)]
struct Writes {
    machine: Machine,
    version: u16,
}

impl Writes {
    /// The register that number `n` is, of one that a place in memory is
    /// from.
    fn base(self, n: u32) -> Register {
        // (Two past the registers that the version has numbers for.)
        let stack = match self.machine {
            Machine::I386 => 9,
            Machine::AMD64 if self.version >= 26 => 33,
            Machine::ARM64 if self.version >= 26 => 66,
            Machine::ARM64 => 34,
            _ => 17,
        };
        match self.register(n, false) {
            _ if n == stack => Register::Stack,
            register @ Register::General(_) => register,
            _ => Register::Unknown(n),
        }
    }

    /// The register that number `n` is, of one said to be a floating-point
    /// one, or not.
    fn register(self, n: u32, float: bool) -> Register {
        // .NET 10's version, and .NET 11's: by these, the compiler numbers
        // registers as here. (Between them are only previews.)
        let old = self.version <= 16;
        let new = self.version >= 26;
        match (self.machine, n) {
            (Machine::AMD64, 0..16) | (Machine::ARM64, 0..32) => Register::General(n),
            // (.NET 10 leaves room for 16 more general ones, which nothing
            // here has.)
            (Machine::AMD64, 16..32) => Register::Float(n - 16),
            (Machine::AMD64, 32..48) => Register::Float(n - 32),
            (Machine::ARM64, 32..64) if old => Register::Float(n - 32),
            (Machine::ARM64, 33..65) if new => Register::Float(n - 33),
            // (The newer number these from the first of them.)
            (Machine::I386, 0..8) | (Machine::ARMNT, 0..32) if float && new => Register::Float(n),
            (Machine::I386, 0..8) | (Machine::ARMNT, 0..16) if !float => Register::General(n),
            (Machine::I386, 8..16) if float && old => Register::Float(n - 8),
            (Machine::ARMNT, 16..48) if float && old => Register::Float(n - 16),
            _ => Register::Unknown(n),
        }
    }
}

/// The locations `data` has, as `version` writes them for `machine`.
fn read(data: &[u8], version: u16, machine: Machine) -> Result<Vec<Location>> {
    /// The versions with one more variable that is none of the IL's, and
    /// with two, which also has a variable before the code it is for.
    const CONTINUED: u16 = 20;
    const RETURNED: u16 = 22;
    let implicit = match version {
        RETURNED.. => 6,
        CONTINUED.. => 5,
        _ => 4,
    };
    let variable = |written: u32| match written.checked_sub(implicit) {
        Some(number) => Variable::Numbered(number),
        None => match (implicit - written, implicit) {
            (1, _) => Variable::VariableArguments,
            (2, _) => Variable::ReturnBuffer,
            (3, _) => Variable::TypeContext,
            (4, 5..) => Variable::AsyncContinuation,
            _ => Variable::Unknown,
        },
    };
    let mut n = Nibbles::at(data, 0);
    let count = n.unsigned()?;
    let mut found = Vec::new();
    for _ in 0..count {
        let (which, start, size);
        if version >= RETURNED {
            let written = n.unsigned()?;
            start = n.unsigned()?;
            // (Five before the IL's: a call's, whose IL offset follows.)
            if written == implicit - 5 {
                (which, size) = (Variable::Returned(n.unsigned()?), 1);
            } else {
                (which, size) = (variable(written), n.unsigned()?);
            }
        } else {
            (start, size) = (n.unsigned()?, n.unsigned()?);
            which = variable(n.unsigned()?);
        }
        found.push(Location {
            variable: which,
            code: start..start.saturating_add(size),
            place: place(&mut n, Writes { machine, version })?,
        });
    }
    Ok(found)
}

fn place(n: &mut Nibbles<'_>, writes: Writes) -> Result<Place> {
    let offset = |n: &mut Nibbles<'_>| -> Result<i32> {
        let offset = n.signed()?;
        // (x86's are of four bytes each.)
        Ok(match writes.machine {
            Machine::I386 => offset.saturating_mul(4),
            _ => offset,
        })
    };
    let general = |n: &mut Nibbles<'_>| Ok::<_, Error>(writes.register(n.unsigned()?, false));
    let base = |n: &mut Nibbles<'_>| Ok::<_, Error>(writes.base(n.unsigned()?));
    Ok(match n.unsigned()? {
        0 => Place::Register(general(n)?),
        1 => Place::At(general(n)?),
        2 => Place::Register(writes.register(n.unsigned()?, true)),
        // (8: in two of the stack's slots, one after the other.)
        3 | 8 => Place::Memory {
            base: base(n)?,
            offset: offset(n)?,
        },
        4 => Place::AtMemory {
            base: base(n)?,
            offset: offset(n)?,
        },
        5 => Place::Registers(general(n)?, general(n)?),
        6 => Place::RegisterThenMemory {
            register: general(n)?,
            base: base(n)?,
            offset: offset(n)?,
        },
        7 => {
            let offset = offset(n)?;
            Place::MemoryThenRegister {
                base: base(n)?,
                offset,
                register: general(n)?,
            }
        }
        9 => Place::FloatStack(n.unsigned()?),
        10 => Place::VariableArgument(n.unsigned()?),
        _ => {
            let what = "ReadyToRun variable's place";
            return Err(Error::new(ErrorKind::Malformed, 0, what));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `nibbles` as bytes, the low one first.
    fn bytes(nibbles: &[u8]) -> Vec<u8> {
        let byte = |two: &[u8]| two[0] | two.get(1).unwrap_or(&0) << 4;
        nibbles.chunks(2).map(byte).collect()
    }

    #[test]
    fn as_each_version_has_them() {
        let location = |variable, code, place| Location {
            variable,
            code,
            place,
        };
        // Two: from 1, 2 long, argument 0 (4), in register 1; and from 0, 3
        // long, the return buffer (2), at register 4 and 6 (its sign last).
        let old = bytes(&[2, 1, 2, 4, 0, 1, 0, 3, 2, 3, 4, 0b1001, 4]);
        let memory = |offset| Place::Memory {
            base: Register::General(4),
            offset,
        };
        let expected = |offset| {
            let register = Place::Register(Register::General(1));
            vec![
                location(Variable::Numbered(0), 1..3, register),
                location(Variable::ReturnBuffer, 0..3, memory(offset)),
            ]
        };
        assert_eq!(read(&old, 9, Machine::AMD64), Ok(expected(6)));
        assert_eq!(read(&old, 16, Machine::I386), Ok(expected(24)));
        assert!(read(&old[..5], 9, Machine::AMD64).is_err());
        // The variable first: local 1 (7), in xmm0 (16: 2, 0), from 1, 2
        // long; and what the call at IL 3 returned (1), from 5, in rax.
        let new = bytes(&[2, 7, 1, 2, 2, 0b1010, 0, 1, 5, 3, 0, 0]);
        let returned = Place::Register(Register::General(0));
        assert_eq!(
            read(&new, 26, Machine::AMD64),
            Ok(vec![
                location(
                    Variable::Numbered(1),
                    1..3,
                    Place::Register(Register::Float(0))
                ),
                location(Variable::Returned(3), 5..6, returned),
            ])
        );
    }

    #[test]
    fn registers_by_number() {
        let of = |machine, version, n, float| Writes { machine, version }.register(n, float);
        assert_eq!(of(Machine::AMD64, 16, 33, true), Register::Float(1));
        assert_eq!(of(Machine::AMD64, 26, 17, true), Register::Float(1));
        assert_eq!(of(Machine::ARM64, 16, 32, true), Register::Float(0));
        assert_eq!(of(Machine::ARM64, 26, 33, true), Register::Float(0));
        assert_eq!(of(Machine::ARM64, 20, 33, true), Register::Unknown(33));
        assert_eq!(of(Machine::I386, 9, 8, true), Register::Float(0));
        assert_eq!(of(Machine::I386, 26, 0, true), Register::Float(0));
        assert_eq!(of(Machine::ARMNT, 9, 13, false), Register::General(13));
        // As what a place is from.
        let of = |machine, version, n| Writes { machine, version }.base(n);
        assert_eq!(of(Machine::AMD64, 16, 4), Register::General(4));
        assert_eq!(of(Machine::AMD64, 16, 17), Register::Stack);
        assert_eq!(of(Machine::AMD64, 26, 33), Register::Stack);
        assert_eq!(of(Machine::AMD64, 26, 17), Register::Unknown(17));
        assert_eq!(of(Machine::I386, 16, 9), Register::Stack);
    }
}
