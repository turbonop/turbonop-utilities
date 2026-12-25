//! The runtime's own tables: which method's each function is, for stack
//! traces and reflection, and which type's each method table.

use turbonop_clr::r2r::native::{hash_entries, unsigned};
use turbonop_core::{Error, ErrorKind, Result};

use crate::memory::{Memory, relative};
use crate::metadata::{Handle, Metadata, kind};

fn cut_short(at: usize) -> Error {
    Error::new(
        ErrorKind::Truncated,
        at as u64,
        "Native AOT table past its end",
    )
}

/// A function that a stack trace names: the method it is compiled from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackTraceMethod {
    pub address: u64,
    /// Its type's: a definition, a reference, or an instance.
    pub owner: Handle,
    pub name: Handle,
    pub signature: Handle,
    /// A generic method's instance's arguments: where the list of their
    /// names is.
    pub arguments: Option<u32>,
    /// Whether stack traces leave it out.
    pub is_hidden: bool,
}

/// What an entry of the stack trace's table changes from the one before.
mod command {
    pub(super) const OWNER: u8 = 1;
    pub(super) const NAME: u8 = 2;
    pub(super) const SIGNATURE: u8 = 4;
    pub(super) const GENERIC_SIGNATURE: u8 = 8;
    pub(super) const IS_HIDDEN: u8 = 0x10;
    pub(super) const ALL: u8 = 0x1F;
}

/// The methods in the stack trace's table `data`, at `address`; and, if it
/// is damaged, where.
pub(crate) fn stack_trace_methods(
    data: &[u8],
    address: u64,
    metadata: &Metadata<'_>,
) -> (Vec<StackTraceMethod>, Option<Error>) {
    let mut methods = Vec::new();
    let mut read = || -> Result<()> {
        let word = |at: usize| -> Result<[u8; 4]> {
            data.get(at..)
                .and_then(|d| d.first_chunk())
                .copied()
                .ok_or_else(|| cut_short(at))
        };
        let count = u32::from_le_bytes(word(0)?);
        let mut at = 4;
        let mut now = StackTraceMethod {
            address: 0,
            owner: Handle::NULL,
            name: Handle::NULL,
            signature: Handle::NULL,
            arguments: None,
            is_hidden: false,
        };
        for _ in 0..count {
            let command = *data.get(at).ok_or_else(|| cut_short(at))?;
            if command & !command::ALL != 0 {
                return Err(Error::new(
                    ErrorKind::Malformed,
                    at as u64,
                    "stack trace table's command",
                ));
            }
            at += 1;
            let offset = |at: &mut usize| -> Result<u32> {
                let (value, next) = unsigned(data, *at)?;
                *at = next;
                Ok(value)
            };
            if command & command::OWNER != 0 {
                now.owner = metadata.token(u32::from_le_bytes(word(at)?));
                at += 4;
            }
            if command & command::NAME != 0 {
                now.name = Handle::new(kind::CONSTANT_STRING_VALUE, offset(&mut at)?);
            }
            if command & (command::SIGNATURE | command::GENERIC_SIGNATURE) != 0 {
                now.signature = Handle::new(kind::METHOD_SIGNATURE, offset(&mut at)?);
                now.arguments = if command & command::GENERIC_SIGNATURE != 0 {
                    Some(offset(&mut at)?)
                } else {
                    None
                };
            }
            now.is_hidden = command & command::IS_HIDDEN != 0;
            now.address = relative(address.saturating_add(at as u64), word(at)?);
            at += 4;
            methods.push(now);
        }
        Ok(())
    };
    let problem = read().err();
    (methods, problem)
}

/// A table of addresses that others refer to by their places in it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct References<'d> {
    pub(crate) address: u64,
    pub(crate) data: &'d [u8],
}

impl References<'_> {
    pub(crate) fn get(&self, index: u32) -> Option<u64> {
        let at = (index as usize).checked_mul(4)?;
        let word = self.data.get(at..)?.first_chunk().copied()?;
        Some(relative(self.address + at as u64, word))
    }

    pub(crate) fn len(&self) -> usize {
        self.data.len() / 4
    }
}

/// The numbers that start each entry of the hash table `data`, `N` of them.
pub(crate) fn entries<const N: usize>(data: &[u8]) -> Result<Vec<[u32; N]>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let entries = hash_entries(data, 0)?;
    entries
        .into_iter()
        .map(|mut at| {
            let mut out = [0; N];
            for value in &mut out {
                (*value, at) = unsigned(data, at)?;
            }
            Ok(out)
        })
        .collect()
}

/// A method that reflection can call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Invokable {
    /// The method's definition.
    pub(crate) method: Handle,
    /// Its type's place among the references.
    pub(crate) owner: u32,
    /// Its code's.
    pub(crate) code: u32,
}

/// The bits of an entry of the table of methods to invoke.
mod invoke {
    /// Before .NET 10; since then every entry has one.
    pub(super) const HAS_METADATA_HANDLE: u32 = 0x04;
    pub(super) const HAS_ENTRY_POINT: u32 = 0x20;
}

/// The methods with code in the table of those that reflection can call.
pub(crate) fn invokable(data: &[u8], handles_are_implied: bool) -> Result<Vec<Invokable>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for at in hash_entries(data, 0)? {
        let (flags, at) = unsigned(data, at)?;
        let has_handle = handles_are_implied || flags & invoke::HAS_METADATA_HANDLE != 0;
        if !has_handle || flags & invoke::HAS_ENTRY_POINT == 0 {
            continue;
        }
        let (method, at) = unsigned(data, at)?;
        let (owner, at) = unsigned(data, at)?;
        let (code, _) = unsigned(data, at)?;
        out.push(Invokable {
            method: Handle::new(kind::METHOD, method),
            owner,
            code,
        });
    }
    Ok(out)
}

/// A resource: a file that an assembly holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    pub assembly: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
}

/// The resources in the table `index`, whose bytes are at `data`.
pub(crate) fn resources(index: &[u8], data: u64) -> Result<Vec<Resource>> {
    if index.is_empty() {
        return Ok(Vec::new());
    }
    let text = |at: usize| -> Result<(String, usize)> {
        let (len, start) = unsigned(index, at)?;
        let end = start.saturating_add(len as usize);
        let bytes = index.get(start..end).ok_or_else(|| cut_short(start))?;
        Ok((String::from_utf8_lossy(bytes).into_owned(), end))
    };
    hash_entries(index, 0)?
        .into_iter()
        .map(|at| {
            let (assembly, at) = text(at)?;
            let (name, at) = text(at)?;
            let (offset, at) = unsigned(index, at)?;
            let (size, _) = unsigned(index, at)?;
            Ok(Resource {
                assembly,
                name,
                address: data.saturating_add(u64::from(offset)),
                size: u64::from(size),
            })
        })
        .collect()
}

/// The section's bytes, as a table of references.
pub(crate) fn references<'d>(
    memory: &Memory<'d>,
    section: crate::header::Section,
) -> Result<References<'d>> {
    Ok(References {
        address: section.address,
        data: memory.bytes(section.address, section.size.unwrap_or(0))?,
    })
}
