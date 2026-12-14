//! `__C_specific_handler`'s scope table (`SCOPE_TABLE`) as a value: a
//! count, then a record for each `__try` scope, in the order the handler
//! searches them, inner scopes before the scopes that hold them.

use alloc::vec::Vec;
use core::ops::Range;

use super::{EhReference, EhTableError, EhTarget, Reader, offset};

/// One scope (`C_SCOPE_TABLE` entry): code from `begin` up to `end`, and
/// its handler. Each address is image-relative.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub begin: u32,
    pub end: u32,
    /// The filter (or 1, `EXCEPTION_EXECUTE_HANDLER`) of an `__except`, or
    /// a `__finally` block's termination handler.
    pub handler: u32,
    /// The `__except` block, or 0 for a `__finally`.
    pub jump_target: u32,
}

/// A scope table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeTable {
    pub scopes: Vec<Scope>,
}

/// A scope after its code has moved: its pieces, wherever they are now,
/// and its handler.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlacedScope {
    /// Each piece's addresses.
    pub pieces: Vec<Range<u32>>,
    pub handler: u32,
    pub jump_target: u32,
}

impl ScopeTable {
    /// Decodes the table at the start of `bytes` (which may run on: a
    /// handler's data can go on past it, as `__GSHandlerCheck_SEH`'s does).
    pub fn decode(bytes: &[u8]) -> Result<Self, EhTableError> {
        let mut r = Reader::new(bytes);
        let n = usize::try_from(r.u32()?).map_err(|_| EhTableError::Truncated)?;
        if n > r.rest().len() / 16 {
            return Err(EhTableError::Truncated);
        }
        let mut scopes = Vec::with_capacity(n);
        for _ in 0..n {
            scopes.push(Scope {
                begin: r.u32()?,
                end: r.u32()?,
                handler: r.u32()?,
                jump_target: r.u32()?,
            });
        }
        Ok(ScopeTable { scopes })
    }

    /// The encoded length.
    pub fn encoded_len(&self) -> usize {
        4 + 16 * self.scopes.len()
    }

    /// Appends its bytes to `out`, and says where its references are (from
    /// its start).
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<Vec<EhReference>, EhTableError> {
        let n = u32::try_from(self.scopes.len()).map_err(|_| EhTableError::OutOfRange("scopes"))?;
        out.reserve(self.encoded_len());
        out.extend_from_slice(&n.to_le_bytes());
        let mut references = Vec::with_capacity(self.scopes.len() * 4);
        for (i, scope) in self.scopes.iter().enumerate() {
            let at = offset(4 + 16 * i)?;
            for (field, value, target) in [
                (0, scope.begin, EhTarget::Code),
                (4, scope.end, EhTarget::Code),
                (8, scope.handler, EhTarget::Handler),
                (12, scope.jump_target, EhTarget::Code),
            ] {
                out.extend_from_slice(&value.to_le_bytes());
                references.push(EhReference {
                    offset: at.saturating_add(field),
                    target,
                });
            }
        }
        Ok(references)
    }

    /// The scopes that hold `address`, in the order the handler searches
    /// them.
    pub fn scopes_at(&self, address: u32) -> impl Iterator<Item = &Scope> {
        self.scopes
            .iter()
            .filter(move |s| s.begin <= address && address < s.end)
    }

    /// The table for scopes whose code has moved: an entry for each
    /// contiguous piece of each scope (adjacent pieces joined, empty ones
    /// left out), the pieces in address order, and the scopes in the order
    /// given, which must be the original table's. So at any address, the
    /// handler finds the same scopes in the same order as it did at the
    /// code's old address.
    ///
    /// (Not yet checked: during an unwind, the handler likely stops at a
    /// scope only when the entry's range holds the unwind's target, as a
    /// jump within the scope (a local unwind, `goto` out of a nested
    /// `__try`) has it. If so, a target now in another piece of that scope
    /// would run the scope's `__finally` as though the jump left it.)
    pub fn from_pieces(scopes: &[PlacedScope]) -> Result<Self, EhTableError> {
        let mut out = Vec::new();
        let mut pieces = Vec::new();
        for scope in scopes {
            pieces.clear();
            pieces.extend(scope.pieces.iter().filter(|p| p.start < p.end).cloned());
            pieces.sort_unstable_by_key(|p| p.start);
            let mut current: Option<Range<u32>> = None;
            for piece in pieces.drain(..) {
                match &mut current {
                    Some(c) if piece.start <= c.end => c.end = c.end.max(piece.end),
                    _ => {
                        if let Some(c) = current.replace(piece) {
                            out.push(Scope {
                                begin: c.start,
                                end: c.end,
                                handler: scope.handler,
                                jump_target: scope.jump_target,
                            });
                        }
                    }
                }
            }
            if let Some(c) = current {
                out.push(Scope {
                    begin: c.start,
                    end: c.end,
                    handler: scope.handler,
                    jump_target: scope.jump_target,
                });
            }
        }
        if u32::try_from(out.len()).is_err() {
            return Err(EhTableError::OutOfRange("scopes"));
        }
        Ok(ScopeTable { scopes: out })
    }
}
