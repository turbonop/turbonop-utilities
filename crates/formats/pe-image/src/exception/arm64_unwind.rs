//! ARM64 `.xdata` as a value: decoded from its bytes, edited, and encoded
//! back; and packed unwind data re-expressed as `.xdata`.
//!
//! The layout is Microsoft's "ARM64 exception handling" documentation's: a
//! header word (the function's length, the version, X, E, the epilog count,
//! and the code words), a second header word when the counts don't fit the
//! first, the epilog scopes (unless E), the unwind codes (padded to whole
//! words), and then the handler's RVA and its data.

use alloc::vec::Vec;

use super::{
    Arm64EpilogScope, Arm64PackedUnwind, Arm64UnwindCode, UnwindDataError, UnwindHandler,
    UnwindReferences,
};

/// An ARM64 `.xdata` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arm64Unwind {
    /// In bytes: a multiple of 4, below 1 MB.
    pub function_length: u32,
    /// The version (two bits; 0 is the only one defined).
    pub version: u8,
    /// Whether the header has its second word even though the counts fit
    /// the first. (The encoder adds the second word when they don't.)
    pub extended_header: bool,
    pub epilogs: Arm64Epilogs,
    /// The unwind codes, in order: the prolog's first (from index 0), then
    /// any epilog's own. Codes after the last `end` (padding to a whole
    /// word, usually `nop`s) are kept as they are.
    pub codes: Vec<Arm64UnwindCode>,
    /// The handler (X), if there is one.
    pub handler: Option<UnwindHandler>,
}

/// Where a record's epilogs are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arm64Epilogs {
    /// E: one epilog, which ends the function; its codes start at this byte
    /// index into the codes.
    AtEnd { code_index: u16 },
    /// The epilog scopes, by increasing start offset.
    Scopes(Vec<Arm64EpilogScope>),
}

impl Arm64Unwind {
    /// The record's length at the start of `bytes`, without the handler's
    /// data; None if the bytes end first.
    pub fn size(bytes: &[u8]) -> Option<usize> {
        let word = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
        };
        let first = word(0)?;
        let (mut size, mut epilogs, mut code_words) = (4, (first >> 22) & 0x1F, first >> 27);
        if epilogs == 0 && code_words == 0 {
            let second = word(4)?;
            (size, epilogs, code_words) = (8, second & 0xFFFF, (second >> 16) & 0xFF);
        }
        if first & 1 << 21 == 0 {
            size += 4 * epilogs as usize;
        }
        size += 4 * code_words as usize;
        if first & 1 << 20 != 0 {
            size += 4;
        }
        (size <= bytes.len()).then_some(size)
    }

    /// Decodes the record at the start of `bytes`. A handler's data is
    /// every byte after its RVA: pass the bytes up to where the data ends.
    /// What this value doesn't represent (a second header word whose
    /// reserved byte isn't zero, a code cut off by the end of the codes, a
    /// reserved code with bytes after it) is
    /// [`UnwindDataError::Unsupported`], so that a decoded value always
    /// encodes back to its bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, UnwindDataError> {
        let size = Self::size(bytes).ok_or(UnwindDataError::Truncated)?;
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let first = word(0);
        let x = first & 1 << 20 != 0;
        let e = first & 1 << 21 != 0;
        let (mut at, mut epilog_count, mut code_words) = (4, (first >> 22) & 0x1F, first >> 27);
        let extended_header = epilog_count == 0 && code_words == 0;
        if extended_header {
            let second = word(4);
            if second >> 24 != 0 {
                return Err(UnwindDataError::Unsupported(
                    "the second header word's reserved byte",
                ));
            }
            (at, epilog_count, code_words) = (8, second & 0xFFFF, (second >> 16) & 0xFF);
        }
        #[allow(clippy::cast_possible_truncation)]
        let epilogs = if e {
            Arm64Epilogs::AtEnd {
                code_index: epilog_count as u16,
            }
        } else {
            let mut scopes = Vec::with_capacity(epilog_count as usize);
            for _ in 0..epilog_count {
                let w = word(at);
                scopes.push(Arm64EpilogScope {
                    start_offset: (w & 0x3_FFFF) * 4,
                    condition: ((w >> 18) & 0xF) as u8,
                    start_index: (w >> 22) as u16,
                });
                at += 4;
            }
            Arm64Epilogs::Scopes(scopes)
        };
        let code_bytes = &bytes[at..at + 4 * code_words as usize];
        let mut codes = Vec::with_capacity(code_bytes.len());
        let mut i = 0;
        while i < code_bytes.len() {
            let (code, len) = Arm64UnwindCode::decode(&code_bytes[i..]).ok_or(
                UnwindDataError::Unsupported("a code cut off by the end of the codes"),
            )?;
            if let Arm64UnwindCode::Reserved { op: 0xF8..=0xFB } = code {
                return Err(UnwindDataError::Unsupported(
                    "a reserved code with bytes after it",
                ));
            }
            codes.push(code);
            i += len;
        }
        at += code_bytes.len();
        let handler = x.then(|| UnwindHandler {
            routine: word(at),
            data: bytes[size..].to_vec(),
        });
        Ok(Arm64Unwind {
            function_length: (first & 0x3_FFFF) * 4,
            version: ((first >> 18) & 3) as u8,
            extended_header,
            epilogs,
            codes,
            handler,
        })
    }

    /// The codes' encoded length in bytes (before padding to a word).
    fn code_bytes(&self) -> usize {
        self.codes.iter().map(Arm64UnwindCode::encoded_len).sum()
    }

    /// The encoded length, handler data included.
    pub fn encoded_len(&self) -> usize {
        let (_, _, extended) = self.counts();
        let scopes = match &self.epilogs {
            Arm64Epilogs::AtEnd { .. } => 0,
            Arm64Epilogs::Scopes(scopes) => scopes.len(),
        };
        4 + if extended { 4 } else { 0 }
            + 4 * scopes
            + self.code_bytes().div_ceil(4) * 4
            + self.handler.as_ref().map_or(0, |h| 4 + h.data.len())
    }

    /// The epilog count field's value, the code words, and whether the
    /// header needs its second word.
    fn counts(&self) -> (usize, usize, bool) {
        let count = match &self.epilogs {
            Arm64Epilogs::AtEnd { code_index } => usize::from(*code_index),
            Arm64Epilogs::Scopes(scopes) => scopes.len(),
        };
        let words = self.code_bytes().div_ceil(4);
        let extended =
            self.extended_header || count > 31 || words > 31 || (count == 0 && words == 0);
        (count, words, extended)
    }

    /// Appends the record's bytes to `out` (the codes padded to a whole
    /// word with `nop`s), and says where its references are (from the
    /// record's start). The header takes its second word when the epilog
    /// count (or E's code index) or the code words need it.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<UnwindReferences, UnwindDataError> {
        if !self.function_length.is_multiple_of(4) || self.function_length / 4 > 0x3_FFFF {
            return Err(UnwindDataError::OutOfRange("function length"));
        }
        if self.version > 3 {
            return Err(UnwindDataError::OutOfRange("version"));
        }
        let (count, words, extended) = self.counts();
        if count > 0xFFFF {
            return Err(UnwindDataError::OutOfRange("epilog count"));
        }
        if words > 0xFF {
            return Err(UnwindDataError::OutOfRange("code words"));
        }
        let start = out.len();
        out.reserve(self.encoded_len());
        #[allow(clippy::cast_possible_truncation)]
        let (count, words) = (count as u32, words as u32);
        let e = matches!(self.epilogs, Arm64Epilogs::AtEnd { .. });
        let mut first = (self.function_length / 4)
            | (u32::from(self.version) << 18)
            | u32::from(self.handler.is_some()) << 20
            | u32::from(e) << 21;
        if !extended {
            first |= count << 22 | words << 27;
        }
        out.extend_from_slice(&first.to_le_bytes());
        if extended {
            out.extend_from_slice(&(count | words << 16).to_le_bytes());
        }
        if let Arm64Epilogs::Scopes(scopes) = &self.epilogs {
            for scope in scopes {
                if scope.start_offset % 4 != 0
                    || scope.start_offset / 4 > 0x3_FFFF
                    || scope.condition > 0xF
                    || scope.start_index > 0x3FF
                {
                    return Err(UnwindDataError::OutOfRange("epilog scope"));
                }
                let w = (scope.start_offset / 4)
                    | (u32::from(scope.condition) << 18)
                    | u32::from(scope.start_index) << 22;
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        let codes = out.len();
        for code in &self.codes {
            code.encode(out)?;
        }
        while !(out.len() - codes).is_multiple_of(4) {
            out.push(0xE3);
        }
        let mut references = UnwindReferences::default();
        if let Some(handler) = &self.handler {
            references.handler = Some(out.len() - start);
            references.handler_data = Some(out.len() - start + 4);
            out.extend_from_slice(&handler.routine.to_le_bytes());
            out.extend_from_slice(&handler.data);
        }
        Ok(references)
    }

    /// Lays the value out as [`encode`](Self::encode) does: pads the codes
    /// to a whole word with `nop`s, and marks the header extended if its
    /// counts need the second word; so that the value is the one its
    /// encoding decodes to.
    pub fn complete_layout(&mut self) {
        let len = self.code_bytes();
        self.codes.extend(core::iter::repeat_n(
            Arm64UnwindCode::Nop,
            len.next_multiple_of(4) - len,
        ));
        self.extended_header = self.counts().2;
    }

    /// The position in [`codes`](Self::codes) of the code at byte `index`,
    /// if a code starts there.
    pub fn code_at(&self, index: usize) -> Option<usize> {
        let mut at = 0;
        for (i, code) in self.codes.iter().enumerate() {
            if at == index {
                return Some(i);
            }
            if at > index {
                return None;
            }
            at += code.encoded_len();
        }
        None
    }

    /// The prolog's instructions, as the unwinder counts them: the codes
    /// from the first up to the first `end` or `end_c` (machine frame and
    /// context markers aside). A fragment's phantom prolog, after an
    /// `end_c`, has none.
    pub fn prolog_instructions(&self) -> u32 {
        let mut count = 0;
        for code in &self.codes {
            match code {
                Arm64UnwindCode::End | Arm64UnwindCode::EndC => break,
                Arm64UnwindCode::Custom { .. } => {}
                _ => count += 1,
            }
        }
        count
    }

    /// The instructions of the epilog whose codes start at byte `index`, as
    /// the unwinder counts them: each code an instruction (machine frame
    /// and context markers aside) up to the `end`, which is the `ret`; or,
    /// if an `end_c` comes first, up to it, the epilog going on in another
    /// fragment. None if no code starts there, or the codes run out first.
    pub fn epilog_instructions(&self, index: usize) -> Option<u32> {
        let mut count = 0u32;
        for code in self.codes.get(self.code_at(index)?..)? {
            match code {
                Arm64UnwindCode::End => return Some(count + 1),
                Arm64UnwindCode::EndC => return Some(count),
                Arm64UnwindCode::Custom { .. } => {}
                _ => count += 1,
            }
        }
        None
    }

    /// Each epilog's start offset (from the function's start, in bytes) and
    /// the byte index of its codes, in the order they're listed. An E
    /// epilog's start is the function's end less its instructions. None
    /// if an E epilog's codes can't be counted.
    pub fn epilog_starts(&self) -> Option<Vec<(u32, u16)>> {
        match &self.epilogs {
            Arm64Epilogs::AtEnd { code_index } => {
                let instructions = self.epilog_instructions(usize::from(*code_index))?;
                Some(alloc::vec![(
                    self.function_length
                        .wrapping_sub(instructions.wrapping_mul(4)),
                    *code_index
                )])
            }
            Arm64Epilogs::Scopes(scopes) => Some(
                scopes
                    .iter()
                    .map(|s| (s.start_offset, s.start_index))
                    .collect(),
            ),
        }
    }

    /// Moves the epilogs: `starts[i]` is the new start offset of the `i`th
    /// epilog [`epilog_starts`](Self::epilog_starts) lists. The scopes are
    /// sorted again by start; an E epilog that no longer ends the function
    /// becomes a scope. (See [`pack_single_epilog`](Self::pack_single_epilog)
    /// for the other way.)
    pub fn set_epilog_start_offsets(&mut self, starts: &[u32]) -> Result<(), UnwindDataError> {
        let old = self.epilog_starts().ok_or(UnwindDataError::Unsupported(
            "an E epilog whose codes can't be counted",
        ))?;
        if old.len() != starts.len() {
            return Err(UnwindDataError::OutOfRange("count of epilog starts"));
        }
        if starts.iter().any(|&s| s % 4 != 0 || s / 4 > 0x3_FFFF) {
            return Err(UnwindDataError::OutOfRange("epilog start offset"));
        }
        match &mut self.epilogs {
            Arm64Epilogs::AtEnd { code_index } => {
                if starts[0] != old[0].0 {
                    self.epilogs = Arm64Epilogs::Scopes(alloc::vec![Arm64EpilogScope {
                        start_offset: starts[0],
                        condition: 0,
                        start_index: *code_index,
                    }]);
                }
            }
            Arm64Epilogs::Scopes(scopes) => {
                for (scope, &start) in scopes.iter_mut().zip(starts) {
                    scope.start_offset = start;
                }
                scopes.sort_by_key(|s| s.start_offset);
            }
        }
        Ok(())
    }

    /// Makes a single scope that ends the function an E epilog (one word
    /// less), as compilers write it; true if it did.
    pub fn pack_single_epilog(&mut self) -> bool {
        let Arm64Epilogs::Scopes(scopes) = &self.epilogs else {
            return false;
        };
        let [scope] = scopes[..] else {
            return false;
        };
        let at_end = self
            .epilog_instructions(usize::from(scope.start_index))
            .is_some_and(|n| {
                self.function_length.checked_sub(n.wrapping_mul(4)) == Some(scope.start_offset)
            });
        if !at_end || scope.condition != 0 {
            return false;
        }
        self.epilogs = Arm64Epilogs::AtEnd {
            code_index: scope.start_index,
        };
        true
    }

    /// A function fragment's record: a fragment `function_length` bytes
    /// long, split from a function whose prolog `prolog` describes (its
    /// codes in unwind order, without the `end`), with no prolog of its
    /// own. Its codes are a "phantom" prolog, `end_c`, the prolog's codes,
    /// and `end`, so that its body unwinds as the function's does. Each of
    /// `epilog_starts` is an epilog that mirrors the prolog (its codes the
    /// prolog's, from after the `end_c`); with none, the record has one E
    /// epilog at the `end_c`, which covers no instruction (as LLVM writes
    /// it, after the documentation's "Epilog Count = 1. Epilog Start Index
    /// points to end_c").
    pub fn fragment(
        function_length: u32,
        prolog: &[Arm64UnwindCode],
        epilog_starts: &[u32],
    ) -> Self {
        let mut codes = Vec::with_capacity(prolog.len() + 2);
        codes.push(Arm64UnwindCode::EndC);
        codes.extend(
            prolog
                .iter()
                .copied()
                .filter(|c| !matches!(c, Arm64UnwindCode::End | Arm64UnwindCode::EndC)),
        );
        codes.push(Arm64UnwindCode::End);
        let mut starts = epilog_starts.to_vec();
        starts.sort_unstable();
        let epilogs = if starts.is_empty() {
            Arm64Epilogs::AtEnd { code_index: 0 }
        } else {
            Arm64Epilogs::Scopes(
                starts
                    .into_iter()
                    .map(|start_offset| Arm64EpilogScope {
                        start_offset,
                        condition: 0,
                        start_index: 1,
                    })
                    .collect(),
            )
        };
        let mut unwind = Arm64Unwind {
            function_length,
            version: 0,
            extended_header: false,
            epilogs,
            codes,
            handler: None,
        };
        unwind.complete_layout();
        unwind
    }
}

impl Arm64PackedUnwind {
    /// The `.xdata` record that unwinds as this packed data does, at every
    /// instruction, for a function whose epilog may then move
    /// ([`Arm64Unwind::set_epilog_start_offsets`]).
    ///
    /// Flag 1's prolog and epilog are the canonical ones the documentation
    /// gives (with the readings `turbonop-unwind`'s `windows_arm64` notes:
    /// CR=01 with RegI=1 is `sub sp` then `stp x19, lr`; homing with
    /// nothing saved first allocates the save area; locals over 4080 bytes
    /// take two `sub`s), as codes: the prolog's, then the epilog's unless
    /// they are the end of the prolog's, the epilog an E epilog at the end.
    /// Flag 2's code has neither: it becomes a fragment
    /// ([`Arm64Unwind::fragment`]). Out of range only if a code can't hold
    /// a size (as in packed data no compiler writes).
    pub fn to_xdata(&self) -> Result<Arm64Unwind, UnwindDataError> {
        let (prolog, epilog) = self.canonical_codes();
        if self.flag == 2 {
            return Ok(Arm64Unwind::fragment(self.function_length, &prolog, &[]));
        }
        let mut codes = prolog;
        codes.push(Arm64UnwindCode::End);
        // The epilog shares the prolog's codes if it is their end.
        let mut index = None;
        let mut at = 0;
        for i in 0..codes.len() {
            if codes[i..] == epilog[..] {
                index = Some(at);
                break;
            }
            at += codes[i].encoded_len();
        }
        let index = match index {
            Some(index) => index,
            None => {
                let index = codes.iter().map(Arm64UnwindCode::encoded_len).sum();
                codes.extend_from_slice(&epilog);
                index
            }
        };
        let mut unwind = Arm64Unwind {
            function_length: self.function_length,
            version: 0,
            extended_header: false,
            epilogs: Arm64Epilogs::AtEnd {
                code_index: u16::try_from(index)
                    .map_err(|_| UnwindDataError::OutOfRange("epilog code index"))?,
            },
            codes,
            handler: None,
        };
        unwind.complete_layout();
        // (Every code must encode.)
        let mut scratch = Vec::new();
        for code in &unwind.codes {
            code.encode(&mut scratch)?;
        }
        Ok(unwind)
    }

    /// The canonical prolog's codes, in unwind order (the reverse of its
    /// instructions'), without the `end`; and the epilog's, in its
    /// instructions' order, with the `end`.
    // (Register numbers come from 4- and 3-bit fields.)
    #[allow(clippy::cast_possible_truncation)]
    fn canonical_codes(&self) -> (Vec<Arm64UnwindCode>, Vec<Arm64UnwindCode>) {
        use Arm64UnwindCode as Code;
        let reg_i = u32::from(self.reg_i);
        let cr = self.cr;
        let fp_count = if self.reg_f > 0 {
            u32::from(self.reg_f) + 1
        } else {
            0
        };
        let int_size = reg_i * 8 + if cr == 1 { 8 } else { 0 };
        let save_size = (int_size + fp_count * 8 + if self.h { 64 } else { 0 } + 15) & !15;
        let local = self.frame_size.saturating_sub(save_size);
        let alloc = |size: u32| {
            if size < 512 {
                Code::AllocS { size }
            } else if size < 0x8000 {
                Code::AllocM { size }
            } else {
                Code::AllocL { size }
            }
        };
        // `stp x(r), x(r+1)` / `str x(r)`, pre-indexed for the first save.
        let x_save = |r: u32, pair: bool, offset: u32, first: bool| {
            let reg = (r - 19) as u8;
            match (pair, first) {
                (true, true) => Code::SaveRegpX { reg, offset },
                (true, false) => Code::SaveRegp { reg, offset },
                (false, true) => Code::SaveRegX { reg, offset },
                (false, false) => Code::SaveReg { reg, offset },
            }
        };
        // `stp x(r), lr`.
        let lr_pair = |r: u32, offset: u32| Code::SaveLrpair {
            reg: ((r - 19) / 2) as u8,
            offset,
        };

        // Each instruction's code, in the prolog's order; the saves undone
        // by the epilog, in the same order.
        let mut prolog = Vec::new();
        let mut saves = Vec::new();
        if cr == 2 {
            prolog.push(Code::PacSignLr);
        }
        let mut first = true;
        if cr == 1 && reg_i == 1 {
            let codes = [alloc(save_size), lr_pair(19, 0)];
            prolog.extend(codes);
            saves.extend(codes);
            first = false;
        } else {
            let mut i = 0;
            while i + 1 < reg_i {
                let offset = if first { save_size } else { i * 8 };
                let code = x_save(19 + i, true, offset, first);
                prolog.push(code);
                saves.push(code);
                first = false;
                i += 2;
            }
            let at = i * 8;
            let code = if reg_i % 2 == 1 {
                Some(if cr == 1 {
                    lr_pair(19 + reg_i - 1, at)
                } else {
                    x_save(
                        19 + reg_i - 1,
                        false,
                        if first { save_size } else { at },
                        first,
                    )
                })
            } else if cr == 1 {
                Some(x_save(30, false, if first { save_size } else { at }, first))
            } else {
                None
            };
            if let Some(code) = code {
                prolog.push(code);
                saves.push(code);
                first = false;
            }
        }
        let mut j = 0;
        while j + 1 < fp_count {
            let reg = j as u8;
            let code = if first {
                Code::SaveFregpX {
                    reg,
                    offset: save_size,
                }
            } else {
                Code::SaveFregp {
                    reg,
                    offset: int_size + j * 8,
                }
            };
            prolog.push(code);
            saves.push(code);
            first = false;
            j += 2;
        }
        if fp_count % 2 == 1 {
            let code = Code::SaveFreg {
                reg: j as u8,
                offset: int_size + j * 8,
            };
            prolog.push(code);
            saves.push(code);
        }
        if self.h {
            if first {
                prolog.push(alloc(save_size));
                saves.push(alloc(save_size));
            }
            prolog.extend([Code::Nop; 4]);
        }
        // Locals over 4080 bytes take two: `sub sp, sp, 4080` and the rest.
        let subs = |n: u32| -> Vec<Code> {
            if n > 4080 {
                alloc::vec![alloc(4080), alloc(n - 4080)]
            } else {
                alloc::vec![alloc(n)]
            }
        };
        let mut epilog = Vec::new();
        if cr == 2 || cr == 3 {
            if local <= 512 {
                // (With no locals, a pre-indexed save of nothing: unwound
                // alike, as `save_fplr 0`.)
                let code = if local == 0 {
                    Code::SaveFpLr { offset: 0 }
                } else {
                    Code::SaveFpLrX { offset: local }
                };
                prolog.push(code);
                epilog.push(code);
            } else {
                let allocs = subs(local);
                prolog.extend(&allocs);
                prolog.push(Code::SaveFpLr { offset: 0 });
                epilog.push(Code::SaveFpLr { offset: 0 });
                epilog.extend(allocs.iter().rev());
            }
            prolog.push(Code::SetFp);
        } else if local > 0 {
            let allocs = subs(local);
            prolog.extend(&allocs);
            epilog.extend(allocs.iter().rev());
        }
        epilog.extend(saves.iter().rev());
        if cr == 2 {
            epilog.push(Code::PacSignLr);
        }
        epilog.push(Code::End);
        prolog.reverse();
        (prolog, epilog)
    }
}
