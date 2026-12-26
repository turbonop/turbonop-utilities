// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Identifiers, of declarations and of operators.

use super::*;

impl Demangler<'_, '_> {
    pub(super) fn demangle_identifier(&mut self) -> N {
        let mut has_word_substs = false;
        let mut is_punycoded = false;
        let c = self.peek_char();
        if !is_digit(c) {
            return None;
        }
        if c == b'0' {
            self.next_char();
            if self.peek_char() == b'0' {
                self.next_char();
                is_punycoded = true;
            } else {
                has_word_substs = true;
            }
        }
        let mut ident: Vec<u8> = Vec::new();
        loop {
            while has_word_substs && is_letter(self.peek_char()) {
                let c = self.next_char();
                let word_idx = if is_lower_letter(c) {
                    usize::from(c - b'a')
                } else {
                    has_word_substs = false;
                    usize::from(c - b'A')
                };
                if word_idx >= self.num_words {
                    return None;
                }
                let (s, l) = self.words[word_idx];
                ident.extend_from_slice(&self.text[s..s + l]);
                if ident.len() > MAX_IDENTIFIER_LENGTH {
                    return None;
                }
            }
            if self.next_if(b'0') {
                break;
            }
            let num_chars = self.demangle_natural();
            if num_chars <= 0 {
                return None;
            }
            if is_punycoded {
                self.next_if(b'_');
            }
            let num_chars = num_chars as usize;
            if num_chars > self.remaining() {
                return None;
            }
            let start = self.pos;
            let slice = &self.text[start..start + num_chars];
            if is_punycoded {
                let decoded = punycode::decode_utf8(slice)?;
                ident.extend_from_slice(decoded.as_bytes());
                if ident.len() > MAX_IDENTIFIER_LENGTH {
                    return None;
                }
            } else {
                ident.extend_from_slice(slice);
                if ident.len() > MAX_IDENTIFIER_LENGTH {
                    return None;
                }
                let mut word_start: isize = -1;
                for idx in 0..=num_chars {
                    let c = if idx < num_chars { slice[idx] } else { 0 };
                    if word_start >= 0 && is_word_end(c, slice[idx - 1]) {
                        if idx as isize - word_start >= 2 && self.num_words < MAX_NUM_WORDS {
                            self.words[self.num_words] =
                                (start + word_start as usize, idx - word_start as usize);
                            self.num_words += 1;
                        }
                        word_start = -1;
                    }
                    if word_start < 0 && is_word_start(c) {
                        word_start = idx as isize;
                    }
                }
            }
            self.pos += num_chars;
            if !has_word_substs {
                break;
            }
        }
        if ident.is_empty() {
            return None;
        }
        let n = self.create_bytes(Kind::Identifier, &ident);
        self.add_substitution(n);
        n
    }

    pub(super) fn demangle_operator_identifier(&mut self) -> N {
        let ident = self.pop_kind(Kind::Identifier)?;
        const TABLE: &[u8; 26] = b"& @/= >    <*!|+?%-~   ^ .";
        let mut op: Vec<u8> = Vec::new();
        for &c in self.tree.text(ident).as_bytes() {
            if c >= 0x80 {
                op.push(c);
                continue;
            }
            if !is_lower_letter(c) {
                return None;
            }
            let o = TABLE[usize::from(c - b'a')];
            if o == b' ' {
                return None;
            }
            op.push(o);
        }
        match self.next_char() {
            b'i' => self.create_bytes(Kind::InfixOperator, &op),
            b'p' => self.create_bytes(Kind::PrefixOperator, &op),
            b'P' => self.create_bytes(Kind::PostfixOperator, &op),
            _ => None,
        }
    }

    pub(super) fn demangle_local_identifier(&mut self) -> N {
        if self.next_if(b'L') {
            let discriminator = self.pop_kind(Kind::Identifier);
            let name = self.pop_if(is_decl_name);
            return self.create_with_children(Kind::PrivateDeclName, &[discriminator, name]);
        }
        if self.next_if(b'l') {
            let discriminator = self.pop_kind(Kind::Identifier);
            return self.create_with_child(Kind::PrivateDeclName, discriminator);
        }
        let p = self.peek_char();
        if (b'a'..=b'j').contains(&p) || (b'A'..=b'J').contains(&p) {
            let k = self.next_char();
            let kind_nd = self.create_bytes(Kind::Identifier, &[k]);
            let name = self.pop_node();
            let result = self.create(Kind::RelatedEntityDeclName);
            self.add_child(result, kind_nd);
            return self.add_child(result, name);
        }
        let discriminator = self.demangle_index_as_node();
        let name = self.pop_if(is_decl_name);
        self.create_with_children(Kind::LocalDeclName, &[discriminator, name])
    }
}
