//! Text: classified tokens, and names the caller supplies.

use crate::reference::Referent;

/// What a piece of formatted text is (for coloring, and for tools that
/// read it back).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenKind {
    /// A prefix (`lock`, `rep`).
    Prefix,
    /// The mnemonic.
    Mnemonic,
    /// A register.
    Register,
    /// A number: an immediate, a displacement, an index.
    Number,
    /// An address (a branch's target, memory's).
    Address,
    /// A name a [`Names`] supplied (of an address, an index, a token).
    Name,
    /// A keyword (`byte ptr`, `lsl`, a condition).
    Keyword,
    /// A decoration (`{k1}`, `{z}`, `{rn-sae}`, `!`).
    Decorator,
    /// Punctuation and spacing.
    Punctuation,
    /// A comment.
    Comment,
    /// Text not classified further (by a formatter that doesn't yet say
    /// what its pieces are).
    Text,
}

/// Receives formatted text, token by token.
pub trait TokenSink {
    /// Takes the next piece of text, and what it is.
    fn token(&mut self, kind: TokenKind, text: &str);
}

impl TokenSink for alloc::string::String {
    #[inline]
    fn token(&mut self, _: TokenKind, text: &str) {
        self.push_str(text);
    }
}

impl TokenSink for core::fmt::Formatter<'_> {
    #[inline]
    fn token(&mut self, _: TokenKind, text: &str) {
        let _ = self.write_str(text);
    }
}

/// How a referent's name is written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Naming {
    /// Its name.
    #[default]
    Plain,
    /// Its name after what it is, where an instruction takes any kind
    /// (MSIL's `ldtoken`: `method void C::M()`, `field int32 C::f`).
    WithKind,
}

/// Names what operands refer to: symbols for addresses, names for
/// referents (indices, tokens). What it doesn't name, the formatter writes
/// as a number.
pub trait Names {
    /// Writes `address`'s name to `out` (as [`TokenKind::Name`] tokens,
    /// and others if it likes), and returns `true`; or writes nothing and
    /// returns `false`.
    #[inline]
    fn address(&self, address: u64, out: &mut dyn TokenSink) -> bool {
        let _ = (address, out);
        false
    }

    /// Writes `referent`'s name to `out`, as `naming` says, and returns
    /// `true`; or writes nothing and returns `false`.
    #[inline]
    fn referent(&self, referent: Referent, naming: Naming, out: &mut dyn TokenSink) -> bool {
        let _ = (referent, naming, out);
        false
    }
}

/// Names nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Unnamed;

impl Names for Unnamed {}
