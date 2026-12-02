//! Tokens named from a .NET assembly's metadata (the `metadata` feature).

use turbonop_clr::{Metadata, Token};
use turbonop_isa::{Reference, Resolver, TokenKind, TokenSink};

/// Names the tokens CIL's instructions take as IL names them, from a .NET
/// assembly's (or module's) metadata: [`Metadata::token_text`]
/// (`Reference::Token`; `Reference::TokenWithKind` with `field ` or
/// `method ` before a member, as `ldtoken`'s).
#[derive(Clone, Copy, Debug)]
pub struct MetadataNames<'a, 'd>(pub &'a Metadata<'d>);

impl Resolver for MetadataNames<'_, '_> {
    fn resolve(&self, r: Reference, out: &mut dyn TokenSink) -> bool {
        let (token, with_kind) = match r {
            Reference::Token(t) => (t, false),
            Reference::TokenWithKind(t) => (t, true),
            _ => return false,
        };
        match self.0.token_text(Token(token), with_kind) {
            Some(text) => {
                out.token(TokenKind::Name, &text);
                true
            }
            None => false,
        }
    }
}
