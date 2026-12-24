//! Tokens named from a .NET assembly's metadata (the `metadata` feature).

use turbonop_clr::{Metadata, Token};
use turbonop_isa::{Names, Naming, Referent, TokenKind, TokenSink};

/// Names the tokens MSIL's instructions take as IL names them, from a .NET
/// assembly's (or module's) metadata: [`Metadata::token_text`]
/// ([`Referent::Token`]; with [`Naming::WithKind`], `field ` or
/// `method ` before a member, as `ldtoken`'s).
#[derive(Clone, Copy, Debug)]
pub struct MetadataNames<'a, 'd>(pub &'a Metadata<'d>);

impl Names for MetadataNames<'_, '_> {
    fn referent(&self, referent: Referent, naming: Naming, out: &mut dyn TokenSink) -> bool {
        let Referent::Token(token) = referent else {
            return false;
        };
        let (token, with_kind) = (token.0, naming == Naming::WithKind);
        match self.0.token_text(Token(token), with_kind) {
            Some(text) => {
                out.token(TokenKind::Name, &text);
                true
            }
            None => false,
        }
    }
}
