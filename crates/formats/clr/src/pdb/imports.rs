//! Import scopes: the `using` directives (Visual Basic's `Imports`) that a
//! method's names are looked up through.

use turbonop_core::{ErrorKind, Result};

use crate::heaps::BlobIndex;
use crate::metadata::Metadata;
use crate::reader::Cursor;
use crate::signature::type_def_or_ref;
use crate::tables::{AssemblyRefRow, TableId, Token};

/// What an import brings in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A namespace, of any assembly.
    Namespace(BlobIndex),
    /// A namespace of one assembly: an AssemblyRef row.
    AssemblyNamespace(u32, BlobIndex),
    /// A type: its static members, if it has no alias.
    Type(Token),
    /// An XML namespace.
    XmlNamespace(BlobIndex),
    /// An assembly: an AssemblyRef row.
    Assembly(u32),
    /// An alias of an assembly that the compiler was given: `extern alias`.
    ExternAlias,
}

/// An import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Import {
    /// The name it is given.
    pub alias: Option<BlobIndex>,
    /// What it brings in.
    pub target: Target,
}

/// Decodes an ImportScope row's imports.
///
/// # Errors
///
/// If they are damaged.
pub fn imports(blob: &[u8]) -> Result<Vec<Import>> {
    let what = "import";
    let mut c = Cursor::new(blob);
    let mut imports = Vec::new();
    while !c.is_empty() {
        let kind = c.compressed_u32(what)?;
        // (Those from 4 on begin with an alias.)
        let alias = match kind {
            4..=9 => Some(BlobIndex(c.compressed_u32(what)?)),
            _ => None,
        };
        let target = match kind {
            1 | 7 => Target::Namespace(BlobIndex(c.compressed_u32(what)?)),
            2 | 8 => {
                let assembly = c.compressed_u32(what)?;
                Target::AssemblyNamespace(assembly, BlobIndex(c.compressed_u32(what)?))
            }
            3 | 9 => Target::Type(type_def_or_ref(&mut c)?),
            4 => Target::XmlNamespace(BlobIndex(c.compressed_u32(what)?)),
            5 => Target::ExternAlias,
            6 => Target::Assembly(c.compressed_u32(what)?),
            _ => return Err(c.error(ErrorKind::Malformed, what)),
        };
        imports.push(Import { alias, target });
    }
    Ok(imports)
}

impl Import {
    /// It, near to how C# writes it: `using Text = System.Text`. It is of
    /// the PDB `md`, of an assembly with the metadata `types` (tokens are
    /// written, without that).
    pub fn text(&self, md: &Metadata<'_>, types: Option<&Metadata<'_>>) -> String {
        let blob = |index| match md.blob(index) {
            Ok(text) => String::from_utf8_lossy(text).into_owned(),
            Err(_) => "?".to_owned(),
        };
        let assembly = |rid| {
            let row = types.and_then(|t| Some(t.string(t.row::<AssemblyRefRow>(rid)?.name)));
            row.unwrap_or_else(|| Token::new(TableId::AssemblyRef, rid).to_string().into())
        };
        let type_name = |token| super::type_name(types, token);
        let alias = self.alias.map(blob);
        let equals = alias.as_ref().map(|a| format!("{a} = "));
        let equals = equals.unwrap_or_default();
        match self.target {
            Target::Namespace(name) => format!("using {equals}{}", blob(name)),
            Target::AssemblyNamespace(rid, name) => {
                format!("using {equals}[{}]{}", assembly(rid), blob(name))
            }
            Target::Type(token) if alias.is_none() => {
                format!("using static {}", type_name(token))
            }
            Target::Type(token) => format!("using {equals}{}", type_name(token)),
            Target::XmlNamespace(name) => {
                let prefix = alias.filter(|a| !a.is_empty());
                let prefix = prefix.map(|a| format!(":{a}")).unwrap_or_default();
                format!("xmlns{prefix}=\"{}\"", blob(name))
            }
            Target::Assembly(rid) => {
                let alias = alias.unwrap_or_default();
                format!("extern alias {alias} = [{}]", assembly(rid))
            }
            Target::ExternAlias => format!("extern alias {}", alias.unwrap_or_default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        let blob = [
            1, 7, 2, 1, 7, 3, 5, 4, 8, 7, 5, 8, 6, 8, 1, 7, 8, 7, 8, 8, 1, 7, 9, 8, 5,
        ];
        let read = imports(&blob).unwrap();
        let name = BlobIndex(7);
        let ty = Token(0x0100_0001);
        let targets = [
            Target::Namespace(name),
            Target::AssemblyNamespace(1, name),
            Target::Type(ty),
            Target::XmlNamespace(name),
            Target::ExternAlias,
            Target::Assembly(1),
            Target::Namespace(name),
            Target::AssemblyNamespace(1, name),
            Target::Type(ty),
        ];
        assert_eq!(read.len(), targets.len());
        for (i, (import, target)) in read.iter().zip(targets).enumerate() {
            assert_eq!(import.target, target);
            assert_eq!(import.alias, (i >= 3).then_some(BlobIndex(8)));
        }
        for n in 0..blob.len() {
            let _ = imports(&blob[..n]);
        }
        assert!(imports(&[10]).is_err());
        assert!(imports(&[0]).is_err());
    }
}
