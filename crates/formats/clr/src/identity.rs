//! Which assembly is meant: what one says it is, and what those it refers to
//! must be; and what its attributes say it was made for.

use turbonop_core::Result;

use crate::Token;
use crate::heaps::{BlobIndex, StringIndex};
use crate::metadata::{Metadata, Version};
use crate::reader::decode_compressed_u32;
use crate::tables::{AssemblyRefRow, CustomAttributeRow, TableId};

/// `AssemblyFlags.PublicKey`: a reference has the whole key, not its token.
const PUBLIC_KEY: u32 = 1;

/// Which assembly is meant.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AssemblyIdentity {
    /// Its simple name.
    pub name: String,
    /// Its version.
    pub version: Version,
    /// Its public key's token, in lower-case hexadecimal: none, if it has no
    /// key.
    pub public_key_token: Option<String>,
    /// Its language: empty, if it is of none.
    pub culture: String,
}

/// The token of the public key `key`: the last eight bytes of its SHA-1,
/// the last first.
pub fn public_key_token(key: &[u8]) -> String {
    use sha1::Digest as _;
    let digest = sha1::Sha1::digest(key);
    let last: Vec<u8> = digest.iter().rev().take(8).copied().collect();
    hexadecimal(&last)
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl<'d> Metadata<'d> {
    /// Which assembly this is: none, if it is a module's.
    pub fn identity(&self) -> Option<AssemblyIdentity> {
        let row = self.assembly()?;
        let version = self.assembly_version()?;
        Some(self.identity_of(row.name, version, row.culture, row.public_key, true))
    }

    /// The assemblies this one refers to, in its AssemblyRef table's order.
    pub fn assembly_references(&self) -> impl Iterator<Item = AssemblyIdentity> + '_ {
        self.tables().iter::<AssemblyRefRow>().map(|(_, row)| {
            let version = Version {
                major: row.major_version,
                minor: row.minor_version,
                build: row.build_number,
                revision: row.revision_number,
            };
            let whole = row.flags & PUBLIC_KEY != 0;
            self.identity_of(
                row.name,
                version,
                row.culture,
                row.public_key_or_token,
                whole,
            )
        })
    }

    fn identity_of(
        &self,
        name: StringIndex,
        version: Version,
        culture: StringIndex,
        key: BlobIndex,
        whole: bool,
    ) -> AssemblyIdentity {
        let key = self.blob(key).unwrap_or_default();
        AssemblyIdentity {
            name: self.string(name).into_owned(),
            version,
            public_key_token: match key {
                [] => None,
                key if whole => Some(public_key_token(key)),
                token => Some(hexadecimal(token)),
            },
            culture: self.string(culture).into_owned(),
        }
    }

    /// The attributes of `of` whose type is `name`, with its namespace: the
    /// blob each has its arguments in.
    pub fn attributes_named<'m>(
        &'m self,
        of: Token,
        name: &str,
    ) -> impl Iterator<Item = &'d [u8]> + 'm {
        let constructor = format!("{name}::.ctor");
        self.custom_attributes(of)
            .into_iter()
            .filter_map(move |rid| {
                let row = self.row::<CustomAttributeRow>(rid)?;
                let its: Result<String> = self.member_name(row.ty.token()?);
                its.ok()?
                    .contains(&constructor)
                    .then(|| self.blob(row.value).ok())?
            })
    }

    /// What the assembly was made for, by its `TargetFrameworkAttribute`:
    /// `.NETCoreApp,Version=v8.0`.
    pub fn target_framework(&self) -> Option<String> {
        let name = "System.Runtime.Versioning.TargetFrameworkAttribute";
        let assembly = Token::new(TableId::Assembly, 1);
        let value = self.attributes_named(assembly, name).next()?;
        // (Its prolog, then the one string.)
        let (length, at) = decode_compressed_u32(value.get(2..)?)?;
        let start = at.checked_add(2)?;
        let text = value.get(start..start.checked_add(length as usize)?)?;
        Some(String::from_utf8_lossy(text).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (The standard's own public key, whose token every tool shows.)
    #[test]
    fn the_token_of_a_key() {
        let standard = [0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(public_key_token(&standard), "b77a5c561934e089");
    }
}
