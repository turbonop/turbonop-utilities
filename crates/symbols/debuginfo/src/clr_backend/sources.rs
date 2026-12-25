//! A portable PDB inside its assembly, and source files inside a portable
//! PDB.

use turbonop_clr::pdb::custom::{Custom, EmbeddedSource, Kind, Value};
use turbonop_clr::{TableId, Token, pdb};
use turbonop_pe_image::{ImageFile, debug_type};

use super::ClrInfo;

/// The most that what is compressed may say it holds.
const MAX_EMBEDDED: usize = 1 << 30;

/// The portable PDB embedded in `pe` (its debug directory's entry: `MPDB`,
/// its size, and it deflated), if it has one that inflates.
pub fn embedded_pdb(pe: &ImageFile<'_>) -> Option<Vec<u8>> {
    let entries = pe.debug_directories().ok()?;
    let entry = entries
        .iter()
        .find(|d| d.kind.get() == debug_type::EMBEDDED_PDB)?;
    let start = usize::try_from(entry.pointer_to_raw_data.get()).ok()?;
    let len = usize::try_from(entry.size_of_data.get()).ok()?;
    let data = pe.data().get(start..start.checked_add(len)?)?;
    let (head, deflated) = data.split_first_chunk::<8>()?;
    let (magic, size) = head.split_first_chunk::<4>()?;
    let size = u32::from_le_bytes(size.try_into().ok()?) as usize;
    if magic != b"MPDB" {
        return None;
    }
    inflated(deflated, size)
}

/// `deflated` inflated, if that is `size` bytes.
fn inflated(deflated: &[u8], size: usize) -> Option<Vec<u8>> {
    if size > MAX_EMBEDDED {
        return None;
    }
    let all = miniz_oxide::inflate::decompress_to_vec_with_limit(deflated, size).ok()?;
    (all.len() == size).then_some(all)
}

impl ClrInfo<'_> {
    /// The paths of the source files whose text the PDB has.
    pub(crate) fn embedded_sources(&self) -> Vec<String> {
        let Some(md) = &self.pdb else {
            return Vec::new();
        };
        // (By the rows of what is said, which are few, and not by those of
        // the files.)
        let rows = 1..=md.tables().rows(TableId::CustomDebugInformation);
        let embedded = rows.filter_map(|rid| Custom::of_row(md, rid));
        let embedded = embedded.filter(|c| c.kind == Some(Kind::EmbeddedSource));
        let documents = embedded.filter_map(|c| {
            let of = c
                .parent
                .token()
                .filter(|t| t.table() == Some(TableId::Document))?;
            pdb::document_row_name(md, of.rid()).ok()?
        });
        documents.collect()
    }

    /// The text of the source file `path`, if the PDB has it.
    pub(crate) fn embedded_source(&self, path: &str) -> Option<Vec<u8>> {
        let md = self.pdb.as_ref()?;
        let mut documents = 1..=md.tables().rows(TableId::Document);
        let its = |&rid: &u32| {
            let name = pdb::document_row_name(md, rid);
            name.is_ok_and(|name| name.as_deref() == Some(path))
        };
        let document = Token::new(TableId::Document, documents.find(its)?);
        match Custom::find(md, document, Kind::EmbeddedSource)? {
            Value::EmbeddedSource(EmbeddedSource::Raw(text)) => Some(text.to_vec()),
            Value::EmbeddedSource(EmbeddedSource::Deflated { size, data }) => {
                inflated(data, size as usize)
            }
            _ => None,
        }
    }

    /// Where on the Web the PDB says that its source files are: JSON.
    pub(crate) fn source_links(&self) -> Vec<Vec<u8>> {
        if let Some(windows) = &self.windows {
            return windows.pdb.source_links();
        }
        let link = self.pdb.as_ref().and_then(|md| {
            let module = Token::new(TableId::Module, 1);
            match Custom::find(md, module, Kind::SourceLink)? {
                Value::SourceLink(json) => Some(json.to_vec()),
                _ => None,
            }
        });
        link.into_iter().collect()
    }
}
