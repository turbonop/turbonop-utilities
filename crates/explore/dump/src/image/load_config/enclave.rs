//! The configuration of an enclave.

use std::io::{self, Write};

use super::fixed;

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!(" {b:02X}")).collect()
}

/// The enclave's sizes, versions, and imports.
pub(super) fn dump(
    out: &mut dyn Write,
    e: &turbonop_pe_image::EnclaveConfig<'_>,
    ptr: usize,
) -> io::Result<()> {
    writeln!(out, "\n    Enclave Configuration\n")?;
    let f8 = |v: u32| fixed(v.into(), 8);
    writeln!(out, "        {} size", f8(e.size()))?;
    writeln!(
        out,
        "        {} minimum required config size",
        f8(e.minimum_required_config_size())
    )?;
    writeln!(out, "        {} policy flags", f8(e.policy_flags()))?;
    writeln!(
        out,
        "        {} number of enclave import descriptors",
        f8(e.number_of_imports())
    )?;
    writeln!(
        out,
        "        {} RVA to enclave import descriptors",
        f8(e.import_list().get())
    )?;
    writeln!(
        out,
        "        {} size of an enclave import descriptor",
        f8(e.import_entry_size())
    )?;
    writeln!(out, "        {} image version", f8(e.image_version()))?;
    writeln!(out, "        {} security version", f8(e.security_version()))?;
    writeln!(out, "        {} enclave size", fixed(e.enclave_size(), ptr))?;
    writeln!(
        out,
        "        {} number of threads",
        f8(e.number_of_threads())
    )?;
    writeln!(out, "        {} enclave flags", f8(e.enclave_flags()))?;
    writeln!(
        out,
        "\n                family ID :{}",
        hex_bytes(e.family_id())
    )?;
    writeln!(
        out,
        "                 image ID :{}",
        hex_bytes(e.image_id())
    )?;
    for import in e.imports() {
        let name = import.name.map(String::from_utf8_lossy).unwrap_or_default();
        writeln!(out, "\n      {name}\n")?;
        writeln!(
            out,
            "          {:8X} minimum security version",
            import.minimum_security_version
        )?;
        writeln!(out, "          {:8X} reserved", import.reserved)?;
        let kind = match import.match_type {
            0 => "none",
            1 => "unique ID",
            2 => "author ID",
            3 => "family ID",
            4 => "image ID",
            _ => "unknown",
        };
        writeln!(out, "\n                   match type : {kind}")?;
        writeln!(
            out,
            "                    family ID :{}",
            hex_bytes(import.family_id)
        )?;
        writeln!(
            out,
            "                     image ID :{}",
            hex_bytes(import.image_id)
        )?;
        let id = import.unique_or_author_id;
        writeln!(
            out,
            "             unique/author ID :{}",
            hex_bytes(&id[..16])
        )?;
        writeln!(
            out,
            "                               {}",
            hex_bytes(&id[16..])
        )?;
    }
    Ok(())
}
