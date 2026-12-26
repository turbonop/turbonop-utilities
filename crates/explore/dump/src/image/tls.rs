//! `/tls`: the thread-local storage directory.

use std::io::{self, Write};

use turbonop_pe_image::ImageFile;

use super::load_config::fixed;

/// The TLS directory and its callbacks.
pub fn dump(out: &mut dyn Write, file: &ImageFile<'_>) -> io::Result<()> {
    let Some(t) = file.tls() else {
        return Ok(());
    };
    let ptr = if file.optional_header().is_64() {
        16
    } else {
        8
    };
    writeln!(out, "\n  Section contains the following TLS directory:\n")?;
    for (va, label) in [
        (t.start_of_raw_data, "Start of raw data"),
        (t.end_of_raw_data, "End of raw data"),
        (t.address_of_index, "Address of index"),
        (t.address_of_callbacks, "Address of callbacks"),
    ] {
        writeln!(out, "    {} {label}", fixed(va.get(), ptr))?;
    }
    writeln!(out, "    {:16X} Size of zero fill", t.size_of_zero_fill)?;
    writeln!(
        out,
        "    {} Characteristics",
        fixed(t.characteristics.into(), 8)
    )?;
    if let Some(align) = turbonop_coff::section_characteristics::alignment(t.characteristics) {
        writeln!(out, "                       {align} byte align")?;
    }
    writeln!(out, "\n    TLS Callbacks\n")?;
    writeln!(out, "          Address")?;
    writeln!(out, "          {}", "-".repeat(ptr))?;
    for va in file.tls_callbacks() {
        writeln!(out, "          {:0ptr$X}", va.get())?;
    }
    // The list ends with a null entry, which dumpbin shows too.
    writeln!(out, "          {:0ptr$X}", 0)
}
