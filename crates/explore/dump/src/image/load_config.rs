//! `/loadconfig`: the load configuration directory and its tables.

mod dynamic_relocations;
mod enclave;
mod hybrid;

use std::io::{self, Write};

use turbonop_pe_image::ImageFile;
use turbonop_pe_image::load_config::{Field, field, guard_entry, guard_flags as gf};
use turbonop_pe_image::{GuardTable, LoadConfig, VolatileMetadata};

/// `%016.<digits>X`: right-aligned in 16 columns, zero-padded to `digits`.
pub(super) fn fixed(value: u64, digits: usize) -> String {
    format!("{:>16}", format!("{value:0digits$X}"))
}

struct Printer<'a, 'd> {
    out: &'a mut dyn Write,
    config: LoadConfig<'d>,
    /// Digits in a pointer: 8 or 16.
    ptr: usize,
}

impl Printer<'_, '_> {
    /// Each field that the directory has.
    fn lines(&mut self, fields: &[(Field, &str, Style)]) -> io::Result<()> {
        for &(field, label, style) in fields {
            self.line(field, label, style)?;
        }
        Ok(())
    }

    fn line(&mut self, f: Field, label: &str, style: Style) -> io::Result<()> {
        let Some(v) = self.config.get(f) else {
            return Ok(());
        };
        let text = match style {
            Style::Hex => format!("{v:16X}"),
            Style::Dec => format!("{v:16}"),
            Style::Ptr => fixed(v, self.ptr),
            Style::Fixed(n) => fixed(v, n),
        };
        writeln!(self.out, "    {text} {label}")
    }
}

/// How a field is written.
#[derive(Clone, Copy)]
enum Style {
    Hex,
    Dec,
    Ptr,
    Fixed(usize),
}

/// The guard flags' names, in dumpbin's order, which is not bit order.
const GUARD_FLAGS: &[(u32, &str)] = &[
    (gf::CF_INSTRUMENTED, "CF instrumented"),
    (gf::CFW_INSTRUMENTED, "CFW instrumented"),
    (gf::XFG_ENABLED, "XFG instrumented"),
    (gf::CF_FUNCTION_TABLE_PRESENT, "FID table present"),
    (gf::SECURITY_COOKIE_UNUSED, "Security cookie unused"),
    (gf::PROTECT_DELAYLOAD_IAT, "Protect delayload IAT"),
    (
        gf::DELAYLOAD_IAT_IN_ITS_OWN_SECTION,
        "Delayload IAT in its own section",
    ),
    (
        gf::CF_EXPORT_SUPPRESSION_INFO_PRESENT,
        "Export suppression info present",
    ),
    (
        gf::CF_ENABLE_EXPORT_SUPPRESSION,
        "Export suppression enabled",
    ),
    (
        gf::CF_LONGJUMP_TABLE_PRESENT,
        "Long jump target table present",
    ),
    (gf::RF_INSTRUMENTED, "RF instrumented"),
    (gf::RF_ENABLE, "RFG enabled"),
    (gf::RF_STRICT, "RFG in strict mode"),
    (
        gf::EH_CONTINUATION_TABLE_PRESENT,
        "EH Continuation table present",
    ),
    (gf::RETPOLINE_PRESENT, "All objects are retpoline-aware"),
    (gf::CASTGUARD_PRESENT, "CastGuard protection present"),
    (gf::MEMCPY_PRESENT, "Guarded Memcpy protection present"),
];

/// The first fields, before the version.
const SIZE_AND_TIME: &[(Field, &str, Style)] = &[
    (field::SIZE, "size", Style::Fixed(8)),
    (field::TIME_DATE_STAMP, "time date stamp", Style::Hex),
];

/// The process's settings.
const PROCESS_FIELDS: &[(Field, &str, Style)] = &[
    (field::GLOBAL_FLAGS_CLEAR, "GlobalFlags Clear", Style::Hex),
    (field::GLOBAL_FLAGS_SET, "GlobalFlags Set", Style::Hex),
    (
        field::CRITICAL_SECTION_DEFAULT_TIMEOUT,
        "Critical Section Default Timeout",
        Style::Dec,
    ),
    (
        field::DE_COMMIT_FREE_BLOCK_THRESHOLD,
        "Decommit Free Block Threshold",
        Style::Hex,
    ),
    (
        field::DE_COMMIT_TOTAL_FREE_THRESHOLD,
        "Decommit Total Free Threshold",
        Style::Hex,
    ),
    (field::LOCK_PREFIX_TABLE, "Lock Prefix Table", Style::Ptr),
    (
        field::MAXIMUM_ALLOCATION_SIZE,
        "Maximum Allocation Size",
        Style::Hex,
    ),
    (
        field::VIRTUAL_MEMORY_THRESHOLD,
        "Virtual Memory Threshold",
        Style::Hex,
    ),
    (
        field::PROCESS_AFFINITY_MASK,
        "Process Affinity Mask",
        Style::Hex,
    ),
    (field::PROCESS_HEAP_FLAGS, "Process Heap Flags", Style::Hex),
    (field::CSD_VERSION, "CSD Version", Style::Dec),
    (
        field::DEPENDENT_LOAD_FLAGS,
        "Dependent Load Flag",
        Style::Fixed(4),
    ),
    (field::EDIT_LIST, "Edit List", Style::Ptr),
    (field::SECURITY_COOKIE, "Security Cookie", Style::Ptr),
];

/// The table of handlers, which only a 32-bit image has.
const SAFE_SEH_FIELDS: &[(Field, &str, Style)] = &[
    (
        field::SE_HANDLER_TABLE,
        "Safe Exception Handler Table",
        Style::Ptr,
    ),
    (
        field::SE_HANDLER_COUNT,
        "Safe Exception Handler Count",
        Style::Hex,
    ),
];

/// Control Flow Guard's pointers and table, before its flags.
const GUARD_CF_FIELDS: &[(Field, &str, Style)] = &[
    (
        field::GUARD_CF_CHECK_FUNCTION_POINTER,
        "Guard CF address of check-function pointer",
        Style::Ptr,
    ),
    (
        field::GUARD_CF_DISPATCH_FUNCTION_POINTER,
        "Guard CF address of dispatch-function pointer",
        Style::Ptr,
    ),
    (
        field::GUARD_CF_FUNCTION_TABLE,
        "Guard CF function table",
        Style::Ptr,
    ),
    (
        field::GUARD_CF_FUNCTION_COUNT,
        "Guard CF function count",
        Style::Hex,
    ),
];

/// The fields after the guard flags.
const LATER_FIELDS: &[(Field, &str, Style)] = &[
    (
        field::CODE_INTEGRITY_FLAGS,
        "Code Integrity Flags",
        Style::Fixed(4),
    ),
    (
        field::CODE_INTEGRITY_CATALOG,
        "Code Integrity Catalog",
        Style::Fixed(4),
    ),
    (
        field::CODE_INTEGRITY_CATALOG_OFFSET,
        "Code Integrity Catalog Offset",
        Style::Fixed(8),
    ),
    (
        field::CODE_INTEGRITY_RESERVED,
        "Code Integrity Reserved",
        Style::Fixed(8),
    ),
    (
        field::GUARD_ADDRESS_TAKEN_IAT_ENTRY_TABLE,
        "Guard CF address taken IAT entry table",
        Style::Ptr,
    ),
    (
        field::GUARD_ADDRESS_TAKEN_IAT_ENTRY_COUNT,
        "Guard CF address taken IAT entry count",
        Style::Hex,
    ),
    (
        field::GUARD_LONG_JUMP_TARGET_TABLE,
        "Guard CF long jump target table",
        Style::Ptr,
    ),
    (
        field::GUARD_LONG_JUMP_TARGET_COUNT,
        "Guard CF long jump target count",
        Style::Hex,
    ),
    (
        field::DYNAMIC_VALUE_RELOC_TABLE,
        "Dynamic value relocation table",
        Style::Ptr,
    ),
    (
        field::CHPE_METADATA_POINTER,
        "Hybrid metadata pointer",
        Style::Ptr,
    ),
    (
        field::GUARD_RF_FAILURE_ROUTINE,
        "Guard RF address of failure-function",
        Style::Ptr,
    ),
    (
        field::GUARD_RF_FAILURE_ROUTINE_FUNCTION_POINTER,
        "Guard RF address of failure-function pointer",
        Style::Ptr,
    ),
    (
        field::DYNAMIC_VALUE_RELOC_TABLE_OFFSET,
        "Dynamic value relocation table offset",
        Style::Fixed(8),
    ),
    (
        field::DYNAMIC_VALUE_RELOC_TABLE_SECTION,
        "Dynamic value relocation table section",
        Style::Fixed(4),
    ),
    (field::RESERVED2, "Reserved2", Style::Fixed(4)),
    (
        field::GUARD_RF_VERIFY_STACK_POINTER_FUNCTION_POINTER,
        "Guard RF address of stack pointer verification function pointer",
        Style::Ptr,
    ),
    (
        field::HOT_PATCH_TABLE_OFFSET,
        "Hot patching table offset",
        Style::Fixed(8),
    ),
    (field::RESERVED3, "Reserved3", Style::Fixed(4)),
    (
        field::ENCLAVE_CONFIGURATION_POINTER,
        "Enclave configuration pointer",
        Style::Ptr,
    ),
    (
        field::VOLATILE_METADATA_POINTER,
        "Volatile metadata pointer",
        Style::Ptr,
    ),
    (
        field::GUARD_EH_CONTINUATION_TABLE,
        "Guard EH continuation table",
        Style::Ptr,
    ),
    (
        field::GUARD_EH_CONTINUATION_COUNT,
        "Guard EH continuation count",
        Style::Hex,
    ),
    (
        field::GUARD_XFG_CHECK_FUNCTION_POINTER,
        "Guard XFG address of check-function pointer",
        Style::Ptr,
    ),
    (
        field::GUARD_XFG_DISPATCH_FUNCTION_POINTER,
        "Guard XFG address of dispatch-function pointer",
        Style::Ptr,
    ),
    (
        field::GUARD_XFG_TABLE_DISPATCH_FUNCTION_POINTER,
        "Guard XFG address of dispatch-table-function pointer",
        Style::Ptr,
    ),
    (
        field::CAST_GUARD_OS_DETERMINED_FAILURE_MODE,
        "CastGuard OS determined failure mode",
        Style::Ptr,
    ),
    (
        field::GUARD_MEMCPY_FUNCTION_POINTER,
        "Guard memcpy function pointer",
        Style::Ptr,
    ),
];

pub fn dump(out: &mut dyn Write, file: &ImageFile<'_>) -> io::Result<()> {
    let Some(config) = file.load_config() else {
        return Ok(());
    };
    let ptr = if config.is_64() { 16 } else { 8 };
    let base = file.optional_header().image_base().get();
    writeln!(out, "\n  Section contains the following load config:\n")?;
    fields(&mut Printer { out, config, ptr })?;
    tables(out, &config, base, ptr)?;
    if let Some(table) = config.dynamic_relocations() {
        dynamic_relocations::dump(out, table, ptr)?;
    }
    // dumpbin shows the hybrid metadata after the tables above.
    hybrid::dump(out, file, &config, ptr)?;
    if let Some(metadata) = config.volatile_metadata() {
        volatile_metadata(out, &metadata, base, ptr)?;
    }
    if let Some(enclave) = config.enclave_config() {
        enclave::dump(out, &enclave, ptr)?;
    }
    Ok(())
}

/// The directory's fields: those its size says it has.
fn fields(p: &mut Printer<'_, '_>) -> io::Result<()> {
    let config = p.config;
    p.lines(SIZE_AND_TIME)?;
    if let (Some(major), Some(minor)) = (
        config.get(field::MAJOR_VERSION),
        config.get(field::MINOR_VERSION),
    ) {
        writeln!(p.out, "    {:>16} Version", format!("{major}.{minor:02}"))?;
    }
    p.lines(PROCESS_FIELDS)?;
    if !config.is_64() {
        p.lines(SAFE_SEH_FIELDS)?;
    }
    p.lines(GUARD_CF_FIELDS)?;
    if config.has(field::GUARD_FLAGS) {
        p.line(field::GUARD_FLAGS, "Guard Flags", Style::Fixed(8))?;
        let flags = config.guard_flags();
        for (bit, name) in GUARD_FLAGS {
            if flags & bit != 0 {
                writeln!(p.out, "                       {name}")?;
            }
        }
    }
    p.lines(LATER_FIELDS)
}

/// The tables of addresses: exception handlers, and what the guards allow.
fn tables(out: &mut dyn Write, config: &LoadConfig<'_>, base: u64, ptr: usize) -> io::Result<()> {
    let va = |rva: u32| base.wrapping_add(u64::from(rva));
    let handlers = config.safe_seh_handlers();
    if !handlers.is_empty() {
        address_header(out, "Safe Exception Handler Table")?;
        for h in handlers {
            writeln!(out, "           {:0ptr$X}", va(h.get()))?;
        }
    }
    guard_table(
        out,
        "Guard CF Function Table",
        config.guard_cf_functions(),
        base,
        ptr,
    )?;
    guard_table(
        out,
        "Guard CF Address Taken IAT Entry Table",
        config.guard_address_taken_iat_entries(),
        base,
        ptr,
    )?;
    guard_table(
        out,
        "Guard CF Long Jump Target Table",
        config.guard_long_jump_targets(),
        base,
        ptr,
    )?;
    guard_table(
        out,
        "Guard EH Continuation Table",
        config.guard_eh_continuations(),
        base,
        ptr,
    )
}

/// The metadata of volatile accesses, for emulating x64 on ARM64.
fn volatile_metadata(
    out: &mut dyn Write,
    vm: &VolatileMetadata<'_>,
    base: u64,
    ptr: usize,
) -> io::Result<()> {
    let va = |rva: u32| base.wrapping_add(u64::from(rva));
    writeln!(out, "\n    Volatile Metadata\n")?;
    let version = vm.version();
    let (min, max) = (version & 0xFFFF, version >> 16);
    writeln!(out, "        {:16X} size", vm.size())?;
    writeln!(out, "        {:16X} min version ({min:X})", min & 0x7FFF)?;
    writeln!(out, "        {:16X} max version ({max:X})", max & 0x7FFF)?;
    let rva = vm.access_table_rva().get();
    writeln!(
        out,
        "        {} volatile access RVA table",
        fixed(rva.into(), ptr)
    )?;
    writeln!(
        out,
        "        {:16X} volatile access RVA table size",
        vm.access_table_size()
    )?;
    let rva = vm.info_range_table_rva().get();
    writeln!(
        out,
        "        {} volatile range info table",
        fixed(rva.into(), ptr)
    )?;
    writeln!(
        out,
        "        {:16X} volatile range info table size",
        vm.info_range_table_size()
    )?;
    let access = vm.access_rvas();
    if !access.is_empty() {
        address_header(out, "Volatile Access RVA Table")?;
        for a in access {
            writeln!(out, "           {:0ptr$X}", va(a.get()))?;
        }
    }
    let mut ranges = vm.info_ranges().peekable();
    if ranges.peek().is_some() {
        writeln!(out, "\n    Volatile Info Range Table\n")?;
        writeln!(out, "          Ranges")?;
        writeln!(out, "          -------")?;
    }
    for (rva, size) in ranges {
        let start = va(rva.get());
        let end = start.wrapping_add(u64::from(size));
        writeln!(out, "          {start:0ptr$X} - {end:0ptr$X}")?;
    }
    Ok(())
}

fn address_header(out: &mut dyn Write, title: &str) -> io::Result<()> {
    writeln!(out, "\n    {title}\n")?;
    writeln!(out, "          Address")?;
    writeln!(out, "          --------")
}

fn guard_table(
    out: &mut dyn Write,
    title: &str,
    table: GuardTable<'_>,
    base: u64,
    ptr: usize,
) -> io::Result<()> {
    if table.is_empty() {
        return Ok(());
    }
    address_header(out, title)?;
    for e in table.iter() {
        let flag = |bit: u8, c: char| if e.flags & bit != 0 { c } else { ' ' };
        writeln!(
            out,
            "       {}{}  {:0ptr$X}",
            flag(guard_entry::EXPORT_SUPPRESSED, 'E'),
            flag(guard_entry::FID_SUPPRESSED, 'S'),
            base.wrapping_add(u64::from(e.rva.get()))
        )?;
    }
    Ok(())
}
