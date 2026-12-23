//! A PE image's load configuration, compared field by field, with the
//! tables it locates.

use turbonop_pe_image::load_config::{Field, field as f};

use crate::pe::file;
use crate::side::Side;
use crate::{Options, Part};

/// Its fields: (name, field, whether it holds an address).
const FIELDS: &[(&str, Field, bool)] = &[
    ("Size", f::SIZE, false),
    ("TimeDateStamp", f::TIME_DATE_STAMP, false),
    ("MajorVersion", f::MAJOR_VERSION, false),
    ("MinorVersion", f::MINOR_VERSION, false),
    ("GlobalFlagsClear", f::GLOBAL_FLAGS_CLEAR, false),
    ("GlobalFlagsSet", f::GLOBAL_FLAGS_SET, false),
    (
        "CriticalSectionDefaultTimeout",
        f::CRITICAL_SECTION_DEFAULT_TIMEOUT,
        false,
    ),
    (
        "DeCommitFreeBlockThreshold",
        f::DE_COMMIT_FREE_BLOCK_THRESHOLD,
        false,
    ),
    (
        "DeCommitTotalFreeThreshold",
        f::DE_COMMIT_TOTAL_FREE_THRESHOLD,
        false,
    ),
    ("LockPrefixTable", f::LOCK_PREFIX_TABLE, true),
    ("MaximumAllocationSize", f::MAXIMUM_ALLOCATION_SIZE, false),
    ("VirtualMemoryThreshold", f::VIRTUAL_MEMORY_THRESHOLD, false),
    ("ProcessHeapFlags", f::PROCESS_HEAP_FLAGS, false),
    ("ProcessAffinityMask", f::PROCESS_AFFINITY_MASK, false),
    ("CSDVersion", f::CSD_VERSION, false),
    ("DependentLoadFlags", f::DEPENDENT_LOAD_FLAGS, false),
    ("EditList", f::EDIT_LIST, true),
    ("SecurityCookie", f::SECURITY_COOKIE, true),
    ("SEHandlerTable", f::SE_HANDLER_TABLE, true),
    ("SEHandlerCount", f::SE_HANDLER_COUNT, false),
    (
        "GuardCFCheckFunctionPointer",
        f::GUARD_CF_CHECK_FUNCTION_POINTER,
        true,
    ),
    (
        "GuardCFDispatchFunctionPointer",
        f::GUARD_CF_DISPATCH_FUNCTION_POINTER,
        true,
    ),
    ("GuardCFFunctionTable", f::GUARD_CF_FUNCTION_TABLE, true),
    ("GuardCFFunctionCount", f::GUARD_CF_FUNCTION_COUNT, false),
    ("GuardFlags", f::GUARD_FLAGS, false),
    ("CodeIntegrityFlags", f::CODE_INTEGRITY_FLAGS, false),
    ("CodeIntegrityCatalog", f::CODE_INTEGRITY_CATALOG, false),
    (
        "CodeIntegrityCatalogOffset",
        f::CODE_INTEGRITY_CATALOG_OFFSET,
        false,
    ),
    (
        "GuardAddressTakenIatEntryTable",
        f::GUARD_ADDRESS_TAKEN_IAT_ENTRY_TABLE,
        true,
    ),
    (
        "GuardAddressTakenIatEntryCount",
        f::GUARD_ADDRESS_TAKEN_IAT_ENTRY_COUNT,
        false,
    ),
    (
        "GuardLongJumpTargetTable",
        f::GUARD_LONG_JUMP_TARGET_TABLE,
        true,
    ),
    (
        "GuardLongJumpTargetCount",
        f::GUARD_LONG_JUMP_TARGET_COUNT,
        false,
    ),
    ("DynamicValueRelocTable", f::DYNAMIC_VALUE_RELOC_TABLE, true),
    ("CHPEMetadataPointer", f::CHPE_METADATA_POINTER, true),
    ("GuardRFFailureRoutine", f::GUARD_RF_FAILURE_ROUTINE, true),
    (
        "GuardRFFailureRoutineFunctionPointer",
        f::GUARD_RF_FAILURE_ROUTINE_FUNCTION_POINTER,
        true,
    ),
    (
        "DynamicValueRelocTableOffset",
        f::DYNAMIC_VALUE_RELOC_TABLE_OFFSET,
        false,
    ),
    (
        "DynamicValueRelocTableSection",
        f::DYNAMIC_VALUE_RELOC_TABLE_SECTION,
        false,
    ),
    (
        "GuardRFVerifyStackPointerFunctionPointer",
        f::GUARD_RF_VERIFY_STACK_POINTER_FUNCTION_POINTER,
        true,
    ),
    ("HotPatchTableOffset", f::HOT_PATCH_TABLE_OFFSET, false),
    (
        "EnclaveConfigurationPointer",
        f::ENCLAVE_CONFIGURATION_POINTER,
        true,
    ),
    (
        "VolatileMetadataPointer",
        f::VOLATILE_METADATA_POINTER,
        true,
    ),
    (
        "GuardEHContinuationTable",
        f::GUARD_EH_CONTINUATION_TABLE,
        true,
    ),
    (
        "GuardEHContinuationCount",
        f::GUARD_EH_CONTINUATION_COUNT,
        false,
    ),
    (
        "GuardXFGCheckFunctionPointer",
        f::GUARD_XFG_CHECK_FUNCTION_POINTER,
        true,
    ),
    (
        "GuardXFGDispatchFunctionPointer",
        f::GUARD_XFG_DISPATCH_FUNCTION_POINTER,
        true,
    ),
    (
        "GuardXFGTableDispatchFunctionPointer",
        f::GUARD_XFG_TABLE_DISPATCH_FUNCTION_POINTER,
        true,
    ),
    (
        "CastGuardOsDeterminedFailureMode",
        f::CAST_GUARD_OS_DETERMINED_FAILURE_MODE,
        true,
    ),
    (
        "GuardMemcpyFunctionPointer",
        f::GUARD_MEMCPY_FUNCTION_POINTER,
        true,
    ),
    ("UmaFunctionPointers", f::UMA_FUNCTION_POINTERS, true),
];

pub(crate) fn compare(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("loadconfig", "Load configuration", o.rows);
    let (ca, cb) = (file(a).load_config(), file(b).load_config());
    let (Some(ca), Some(cb)) = (ca, cb) else {
        if ca.is_some() != cb.is_some() {
            p.add(format!("present: {} | {}", ca.is_some(), cb.is_some()));
        }
        return p;
    };
    for &(name, field, address) in FIELDS {
        let (x, y) = (ca.get(field), cb.get(field));
        if x == y {
            continue;
        }
        let show = |s: &Side<'_, '_>, v: Option<u64>| match v {
            None => "absent".to_owned(),
            Some(v) if address => format!("{v:#x} ({})", s.describe_pointer(v)),
            Some(v) => format!("{v:#x}"),
        };
        let (sx, sy) = (show(a, x), show(b, y));
        // An address that names the same thing in both: layout only.
        let same = address
            && x.zip(y)
                .is_some_and(|(x, y)| x != 0 && a.describe_pointer(x) == b.describe_pointer(y));
        if same {
            p.note(format!("{name}: {sx} | {sy} (the same, moved)"));
        } else {
            p.add(format!("{name}: {sx} | {sy}"));
        }
    }
    let tables = [
        (
            "CFG functions",
            ca.guard_cf_functions(),
            cb.guard_cf_functions(),
        ),
        (
            "CFG address-taken IAT entries",
            ca.guard_address_taken_iat_entries(),
            cb.guard_address_taken_iat_entries(),
        ),
        (
            "CFG long jump targets",
            ca.guard_long_jump_targets(),
            cb.guard_long_jump_targets(),
        ),
        (
            "EH continuation targets",
            ca.guard_eh_continuations(),
            cb.guard_eh_continuations(),
        ),
    ];
    for (name, x, y) in tables {
        let set = |s: &Side<'_, '_>,
                   t: &turbonop_pe_image::GuardTable<'_>|
         -> std::collections::BTreeSet<String> {
            t.iter()
                .map(|e| format!("{} [{:#x}]", s.describe(e.rva.0.into()), e.flags))
                .collect()
        };
        let (sx, sy) = (set(a, &x), set(b, &y));
        if sx != sy {
            p.add(format!("{name}: {} | {} entries", sx.len(), sy.len()));
            for e in sx.difference(&sy) {
                p.add(format!("  {name}: {e} only in a"));
            }
            for e in sy.difference(&sx) {
                p.add(format!("  {name}: {e} only in b"));
            }
        }
    }
    p
}
