//! Leaf kinds.

/// The first padding byte between fields (`LF_PAD0`; up to `LF_PAD15`).
pub const LF_PAD0: u16 = 0xF0;
pub const LF_VTSHAPE: u16 = 0x000A;
pub const LF_LABEL: u16 = 0x000E;
pub const LF_ENDPRECOMP: u16 = 0x0014;
pub const LF_MODIFIER: u16 = 0x1001;
pub const LF_POINTER: u16 = 0x1002;
pub const LF_PROCEDURE: u16 = 0x1008;
pub const LF_MFUNCTION: u16 = 0x1009;
pub const LF_ARGLIST: u16 = 0x1201;
pub const LF_FIELDLIST: u16 = 0x1203;
pub const LF_BITFIELD: u16 = 0x1205;
pub const LF_METHODLIST: u16 = 0x1206;
pub const LF_BCLASS: u16 = 0x1400;
pub const LF_VBCLASS: u16 = 0x1401;
pub const LF_IVBCLASS: u16 = 0x1402;
pub const LF_INDEX: u16 = 0x1404;
pub const LF_VFUNCTAB: u16 = 0x1409;
pub const LF_TYPESERVER: u16 = 0x1501;
pub const LF_ENUMERATE: u16 = 0x1502;
pub const LF_ARRAY: u16 = 0x1503;
pub const LF_CLASS: u16 = 0x1504;
pub const LF_STRUCTURE: u16 = 0x1505;
pub const LF_UNION: u16 = 0x1506;
pub const LF_ENUM: u16 = 0x1507;
pub const LF_PRECOMP: u16 = 0x1509;
pub const LF_MEMBER: u16 = 0x150D;
pub const LF_STMEMBER: u16 = 0x150E;
pub const LF_METHOD: u16 = 0x150F;
pub const LF_NESTTYPE: u16 = 0x1510;
pub const LF_ONEMETHOD: u16 = 0x1511;
pub const LF_TYPESERVER2: u16 = 0x1515;
pub const LF_INTERFACE: u16 = 0x1519;
pub const LF_BINTERFACE: u16 = 0x151A;
/// The `...2` forms (MSVC 17.x) have a 32-bit property field.
pub const LF_CLASS2: u16 = 0x1608;
pub const LF_STRUCTURE2: u16 = 0x1609;
pub const LF_UNION2: u16 = 0x160A;
pub const LF_INTERFACE2: u16 = 0x160B;

pub const LF_VFTABLE: u16 = 0x151D;
pub const LF_FUNC_ID: u16 = 0x1601;
pub const LF_MFUNC_ID: u16 = 0x1602;
pub const LF_BUILDINFO: u16 = 0x1603;
pub const LF_SUBSTR_LIST: u16 = 0x1604;
pub const LF_STRING_ID: u16 = 0x1605;
pub const LF_UDT_SRC_LINE: u16 = 0x1606;
pub const LF_UDT_MOD_SRC_LINE: u16 = 0x1607;
pub const LF_NUMERIC: u16 = 0x8000;
pub const LF_CHAR: u16 = 0x8000;
pub const LF_SHORT: u16 = 0x8001;
pub const LF_USHORT: u16 = 0x8002;
pub const LF_LONG: u16 = 0x8003;
pub const LF_ULONG: u16 = 0x8004;
pub const LF_REAL32: u16 = 0x8005;
pub const LF_REAL64: u16 = 0x8006;
pub const LF_REAL80: u16 = 0x8007;
pub const LF_REAL128: u16 = 0x8008;
pub const LF_QUADWORD: u16 = 0x8009;
pub const LF_UQUADWORD: u16 = 0x800A;
pub const LF_REAL48: u16 = 0x800B;
pub const LF_VARSTRING: u16 = 0x8010;
pub const LF_OCTWORD: u16 = 0x8017;
pub const LF_UOCTWORD: u16 = 0x8018;
pub const LF_UTF8STRING: u16 = 0x801B;
pub const LF_REAL16: u16 = 0x801C;

/// Padding bytes between members, and after a record: `LF_PADn` says
/// to skip `n` bytes, itself included.
pub const LF_PAD1: u8 = 0xF1;
pub const LF_PAD2: u8 = 0xF2;
pub const LF_PAD3: u8 = 0xF3;

// Kinds compilers no longer write, or write rarely, whose layouts
// `type_refs` knows.
pub const LF_COBOL1: u16 = 0x000C;
pub const LF_NULL: u16 = 0x000F;
pub const LF_NOTTRAN: u16 = 0x0010;
pub const LF_TYPESERVER_ST: u16 = 0x0016;
pub const LF_REFSYM: u16 = 0x020C;
pub const LF_ARRAY_ST: u16 = 0x1003;
pub const LF_CLASS_ST: u16 = 0x1004;
pub const LF_STRUCTURE_ST: u16 = 0x1005;
pub const LF_UNION_ST: u16 = 0x1006;
pub const LF_ENUM_ST: u16 = 0x1007;
pub const LF_COBOL0: u16 = 0x100A;
pub const LF_BARRAY: u16 = 0x100B;
pub const LF_DIMARRAY_ST: u16 = 0x100C;
pub const LF_VFTPATH: u16 = 0x100D;
pub const LF_PRECOMP_ST: u16 = 0x100E;
pub const LF_OEM: u16 = 0x100F;
pub const LF_ALIAS_ST: u16 = 0x1010;
pub const LF_OEM2: u16 = 0x1011;
pub const LF_SKIP: u16 = 0x1200;
pub const LF_DEFARG_ST: u16 = 0x1202;
pub const LF_DERIVED: u16 = 0x1204;
pub const LF_DIMCONU: u16 = 0x1207;
pub const LF_DIMCONLU: u16 = 0x1208;
pub const LF_DIMVARU: u16 = 0x1209;
pub const LF_DIMVARLU: u16 = 0x120A;
pub const LF_DIMARRAY: u16 = 0x1508;
pub const LF_ALIAS: u16 = 0x150A;
pub const LF_DEFARG: u16 = 0x150B;
pub const LF_STRIDED_ARRAY: u16 = 0x1516;
pub const LF_HLSL: u16 = 0x1517;
pub const LF_MODIFIER_EX: u16 = 0x1518;
pub const LF_VECTOR: u16 = 0x151B;
pub const LF_MATRIX: u16 = 0x151C;

// Field-list members besides those above.
pub const LF_FRIENDCLS: u16 = 0x140A;
pub const LF_VFUNCOFF: u16 = 0x140C;
pub const LF_FRIENDFCN: u16 = 0x150C;
pub const LF_NESTTYPEEX: u16 = 0x1512;
pub const LF_MEMBERMODIFY: u16 = 0x1513;
pub const LF_MANAGED: u16 = 0x1514;
// The same members with length-prefixed names (`*_ST`).
pub const LF_ENUMERATE_ST: u16 = 0x0403;
pub const LF_FRIENDFCN_ST: u16 = 0x1403;
pub const LF_MEMBER_ST: u16 = 0x1405;
pub const LF_STMEMBER_ST: u16 = 0x1406;
pub const LF_METHOD_ST: u16 = 0x1407;
pub const LF_NESTTYPE_ST: u16 = 0x1408;
pub const LF_ONEMETHOD_ST: u16 = 0x140B;
pub const LF_NESTTYPEEX_ST: u16 = 0x140D;
pub const LF_MEMBERMODIFY_ST: u16 = 0x140E;
pub const LF_MANAGED_ST: u16 = 0x140F;

// The first and last of runs of kinds from before 32-bit type indices
// (`*_16t`), whose indices are 16 bits wide.
pub const LF_MODIFIER_16T: u16 = 0x0001;
pub const LF_MFUNCTION_16T: u16 = 0x0009;
pub const LF_COBOL0_16T: u16 = 0x000B;
pub const LF_BARRAY_16T: u16 = 0x000D;
pub const LF_DIMARRAY_16T: u16 = 0x0011;
pub const LF_PRECOMP_16T: u16 = 0x0013;
pub const LF_OEM_16T: u16 = 0x0015;
pub const LF_SKIP_16T: u16 = 0x0200;
pub const LF_DIMVARLU_16T: u16 = 0x020B;
// And of field-list members.
pub const LF_BCLASS_16T: u16 = 0x0400;
pub const LF_IVBCLASS_16T: u16 = 0x0402;
pub const LF_FRIENDFCN_16T: u16 = 0x0404;
pub const LF_VFUNCOFF_16T: u16 = 0x040D;

/// Classes, structures, and interfaces (in either form).
pub fn is_class(kind: u16) -> bool {
    matches!(
        kind,
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE | LF_CLASS2 | LF_STRUCTURE2 | LF_INTERFACE2
    )
}

/// Unions (in either form).
pub fn is_union(kind: u16) -> bool {
    matches!(kind, LF_UNION | LF_UNION2)
}

/// Records a forward reference and its definition can both be: the
/// same family, whichever form each uses (`LF_CLASS` and `LF_CLASS2`).
pub fn same_udt_family(a: u16, b: u16) -> bool {
    let family = |k: u16| match k {
        LF_CLASS | LF_CLASS2 => 1,
        LF_STRUCTURE | LF_STRUCTURE2 => 2,
        LF_INTERFACE | LF_INTERFACE2 => 3,
        LF_UNION | LF_UNION2 => 4,
        LF_ENUM => 5,
        _ => 0,
    };
    family(a) != 0 && family(a) == family(b)
}

/// A short name for a leaf kind.
pub fn name(kind: u16) -> &'static str {
    match kind {
        LF_VTSHAPE => "LF_VTSHAPE",
        LF_LABEL => "LF_LABEL",
        LF_MODIFIER => "LF_MODIFIER",
        LF_POINTER => "LF_POINTER",
        LF_PROCEDURE => "LF_PROCEDURE",
        LF_MFUNCTION => "LF_MFUNCTION",
        LF_ARGLIST => "LF_ARGLIST",
        LF_FIELDLIST => "LF_FIELDLIST",
        LF_BITFIELD => "LF_BITFIELD",
        LF_METHODLIST => "LF_METHODLIST",
        LF_ARRAY => "LF_ARRAY",
        LF_CLASS => "LF_CLASS",
        LF_STRUCTURE => "LF_STRUCTURE",
        LF_UNION => "LF_UNION",
        LF_ENUM => "LF_ENUM",
        LF_INTERFACE => "LF_INTERFACE",
        LF_CLASS2 => "LF_CLASS2",
        LF_STRUCTURE2 => "LF_STRUCTURE2",
        LF_UNION2 => "LF_UNION2",
        LF_INTERFACE2 => "LF_INTERFACE2",
        LF_VFTABLE => "LF_VFTABLE",
        LF_PRECOMP => "LF_PRECOMP",
        LF_ENDPRECOMP => "LF_ENDPRECOMP",
        LF_TYPESERVER2 => "LF_TYPESERVER2",
        LF_FUNC_ID => "LF_FUNC_ID",
        LF_MFUNC_ID => "LF_MFUNC_ID",
        LF_BUILDINFO => "LF_BUILDINFO",
        LF_SUBSTR_LIST => "LF_SUBSTR_LIST",
        LF_STRING_ID => "LF_STRING_ID",
        LF_UDT_SRC_LINE => "LF_UDT_SRC_LINE",
        LF_UDT_MOD_SRC_LINE => "LF_UDT_MOD_SRC_LINE",
        _ => "LF_???",
    }
}
