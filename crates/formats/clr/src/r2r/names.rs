//! The names of what ReadyToRun's signatures say, as [`crate::names`]
//! spells them: ``Ns.List`1<int32>::Add(!0)``.
//!
//! A token of a module whose metadata isn't here has no name but its
//! assembly's and its number: `[System.Linq]0x02000012`. (A composite
//! image's assemblies' own is in files beside it: see
//! [`ReadyToRun::name_component`].)

use std::fmt::Write as _;

use super::exceptions;
use super::image::{NativeKind, NativeMethod, ReadyToRun};
use super::signature::{Field, Fixup, FunctionType, Method, Module, ModuleToken, Operand, Type};
use super::signature::{fixup_name, method_flags};
use crate::metadata::Metadata;
use crate::names::signature_prefix;
use crate::signature::{MAX_DEPTH, parse_field_sig, parse_method_sig};
use crate::tables::{
    AssemblyRefRow, FieldRow, GenericParamRow, MemberRefRow, MethodDefRow, TableId, Token,
};

/// Names what a ReadyToRun image's signatures say.
#[derive(Clone, Copy, Debug)]
pub struct Namer<'a, 'd> {
    image: &'a ReadyToRun<'d>,
    /// The image's own metadata: of a composite one, its manifest.
    metadata: Option<&'a Metadata<'d>>,
}

/// The parts of a method's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodName {
    /// Its type: ``Ns.List`1<int32>``.
    pub owner: String,
    /// Its own: `Add`.
    pub name: String,
    /// Its type arguments, or what it calls them: `<T>`.
    pub generics: String,
    /// Its parameters' types: `(!0, int32)`.
    pub params: String,
}

impl std::fmt::Display for MethodName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            owner,
            name,
            generics,
            params,
        } = self;
        write!(f, "{owner}::{name}{generics}{params}")
    }
}

impl<'a, 'd> Namer<'a, 'd> {
    /// Names what `image`'s signatures say, with its own metadata, if it
    /// has any.
    pub fn new(image: &'a ReadyToRun<'d>, metadata: Option<&'a Metadata<'d>>) -> Self {
        Self { image, metadata }
    }

    /// The metadata `module`'s tokens are of, if it is in the image.
    pub fn metadata_of(&self, module: Module) -> Option<&'a Metadata<'d>> {
        match module {
            Module(0) => self.metadata,
            m if self.image.is_manifest(m) => self.image.manifest(),
            m => self.image.component_metadata(m),
        }
    }

    /// The name of the assembly `module` is, if something names it.
    pub fn assembly(&self, module: Module) -> Option<String> {
        if module == Module(0) {
            return self.metadata?.assembly_name().map(Into::into);
        }
        let (manifest, row) = self.image.assembly_ref(module)?;
        let md = match manifest {
            true => self.image.manifest()?,
            false => self.metadata?,
        };
        let row: AssemblyRefRow = md.row(row)?;
        Some(md.string(row.name).into_owned())
    }

    /// A token with no metadata here.
    fn unknown(&self, t: ModuleToken) -> String {
        let assembly = self.assembly(t.module);
        let assembly = assembly.unwrap_or_else(|| format!("module {}", t.module.0));
        format!("[{assembly}]{:#010x}", t.token.0)
    }

    fn type_token(&self, t: ModuleToken) -> String {
        match self.metadata_of(t.module) {
            Some(md) => md.type_token_name(t.token),
            None => self.unknown(t),
        }
    }

    /// What an exception clause of `method` handles, as IL says it:
    /// `catch Ns.Refused`.
    pub fn handled(&self, method: &Method, kind: exceptions::Kind) -> String {
        use exceptions::Kind;
        match kind {
            Kind::Catch(token) if token.is_null() => "catch (of a type not said)".into(),
            Kind::Catch(token) => {
                let module = method.token.module;
                format!("catch {}", self.type_token(ModuleToken { module, token }))
            }
            Kind::Filter(at) => format!("filter +{at:#x}"),
            Kind::Finally => "finally".into(),
            Kind::Fault => "fault".into(),
        }
    }

    /// A type, as its members' names have it.
    pub fn plain_type(&self, ty: &Type) -> String {
        match ty {
            Type::Named { token, .. } => self.type_token(*token),
            Type::Instance { generic, arguments } => {
                format!("{}<{}>", self.plain_type(generic), self.types(arguments, 0))
            }
            _ => self.type_name(ty),
        }
    }

    /// A type, as signatures have it: with `class` or `valuetype`.
    pub fn type_name(&self, ty: &Type) -> String {
        self.type_at(ty, 0)
    }

    fn types(&self, types: &[Type], depth: usize) -> String {
        let names: Vec<String> = types.iter().map(|t| self.type_at(t, depth)).collect();
        names.join(", ")
    }

    fn type_at(&self, ty: &Type, depth: usize) -> String {
        if depth > MAX_DEPTH {
            return "?".into();
        }
        let d = depth + 1;
        match ty {
            Type::Primitive(p) => p.il_name().into(),
            Type::Canon => "class System.__Canon".into(),
            Type::Named { value_type, token } => {
                let kind = if *value_type { "valuetype" } else { "class" };
                format!("{kind} {}", self.type_token(*token))
            }
            Type::Pointer(t) => format!("{}*", self.type_at(t, d)),
            Type::ByRef(t) => format!("{}&", self.type_at(t, d)),
            Type::Pinned(t) => format!("{} pinned", self.type_at(t, d)),
            Type::Native(t) => format!("native {}", self.type_at(t, d)),
            Type::SzArray(t) => format!("{}[]", self.type_at(t, d)),
            Type::Array(t, shape) => {
                let commas = shape.rank.saturating_sub(1).min(64) as usize;
                format!("{}[{}]", self.type_at(t, d), ",".repeat(commas))
            }
            Type::Var(n) => format!("!{n}"),
            Type::MVar(n) => format!("!!{n}"),
            Type::Instance { generic, arguments } => {
                format!("{}<{}>", self.type_at(generic, d), self.types(arguments, d))
            }
            Type::Function(f) => {
                let FunctionType {
                    header,
                    generic_params,
                    ret,
                    params,
                } = &**f;
                format!(
                    "method {}{} *({})",
                    signature_prefix(*header, *generic_params),
                    self.type_at(ret, d),
                    self.types(params, d)
                )
            }
            Type::Modified {
                required,
                modifier,
                ty,
            } => format!(
                "{} {}({})",
                self.type_at(ty, d),
                if *required { "modreq" } else { "modopt" },
                self.type_token(*modifier)
            ),
        }
    }

    /// A method's name, in its parts; none, if its metadata isn't here.
    pub fn method_parts(&self, method: &Method) -> Option<MethodName> {
        if method.flags & method_flags::SLOT != 0 {
            return None;
        }
        let ModuleToken { module, token } = method.token;
        let md = self.metadata_of(module)?;
        let (owner, name, signature) = match token.table()? {
            TableId::MethodDef => {
                let row: MethodDefRow = md.row(token.rid())?;
                let owner = Token::new(TableId::TypeDef, md.method_owner(token.rid())?);
                (owner, row.name, row.signature)
            }
            TableId::MemberRef => {
                let row: MemberRefRow = md.row(token.rid())?;
                (row.class.token_or_null(), row.name, row.signature)
            }
            _ => return None,
        };
        let owner = match &method.owner {
            Some(ty) => self.plain_type(ty),
            None => md.type_token_name(owner),
        };
        let generics = if method.arguments.is_empty() {
            let rows = md.generic_params(token).into_iter();
            let rows = rows.filter_map(|g| md.row::<GenericParamRow>(g));
            let names: Vec<String> = rows.map(|g| md.string(g.name).into_owned()).collect();
            names.join(", ")
        } else {
            self.types(&method.arguments, 0)
        };
        let sig = md.blob(signature).and_then(parse_method_sig).ok();
        let params = sig.map_or("?".into(), |sig| {
            let names = sig
                .params
                .iter()
                .map(|p| md.type_sig_name(p).unwrap_or_else(|_| "?".into()));
            names.collect::<Vec<_>>().join(", ")
        });
        Some(MethodName {
            owner,
            name: md.string(name).into_owned(),
            generics: match generics.as_str() {
                "" => generics,
                _ => format!("<{generics}>"),
            },
            params: format!("({params})"),
        })
    }

    /// A method's name.
    pub fn method(&self, method: &Method) -> String {
        if let Some(name) = self.method_parts(method) {
            return name.to_string();
        }
        let owner = match &method.owner {
            Some(ty) => format!("{}::", self.plain_type(ty)),
            None => String::new(),
        };
        if method.flags & method_flags::SLOT != 0 {
            return format!("{owner}[slot {}]", method.token.token.0);
        }
        let mut name = format!("{owner}{}", self.unknown(method.token));
        if !method.arguments.is_empty() {
            let _ = write!(name, "<{}>", self.types(&method.arguments, 0));
        }
        name
    }

    /// The name of a method's native code: the method's, and what else it
    /// is, of a stub or an async method's variant.
    pub fn native_method(&self, native: &NativeMethod) -> String {
        let mut name = self.method(&native.method);
        let flags = native.method.flags;
        for (is, what) in [
            (flags & method_flags::UNBOXING_STUB != 0, "unboxing stub"),
            (
                flags & method_flags::INSTANTIATING_STUB != 0,
                "instantiating stub",
            ),
            (flags & method_flags::ASYNC_VARIANT != 0, "async variant"),
            (native.kind == NativeKind::ResumptionStub, "resumption stub"),
        ] {
            if is {
                let _ = write!(name, " [{what}]");
            }
        }
        name
    }

    /// A field's name.
    pub fn field(&self, field: &Field) -> String {
        let ModuleToken { module, token } = field.token;
        let named = self.metadata_of(module).and_then(|md| {
            let (owner, name) = match token.table()? {
                TableId::Field => {
                    let row: FieldRow = md.row(token.rid())?;
                    // (So that a damaged one isn't named.)
                    parse_field_sig(md.blob(row.signature).ok()?).ok()?;
                    let owner = md.field_owner(token.rid())?;
                    (Token::new(TableId::TypeDef, owner), row.name)
                }
                TableId::MemberRef => {
                    let row: MemberRefRow = md.row(token.rid())?;
                    (row.class.token_or_null(), row.name)
                }
                _ => return None,
            };
            let owner = match &field.owner {
                Some(ty) => self.plain_type(ty),
                None => md.type_token_name(owner),
            };
            Some(format!("{owner}::{}", md.string(name)))
        });
        named.unwrap_or_else(|| self.unknown(field.token))
    }

    /// What a fixup names, and for what: `call Ns.Type::Name(int32)`.
    pub fn fixup(&self, fixup: &Fixup) -> String {
        let mut text = match fixup_name(fixup.kind) {
            Some(name) => name.to_string(),
            None => format!("fixup {:#x}", fixup.kind),
        };
        for (i, operand) in fixup.operands.iter().enumerate() {
            let operand = match operand {
                Operand::Type(t) => self.plain_type(t),
                Operand::Method(m) => self.method(m),
                Operand::Field(f) => self.field(f),
                Operand::Helper(n) => match helper_name(*n) {
                    Some(name) => name.into(),
                    None => format!("{n:#x}"),
                },
                Operand::String(t) => self
                    .metadata_of(t.module)
                    .and_then(|md| md.token_text(t.token, false))
                    .unwrap_or_else(|| self.unknown(*t)),
                Operand::Number(n) => n.to_string(),
                Operand::InstructionSet { set, supported } => {
                    format!("{}{set}", if *supported { '+' } else { '-' })
                }
                Operand::Address(rva) => format!("{rva:#x}"),
                Operand::Bytes(b) => format!("{} bytes", b.len()),
                Operand::Text(t) => t.clone(),
            };
            text.push_str(if i == 0 { " " } else { ", " });
            text.push_str(&operand);
        }
        text
    }
}

/// The helper of the runtime's whose number is `n` (`ReadyToRunHelper`).
pub fn helper_name(n: u32) -> Option<&'static str> {
    Some(match n {
        0x01 => "Module",
        0x02 => "GSCookie",
        0x03 => "IndirectTrapThreads",
        0x08 => "DelayLoad_MethodCall",
        0x10 => "DelayLoad_Helper",
        0x11 => "DelayLoad_Helper_Obj",
        0x12 => "DelayLoad_Helper_ObjObj",
        0x20 => "Throw",
        0x21 => "Rethrow",
        0x22 => "Overflow",
        0x23 => "RngChkFail",
        0x24 => "FailFast",
        0x25 => "ThrowNullRef",
        0x26 => "ThrowDivZero",
        0x27 => "ThrowExact",
        0x28 => "ThrowArgument",
        0x29 => "ThrowArgumentOutOfRange",
        0x2A => "ThrowPlatformNotSupported",
        0x2B => "ThrowNotImplemented",
        0x30 => "WriteBarrier",
        0x31 => "CheckedWriteBarrier",
        0x32 => "ByRefWriteBarrier",
        0x33 => "BulkWriteBarrier",
        0x34 => "BulkWriteBarrierSmall",
        0x38 => "Stelem_Ref",
        0x39 => "Ldelema_Ref",
        0x3E => "MemZero",
        0x3F => "MemSet",
        0x40 => "NativeMemSet",
        0x41 => "MemCpy",
        0x42 => "PInvokeBegin",
        0x43 => "PInvokeEnd",
        0x44 => "GCPoll",
        0x45 => "ReversePInvokeEnter",
        0x46 => "ReversePInvokeExit",
        0x47 => "ResumeAfterCatch",
        0x50 => "GetString",
        0x54 => "GetRuntimeTypeHandle",
        0x55 => "GetRuntimeMethodHandle",
        0x56 => "GetRuntimeFieldHandle",
        0x58 => "Box",
        0x59 => "Box_Nullable",
        0x5A => "Unbox",
        0x5B => "Unbox_Nullable",
        0x5C => "NewMultiDimArr",
        0x5D => "Unbox_TypeTest",
        0x60 => "NewObject",
        0x61 => "NewArray",
        0x62 => "CheckCastAny",
        0x63 => "CheckInstanceAny",
        0x64 => "GenericGcStaticBase",
        0x65 => "GenericNonGcStaticBase",
        0x66 => "GenericGcTlsBase",
        0x67 => "GenericNonGcTlsBase",
        0x68 => "VirtualFuncPtr",
        0x69 => "IsInstanceOfException",
        0x6A => "NewMaybeFrozenArray",
        0x6B => "NewMaybeFrozenObject",
        0xC0 => "LMul",
        0xC1 => "LMulOfv",
        0xC2 => "ULMulOvf",
        0xC3 => "LDiv",
        0xC4 => "LMod",
        0xC5 => "ULDiv",
        0xC6 => "ULMod",
        0xC7 => "LLsh",
        0xC8 => "LRsh",
        0xC9 => "LRsz",
        0xCA => "Lng2Dbl",
        0xCB => "ULng2Dbl",
        0xCC => "Div",
        0xCD => "Mod",
        0xCE => "UDiv",
        0xCF => "UMod",
        0xD0 => "Dbl2Int",
        0xD1 => "Dbl2IntOvf",
        0xD2 => "Dbl2Lng",
        0xD3 => "Dbl2LngOvf",
        0xD4 => "Dbl2UInt",
        0xD5 => "Dbl2UIntOvf",
        0xD6 => "Dbl2ULng",
        0xD7 => "Dbl2ULngOvf",
        0xD8 => "Lng2Flt",
        0xD9 => "ULng2Flt",
        0xE0 => "DblRem",
        0xE1 => "FltRem",
        0xE2 => "DblRound",
        0xE3 => "FltRound",
        0xF0 => "PersonalityRoutine",
        0xF1 => "PersonalityRoutineFilterFunclet",
        0xF8 => "MonitorEnter",
        0xF9 => "MonitorExit",
        0x110 => "EndCatch",
        0x111 => "StackProbe",
        0x112 => "GetCurrentManagedThreadId",
        0x113 => "AllocContinuation",
        0x114 => "AllocContinuationClass",
        0x115 => "AllocContinuationMethod",
        0x116 => "InitClass",
        0x117 => "InitInstClass",
        0x118 => "R2RToInterpreter",
        _ => return None,
    })
}
