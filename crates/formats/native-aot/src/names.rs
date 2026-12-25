//! Names of types and methods, spelled as `turbonop-clr` spells an
//! assembly's: ``Ns.Outer/Inner``, ``Ns.List`1<int32>::Add(!0)``. But a
//! type's name isn't preceded by `class` or `valuetype`, which a reference
//! doesn't say.

use std::fmt::Write as _;

use turbonop_core::Result;

use crate::metadata::{
    ArraySignature, ByReferenceSignature, CustomAttribute, FunctionPointerSignature, Handle,
    MemberReference, Metadata, Method, MethodSignature, MethodTypeVariable, ModifiedType,
    NamedArgument, NamespaceDefinition, NamespaceReference, PointerSignature, QualifiedMethod,
    ScopeDefinition, ScopeReference, SzArraySignature, TypeDefinition, TypeInstantiation,
    TypeReference, TypeSpecification, TypeVariable, kind,
};

/// How deep types may nest in each other's names.
const MAX_DEPTH: usize = 64;
/// No name is longer than this: what would be ends in `...`.
const MAX_NAME: usize = 1 << 14;
/// The assembly whose primitives have names of their own.
const CORE_LIBRARY: &str = "System.Private.CoreLib";

/// A type by its declaration: an instance's of a generic one is that one's,
/// an array's its element's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TypeIdentity {
    pub assembly: String,
    /// Empty for none.
    pub namespace: String,
    /// `Ns.Outer/Inner`.
    pub name: String,
}

/// The parts of a method's name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MethodName {
    /// Its type: ``Ns.List`1<int32>``.
    pub owner: String,
    /// Its own: `Add`.
    pub name: String,
    /// Its type arguments, or what it calls them: `<T>`.
    pub generics: String,
    /// Its parameters' types: `(!0, int32)`.
    pub parameters: String,
}

impl std::fmt::Display for MethodName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            owner,
            name,
            generics,
            parameters,
        } = self;
        write!(f, "{owner}::{name}{generics}{parameters}")
    }
}

/// How IL spells the type `name` of the core library's.
pub(crate) fn primitive(assembly: &str, name: &str) -> Option<&'static str> {
    if assembly != CORE_LIBRARY {
        return None;
    }
    Some(match name.strip_prefix("System.")? {
        "Void" => "void",
        "Boolean" => "bool",
        "Char" => "char",
        "SByte" => "int8",
        "Byte" => "uint8",
        "Int16" => "int16",
        "UInt16" => "uint16",
        "Int32" => "int32",
        "UInt32" => "uint32",
        "Int64" => "int64",
        "UInt64" => "uint64",
        "IntPtr" => "native int",
        "UIntPtr" => "native uint",
        "Single" => "float32",
        "Double" => "float64",
        "String" => "string",
        "Object" => "object",
        "TypedReference" => "typedref",
        _ => return None,
    })
}

impl Metadata<'_> {
    /// The assembly and the full name of the namespace that `handle`, a
    /// scope or a namespace (defined or referred to), is.
    fn namespace(&self, handle: Handle) -> Result<(String, String)> {
        let mut parts = Vec::new();
        let mut at = handle;
        for _ in 0..MAX_DEPTH {
            let (parent, name) = match at.kind {
                kind::NAMESPACE_DEFINITION => {
                    let n: NamespaceDefinition = self.record(at)?;
                    (n.parent, n.name)
                }
                kind::NAMESPACE_REFERENCE => {
                    let n: NamespaceReference = self.record(at)?;
                    (n.parent, n.name)
                }
                _ => break,
            };
            let name = self.text(name)?;
            // (The assembly's root has none.)
            if !name.is_empty() {
                parts.push(name);
            }
            at = parent;
        }
        let assembly = match at.kind {
            kind::SCOPE_DEFINITION => self.text(self.record::<ScopeDefinition>(at)?.name)?,
            kind::SCOPE_REFERENCE => self.text(self.record::<ScopeReference>(at)?.name)?,
            _ => "".into(),
        };
        parts.reverse();
        Ok((assembly.into_owned(), parts.join(".")))
    }

    /// The declaration of the type that `handle` is or is made of: a
    /// definition's or a reference's own, an instance's generic type's, an
    /// array's element's. `None` for one that is made of none (a type
    /// variable, a function pointer).
    ///
    /// # Errors
    ///
    /// If the metadata is damaged.
    pub fn identity(&self, handle: Handle) -> Result<Option<TypeIdentity>> {
        let mut nested = Vec::new();
        let mut at = handle;
        for _ in 0..MAX_DEPTH {
            let (parent, name) = match at.kind {
                kind::TYPE_DEFINITION => {
                    let t: TypeDefinition = self.record(at)?;
                    let outer = t.enclosing_type;
                    let parent = if outer.is_null() { t.namespace } else { outer };
                    (parent, t.name)
                }
                kind::TYPE_REFERENCE => {
                    let t: TypeReference = self.record(at)?;
                    (t.parent, t.name)
                }
                _ if nested.is_empty() => match self.inner(at)? {
                    Some(inner) => {
                        at = inner;
                        continue;
                    }
                    None => return Ok(None),
                },
                _ => break,
            };
            nested.push(self.text(name)?);
            at = parent;
        }
        let (assembly, namespace) = self.namespace(at)?;
        nested.reverse();
        let own = nested.join("/");
        let name = if namespace.is_empty() {
            own
        } else {
            format!("{namespace}.{own}")
        };
        Ok(Some(TypeIdentity {
            assembly,
            namespace,
            name,
        }))
    }

    /// The type that `handle`, which is made of others, is mainly made of.
    fn inner(&self, handle: Handle) -> Result<Option<Handle>> {
        Ok(Some(match handle.kind {
            kind::TYPE_SPECIFICATION => self.record::<TypeSpecification>(handle)?.signature,
            kind::TYPE_INSTANTIATION_SIGNATURE => {
                self.record::<TypeInstantiation>(handle)?.generic_type
            }
            kind::SZ_ARRAY_SIGNATURE => self.record::<SzArraySignature>(handle)?.element,
            kind::ARRAY_SIGNATURE => self.record::<ArraySignature>(handle)?.element,
            kind::BY_REFERENCE_SIGNATURE => self.record::<ByReferenceSignature>(handle)?.referent,
            kind::POINTER_SIGNATURE => self.record::<PointerSignature>(handle)?.pointee,
            kind::MODIFIED_TYPE => self.record::<ModifiedType>(handle)?.modified,
            _ => return Ok(None),
        }))
    }

    /// The type `handle`'s name, as the type that has members: its
    /// arguments spelled as in a signature. `?` for what can't be read.
    pub fn type_name(&self, handle: Handle) -> String {
        let mut out = String::new();
        self.write_type(handle, false, &mut out, 0);
        out
    }

    /// The type `handle`'s name in a signature: `int32`, where
    /// [`Metadata::type_name`] is `System.Int32`.
    pub fn signature_type_name(&self, handle: Handle) -> String {
        let mut out = String::new();
        self.write_type(handle, true, &mut out, 0);
        out
    }

    fn write_type(&self, handle: Handle, short: bool, out: &mut String, depth: usize) {
        if out.len() > MAX_NAME {
            if !out.ends_with("...") {
                out.push_str("...");
            }
            return;
        }
        if depth > MAX_DEPTH || self.try_write_type(handle, short, out, depth).is_err() {
            out.push('?');
        }
    }

    fn try_write_type(
        &self,
        handle: Handle,
        short: bool,
        out: &mut String,
        depth: usize,
    ) -> Result<()> {
        let write = |h: Handle, out: &mut String| self.write_type(h, true, out, depth + 1);
        match handle.kind {
            kind::TYPE_DEFINITION | kind::TYPE_REFERENCE => {
                let identity = self.identity(handle)?.unwrap_or_default();
                let known = primitive(&identity.assembly, &identity.name).filter(|_| short);
                out.push_str(known.unwrap_or(&identity.name));
            }
            kind::TYPE_SPECIFICATION => {
                let inner = self.record::<TypeSpecification>(handle)?.signature;
                self.write_type(inner, short, out, depth + 1);
            }
            kind::TYPE_INSTANTIATION_SIGNATURE => {
                let t: TypeInstantiation = self.record(handle)?;
                write(t.generic_type, out);
                self.write_list("<", &t.arguments, ">", out, depth);
            }
            kind::SZ_ARRAY_SIGNATURE => {
                write(self.record::<SzArraySignature>(handle)?.element, out);
                out.push_str("[]");
            }
            kind::ARRAY_SIGNATURE => {
                let a: ArraySignature = self.record(handle)?;
                write(a.element, out);
                out.push('[');
                // (More than 32 dimensions there can't be.)
                (1..a.rank.min(32)).for_each(|_| out.push(','));
                out.push(']');
            }
            kind::BY_REFERENCE_SIGNATURE => {
                write(self.record::<ByReferenceSignature>(handle)?.referent, out);
                out.push('&');
            }
            kind::POINTER_SIGNATURE => {
                write(self.record::<PointerSignature>(handle)?.pointee, out);
                out.push('*');
            }
            kind::FUNCTION_POINTER_SIGNATURE => {
                let f: FunctionPointerSignature = self.record(handle)?;
                let signature: MethodSignature = self.record(f.signature)?;
                out.push_str("method ");
                write(signature.return_type, out);
                out.push_str(" *");
                self.write_list("(", &signature.parameters, ")", out, depth);
            }
            kind::TYPE_VARIABLE_SIGNATURE => {
                let _ = write!(out, "!{}", self.record::<TypeVariable>(handle)?.number);
            }
            kind::METHOD_TYPE_VARIABLE_SIGNATURE => {
                let number = self.record::<MethodTypeVariable>(handle)?.number;
                let _ = write!(out, "!!{number}");
            }
            kind::MODIFIED_TYPE => {
                let m: ModifiedType = self.record(handle)?;
                write(m.modified, out);
                let which = if m.is_optional { "modopt" } else { "modreq" };
                let _ = write!(out, " {which}(");
                self.write_type(m.modifier, false, out, depth + 1);
                out.push(')');
            }
            _ => out.push('?'),
        }
        Ok(())
    }

    fn write_list(
        &self,
        open: &str,
        types: &[Handle],
        close: &str,
        out: &mut String,
        depth: usize,
    ) {
        out.push_str(open);
        for (i, &t) in types.iter().enumerate() {
            if out.len() > MAX_NAME {
                break;
            }
            if i > 0 {
                out.push_str(", ");
            }
            self.write_type(t, true, out, depth + 1);
        }
        out.push_str(close);
    }

    /// The parameters of the method signature at `handle`: `(!0, int32)`.
    pub fn parameters(&self, handle: Handle) -> String {
        let mut out = String::new();
        match self.record::<MethodSignature>(handle) {
            Ok(s) => {
                let is_variable = s.calling_convention & 0xF == 5;
                self.write_list("(", &s.parameters, ")", &mut out, 0);
                if is_variable {
                    out.pop();
                    out.push_str(if s.parameters.is_empty() { "" } else { ", " });
                    out.push_str("...)");
                }
            }
            Err(_) => out.push_str("(?)"),
        }
        out
    }

    /// The type of what the method signature at `handle` returns.
    pub fn return_type(&self, handle: Handle) -> String {
        self.record::<MethodSignature>(handle)
            .map_or_else(|_| "?".into(), |s| self.signature_type_name(s.return_type))
    }

    /// The name of the method defined at `handle`, a member of the type
    /// named `owner`.
    ///
    /// # Errors
    ///
    /// If the metadata is damaged.
    pub fn method_name(&self, handle: Handle, owner: &str) -> Result<MethodName> {
        let m: Method = self.record(handle)?;
        let mut generics = Vec::new();
        for g in m.generic_parameters {
            let g: crate::metadata::GenericParameter = self.record(g)?;
            generics.push(self.text(g.name)?.into_owned());
        }
        let generics = if generics.is_empty() {
            String::new()
        } else {
            format!("<{}>", generics.join(", "))
        };
        Ok(MethodName {
            owner: owner.into(),
            name: self.text(m.name)?.into_owned(),
            generics,
            parameters: self.parameters(m.signature),
        })
    }

    /// The custom attribute at `handle`, as C# writes one: its type, and its
    /// arguments that are single values.
    ///
    /// # Errors
    ///
    /// If the metadata is damaged.
    pub fn attribute(&self, handle: Handle) -> Result<String> {
        let a: CustomAttribute = self.record(handle)?;
        let owner = match a.constructor.kind {
            kind::QUALIFIED_METHOD => {
                self.record::<QualifiedMethod>(a.constructor)?
                    .enclosing_type
            }
            kind::MEMBER_REFERENCE => self.record::<MemberReference>(a.constructor)?.parent,
            _ => Handle::NULL,
        };
        let value = |h: Handle| self.constant(h).unwrap_or_else(|| "?".into());
        let mut arguments: Vec<String> = a.fixed_arguments.iter().map(|&h| value(h)).collect();
        for named in a.named_arguments {
            let n: NamedArgument = self.record(named)?;
            arguments.push(format!("{} = {}", self.text(n.name)?, value(n.value)));
        }
        let owner = self.type_name(owner);
        Ok(match arguments.is_empty() {
            true => owner,
            false => format!("{owner}({})", arguments.join(", ")),
        })
    }
}
