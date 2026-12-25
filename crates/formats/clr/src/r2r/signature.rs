//! ReadyToRun's signatures: of types, methods, and fields, as its tables
//! name them, and of fixups (what the runtime resolves before a method's
//! native code runs).
//!
//! They are ECMA-335's, with more: a token can be of another module's
//! metadata, and code shared by instantiations over reference types is of
//! one over `System.__Canon`.

use turbonop_core::{ErrorKind, Result};

use crate::reader::Cursor;
use crate::signature::{ArrayShape, MAX_DEPTH, Primitive, element_type};
use crate::tables::{TableId, Token};

/// Element types only ReadyToRun's signatures have.
const VAR_ZAPSIG: u8 = 0x3B;
const NATIVE_VALUETYPE_ZAPSIG: u8 = 0x3D;
const CANON_ZAPSIG: u8 = 0x3E;
const MODULE_ZAPSIG: u8 = 0x3F;

/// A module a signature's tokens are of: 0 is the image's own, the next
/// ones its metadata's AssemblyRef rows, and then those of the image's
/// manifest metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Module(pub u32);

/// A token and the module whose metadata it is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ModuleToken {
    /// The module.
    pub module: Module,
    /// The token.
    pub token: Token,
}

/// A type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    /// A primitive.
    Primitive(Primitive),
    /// `System.__Canon`: any reference type, in code they share.
    Canon,
    /// A class or value type.
    Named {
        /// Whether it is a value type.
        value_type: bool,
        /// Which.
        token: ModuleToken,
    },
    /// `T*`.
    Pointer(Box<Type>),
    /// `T&`.
    ByRef(Box<Type>),
    /// A pinned one.
    Pinned(Box<Type>),
    /// A value type as native code has it (marshalled).
    Native(Box<Type>),
    /// An array of one dimension, from zero.
    SzArray(Box<Type>),
    /// Any other array.
    Array(Box<Type>, ArrayShape),
    /// A type's generic parameter.
    Var(u32),
    /// A method's.
    MVar(u32),
    /// A generic type instantiated.
    Instance {
        /// The generic type.
        generic: Box<Type>,
        /// Its arguments.
        arguments: Vec<Type>,
    },
    /// A function pointer.
    Function(Box<FunctionType>),
    /// A type with a custom modifier.
    Modified {
        /// `modreq` (else `modopt`).
        required: bool,
        /// The modifier.
        modifier: ModuleToken,
        /// What it modifies.
        ty: Box<Type>,
    },
}

/// What a function pointer points to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FunctionType {
    /// Its calling convention ([`crate::signature::calling_convention`]).
    pub header: u8,
    /// How many generic parameters it has.
    pub generic_params: u32,
    /// What it returns.
    pub ret: Type,
    /// What it takes.
    pub params: Vec<Type>,
}

/// A method signature's flags (`READYTORUN_METHOD_SIG_*`).
pub mod method_flags {
    /// The stub that unboxes `this`, then calls the method.
    pub const UNBOXING_STUB: u32 = 0x01;
    /// The stub that gives shared code its instantiation.
    pub const INSTANTIATING_STUB: u32 = 0x02;
    /// It is followed by its type arguments.
    pub const INSTANTIATION: u32 = 0x04;
    /// It is named by its v-table slot.
    pub const SLOT: u32 = 0x08;
    /// Its row is of the MemberRef table.
    pub const MEMBER_REF: u32 = 0x10;
    /// It is called on a constrained type.
    pub const CONSTRAINED: u32 = 0x20;
    /// Its type is given.
    pub const OWNER_TYPE: u32 = 0x40;
    /// It is of another module, which is given.
    pub const MODULE: u32 = 0x80;
    /// The variant of an async method that awaits as the runtime does.
    pub const ASYNC_VARIANT: u32 = 0x100;
}

impl Type {
    /// The TypeDef row it is, or is an instantiation of, if it is one.
    fn definition(&self) -> Option<ModuleToken> {
        match self {
            Type::Named { token, .. } if token.token.table() == Some(TableId::TypeDef) => {
                Some(*token)
            }
            Type::Instance { generic, .. } => match &**generic {
                Type::Named { token, .. } if token.token.table() == Some(TableId::TypeDef) => {
                    Some(*token)
                }
                _ => None,
            },
            _ => None,
        }
    }
}

/// A method, of any module and instantiation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Method {
    /// How it is given ([`method_flags`]).
    pub flags: u32,
    /// Its MethodDef or MemberRef token (or, with
    /// [`method_flags::SLOT`], its v-table slot, as a row of no table).
    pub token: ModuleToken,
    /// Its type, if it isn't just the token's.
    pub owner: Option<Type>,
    /// Its type arguments.
    pub arguments: Vec<Type>,
    /// The type it is called on, of a constrained call.
    pub constrained: Option<Type>,
}

impl Method {
    /// The method `token` is.
    pub fn of(module: Module, token: Token) -> Self {
        Self {
            flags: 0,
            token: ModuleToken { module, token },
            owner: None,
            arguments: Vec::new(),
            constrained: None,
        }
    }
}

/// A field.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Field {
    /// Its Field or MemberRef token.
    pub token: ModuleToken,
    /// Its type, if it isn't just the token's.
    pub owner: Option<Type>,
}

/// What a fixup names, in its order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Operand {
    /// A type.
    Type(Type),
    /// A method.
    Method(Method),
    /// A field.
    Field(Field),
    /// A helper of the runtime's.
    Helper(u32),
    /// A user string.
    String(ModuleToken),
    /// A number: a slot, an offset, a size.
    Number(u32),
    /// An instruction set, and whether it must be there or must not.
    InstructionSet {
        /// Which (the runtime's number of it).
        set: u32,
        /// Whether the code expects it.
        supported: bool,
    },
    /// Code or data of the image.
    Address(u32),
    /// A method's IL.
    Bytes(Vec<u8>),
    /// A name.
    Text(String),
}

/// A fixup.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Fixup {
    /// Its kind: see [`fixup_name`].
    pub kind: u8,
    /// The module its tokens are of.
    pub module: Module,
    /// What it names.
    pub operands: Vec<Operand>,
}

/// The parts of a fixup of each kind.
#[derive(Clone, Copy)]
enum Part {
    Type,
    Method,
    Field,
    /// A method's row in MethodDef, or in MemberRef.
    Def,
    Ref,
    Number,
    Helper,
    String,
    Address,
    /// Another fixup.
    Fixup,
    /// A type's size and alignment.
    Layout,
    InstructionSets,
    /// Whether a virtual method is overridden, and what by.
    Override,
    /// A method's IL, and the types it names.
    Il,
    Thunks,
    /// The type a method's declaration is in.
    Declaring,
}

/// A kind of fixup: its number, its name, its parts.
type Kind = (u8, &'static str, &'static [Part]);

const KINDS: &[Kind] = {
    use Part as P;
    &[
        (0x07, "this object's dictionary", &[P::Type, P::Fixup]),
        (0x08, "type dictionary lookup", &[P::Fixup]),
        (0x09, "method dictionary lookup", &[P::Fixup]),
        (0x10, "type", &[P::Type]),
        (0x11, "method", &[P::Method]),
        (0x12, "field", &[P::Field]),
        (0x13, "call", &[P::Method]),
        (0x14, "call", &[P::Def]),
        (0x15, "call", &[P::Ref]),
        (0x16, "virtual call", &[P::Method]),
        (0x17, "virtual call", &[P::Def]),
        (0x18, "virtual call", &[P::Ref]),
        (0x19, "virtual call by slot", &[P::Number, P::Type]),
        (0x1A, "helper", &[P::Helper]),
        (0x1B, "string", &[P::String]),
        (0x1C, "new", &[P::Type]),
        (0x1D, "new array", &[P::Type]),
        (0x1E, "is instance of", &[P::Type]),
        (0x1F, "cast to", &[P::Type]),
        (0x20, "field address", &[P::Field]),
        (0x21, "static constructor of", &[P::Type]),
        (0x22, "statics of", &[P::Type]),
        (0x23, "reference statics of", &[P::Type]),
        (0x24, "thread statics of", &[P::Type]),
        (0x25, "thread reference statics of", &[P::Type]),
        (0x26, "offset of the fields of", &[P::Type]),
        (0x27, "field offset", &[P::Field]),
        (0x28, "type dictionary", &[P::Type]),
        (0x29, "method dictionary", &[P::Method]),
        (0x2A, "check layout", &[P::Type, P::Layout]),
        (0x2B, "check field offset", &[P::Number, P::Field]),
        (0x2C, "delegate", &[P::Method, P::Type]),
        (0x2D, "declaring type", &[P::Declaring]),
        (0x2E, "P/Invoke target, indirect", &[P::Method]),
        (0x2F, "P/Invoke target", &[P::Method]),
        (0x30, "check instruction sets", &[P::InstructionSets]),
        (
            0x31,
            "verify field offset",
            &[P::Number, P::Number, P::Field],
        ),
        (0x32, "verify layout", &[P::Type, P::Layout]),
        (0x33, "check override", &[P::Override]),
        (0x34, "verify override", &[P::Override]),
        (0x35, "check IL", &[P::Il]),
        (0x36, "verify IL", &[P::Il]),
        (0x37, "continuation layout", &[P::Type, P::Layout]),
        (0x38, "resumption stub", &[P::Address]),
        (0x39, "string thunks", &[P::Thunks]),
        (0x3A, "store address of code", &[P::Address, P::Address]),
        (0x3B, "prepared call", &[P::Method]),
        (0x3C, "profile data", &[P::Method, P::Number]),
    ]
};

/// What a fixup of kind `kind` is for, in a few words.
pub fn fixup_name(kind: u8) -> Option<&'static str> {
    KINDS.iter().find(|k| k.0 == kind).map(|k| k.1)
}

/// Whether a fixup of kind `kind` is of a method's entry point: the code
/// that asks for it calls the method.
pub fn is_call(kind: u8) -> bool {
    matches!(kind, 0x13..=0x18 | 0x3B)
}

/// Reads signatures of an image of ReadyToRun version `version` (its major
/// one).
pub(crate) struct Reader<'d> {
    c: Cursor<'d>,
    version: u16,
    /// The module the signature as a whole is of: a generic type's
    /// arguments are its, whatever module the type is of.
    outer: Module,
}

impl<'d> Reader<'d> {
    /// The signatures at `at` in `data`.
    pub(crate) fn at(data: &'d [u8], at: usize, version: u16) -> Result<Self> {
        let mut c = Cursor::new(data);
        c.seek(at, "ReadyToRun signature")?;
        Ok(Self {
            c,
            version,
            outer: Module(0),
        })
    }

    pub(crate) fn pos(&self) -> usize {
        self.c.pos()
    }

    fn uint(&mut self) -> Result<u32> {
        self.c.compressed_u32("ReadyToRun signature")
    }

    fn type_token(&mut self, module: Module) -> Result<ModuleToken> {
        let v = self.uint()?;
        let table = match v & 3 {
            0 => TableId::TypeDef,
            1 => TableId::TypeRef,
            2 => TableId::TypeSpec,
            _ => return Err(self.c.error(ErrorKind::Malformed, "ReadyToRun type token")),
        };
        Ok(ModuleToken {
            module,
            token: Token::new(table, v >> 2),
        })
    }

    fn boxed(&mut self, module: Module, depth: usize) -> Result<Box<Type>> {
        self.ty(module, depth).map(Box::new)
    }

    /// A type whose tokens are `module`'s.
    fn ty(&mut self, module: Module, depth: usize) -> Result<Type> {
        use element_type as E;
        if depth > MAX_DEPTH {
            return Err(self.c.error(ErrorKind::Malformed, "signature nesting"));
        }
        let d = depth + 1;
        let e = self.c.u8("ReadyToRun element type")? & 0x7F;
        if let Some(p) = Primitive::from_element_type(e) {
            return Ok(Type::Primitive(p));
        }
        Ok(match e {
            CANON_ZAPSIG => Type::Canon,
            MODULE_ZAPSIG => {
                let of = Module(self.uint()?);
                self.ty(of, d)?
            }
            NATIVE_VALUETYPE_ZAPSIG => Type::Native(self.boxed(module, d)?),
            E::VALUETYPE | E::CLASS => Type::Named {
                value_type: e == E::VALUETYPE,
                token: self.type_token(module)?,
            },
            E::PTR => Type::Pointer(self.boxed(module, d)?),
            E::BYREF => Type::ByRef(self.boxed(module, d)?),
            E::PINNED => Type::Pinned(self.boxed(module, d)?),
            E::SZARRAY => Type::SzArray(self.boxed(module, d)?),
            E::VAR | VAR_ZAPSIG => Type::Var(self.uint()?),
            E::MVAR => Type::MVar(self.uint()?),
            E::ARRAY => {
                let element = self.boxed(module, d)?;
                let shape = self.shape()?;
                Type::Array(element, shape)
            }
            E::GENERICINST => {
                let generic = self.boxed(module, d)?;
                Type::Instance {
                    generic,
                    arguments: self.types(self.outer, d)?,
                }
            }
            E::FNPTR => Type::Function(Box::new(self.function(module, d)?)),
            E::CMOD_REQD | E::CMOD_OPT => Type::Modified {
                required: e == E::CMOD_REQD,
                modifier: self.type_token(module)?,
                ty: self.boxed(module, d)?,
            },
            _ => {
                return Err(self
                    .c
                    .error(ErrorKind::Malformed, "ReadyToRun element type"));
            }
        })
    }

    /// A count, and as many types.
    fn types(&mut self, module: Module, depth: usize) -> Result<Vec<Type>> {
        let n = self.c.count(1, "ReadyToRun type arguments")?;
        (0..n).map(|_| self.ty(module, depth)).collect()
    }

    fn shape(&mut self) -> Result<ArrayShape> {
        let rank = self.uint()?;
        let n = self.c.count(1, "array sizes")?;
        let sizes = (0..n).map(|_| self.uint()).collect::<Result<_>>()?;
        let n = self.c.count(1, "array lower bounds")?;
        let lower_bounds = (0..n)
            .map(|_| self.c.compressed_i32("array lower bound"))
            .collect::<Result<_>>()?;
        Ok(ArrayShape {
            rank,
            sizes,
            lower_bounds,
        })
    }

    fn function(&mut self, module: Module, depth: usize) -> Result<FunctionType> {
        let header = self.c.u8("function pointer")?;
        let generic_params = match header & crate::signature::calling_convention::GENERIC {
            0 => 0,
            _ => self.uint()?,
        };
        let n = self.c.count(1, "function pointer's parameters")?;
        let ret = self.ty(module, depth)?;
        let mut params = Vec::with_capacity(n);
        for _ in 0..n {
            if self.c.peek() == Some(element_type::SENTINEL) {
                self.c.u8("sentinel")?;
            }
            params.push(self.ty(module, depth)?);
        }
        Ok(FunctionType {
            header,
            generic_params,
            ret,
            params,
        })
    }

    /// A method whose tokens are `module`'s, unless it says another's.
    pub(crate) fn method(&mut self, module: Module) -> Result<Method> {
        use method_flags as F;
        let flags = self.uint()?;
        let module = match flags & F::MODULE {
            0 => module,
            _ => Module(self.uint()?),
        };
        let owner = (flags & F::OWNER_TYPE != 0)
            .then(|| self.ty(module, 0))
            .transpose()?;
        // (A type's own row for it: of the module that has the type.)
        let module = match owner.as_ref().and_then(Type::definition) {
            Some(ty) if flags & (F::MODULE | F::MEMBER_REF | F::SLOT) == 0 => ty.module,
            _ => module,
        };
        let row = self.uint()?;
        let token = if flags & F::SLOT != 0 {
            Token(row)
        } else if flags & F::MEMBER_REF != 0 {
            Token::new(TableId::MemberRef, row)
        } else {
            Token::new(TableId::MethodDef, row)
        };
        let arguments = match flags & F::INSTANTIATION {
            0 => Vec::new(),
            _ => self.types(module, 0)?,
        };
        let constrained = (flags & F::CONSTRAINED != 0)
            .then(|| self.ty(module, 0))
            .transpose()?;
        Ok(Method {
            flags,
            token: ModuleToken { module, token },
            owner,
            arguments,
            constrained,
        })
    }

    fn field(&mut self, module: Module) -> Result<Field> {
        let flags = self.uint()?;
        let owner = (flags & method_flags::OWNER_TYPE != 0)
            .then(|| self.ty(module, 0))
            .transpose()?;
        let table = match flags & method_flags::MEMBER_REF {
            0 => TableId::Field,
            _ => TableId::MemberRef,
        };
        let token = Token::new(table, self.uint()?);
        Ok(Field {
            token: ModuleToken { module, token },
            owner,
        })
    }

    /// A fixup.
    pub(crate) fn fixup(&mut self) -> Result<Fixup> {
        self.fixup_in(Module(0), 0)
    }

    fn fixup_in(&mut self, module: Module, depth: usize) -> Result<Fixup> {
        if depth > MAX_DEPTH {
            return Err(self.c.error(ErrorKind::Malformed, "fixup nesting"));
        }
        /// The bit that says the module its tokens are of comes next.
        const MODULE_OVERRIDE: u8 = 0x80;
        let kind = self.c.u8("ReadyToRun fixup")?;
        let mut module = module;
        if kind & MODULE_OVERRIDE != 0 {
            module = Module(self.uint()?);
            self.outer = module;
        }
        let kind = kind & !MODULE_OVERRIDE;
        let Some(&(_, _, parts)) = KINDS.iter().find(|k| k.0 == kind) else {
            return Err(self
                .c
                .error(ErrorKind::Unsupported, "ReadyToRun fixup kind"));
        };
        let mut operands = Vec::new();
        for &part in parts {
            self.part(part, module, depth, &mut operands)?;
        }
        Ok(Fixup {
            kind,
            module,
            operands,
        })
    }

    fn part(
        &mut self,
        part: Part,
        module: Module,
        depth: usize,
        out: &mut Vec<Operand>,
    ) -> Result<()> {
        let token = |table, row| ModuleToken {
            module,
            token: Token::new(table, row),
        };
        match part {
            Part::Type => out.push(Operand::Type(self.ty(module, 0)?)),
            Part::Method => out.push(Operand::Method(self.method(module)?)),
            Part::Field => out.push(Operand::Field(self.field(module)?)),
            Part::Def | Part::Ref => {
                let table = match part {
                    Part::Def => TableId::MethodDef,
                    _ => TableId::MemberRef,
                };
                let ModuleToken { module, token } = token(table, self.uint()?);
                out.push(Operand::Method(Method::of(module, token)));
            }
            Part::Number => out.push(Operand::Number(self.uint()?)),
            Part::Helper => out.push(Operand::Helper(self.uint()?)),
            Part::String => {
                /// A user string's token has a table's number no table has.
                const USER_STRING: u32 = 0x70 << 24;
                let row = self.uint()?;
                out.push(Operand::String(ModuleToken {
                    module,
                    token: Token(USER_STRING | row & 0x00FF_FFFF),
                }));
            }
            Part::Address => out.push(Operand::Address(self.c.u32("ReadyToRun address")?)),
            Part::Fixup => {
                let nested = self.fixup_in(module, depth + 1)?;
                // (What it is for is the outer one's to say.)
                out.push(Operand::Text(
                    fixup_name(nested.kind).unwrap_or_default().to_string(),
                ));
                out.extend(nested.operands);
            }
            Part::Layout => self.layout(out)?,
            Part::InstructionSets => {
                let n = self.c.count(1, "instruction sets")?;
                for _ in 0..n {
                    let v = self.uint()?;
                    out.push(Operand::InstructionSet {
                        set: v >> 1,
                        supported: v & 1 != 0,
                    });
                }
            }
            Part::Override => {
                let overridden = self.uint()? & 1 != 0;
                out.push(Operand::Method(self.method(module)?));
                out.push(Operand::Type(self.ty(module, 0)?));
                if overridden {
                    out.push(Operand::Method(self.method(module)?));
                }
            }
            Part::Il => {
                let n = self.c.count(1, "IL in a fixup")?;
                let il = self.c.bytes(n, "IL in a fixup")?;
                let types = self.types(module, 0)?;
                out.push(Operand::Method(self.method(module)?));
                out.push(Operand::Bytes(il.to_vec()));
                out.extend(types.into_iter().map(Operand::Type));
            }
            Part::Thunks => loop {
                let rest = &self.c.data()[self.c.pos()..];
                let end = rest.iter().position(|&b| b == 0);
                let end = end.ok_or(self.c.error(ErrorKind::Truncated, "thunk's name"))?;
                let name = String::from_utf8_lossy(&rest[..end]).into_owned();
                self.c.bytes(end + 1, "thunk's name")?;
                if end == 0 {
                    break;
                }
                out.push(Operand::Text(name));
                out.push(Operand::Address(self.c.u32("ReadyToRun address")?));
            },
            Part::Declaring => {
                /// The version whose fixup gives a method.
                const BY_METHOD: u16 = 27;
                if self.version >= BY_METHOD {
                    out.push(Operand::Method(self.method(module)?));
                } else {
                    out.push(Operand::Type(self.ty(module, 0)?));
                    out.push(Operand::Type(self.ty(module, 0)?));
                }
            }
        }
        Ok(())
    }

    /// A type's layout: its size, and what else its flags say.
    fn layout(&mut self, out: &mut Vec<Operand>) -> Result<()> {
        /// Of a homogeneous floating-point aggregate: its element's type.
        const HFA: u32 = 1;
        /// Its alignment isn't a pointer's, and is given.
        const ALIGNMENT: u32 = 2;
        const ALIGNMENT_NATIVE: u32 = 4;
        let flags = self.uint()?;
        let size = self.uint()?;
        out.push(Operand::Number(size));
        if flags & HFA != 0 {
            self.uint()?;
        }
        if flags & ALIGNMENT != 0 && flags & ALIGNMENT_NATIVE == 0 {
            out.push(Operand::Number(self.uint()?));
        }
        // (Then a map of its references, if its flags say. Nothing follows
        // it, and what it says is no name.)
        Ok(())
    }
}
