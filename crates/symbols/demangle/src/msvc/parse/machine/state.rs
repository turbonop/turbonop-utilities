//! What the machine's state is made of: goals, their values, and the
//! productions waiting for them.

use super::super::*;

/// A production the parser can be asked for.
#[derive(Clone, Copy)]
pub enum Goal {
    Symbol,
    SymbolName,
    QualifiedName,
    Fragment,
    ScopeFragment,
    TemplateName,
    TemplateArg,
    TemplateValue(u8),
    Operator,
    Table,
    Signature(Option<ThisQualifiers>),
    ReturnType,
    Parameters,
    ThrowSpec,
    DataType,
    Array,
}

/// What a production gives.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    Type(Type<'a>),
    Name(Name<'a>),
    NameSpecial(Name<'a>, Special),
    Qualified(QualifiedName<'a>),
    /// A symbol, in [`Parser::symbol`] (taken by the frame it returns
    /// to, before anything else is parsed).
    Symbol,
    Args(&'a [TemplateArg<'a>]),
    Arg(Option<TemplateArg<'a>>),
    /// A symbol kind, in [`Parser::kind`].
    Kind,
    Signature(&'a FunctionType<'a>),
    Params(&'a [Type<'a>], bool),
    Bool(bool),
}

impl<'a> Value<'a> {
    pub fn ty(self) -> R<Type<'a>> {
        match self {
            Value::Type(t) => Ok(t),
            _ => Err(Error),
        }
    }

    pub fn name(self) -> R<Name<'a>> {
        match self {
            Value::Name(n) => Ok(n),
            _ => Err(Error),
        }
    }

    pub fn name_special(self) -> R<(Name<'a>, Special)> {
        match self {
            Value::NameSpecial(n, s) => Ok((n, s)),
            _ => Err(Error),
        }
    }

    pub fn qualified(self) -> R<QualifiedName<'a>> {
        match self {
            Value::Qualified(q) => Ok(q),
            _ => Err(Error),
        }
    }

    pub fn args(self) -> R<&'a [TemplateArg<'a>]> {
        match self {
            Value::Args(a) => Ok(a),
            _ => Err(Error),
        }
    }

    pub fn arg(self) -> R<Option<TemplateArg<'a>>> {
        match self {
            Value::Arg(a) => Ok(a),
            Value::Type(t) => Ok(Some(TemplateArg::Type(t))),
            _ => Err(Error),
        }
    }

    pub fn signature(self) -> R<&'a FunctionType<'a>> {
        match self {
            Value::Signature(f) => Ok(f),
            _ => Err(Error),
        }
    }

    pub fn params(self) -> R<(&'a [Type<'a>], bool)> {
        match self {
            Value::Params(p, v) => Ok((p, v)),
            _ => Err(Error),
        }
    }

    pub fn bool(self) -> R<bool> {
        match self {
            Value::Bool(b) => Ok(b),
            _ => Err(Error),
        }
    }
}

/// What to do next.
pub enum Step<'a> {
    /// Parse the goal, then resume the frame with its value.
    Call(Goal, Frame<'a>),
    /// Parse the goal, whose value is this production's.
    Tail(Goal),
    /// This production's value.
    Done(Value<'a>),
}

/// A production waiting for another's value, with what it has so far.
pub enum Frame<'a> {
    /// Restore the back-reference tables (see [`Parser::isolate`]).
    Restore,
    /// `???`: the rest of the name is ignored.
    DoubledSymbol,
    /// A symbol's own name read from `start` (again, if `retry`), when the
    /// back-reference tables held `refs` entries.
    SymbolName {
        start: usize,
        refs: (usize, usize),
        outer: bool,
        retry: bool,
    },
    /// The symbol's qualified name read.
    SymbolRest {
        first: &'a Name<'a>,
        special: Special,
        start: usize,
        refs: (usize, usize),
        outer: bool,
        retry: bool,
    },
    TypeDescriptor(&'a Name<'a>),
    SymbolKind(QualifiedName<'a>),
    TemplateSymbolName {
        start: usize,
    },
    NoSpecial,
    QualifiedName,
    QualifiedRest(usize),
    Fragment {
        start: usize,
    },
    TemplateOperator,
    TemplateArgsOf(&'a Name<'a>),
    TemplateArgs(usize),
    AutoTemplateArg,
    AddressArg,
    SymbolArg,
    TupleArg(u8),
    Enclosing,
    Bracketed,
    InitializedSymbol {
        atexit: bool,
    },
    InitializedName {
        atexit: bool,
    },
    EncodingFlags {
        arm64ec: bool,
        extern_c: bool,
    },
    Variable(Option<Access>),
    Function {
        access: Option<Access>,
        class: FunctionClass,
        adjustment: Option<Adjustment>,
    },
    Table {
        base: usize,
        modifiers: PointerModifiers,
        cv: Cv,
    },
    Returns {
        cc: &'static str,
        this: Option<ThisQualifiers>,
    },
    Parameters {
        cc: &'static str,
        this: Option<ThisQualifiers>,
        returns: Option<&'a Type<'a>>,
    },
    ThrowSpec(&'a mut FunctionType<'a>),
    ThrownType,
    Parameter {
        base: usize,
        start: usize,
        start_nodes: usize,
    },
    Qualify(Cv),
    ExplicitlyQualify(Cv),
    FunctionType,
    Alias,
    Tag(TagKind),
    Enum(&'static str),
    CliArray {
        rank: u8,
        modifiers: PointerModifiers,
        cv: Cv,
        own: Cv,
    },
    PointerToFunction {
        kind: Indirection,
        own: Cv,
        modifiers: PointerModifiers,
    },
    MemberFunctionClass {
        own: Cv,
        modifiers: PointerModifiers,
    },
    MemberFunction {
        class: QualifiedName<'a>,
        own: Cv,
        modifiers: PointerModifiers,
    },
    PointerToArray {
        kind: Indirection,
        own: Cv,
        modifiers: PointerModifiers,
        cv: Cv,
    },
    Pointee {
        kind: Indirection,
        own: Cv,
        modifiers: PointerModifiers,
        cv: Cv,
    },
    MemberDataClass {
        own: Cv,
        modifiers: PointerModifiers,
        cv: Cv,
    },
    MemberData {
        class: QualifiedName<'a>,
        own: Cv,
        modifiers: PointerModifiers,
        cv: Cv,
    },
    ArrayElement(&'a [u64]),
}
