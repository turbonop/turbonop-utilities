//! The parser's machine: the whole grammar, with its recursion on a stack
//! of its own (frames on the heap, at most `MAX_FRAMES`) rather than the
//! thread's. Recursive descent (`descent.rs`) parses the first
//! `NATIVE_DEPTH` levels of nesting and hands deeper ones here (`run`);
//! `parse_slowly` parses everything here, for testing that the two build
//! the same trees.

mod names;
mod state;
mod symbols;
mod types;

use super::*;

pub(super) use state::{Frame, Goal};
use state::{Step, Value};

impl<'a> Parser<'a> {
    /// Parses `goal` (and everything it needs) to its value.
    pub(super) fn run(&mut self, goal: Goal) -> R<Value<'a>> {
        let base = self.frames.len();
        let mut step = self.start(goal);
        loop {
            match step {
                Ok(Step::Call(g, f)) => match self.leaf(g) {
                    // (Most goals are leaves: `int`, an identifier.)
                    Some(Ok(v)) => step = self.resume(f, v),
                    Some(Err(e)) => step = Err(e),
                    None if self.frames.len() >= MAX_FRAMES => step = Err(Error),
                    None => {
                        self.frames.push(f);
                        step = self.start(g);
                    }
                },
                Ok(Step::Tail(g)) => match self.leaf(g) {
                    Some(v) => step = v.map(Step::Done),
                    None => step = self.start(g),
                },
                Ok(Step::Done(v)) => {
                    if self.frames.len() == base {
                        return Ok(v);
                    }
                    match self.frames.pop() {
                        Some(f) => step = self.resume(f, v),
                        None => return Err(Error),
                    }
                }
                Err(e) => {
                    self.frames.truncate(base);
                    return Err(e);
                }
            }
        }
    }

    /// A symbol as a value.
    fn symbol_value(&mut self, name: QualifiedName<'a>, kind: SymbolKind<'a>) -> R<Step<'a>> {
        self.symbol = Some(Symbol { name, kind });
        Ok(Step::Done(Value::Symbol))
    }

    /// A symbol's kind as a value.
    fn kind_value(&mut self, kind: SymbolKind<'a>) -> R<Step<'a>> {
        self.kind = Some(kind);
        Ok(Step::Done(Value::Kind))
    }

    /// The symbol `v` is.
    pub(super) fn take_symbol(&mut self, v: Value<'a>) -> R<Symbol<'a>> {
        match v {
            Value::Symbol => self.symbol.take().ok_or(Error),
            _ => Err(Error),
        }
    }

    /// The symbol `v` is, kept in the tree.
    fn symbol_ref(&mut self, v: Value<'a>) -> R<&'a Symbol<'a>> {
        let s = self.take_symbol(v)?;
        Ok(self.alloc(s))
    }

    /// The symbol kind `v` is.
    fn take_kind(&mut self, v: Value<'a>) -> R<SymbolKind<'a>> {
        match v {
            Value::Kind => self.kind.take().ok_or(Error),
            _ => Err(Error),
        }
    }

    /// `goal`'s value, if it is a leaf: one that needs no other goal (a
    /// builtin type, an identifier, a back-reference). `None` (having read
    /// nothing) if it isn't.
    fn leaf(&mut self, goal: Goal) -> Option<R<Value<'a>>> {
        match goal {
            Goal::DataType => {
                let c = self.peek()?;
                let b = match c {
                    b'_' => extended(self.peek_at(1)?)?,
                    c => basic(c)?,
                };
                // (Counted, as a type is.)
                if let Err(e) = self.charge(1) {
                    return Some(Err(e));
                }
                self.pos += if c == b'_' { 2 } else { 1 };
                Some(Ok(Value::Type(Type::Builtin(b))))
            }
            Goal::ReturnType if self.peek() != Some(b'?') => self.leaf(Goal::DataType),
            Goal::Parameters if self.peek() == Some(b'X') => {
                self.pos += 1;
                Some(Ok(Value::Params(&[], false)))
            }
            Goal::ThrowSpec if self.peek() == Some(b'Z') => {
                self.pos += 1;
                Some(Ok(Value::Bool(false)))
            }
            Goal::Fragment | Goal::ScopeFragment => {
                let c = self.peek()?;
                if c.is_ascii_digit() {
                    self.pos += 1;
                    return Some(self.name_ref(c - b'0').map(Value::Name));
                }
                if c == b'?' {
                    return None;
                }
                let start = self.nodes;
                let name = self
                    .charge(1)
                    .and_then(|()| self.identifier())
                    .map(Name::Identifier);
                if let Ok(name) = &name {
                    self.remember_name(name, start);
                }
                Some(name.map(Value::Name))
            }
            _ => None,
        }
    }

    /// Fresh back-reference tables, until `frames` pops the
    /// [`Frame::Restore`].
    fn isolate(&mut self) {
        self.hide();
        self.frames.push(Frame::Restore);
    }

    /// Pushes `frame` for a production that goes on, here, with the one it
    /// waits for. (Only along edges of the grammar that aren't on a cycle,
    /// so the thread's stack doesn't grow with the nesting.)
    fn push(&mut self, frame: Frame<'a>) -> R<()> {
        if self.frames.len() >= MAX_FRAMES {
            return Err(Error);
        }
        self.frames.push(frame);
        Ok(())
    }

    /// Starts parsing `goal`.
    fn start(&mut self, goal: Goal) -> R<Step<'a>> {
        match goal {
            Goal::Symbol => self.symbol_start(),
            Goal::SymbolName => self.symbol_name(),
            Goal::QualifiedName => match self.leaf(Goal::Fragment) {
                Some(first) => {
                    let base = self.scratch.names.len();
                    self.scratch.names.push(first?.name()?);
                    self.qualified_rest_next(base)
                }
                None => Ok(Step::Call(Goal::Fragment, Frame::QualifiedName)),
            },
            Goal::Fragment => self.fragment(),
            Goal::ScopeFragment => self.scope_fragment(),
            Goal::TemplateName => {
                self.expect(b'$')?;
                // (`Frame::TemplateArgsOf` ends the template's tables.)
                self.hide();
                self.template_body()
            }
            Goal::TemplateArg => self.template_arg(),
            Goal::TemplateValue(kind) => self.template_value(kind),
            Goal::Operator => self.operator(),
            Goal::Table => {
                let (modifiers, cv) = self.storage()?;
                let base = self.scratch.qualified.len();
                self.table_next(base, modifiers, cv)
            }
            Goal::Signature(this) => {
                let cc = self.calling_convention()?;
                if self.eat(b'@') {
                    Ok(Step::Call(
                        Goal::Parameters,
                        Frame::Parameters {
                            cc,
                            this,
                            returns: None,
                        },
                    ))
                } else {
                    Ok(Step::Call(Goal::ReturnType, Frame::Returns { cc, this }))
                }
            }
            Goal::ReturnType => {
                if self.eat(b'?') {
                    let cv = cv(self.next()?)?;
                    return Ok(Step::Call(Goal::DataType, Frame::Qualify(cv)));
                }
                Ok(Step::Tail(Goal::DataType))
            }
            Goal::Parameters => {
                if self.eat(b'X') {
                    return Ok(Step::Done(Value::Params(&[], false)));
                }
                let base = self.scratch.types.len();
                self.parameters_next(base)
            }
            Goal::ThrowSpec => {
                if self.eat(b'Z') {
                    return Ok(Step::Done(Value::Bool(false)));
                }
                if self.eat_str("_E") {
                    return Ok(Step::Done(Value::Bool(true)));
                }
                self.throw_spec_next()
            }
            Goal::DataType => {
                self.charge(1)?;
                self.data_type()
            }
            Goal::Array => {
                let dims = self.dims()?;
                Ok(Step::Call(Goal::DataType, Frame::ArrayElement(dims)))
            }
        }
    }

    /// Continues the production that `frame` was waiting in with `v`, the
    /// value of what it waited for.
    fn resume(&mut self, frame: Frame<'a>, v: Value<'a>) -> R<Step<'a>> {
        match frame {
            Frame::Restore => {
                self.unhide()?;
                Ok(Step::Done(v))
            }
            Frame::DoubledSymbol
            | Frame::SymbolName { .. }
            | Frame::SymbolRest { .. }
            | Frame::TypeDescriptor(..)
            | Frame::SymbolKind(..)
            | Frame::InitializedSymbol { .. }
            | Frame::InitializedName { .. }
            | Frame::EncodingFlags { .. }
            | Frame::Variable(..)
            | Frame::Function { .. }
            | Frame::Table { .. } => self.resume_symbol(frame, v),
            Frame::TemplateSymbolName { .. }
            | Frame::NoSpecial
            | Frame::QualifiedName
            | Frame::QualifiedRest(..)
            | Frame::Fragment { .. }
            | Frame::Enclosing
            | Frame::Bracketed => self.resume_name(frame, v),
            Frame::TemplateOperator
            | Frame::TemplateArgsOf(..)
            | Frame::TemplateArgs(..)
            | Frame::AutoTemplateArg
            | Frame::AddressArg
            | Frame::SymbolArg
            | Frame::TupleArg(..) => self.resume_template(frame, v),
            Frame::Returns { .. }
            | Frame::Parameters { .. }
            | Frame::ThrowSpec(..)
            | Frame::ThrownType
            | Frame::Parameter { .. } => self.resume_signature(frame, v),
            Frame::Qualify(..)
            | Frame::ExplicitlyQualify(..)
            | Frame::FunctionType
            | Frame::Alias
            | Frame::Tag(..)
            | Frame::Enum(..)
            | Frame::CliArray { .. }
            | Frame::PointerToFunction { .. }
            | Frame::MemberFunctionClass { .. }
            | Frame::MemberFunction { .. }
            | Frame::PointerToArray { .. }
            | Frame::Pointee { .. }
            | Frame::MemberDataClass { .. }
            | Frame::MemberData { .. }
            | Frame::ArrayElement(..) => self.resume_type(frame, v),
        }
    }
}
