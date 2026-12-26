//! Names: qualified names, their fragments, templates, and operators.

use super::super::*;
use super::*;

impl<'a> Parser<'a> {
    /// Continues a name.
    pub(super) fn resume_name(&mut self, frame: Frame<'a>, v: Value<'a>) -> R<Step<'a>> {
        match frame {
            Frame::TemplateSymbolName { start } => {
                let name = v.name()?;
                if self.variable_template {
                    self.remember_name(&name, start);
                }
                Ok(Step::Done(Value::NameSpecial(name, Special::None)))
            }
            Frame::NoSpecial => Ok(Step::Done(Value::NameSpecial(v.name()?, Special::None))),
            Frame::QualifiedName => {
                let base = self.scratch.names.len();
                self.scratch.names.push(v.name()?);
                self.qualified_rest_next(base)
            }
            Frame::QualifiedRest(base) => {
                let part = v.name()?;
                self.scratch.names.push(part);
                self.qualified_rest_next(base)
            }
            Frame::Fragment { start } => {
                let name = v.name()?;
                self.remember_name(&name, start);
                Ok(Step::Done(Value::Name(name)))
            }
            Frame::Enclosing => {
                let s = self.symbol_ref(v)?;
                Ok(Step::Done(Value::Name(Name::Enclosing(s))))
            }
            Frame::Bracketed => Ok(Step::Done(Value::Name(Name::Bracketed(v.qualified()?)))),
            _ => Err(Error),
        }
    }

    /// Continues a template name, or one of its arguments.
    pub(super) fn resume_template(&mut self, frame: Frame<'a>, v: Value<'a>) -> R<Step<'a>> {
        match frame {
            Frame::TemplateOperator => {
                let (name, _) = v.name_special()?;
                self.push(Frame::TemplateArgsOf(self.alloc(name)))?;
                let base = self.scratch.args.len();
                self.template_args_next(base)
            }
            Frame::TemplateArgsOf(name) => {
                self.unhide()?;
                Ok(Step::Done(Value::Name(Name::Template {
                    name,
                    args: v.args()?,
                })))
            }
            Frame::TemplateArgs(base) => {
                if let Some(arg) = v.arg()? {
                    self.scratch.args.push(arg);
                }
                self.template_args_next(base)
            }
            Frame::AutoTemplateArg => {
                let value = self.next()?;
                Ok(Step::Tail(Goal::TemplateValue(value)))
            }
            Frame::AddressArg => {
                let s = self.symbol_ref(v)?;
                Ok(Step::Done(Value::Arg(Some(TemplateArg::Address(Some(s))))))
            }
            Frame::SymbolArg => {
                let s = self.symbol_ref(v)?;
                Ok(Step::Done(Value::Arg(Some(TemplateArg::Symbol(s)))))
            }
            Frame::TupleArg(kind) => {
                let s = self.symbol_ref(v)?;
                let n = usize::from(kind - b'G');
                let ints = self.ints(n)?;
                Ok(Step::Done(Value::Arg(Some(TemplateArg::Tuple(
                    Some(s),
                    ints,
                )))))
            }
            _ => Err(Error),
        }
    }

    /// The scopes after the first component, up to `@` (pushed on
    /// `scratch.names` from `base`); the result is outermost first.
    pub(super) fn qualified_rest_next(&mut self, base: usize) -> R<Step<'a>> {
        while !self.eat(b'@') {
            // (Most components are leaves: taken here, not by `run`.)
            match self.leaf(Goal::ScopeFragment) {
                Some(part) => self.scratch.names.push(part?.name()?),
                None => return Ok(Step::Call(Goal::ScopeFragment, Frame::QualifiedRest(base))),
            }
        }
        self.scratch.names[base..].reverse();
        let parts = self.alloc_slice(&self.scratch.names[base..]);
        self.scratch.names.truncate(base);
        Ok(Step::Done(Value::Qualified(QualifiedName(parts))))
    }

    /// One name component: an identifier, a back-reference, or a template.
    pub(super) fn fragment(&mut self) -> R<Step<'a>> {
        let c = self.peek().ok_or(Error)?;
        if c.is_ascii_digit() {
            self.pos += 1;
            return Ok(Step::Done(Value::Name(self.name_ref(c - b'0')?)));
        }
        let start = self.nodes;
        self.charge(1)?;
        if c == b'?' && self.peek_at(1) == Some(b'$') {
            self.pos += 1;
            return Ok(Step::Call(Goal::TemplateName, Frame::Fragment { start }));
        }
        let name = Name::Identifier(self.identifier()?);
        self.remember_name(&name, start);
        Ok(Step::Done(Value::Name(name)))
    }

    pub(super) fn scope_fragment(&mut self) -> R<Step<'a>> {
        if self.peek() != Some(b'?') {
            return self.fragment();
        }
        match self.peek_at(1).ok_or(Error)? {
            b'$' => self.fragment(),
            b'A' => {
                self.pos += 2;
                let start = self.nodes;
                self.charge(1)?;
                let tag = self.identifier()?;
                let name = Name::AnonymousNamespace(tag);
                self.remember_name(&name, start);
                Ok(Step::Done(Value::Name(name)))
            }
            b'?' => {
                self.pos += 1;
                // The enclosing function's name continues this name's
                // back-reference tables.
                Ok(Step::Call(Goal::Symbol, Frame::Enclosing))
            }
            b'I' | b'Q' => {
                // `[Interface]`: the interface a member implements (C++/CX).
                self.pos += 2;
                Ok(Step::Call(Goal::QualifiedName, Frame::Bracketed))
            }
            _ => {
                self.pos += 1;
                Ok(Step::Done(Value::Name(Name::Frame(self.unsigned()?))))
            }
        }
    }

    /// `name@args@` of a template name (after its `?$`), with its own
    /// back-reference tables.
    pub(super) fn template_body(&mut self) -> R<Step<'a>> {
        if self.peek() == Some(b'?') {
            self.pos += 1;
            return Ok(Step::Call(Goal::Operator, Frame::TemplateOperator));
        }
        let start = self.nodes;
        let name = Name::Identifier(self.identifier()?);
        self.remember_name(&name, start);
        self.push(Frame::TemplateArgsOf(self.alloc(name)))?;
        let base = self.scratch.args.len();
        self.template_args_next(base)
    }

    /// The template arguments up to `@` (pushed on `scratch.args` from
    /// `base`).
    fn template_args_next(&mut self, base: usize) -> R<Step<'a>> {
        while !self.eat(b'@') {
            // (Template arguments are not remembered as types. Leaves are
            // taken here, not by `run`.)
            let kind = self.peek_at(1);
            let leaf = if self.peek() == Some(b'$')
                && matches!(kind, Some(b'0' | b'2' | b'D' | b'F' | b'G' | b'Q' | b'S'))
            {
                self.pos += 2;
                match self.template_value(kind.ok_or(Error)?)? {
                    Step::Done(v) => v.arg()?,
                    _ => return Err(Error),
                }
            } else if self.peek() != Some(b'$')
                && let Some(ty) = self.leaf(Goal::DataType)
            {
                Some(TemplateArg::Type(ty?.ty()?))
            } else if self.peek() != Some(b'$') {
                // (The list takes the type as the argument: see `Value::arg`.)
                return Ok(Step::Call(Goal::DataType, Frame::TemplateArgs(base)));
            } else {
                return Ok(Step::Call(Goal::TemplateArg, Frame::TemplateArgs(base)));
            };
            if let Some(arg) = leaf {
                self.scratch.args.push(arg);
            }
        }
        let args = self.alloc_slice(&self.scratch.args[base..]);
        self.scratch.args.truncate(base);
        Ok(Step::Done(Value::Args(args)))
    }

    /// One template argument (`None` for an empty pack).
    pub(super) fn template_arg(&mut self) -> R<Step<'a>> {
        if self.peek() == Some(b'$') {
            let kind = self.peek_at(1).ok_or(Error)?;
            match kind {
                b'0' | b'1' | b'2' | b'D' | b'E' | b'F' | b'G' | b'H' | b'I' | b'J' | b'Q'
                | b'S' => {
                    self.pos += 2;
                    return self.template_value(kind);
                }
                // `$M<type><value>`: a non-type parameter declared `auto`
                // (C++17): the type it deduced, then the value (a `$` code
                // without its `$`). undname shows only the value.
                b'M' => {
                    self.pos += 2;
                    return Ok(Step::Call(Goal::DataType, Frame::AutoTemplateArg));
                }
                b'$' if matches!(self.peek_at(2), Some(b'V' | b'Z')) => {
                    self.pos += 3;
                    return Ok(Step::Done(Value::Arg(None)));
                }
                _ => {}
            }
        }
        // (The list takes the type as the argument: see `Value::arg`.)
        Ok(Step::Tail(Goal::DataType))
    }

    /// A non-type template argument after its `$<kind>` code (`None` for
    /// an empty pack).
    pub(super) fn template_value(&mut self, kind: u8) -> R<Step<'a>> {
        let arg = match kind {
            b'0' => TemplateArg::Integer(self.signed()?),
            b'1' => {
                if self.eat(b'@') {
                    TemplateArg::Address(None)
                } else {
                    // (The symbol shares the argument list's tables.)
                    return Ok(Step::Call(Goal::Symbol, Frame::AddressArg));
                }
            }
            b'E' => {
                self.frames.push(Frame::SymbolArg);
                self.isolate();
                return Ok(Step::Tail(Goal::Symbol));
            }
            b'2' => {
                let m = self.signed()?;
                let e = self.signed()?;
                TemplateArg::Float(m, e)
            }
            b'D' => TemplateArg::TemplateParameter(self.signed()?),
            b'Q' => TemplateArg::NonTypeParameter(self.signed()?),
            b'F' | b'G' => {
                let n = if kind == b'F' { 2 } else { 3 };
                TemplateArg::Tuple(None, self.ints(n)?)
            }
            // (Like `$1`'s, the symbol shares the argument list's tables:
            // `?f@12@...` refers to names before it.)
            b'H' | b'I' | b'J' => return Ok(Step::Call(Goal::Symbol, Frame::TupleArg(kind))),
            // An empty non-type pack.
            b'S' => return Ok(Step::Done(Value::Arg(None))),
            _ => return Err(Error),
        };
        Ok(Step::Done(Value::Arg(Some(arg))))
    }

    /// An operator or special name (after its `?`).
    pub(super) fn operator(&mut self) -> R<Step<'a>> {
        let (name, special) = match self.next()? {
            b'0' => (Name::Constructor, Special::None),
            b'1' => (Name::Destructor, Special::None),
            b'B' => (Name::Conversion, Special::None),
            b'_' => return self.operator_underscore(),
            c => (
                Name::Operator(operator_name(c).ok_or(Error)?),
                Special::None,
            ),
        };
        Ok(Step::Done(Value::NameSpecial(name, special)))
    }

    fn operator_underscore(&mut self) -> R<Step<'a>> {
        let op = |s: &'static str| (Name::Operator(s), Special::None);
        let special = |s: &'static str| (Name::Special(s), Special::None);
        let table = |s: &'static str| (Name::Special(s), Special::Table);
        let (name, special) = match self.next()? {
            b'0' => op("operator/="),
            b'1' => op("operator%="),
            b'2' => op("operator>>="),
            b'3' => op("operator<<="),
            b'4' => op("operator&="),
            b'5' => op("operator|="),
            b'6' => op("operator^="),
            b'7' => table("`vftable'"),
            b'8' => table("`vbtable'"),
            b'9' => special("`vcall'"),
            b'A' => special("`typeof'"),
            b'B' => special("`local static guard'"),
            b'C' => {
                // A string literal: the rest is its encoding.
                self.pos = self.s.len();
                (Name::Special("`string'"), Special::Literal)
            }
            b'D' => special("`vbase destructor'"),
            b'E' => special("`vector deleting destructor'"),
            b'F' => special("`default constructor closure'"),
            b'G' => special("`scalar deleting destructor'"),
            b'H' => special("`vector constructor iterator'"),
            b'I' => special("`vector destructor iterator'"),
            b'J' => special("`vector vbase constructor iterator'"),
            b'K' => special("`virtual displacement map'"),
            b'L' => special("`eh vector constructor iterator'"),
            b'M' => special("`eh vector destructor iterator'"),
            b'N' => special("`eh vector vbase constructor iterator'"),
            b'O' => special("`copy constructor closure'"),
            b'R' => self.rtti()?,
            b'S' => table("`local vftable'"),
            b'T' => special("`local vftable constructor closure'"),
            b'U' => op("operator new[]"),
            b'V' => op("operator delete[]"),
            b'X' => special("`placement delete closure'"),
            b'Y' => special("`placement delete[] closure'"),
            b'_' => return self.operator_double_underscore(),
            _ => return Err(Error),
        };
        Ok(Step::Done(Value::NameSpecial(name, special)))
    }

    fn operator_double_underscore(&mut self) -> R<Step<'a>> {
        let special = |s: &'static str| (Name::Special(s), Special::None);
        let c = self.next()?;
        let (name, special) = match c {
            b'A' => special("`managed vector constructor iterator'"),
            b'B' => special("`managed vector destructor iterator'"),
            b'C' => special("`eh vector copy constructor iterator'"),
            b'D' => special("`eh vector vbase copy constructor iterator'"),
            b'E' | b'F' => {
                let atexit = c == b'F';
                if self.peek() == Some(b'?') {
                    self.frames.push(Frame::InitializedSymbol { atexit });
                    self.isolate();
                    return Ok(Step::Tail(Goal::Symbol));
                }
                return Ok(Step::Call(
                    Goal::Fragment,
                    Frame::InitializedName { atexit },
                ));
            }
            b'G' => special("`vector copy constructor iterator'"),
            b'H' => special("`vector vbase copy constructor iterator'"),
            b'I' => special("`managed vector copy constructor iterator'"),
            b'J' => special("`local static thread guard'"),
            b'K' => (Name::Literal(self.identifier()?), Special::None),
            b'L' => (Name::Operator("operator co_await"), Special::None),
            b'M' => (Name::Operator("operator<=>"), Special::None),
            _ => return Err(Error),
        };
        Ok(Step::Done(Value::NameSpecial(name, special)))
    }
}
