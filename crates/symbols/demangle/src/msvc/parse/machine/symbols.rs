//! Symbols: what they name, and what kind of thing it is.

use super::super::*;
use super::*;

impl<'a> Parser<'a> {
    /// Continues a symbol, or what kind of symbol it is.
    pub(super) fn resume_symbol(&mut self, frame: Frame<'a>, v: Value<'a>) -> R<Step<'a>> {
        match frame {
            Frame::DoubledSymbol => {
                self.pos = self.s.len();
                Ok(Step::Done(v))
            }
            Frame::SymbolName {
                start,
                refs,
                outer,
                retry,
            } => {
                let (first, special) = v.name_special()?;
                if retry {
                    self.variable_template = false;
                }
                let first = self.alloc(first);
                let next = Frame::SymbolRest {
                    first,
                    special,
                    start,
                    refs,
                    outer,
                    retry,
                };
                match special {
                    Special::TypeDescriptor | Special::Literal => {
                        let q = QualifiedName(core::slice::from_ref(first));
                        self.resume(next, Value::Qualified(q))
                    }
                    _ => {
                        let base = self.scratch.names.len();
                        self.scratch.names.push(*first);
                        self.push(next)?;
                        self.qualified_rest_next(base)
                    }
                }
            }
            Frame::SymbolRest {
                first,
                special,
                start,
                refs,
                outer,
                retry,
            } => {
                let name = v.qualified()?;
                // A variable template's name is itself a back-reference:
                // read the name again knowing that.
                if !retry
                    && matches!(*first, Name::Template { .. })
                    && matches!(self.peek(), Some(b'0'..=b'4'))
                    && special == Special::None
                {
                    self.pos = start;
                    self.names.items.truncate(refs.0);
                    self.types.items.truncate(refs.1);
                    self.variable_template = true;
                    return Ok(Step::Call(
                        Goal::SymbolName,
                        Frame::SymbolName {
                            start,
                            refs,
                            outer,
                            retry: true,
                        },
                    ));
                }
                self.variable_template = outer;
                match special {
                    Special::TypeDescriptor => {
                        // `??_R0?AVFoo@@@8`: the type, then `@8`.
                        Ok(Step::Call(Goal::ReturnType, Frame::TypeDescriptor(first)))
                    }
                    Special::Literal => self.symbol_value(
                        QualifiedName(self.alloc_slice(&[*first])),
                        SymbolKind::NameOnly,
                    ),
                    Special::Table => {
                        let c = self.next()?;
                        if c != b'6' && c != b'7' {
                            return Err(Error);
                        }
                        Ok(Step::Call(Goal::Table, Frame::SymbolKind(name)))
                    }
                    Special::None => {
                        self.push(Frame::SymbolKind(name))?;
                        self.encoding()
                    }
                }
            }
            Frame::TypeDescriptor(first) => {
                let ty = v.ty()?;
                self.expect(b'@')?;
                self.expect(b'8')?;
                self.symbol_value(
                    QualifiedName(self.alloc_slice(&[*first])),
                    SymbolKind::TypeDescriptor(ty),
                )
            }
            Frame::SymbolKind(name) => {
                let kind = self.take_kind(v)?;
                self.symbol_value(name, kind)
            }
            Frame::InitializedSymbol { atexit } => {
                let s = self.take_symbol(v)?;
                // The nested name ends with its own `@`.
                self.eat(b'@');
                self.dynamic_initializer(atexit, Initialized::Symbol(s))
            }
            Frame::InitializedName { atexit } => {
                // Just the variable's name; the scopes that follow are the
                // initializer's.
                let name = v.name()?;
                let q = QualifiedName(self.alloc_slice(&[name]));
                self.dynamic_initializer(atexit, Initialized::Name(q))
            }
            Frame::EncodingFlags { arm64ec, extern_c } => {
                let mut kind = self.take_kind(v)?;
                if let SymbolKind::Function(f) = &mut kind {
                    f.arm64ec = arm64ec;
                    f.extern_c = extern_c;
                }
                self.kind_value(kind)
            }
            Frame::Variable(access) => {
                let ty = v.ty()?;
                let (modifiers, cv) = self.storage()?;
                self.kind_value(SymbolKind::Variable {
                    access,
                    ty,
                    cv,
                    modifiers,
                })
            }
            Frame::Function {
                access,
                class,
                adjustment,
            } => self.kind_value(SymbolKind::Function(Function {
                arm64ec: false,
                extern_c: false,
                access,
                class,
                adjustment,
                signature: *v.signature()?,
            })),
            Frame::Table {
                base,
                modifiers,
                cv,
            } => {
                let q = v.qualified()?;
                self.scratch.qualified.push(q);
                self.table_next(base, modifiers, cv)
            }
            _ => Err(Error),
        }
    }

    /// A symbol (from [`Self::start`]).
    pub(super) fn symbol_start(&mut self) -> R<Step<'a>> {
        self.expect(b'?')?;
        if self.eat_str("?@") {
            return self.symbol_value(QualifiedName::default(), SymbolKind::Hashed(self.text));
        }
        // `???...`: C++/CLI decorated a decorated name again; the inner one
        // is the name (the rest is ignored).
        if self.peek() == Some(b'?') && self.peek_at(1) == Some(b'?') {
            return Ok(Step::Call(Goal::Symbol, Frame::DoubledSymbol));
        }
        // (The tables as they were, should the name have to be read again:
        // see `Frame::SymbolRest`.)
        let refs = (self.names.items.len(), self.types.items.len());
        let outer = self.variable_template;
        self.variable_template = false;
        self.push(Frame::SymbolName {
            start: self.pos,
            refs,
            outer,
            retry: false,
        })?;
        self.symbol_name()
    }

    /// A symbol's own (unqualified) name.
    pub(super) fn symbol_name(&mut self) -> R<Step<'a>> {
        if self.peek() == Some(b'?') {
            if self.peek_at(1) == Some(b'$') {
                self.pos += 1;
                let start = self.nodes;
                return Ok(Step::Call(
                    Goal::TemplateName,
                    Frame::TemplateSymbolName { start },
                ));
            }
            self.pos += 1;
            return self.operator();
        }
        Ok(Step::Call(Goal::Fragment, Frame::NoSpecial))
    }

    fn dynamic_initializer(&mut self, atexit: bool, target: Initialized<'a>) -> R<Step<'a>> {
        Ok(Step::Done(Value::NameSpecial(
            Name::DynamicInitializer {
                atexit,
                target: self.alloc(target),
            },
            Special::None,
        )))
    }

    pub(super) fn encoding(&mut self) -> R<Step<'a>> {
        let mut arm64ec = false;
        let mut extern_c = false;
        loop {
            if self.eat_str("$$h") {
                arm64ec = true;
            } else if self.eat_str("$$J") {
                // `$$J<digit>`: extern "C".
                self.next()?;
                extern_c = true;
            } else if self.eat_str("$$F") || self.eat_str("$$H") || self.eat_str("$$Q") {
                // Managed (C++/CLI) functions.
            } else {
                break;
            }
        }
        if arm64ec || extern_c {
            self.frames.push(Frame::EncodingFlags { arm64ec, extern_c });
        }
        let c = self.next()?;
        match c {
            b'0'..=b'4' => {
                let access = match c {
                    b'0' => Some(Access::Private),
                    b'1' => Some(Access::Protected),
                    b'2' => Some(Access::Public),
                    _ => None,
                };
                Ok(Step::Call(Goal::DataType, Frame::Variable(access)))
            }
            b'5' => {
                let n = self.unsigned()?;
                self.kind_value(SymbolKind::LocalStaticGuard(n))
            }
            b'6' | b'7' => Ok(Step::Tail(Goal::Table)),
            b'8' | b'9' => self.kind_value(SymbolKind::NameOnly),
            b'A'..=b'Z' => self.function(c),
            b'$' => self.special_function(),
            _ => Err(Error),
        }
    }

    /// `B@` or `B<bases>@` after a table's `6` (bases pushed on
    /// `scratch.qualified` from `base`).
    pub(super) fn table_next(
        &mut self,
        base: usize,
        modifiers: PointerModifiers,
        cv: Cv,
    ) -> R<Step<'a>> {
        if !self.eat(b'@') {
            return Ok(Step::Call(
                Goal::QualifiedName,
                Frame::Table {
                    base,
                    modifiers,
                    cv,
                },
            ));
        }
        let targets = self.alloc_slice(&self.scratch.qualified[base..]);
        self.scratch.qualified.truncate(base);
        self.kind_value(SymbolKind::Table {
            cv,
            modifiers,
            targets,
        })
    }

    pub(super) fn function(&mut self, code: u8) -> R<Step<'a>> {
        let index = code - b'A';
        let (access, class, thunk) = if index >= 24 {
            (None, FunctionClass::Global, false)
        } else {
            let access =
                [Access::Private, Access::Protected, Access::Public][usize::from(index / 8)];
            let (class, thunk) = match (index % 8) / 2 {
                0 => (FunctionClass::Member, false),
                1 => (FunctionClass::Static, false),
                2 => (FunctionClass::Virtual, false),
                _ => (FunctionClass::Virtual, true),
            };
            (Some(access), class, thunk)
        };
        let adjustment = if thunk {
            Some(Adjustment::Adjustor(self.signed()?))
        } else {
            None
        };
        let this = match class {
            FunctionClass::Member | FunctionClass::Virtual => Some(self.this_qualifiers()?),
            _ => None,
        };
        Ok(Step::Call(
            Goal::Signature(this),
            Frame::Function {
                access,
                class,
                adjustment,
            },
        ))
    }

    fn special_function(&mut self) -> R<Step<'a>> {
        let c = self.next()?;
        let access =
            |n: u8| [Access::Private, Access::Protected, Access::Public][usize::from(n / 2)];
        let adjustment = match c {
            b'0'..=b'5' => {
                let a = self.signed()?;
                let b = self.signed()?;
                (access(c - b'0'), Adjustment::Vtordisp(a, b))
            }
            b'R' => {
                let n = self.next()?.wrapping_sub(b'0');
                if n > 5 {
                    return Err(Error);
                }
                let a = self.signed()?;
                let b = self.signed()?;
                let c = self.signed()?;
                let d = self.signed()?;
                (access(n), Adjustment::VtordispEx(a, b, c, d))
            }
            b'B' => {
                let offset = self.unsigned()?;
                self.expect(b'A')?;
                let calling_convention = self.calling_convention()?;
                return self.kind_value(SymbolKind::VcallThunk {
                    offset,
                    calling_convention,
                });
            }
            _ => return Err(Error),
        };
        let this = self.this_qualifiers()?;
        Ok(Step::Call(
            Goal::Signature(Some(this)),
            Frame::Function {
                access: Some(adjustment.0),
                class: FunctionClass::Virtual,
                adjustment: Some(adjustment.1),
            },
        ))
    }
}
