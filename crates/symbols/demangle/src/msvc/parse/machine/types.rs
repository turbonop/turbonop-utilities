//! Types, and the signatures of functions.

use super::super::*;
use super::*;

impl<'a> Parser<'a> {
    /// Continues a type.
    pub(super) fn resume_type(&mut self, frame: Frame<'a>, v: Value<'a>) -> R<Step<'a>> {
        match frame {
            Frame::Qualify(cv) => {
                let ty = v.ty()?;
                Ok(Step::Done(Value::Type(self.qualified(cv, ty))))
            }
            Frame::ExplicitlyQualify(cv) => {
                let ty = v.ty()?;
                Ok(Step::Done(Value::Type(Type::ExplicitlyQualified(
                    cv,
                    self.alloc(ty),
                ))))
            }
            Frame::FunctionType => Ok(Step::Done(Value::Type(Type::Function(v.signature()?)))),
            Frame::Alias => Ok(Step::Done(Value::Type(Type::Alias(v.qualified()?)))),
            Frame::Tag(kind) => Ok(Step::Done(Value::Type(Type::Tag(kind, v.qualified()?)))),
            Frame::Enum(underlying) => Ok(Step::Done(Value::Type(Type::Enum {
                underlying,
                name: v.qualified()?,
            }))),
            Frame::CliArray {
                rank,
                modifiers,
                cv,
                own,
            } => {
                let element = v.ty()?;
                let array = Type::CliArray {
                    rank,
                    element: self.alloc(element),
                };
                Ok(Step::Done(Value::Type(Type::Pointer {
                    kind: Indirection::Handle,
                    cv: own,
                    modifiers,
                    pointee: self.alloc(self.qualified(cv, array)),
                })))
            }
            Frame::PointerToFunction {
                kind,
                own,
                modifiers,
            } => {
                let pointee = Type::Function(v.signature()?);
                Ok(Step::Done(Value::Type(Type::Pointer {
                    kind,
                    cv: own,
                    modifiers,
                    pointee: self.alloc(pointee),
                })))
            }
            Frame::MemberFunctionClass { own, modifiers } => {
                let class = v.qualified()?;
                let this = self.this_qualifiers()?;
                Ok(Step::Call(
                    Goal::Signature(Some(this)),
                    Frame::MemberFunction {
                        class,
                        own,
                        modifiers,
                    },
                ))
            }
            Frame::MemberFunction {
                class,
                own,
                modifiers,
            } => {
                let f = v.signature()?;
                Ok(Step::Done(Value::Type(Type::MemberPointer {
                    class,
                    cv: own,
                    modifiers,
                    pointee: self.alloc(Type::Function(f)),
                })))
            }
            Frame::PointerToArray {
                kind,
                own,
                modifiers,
                cv,
            } => {
                let Type::Array { dims, element } = v.ty()? else {
                    return Err(Error);
                };
                let pointee = Type::Array {
                    dims,
                    element: self.alloc(self.qualified(cv, *element)),
                };
                Ok(Step::Done(Value::Type(Type::Pointer {
                    kind,
                    cv: own,
                    modifiers,
                    pointee: self.alloc(pointee),
                })))
            }
            Frame::Pointee {
                kind,
                own,
                modifiers,
                cv,
            } => {
                let ty = v.ty()?;
                // A pointer's qualifiers are encoded twice: in this letter
                // and in the pointer's own.
                let pointee = if matches!(ty, Type::Pointer { .. } | Type::MemberPointer { .. }) {
                    ty
                } else {
                    self.qualified(cv, ty)
                };
                Ok(Step::Done(Value::Type(Type::Pointer {
                    kind,
                    cv: own,
                    modifiers,
                    pointee: self.alloc(pointee),
                })))
            }
            Frame::MemberDataClass { own, modifiers, cv } => Ok(Step::Call(
                Goal::DataType,
                Frame::MemberData {
                    class: v.qualified()?,
                    own,
                    modifiers,
                    cv,
                },
            )),
            Frame::MemberData {
                class,
                own,
                modifiers,
                cv,
            } => {
                let ty = v.ty()?;
                Ok(Step::Done(Value::Type(Type::MemberPointer {
                    class,
                    cv: own,
                    modifiers,
                    pointee: self.alloc(self.qualified(cv, ty)),
                })))
            }
            Frame::ArrayElement(dims) => {
                let element = v.ty()?;
                Ok(Step::Done(Value::Type(Type::Array {
                    dims,
                    element: self.alloc(element),
                })))
            }
            _ => Err(Error),
        }
    }

    /// Continues a function's signature.
    pub(super) fn resume_signature(&mut self, frame: Frame<'a>, v: Value<'a>) -> R<Step<'a>> {
        match frame {
            Frame::Returns { cc, this } => {
                let returns = self.alloc(v.ty()?);
                Ok(Step::Call(
                    Goal::Parameters,
                    Frame::Parameters {
                        cc,
                        this,
                        returns: Some(returns),
                    },
                ))
            }
            Frame::Parameters { cc, this, returns } => {
                let (params, variadic) = v.params()?;
                let f = self.arena.alloc(FunctionType {
                    calling_convention: cc,
                    returns: returns.copied(),
                    params,
                    variadic,
                    noexcept: false,
                    this,
                });
                Ok(Step::Call(Goal::ThrowSpec, Frame::ThrowSpec(f)))
            }
            Frame::ThrowSpec(f) => {
                f.noexcept = v.bool()?;
                Ok(Step::Done(Value::Signature(f)))
            }
            Frame::ThrownType => self.throw_spec_next(),
            Frame::Parameter {
                base,
                start,
                start_nodes,
            } => {
                let ty = v.ty()?;
                self.remember_type(start, start_nodes, &ty);
                self.scratch.types.push(ty);
                self.parameters_next(base)
            }
            _ => Err(Error),
        }
    }

    /// A type (from [`Self::start`]).
    pub(super) fn data_type(&mut self) -> R<Step<'a>> {
        let c = self.next()?;
        if let Some(b) = basic(c) {
            return Ok(Step::Done(Value::Type(Type::Builtin(b))));
        }
        match c {
            b'_' => {
                let c = self.next()?;
                Ok(Step::Done(Value::Type(Type::Builtin(
                    extended(c).ok_or(Error)?,
                ))))
            }
            b'T' | b'U' | b'V' | b'Y' => {
                let kind = match c {
                    b'T' => TagKind::Union,
                    b'U' => TagKind::Struct,
                    b'V' => TagKind::Class,
                    _ => TagKind::Cointerface,
                };
                Ok(Step::Call(Goal::QualifiedName, Frame::Tag(kind)))
            }
            b'W' => {
                let underlying = match self.next()? {
                    b'0' => "char",
                    b'1' => "unsigned char",
                    b'2' => "short",
                    b'3' => "unsigned short",
                    b'4' => "",
                    b'5' => "unsigned int",
                    b'6' => "long",
                    b'7' => "unsigned long",
                    _ => return Err(Error),
                };
                Ok(Step::Call(Goal::QualifiedName, Frame::Enum(underlying)))
            }
            b'P' | b'Q' | b'R' | b'S' => {
                let own = cv(c - b'P' + b'A')?;
                self.pointer(Indirection::Pointer, own)
            }
            b'A' => self.pointer(Indirection::Reference, CV_NONE),
            b'B' => self.pointer(Indirection::Reference, CV_VOLATILE),
            b'?' => {
                let cv = cv(self.next()?)?;
                Ok(Step::Call(Goal::DataType, Frame::Qualify(cv)))
            }
            b'$' => self.dollar_type(),
            _ => Err(Error),
        }
    }

    fn dollar_type(&mut self) -> R<Step<'a>> {
        self.expect(b'$')?;
        match self.next()? {
            b'Q' => self.pointer(Indirection::RvalueReference, CV_NONE),
            b'R' => self.pointer(Indirection::RvalueReference, CV_VOLATILE),
            b'C' => {
                let cv = cv(self.next()?)?;
                Ok(Step::Call(Goal::DataType, Frame::ExplicitlyQualify(cv)))
            }
            b'A' => match self.next()? {
                b'6' => Ok(Step::Call(Goal::Signature(None), Frame::FunctionType)),
                // `$$A8@@<this><signature>`: a member function's type, of
                // no class (`R __cdecl(params) const`, as an argument to
                // `std::function`-like templates).
                b'8' => {
                    self.expect(b'@')?;
                    self.expect(b'@')?;
                    let this = self.this_qualifiers()?;
                    Ok(Step::Call(Goal::Signature(Some(this)), Frame::FunctionType))
                }
                _ => Err(Error),
            },
            b'B' => {
                self.expect(b'Y')?;
                Ok(Step::Tail(Goal::Array))
            }
            b'T' => Ok(Step::Done(Value::Type(Type::Builtin(Builtin::Nullptr)))),
            b'Y' => Ok(Step::Call(Goal::QualifiedName, Frame::Alias)),
            _ => Err(Error),
        }
    }

    /// After the pointer's own letter: modifiers, then the pointee.
    pub(super) fn pointer(&mut self, kind: Indirection, own: Cv) -> R<Step<'a>> {
        // `$0<rank>`: a handle to a C++/CLI array.
        if self.eat_str("$0") {
            let rank = self.next()?;
            let rank = match rank {
                b'1'..=b'9' => rank - b'0',
                b'A'..=b'F' => rank - b'A' + 10,
                _ => return Err(Error),
            };
            let modifiers = self.modifiers();
            let cv = cv(self.next()?)?;
            return Ok(Step::Call(
                Goal::DataType,
                Frame::CliArray {
                    rank,
                    modifiers,
                    cv,
                    own,
                },
            ));
        }
        let mut kind = kind;
        let modifiers = self.modifiers();
        // C++/CLI handles (`$A`) and tracking references (`$C`).
        if self.eat_str("$A") {
            kind = Indirection::Handle;
        } else if self.eat_str("$C") {
            kind = Indirection::TrackingReference;
        }
        let modifiers = if modifiers == PointerModifiers::default() {
            self.modifiers()
        } else {
            modifiers
        };
        let c = self.next()?;
        // A boxed value type.
        self.eat_str("__Z");
        match c {
            b'6' => Ok(Step::Call(
                Goal::Signature(None),
                Frame::PointerToFunction {
                    kind,
                    own,
                    modifiers,
                },
            )),
            b'8' => Ok(Step::Call(
                Goal::QualifiedName,
                Frame::MemberFunctionClass { own, modifiers },
            )),
            b'A'..=b'D' => {
                let cv = cv(c)?;
                let goal = if self.eat(b'Y') {
                    (
                        Goal::Array,
                        Frame::PointerToArray {
                            kind,
                            own,
                            modifiers,
                            cv,
                        },
                    )
                } else {
                    (
                        Goal::DataType,
                        Frame::Pointee {
                            kind,
                            own,
                            modifiers,
                            cv,
                        },
                    )
                };
                Ok(Step::Call(goal.0, goal.1))
            }
            b'Q'..=b'T' => {
                let cv = cv(c - b'Q' + b'A')?;
                Ok(Step::Call(
                    Goal::QualifiedName,
                    Frame::MemberDataClass { own, modifiers, cv },
                ))
            }
            _ => Err(Error),
        }
    }

    /// After `Y`: the dimension count and dimensions.
    pub(super) fn dims(&mut self) -> R<&'a [u64]> {
        let count = self.unsigned()?;
        if count > 64 {
            return Err(Error);
        }
        let base = self.scratch.dims.len();
        let mut result = Ok(());
        for _ in 0..count {
            match self.unsigned() {
                Ok(v) => self.scratch.dims.push(v),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        let dims = self.alloc_slice(&self.scratch.dims[base..]);
        self.scratch.dims.truncate(base);
        result.map(|()| dims)
    }

    /// The rest of a throw specification after `Z` and `_E`: types up to
    /// `@` (none of them `noexcept`).
    pub(super) fn throw_spec_next(&mut self) -> R<Step<'a>> {
        if self.eat(b'@') {
            return Ok(Step::Done(Value::Bool(false)));
        }
        Ok(Step::Call(Goal::DataType, Frame::ThrownType))
    }

    /// The parameters (pushed on `scratch.types` from `base`), up to `@`,
    /// or `Z` for `...`.
    pub(super) fn parameters_next(&mut self, base: usize) -> R<Step<'a>> {
        loop {
            match self.peek().ok_or(Error)? {
                c @ (b'@' | b'Z') => {
                    self.pos += 1;
                    let params = self.alloc_slice(&self.scratch.types[base..]);
                    self.scratch.types.truncate(base);
                    return Ok(Step::Done(Value::Params(params, c == b'Z')));
                }
                c if c.is_ascii_digit() => {
                    self.pos += 1;
                    let ty = self.type_ref(c - b'0')?;
                    self.scratch.types.push(ty);
                }
                _ => {
                    let (start, start_nodes) = (self.pos, self.nodes);
                    // (Leaves are taken here, not by `run`.)
                    if let Some(ty) = self.leaf(Goal::DataType) {
                        let ty = ty?.ty()?;
                        self.remember_type(start, start_nodes, &ty);
                        self.scratch.types.push(ty);
                        continue;
                    }
                    let frame = Frame::Parameter {
                        base,
                        start,
                        start_nodes,
                    };
                    return Ok(Step::Call(Goal::DataType, frame));
                }
            }
        }
    }
}
