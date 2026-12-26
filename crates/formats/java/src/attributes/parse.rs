//! Reading attributes, by name.

use super::*;

/// Where attributes are: what may hold what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Context {
    /// A class, field, method, or record component.
    Member,
    /// A Code attribute (whose attributes hold no Code).
    Code,
}

/// The attributes table at `c` (its count, then each).
pub(crate) fn parse_attributes<'d>(
    c: &mut Cursor<'d>,
    cp: &ConstantPool<'d>,
    context: Context,
    depth: usize,
) -> Result<Vec<Attribute<'d>>> {
    let n = c.count16(6, "attributes")?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let offset = c.offset();
        let name_index = c.u16("attribute name")?;
        let len = c.u32("attribute length")? as usize;
        let data_offset = c.offset();
        let data = c.bytes(len, "attribute data")?;
        let value = match cp.utf8_bytes(name_index) {
            Ok(name) => parse_value(name, data, data_offset, cp, context, depth)
                .unwrap_or_else(AttributeValue::Malformed),
            Err(e) => AttributeValue::Malformed(e),
        };
        out.push(Attribute {
            name_index,
            offset,
            data,
            value,
        });
    }
    Ok(out)
}

/// The value of the attribute `name`, whose data is `data`.
fn parse_value<'d>(
    name: &[u8],
    data: &'d [u8],
    base: u64,
    cp: &ConstantPool<'d>,
    context: Context,
    depth: usize,
) -> Result<AttributeValue<'d>> {
    let mut c = Cursor::with_base(data, base);
    let v = match name {
        b"ConstantValue" => {
            return Ok(AttributeValue::ConstantValue(u16_only(
                data,
                base,
                "ConstantValue",
            )?));
        }
        b"Code" => AttributeValue::Code(code(&mut c, cp, context, depth)?),
        b"StackMapTable" => AttributeValue::StackMapTable(parse_stack_map_table(&mut c)?),
        b"Exceptions" => AttributeValue::Exceptions(c.u16_table("Exceptions")?),
        b"InnerClasses" => AttributeValue::InnerClasses(inner_classes(&mut c)?),
        b"EnclosingMethod" => AttributeValue::EnclosingMethod {
            class: c.u16("EnclosingMethod")?,
            method: c.u16("EnclosingMethod")?,
        },
        b"Synthetic" => {
            empty(data, base, "Synthetic")?;
            return Ok(AttributeValue::Synthetic);
        }
        b"Signature" => {
            return Ok(AttributeValue::Signature(u16_only(
                data,
                base,
                "Signature",
            )?));
        }
        b"SourceFile" => {
            return Ok(AttributeValue::SourceFile(u16_only(
                data,
                base,
                "SourceFile",
            )?));
        }
        b"SourceDebugExtension" => return Ok(AttributeValue::SourceDebugExtension(data)),
        b"LineNumberTable" => AttributeValue::LineNumberTable(line_numbers(&mut c)?),
        b"LocalVariableTable" => AttributeValue::LocalVariableTable(local_variables(&mut c)?),
        b"LocalVariableTypeTable" => {
            AttributeValue::LocalVariableTypeTable(local_variables(&mut c)?)
        }
        b"Deprecated" => {
            empty(data, base, "Deprecated")?;
            return Ok(AttributeValue::Deprecated);
        }
        b"RuntimeVisibleAnnotations" => {
            AttributeValue::RuntimeVisibleAnnotations(parse_annotations(&mut c)?)
        }
        b"RuntimeInvisibleAnnotations" => {
            AttributeValue::RuntimeInvisibleAnnotations(parse_annotations(&mut c)?)
        }
        b"RuntimeVisibleParameterAnnotations" => {
            AttributeValue::RuntimeVisibleParameterAnnotations(parse_parameter_annotations(&mut c)?)
        }
        b"RuntimeInvisibleParameterAnnotations" => {
            AttributeValue::RuntimeInvisibleParameterAnnotations(parse_parameter_annotations(
                &mut c,
            )?)
        }
        b"RuntimeVisibleTypeAnnotations" => {
            AttributeValue::RuntimeVisibleTypeAnnotations(parse_type_annotations(&mut c)?)
        }
        b"RuntimeInvisibleTypeAnnotations" => {
            AttributeValue::RuntimeInvisibleTypeAnnotations(parse_type_annotations(&mut c)?)
        }
        b"AnnotationDefault" => AttributeValue::AnnotationDefault(parse_element_value(&mut c, 0)?),
        b"BootstrapMethods" => AttributeValue::BootstrapMethods(bootstrap_methods(&mut c)?),
        b"MethodParameters" => AttributeValue::MethodParameters(method_parameters(&mut c)?),
        b"Module" => AttributeValue::Module(module(&mut c)?),
        b"ModulePackages" => AttributeValue::ModulePackages(c.u16_table("ModulePackages")?),
        b"ModuleMainClass" => {
            return Ok(AttributeValue::ModuleMainClass(u16_only(
                data,
                base,
                "ModuleMainClass",
            )?));
        }
        b"NestHost" => return Ok(AttributeValue::NestHost(u16_only(data, base, "NestHost")?)),
        b"NestMembers" => AttributeValue::NestMembers(c.u16_table("NestMembers")?),
        b"Record" => AttributeValue::Record(record(&mut c, cp, depth)?),
        b"PermittedSubclasses" => {
            AttributeValue::PermittedSubclasses(c.u16_table("PermittedSubclasses")?)
        }
        b"ModuleHashes" => {
            let algorithm = c.u16("ModuleHashes")?;
            let n = c.count16(4, "ModuleHashes")?;
            let mut hashes = Vec::with_capacity(n);
            for _ in 0..n {
                let m = c.u16("ModuleHashes")?;
                let len = usize::from(c.u16("ModuleHashes")?);
                hashes.push((m, c.bytes(len, "ModuleHashes")?));
            }
            AttributeValue::ModuleHashes { algorithm, hashes }
        }
        b"ModuleTarget" => {
            return Ok(AttributeValue::ModuleTarget(u16_only(
                data,
                base,
                "ModuleTarget",
            )?));
        }
        b"ModuleResolution" => {
            return Ok(AttributeValue::ModuleResolution(u16_only(
                data,
                base,
                "ModuleResolution",
            )?));
        }
        b"CharacterRangeTable" => AttributeValue::CharacterRangeTable(character_ranges(&mut c)?),
        b"SourceID" => return Ok(AttributeValue::SourceId(u16_only(data, base, "SourceID")?)),
        b"CompilationID" => {
            return Ok(AttributeValue::CompilationId(u16_only(
                data,
                base,
                "CompilationID",
            )?));
        }
        _ => return Ok(AttributeValue::Unknown),
    };
    c.finish("attribute's data longer than its contents")?;
    Ok(v)
}

/// A method's code: its limits, instructions, handlers, and attributes.
fn code<'d>(
    c: &mut Cursor<'d>,
    cp: &ConstantPool<'d>,
    context: Context,
    depth: usize,
) -> Result<Code<'d>> {
    if context == Context::Code {
        return Err(c.error(ErrorKind::Malformed, "Code attribute in a Code attribute"));
    }
    let max_stack = c.u16("max_stack")?;
    let max_locals = c.u16("max_locals")?;
    let len = c.u32("code_length")? as usize;
    let code_offset = c.offset();
    let code = c.bytes(len, "code")?;
    let n = c.count16(8, "exception table")?;
    let what = "exception table";
    let mut exception_table = Vec::with_capacity(n);
    for _ in 0..n {
        exception_table.push(ExceptionHandler {
            start_pc: c.u16(what)?,
            end_pc: c.u16(what)?,
            handler_pc: c.u16(what)?,
            catch_type: c.u16(what)?,
        });
    }
    let attributes = parse_attributes(c, cp, Context::Code, depth + 1)?;
    Ok(Code {
        max_stack,
        max_locals,
        code,
        code_offset,
        exception_table,
        attributes,
    })
}

/// The classes declared in, or enclosing, this one.
fn inner_classes(c: &mut Cursor<'_>) -> Result<Vec<InnerClass>> {
    let n = c.count16(8, "InnerClasses")?;
    let what = "InnerClasses";
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(InnerClass {
            inner_class: c.u16(what)?,
            outer_class: c.u16(what)?,
            inner_name: c.u16(what)?,
            flags: c.u16(what)?,
        });
    }
    Ok(v)
}

/// The source line of each run of code.
fn line_numbers(c: &mut Cursor<'_>) -> Result<Vec<LineNumber>> {
    let n = c.count16(4, "LineNumberTable")?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(LineNumber {
            start_pc: c.u16("LineNumberTable")?,
            line: c.u16("LineNumberTable")?,
        });
    }
    Ok(v)
}

/// The bootstrap methods, with their arguments.
fn bootstrap_methods(c: &mut Cursor<'_>) -> Result<Vec<BootstrapMethod>> {
    let n = c.count16(4, "BootstrapMethods")?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(BootstrapMethod {
            method_ref: c.u16("BootstrapMethods")?,
            arguments: c.u16_table("BootstrapMethods")?,
        });
    }
    Ok(v)
}

/// The parameters' names and flags.
fn method_parameters(c: &mut Cursor<'_>) -> Result<Vec<MethodParameter>> {
    let n = usize::from(c.u8("MethodParameters")?);
    c.check_count(n, 4, "MethodParameters")?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(MethodParameter {
            name: c.u16("MethodParameters")?,
            flags: c.u16("MethodParameters")?,
        });
    }
    Ok(v)
}

/// A module's declaration.
fn module(c: &mut Cursor<'_>) -> Result<Module> {
    let what = "Module";
    let name = c.u16(what)?;
    let flags = c.u16(what)?;
    let version = c.u16(what)?;
    let n = c.count16(6, "requires")?;
    let mut requires = Vec::with_capacity(n);
    for _ in 0..n {
        requires.push(Requires {
            module: c.u16(what)?,
            flags: c.u16(what)?,
            version: c.u16(what)?,
        });
    }
    let exports_ = exports(c)?;
    let opens = exports(c)?;
    let uses = c.u16_table("uses")?;
    let n = c.count16(4, "provides")?;
    let mut provides = Vec::with_capacity(n);
    for _ in 0..n {
        provides.push(Provides {
            service: c.u16(what)?,
            with: c.u16_table("provides")?,
        });
    }
    Ok(Module {
        name,
        flags,
        version,
        requires,
        exports: exports_,
        opens,
        uses,
        provides,
    })
}

/// A record's components.
fn record<'d>(
    c: &mut Cursor<'d>,
    cp: &ConstantPool<'d>,
    depth: usize,
) -> Result<Vec<RecordComponent<'d>>> {
    if depth > 0 {
        return Err(c.error(
            ErrorKind::Malformed,
            "Record attribute in a record component",
        ));
    }
    let n = c.count16(6, "Record")?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let name = c.u16("record component")?;
        let descriptor = c.u16("record component")?;
        let attributes = parse_attributes(c, cp, Context::Member, depth + 1)?;
        v.push(RecordComponent {
            name,
            descriptor,
            attributes,
        });
    }
    Ok(v)
}

/// The source range of each run of code.
fn character_ranges(c: &mut Cursor<'_>) -> Result<Vec<CharacterRange>> {
    let n = c.count16(14, "CharacterRangeTable")?;
    let what = "CharacterRangeTable";
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(CharacterRange {
            start_pc: c.u16(what)?,
            end_pc: c.u16(what)?,
            character_range_start: c.u32(what)?,
            character_range_end: c.u32(what)?,
            flags: c.u16(what)?,
        });
    }
    Ok(v)
}

fn u16_only(data: &[u8], base: u64, what: &'static str) -> Result<u16> {
    let mut c = Cursor::with_base(data, base);
    let v = c.u16(what)?;
    c.finish(what)?;
    Ok(v)
}

fn empty(data: &[u8], base: u64, what: &'static str) -> Result<()> {
    Cursor::with_base(data, base).finish(what)
}

fn local_variables(c: &mut Cursor<'_>) -> Result<Vec<LocalVariable>> {
    let n = c.count16(10, "local variables")?;
    let what = "local variable";
    (0..n)
        .map(|_| {
            Ok(LocalVariable {
                start_pc: c.u16(what)?,
                length: c.u16(what)?,
                name: c.u16(what)?,
                descriptor: c.u16(what)?,
                index: c.u16(what)?,
            })
        })
        .collect()
}

fn exports(c: &mut Cursor<'_>) -> Result<Vec<Exports>> {
    let n = c.count16(6, "exports")?;
    let what = "exports";
    (0..n)
        .map(|_| {
            Ok(Exports {
                package: c.u16(what)?,
                flags: c.u16(what)?,
                to: c.u16_table(what)?,
            })
        })
        .collect()
}
