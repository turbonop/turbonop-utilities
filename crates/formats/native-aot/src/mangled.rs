//! What the compiler calls types in the symbols it gives its object file:
//! the assembly's name and the type's, with every character that C hasn't in
//! an identifier made an underscore.

use crate::names::{TypeIdentity, primitive};

/// How the compiler calls the type declared as `identity`, as its symbols
/// have it: `S_P_CoreLib_System_Collections_Generic_List_1`, `Int32`. (More
/// than one type can be called so: each but the first has a number after
/// it.)
pub fn mangled_type(identity: &TypeIdentity) -> String {
    let short = primitive(&identity.assembly, &identity.name).and_then(|p| {
        Some(match p {
            "bool" => "Bool",
            "char" => "Char",
            "int8" => "Int8",
            "uint8" => "UInt8",
            "int16" => "Int16",
            "uint16" => "UInt16",
            "int32" => "Int32",
            "uint32" => "UInt32",
            "int64" => "Int64",
            "uint64" => "UInt64",
            "native int" => "IntPtr",
            "native uint" => "UIntPtr",
            "float32" => "Single",
            "float64" => "Double",
            "string" => "String",
            "object" => "Object",
            _ => return None,
        })
    });
    if let Some(short) = short {
        return short.into();
    }
    let mut out = String::new();
    match identity.assembly.strip_prefix("System.Private.") {
        Some(rest) => sanitize("S.P.", rest, &mut out),
        None => sanitize("", &identity.assembly, &mut out),
    }
    out.push('_');
    sanitize("", &identity.name, &mut out);
    out
}

/// Adds `first` and `rest`, one name, to `out` as an identifier.
fn sanitize(first: &str, rest: &str, out: &mut String) {
    let name = first.encode_utf16().chain(rest.encode_utf16());
    for (i, unit) in name.enumerate() {
        match u8::try_from(unit) {
            Ok(b) if b.is_ascii_alphabetic() => out.push(char::from(b)),
            Ok(b) if b.is_ascii_digit() => {
                if i == 0 {
                    out.push('_');
                }
                out.push(char::from(b));
            }
            _ => out.push('_'),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types() {
        let mangled = |assembly: &str, name: &str| {
            mangled_type(&TypeIdentity {
                assembly: assembly.into(),
                namespace: String::new(),
                name: name.into(),
            })
        };
        assert_eq!(
            mangled("System.Private.CoreLib", "System.Text.Encoding/Decoder`1"),
            "S_P_CoreLib_System_Text_Encoding_Decoder_1"
        );
        assert_eq!(mangled("System.Private.CoreLib", "System.Byte"), "UInt8");
        assert_eq!(mangled("App", "System.Byte"), "App_System_Byte");
        assert_eq!(mangled("7z", "<>c"), "_7z___c");
    }
}
