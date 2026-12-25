//! The names by which native libraries define Java's `native` methods: the
//! Java Native Interface's, "Resolving Native Method Names".

/// The names that a native library exports `method` of `class` by (`a/b/C`),
/// whose descriptor is `descriptor`: the short one, and the long one, which
/// overloaded native methods need: `Java_a_b_C_f`, `Java_a_b_C_f__I`.
///
/// A library may give the virtual machine a method's address under any name
/// instead (`RegisterNatives`).
pub fn native_names(class: &str, method: &str, descriptor: &str) -> [String; 2] {
    let short = format!("Java_{}_{}", escaped(class), escaped(method));
    let arguments = descriptor
        .strip_prefix('(')
        .and_then(|d| d.split_once(')'))
        .map_or("", |(arguments, _)| arguments);
    let long = format!("{short}__{}", escaped(arguments));
    [short, long]
}

/// `name` in the letters that a symbol may have.
fn escaped(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for unit in name.encode_utf16() {
        match u8::try_from(unit) {
            Ok(b'/' | b'.') => out.push('_'),
            Ok(b'_') => out.push_str("_1"),
            Ok(b';') => out.push_str("_2"),
            Ok(b'[') => out.push_str("_3"),
            Ok(b) if b.is_ascii_alphanumeric() => out.push(char::from(b)),
            _ => {
                out.push_str("_0");
                out.push_str(&format!("{unit:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::native_names;

    /// The specification's own examples, and `javac -h`'s.
    #[test]
    fn names_as_the_specification_has_them() {
        let [short, long] = native_names("p/q/r/A", "f", "(ILjava/lang/String;)D");
        assert_eq!(short, "Java_p_q_r_A_f");
        assert_eq!(long, "Java_p_q_r_A_f__ILjava_lang_String_2");
        let [short, long] = native_names("a_b/C$D", "\u{e9}t\u{e9}", "([I[[Z)V");
        assert_eq!(short, "Java_a_1b_C_00024D__000e9t_000e9");
        assert_eq!(long, format!("{short}___3I_3_3Z"));
    }
}
