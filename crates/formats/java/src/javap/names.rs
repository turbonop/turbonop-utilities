//! Names, strings, and numbers, as javap shows them.

use super::*;

/// Java's `Float.toString` (JDK 19's shortest-decimal algorithm, which
/// Rust's formatting shares).
pub fn java_float(v: f32) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    java_decimal(&format!("{v:e}"), &format!("{v:.1e}"), f64::from(v.abs()))
}

/// Java's `Double.toString`.
pub fn java_double(v: f64) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    java_decimal(&format!("{v:e}"), &format!("{v:.1e}"), v.abs())
}

/// Rust's shortest `{:e}` form (`-1.2345e-5`) as Java writes it: plain
/// from 10^-3 to 10^7, else computerized scientific notation (`1.0E10`).
/// Java writes two digits at least, and when the shortest has one, the
/// two closest to the value (`4.9E-324`, not `5.0E-324`): `two` is the
/// value to two digits (`{:.1e}`).
pub(super) fn java_decimal(shortest: &str, two: &str, abs: f64) -> String {
    let e = if shortest
        .split_once('e')
        .map_or(shortest, |(m, _)| m)
        .chars()
        .filter(char::is_ascii_digit)
        .count()
        == 1
    {
        two
    } else {
        shortest
    };
    let (neg, e) = e.strip_prefix('-').map_or((false, e), |r| (true, r));
    let (mantissa, exp) = e.split_once('e').unwrap_or((e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let mut digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    if abs == 0.0 {
        s.push_str("0.0");
    } else if (1e-3..1e7).contains(&abs) {
        let point = exp + 1;
        if point <= 0 {
            s.push_str("0.");
            for _ in 0..-point {
                s.push('0');
            }
            s.push_str(&digits);
        } else {
            let p = point as usize;
            if p >= digits.len() {
                s.push_str(&digits);
                for _ in digits.len()..p {
                    s.push('0');
                }
                s.push_str(".0");
            } else {
                s.push_str(&digits[..p]);
                s.push('.');
                s.push_str(&digits[p..]);
            }
        }
    } else {
        s.push_str(&digits[..1]);
        s.push('.');
        if digits.len() > 1 {
            s.push_str(&digits[1..]);
        } else {
            s.push('0');
        }
        let _ = write!(s, "E{exp}");
    }
    s
}

/// A Utf8 constant as javap writes it: escapes for `\t \n \r \b \f " ' \`
/// and `\uXXXX` for other control characters.
pub fn escape_utf8(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

pub(super) fn is_java_identifier_start(c: char) -> bool {
    c.is_alphabetic() || c == '$' || c == '_'
}

pub(super) fn is_java_identifier_part(c: char) -> bool {
    is_java_identifier_start(c)
        || c.is_numeric()
        // (Characters Java's identifiers ignore.)
        || matches!(u32::from(c), 0..=8 | 0x0E..=0x1B | 0x7F..=0x9F)
}

/// A name as javap's constant writer checks it: quoted (with `\ " n t`
/// escaped) unless it's identifiers separated by `/`.
pub(super) fn check_name(name: &str) -> String {
    if name.is_empty() {
        return "\"\"".into();
    }
    let mut prev = '/';
    for c in name.chars() {
        if (prev == '/' && !is_java_identifier_start(c))
            || (c != '/' && !is_java_identifier_part(c))
        {
            let mut s = String::from("\"");
            for c in name.chars() {
                match c {
                    '\\' => s.push_str("\\\\"),
                    '"' => s.push_str("\\\""),
                    '\n' => s.push_str("\\n"),
                    '\t' => s.push_str("\\t"),
                    c => s.push(c),
                }
            }
            s.push('"');
            return s;
        }
        prev = c;
    }
    name.into()
}

/// A type as javap's signature types write themselves: with the internal
/// names' slashes.
pub(super) fn raw_type(t: &Type<'_>) -> String {
    t.to_string_internal()
}

impl Type<'_> {
    fn to_string_internal(&self) -> String {
        match self {
            Type::Primitive(p) => p.name().to_string(),
            Type::Variable(v) => (*v).to_string(),
            Type::Array(t) => format!("{}[]", t.to_string_internal()),
            Type::Class(c) => {
                // Only the separators differ from Display's.
                let mut s = String::new();
                let mut cur = Some(c);
                let mut parts = Vec::new();
                while let Some(x) = cur {
                    parts.push(x);
                    cur = x.outer.as_deref();
                }
                for (i, x) in parts.iter().rev().enumerate() {
                    if i > 0 {
                        s.push('.');
                    }
                    s.push_str(x.name);
                    if !x.args.is_empty() {
                        let list: Vec<String> = x.args.iter().map(ToString::to_string).collect();
                        let _ = write!(s, "<{}>", list.join(", "));
                    }
                }
                s
            }
        }
    }
}
