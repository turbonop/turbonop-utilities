//! The integration tests, as one binary.

use turbonop_global_alloc as _;

mod hostile;
mod oracle;
mod sdk;

fn testdata(name: &str) -> std::path::PathBuf {
    std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/android"
    ))
    .join(name)
}

/// A line of `aapt2`'s, less what it writes unlike the source: a network
/// code as a bare number, a negative length as a positive one (its 24 bits
/// taken without their sign), and a zero in scientific notation.
fn corrected(line: &str) -> String {
    let mut line = line.replace("0.000000e+00", "0");
    if let Some((before, rest)) = line.split_once("-mnc") {
        let end = rest.find(|c: char| !c.is_ascii_digit());
        let (code, after) = rest.split_at(end.unwrap_or(rest.len()));
        let code = code.parse().unwrap_or(0) % 0xFFFF;
        line = format!("{before}-mnc{code:02}{after}");
    }
    let number = line.rfind(['=', ' ']).map(|at| line.split_at(at + 1));
    if let Some((before, value)) = number
        && let Some((number, unit)) = value.split_once(".000000")
        && let Ok(n) = number.parse::<i32>()
        && n >= 1 << 23
    {
        line = format!("{before}{}.000000{unit}", n - (1 << 24));
    }
    line
}
