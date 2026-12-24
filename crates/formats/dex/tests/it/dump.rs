//! Dumps, compared.

/// Where `ours` first differs from `theirs`: the line, both versions, and
/// some context.
pub fn first_difference(ours: &[u8], theirs: &[u8]) -> Option<String> {
    let a: Vec<&[u8]> = ours.split(|&b| b == b'\n').collect();
    let b: Vec<&[u8]> = theirs.split(|&b| b == b'\n').collect();
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        if x != y {
            let show = |l: Option<&&[u8]>| {
                l.map_or("<end>".to_string(), |l| {
                    String::from_utf8_lossy(l).into_owned()
                })
            };
            let context: Vec<String> = b[i.saturating_sub(5)..i.min(b.len())]
                .iter()
                .map(|l| String::from_utf8_lossy(l).into_owned())
                .collect();
            return Some(format!(
                "line {}:\n ours:   {}\n theirs: {}\n after:\n{}",
                i + 1,
                show(x),
                show(y),
                context.join("\n")
            ));
        }
    }
    None
}
