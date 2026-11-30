use super::*;

#[test]
fn patterns() {
    let d = parse(".myinit$*:initializers,.mydata:data,.big*:DATA").unwrap();
    assert_eq!(d.len(), 3);
    let s = Sections::new(&d);
    for name in [&b".myinit$a"[..], b".myinit$m", b".myinit$z", b".myinit$"] {
        assert_eq!(s.kind(name), Some(SectionKind::Initializers), "{name:?}");
    }
    assert_eq!(s.kind(b".mydata"), Some(SectionKind::Data));
    // Exact: nothing more, nothing less.
    assert_eq!(s.kind(b".mydata$a"), None);
    assert_eq!(s.kind(b".mydat"), None);
    // Case-sensitive, as the linkers are.
    assert_eq!(s.kind(b".MYINIT$a"), None);
    assert_eq!(s.kind(b".MyData"), None);
    assert_eq!(s.kind(b".myinit"), None);
    // A long name, as a string table holds it.
    assert_eq!(
        s.kind(b".big_section_name_longer_than_eight_bytes"),
        Some(SectionKind::Data)
    );
    assert_eq!(Sections::NONE.kind(b".mydata"), None);
    assert!(Sections::NONE.is_empty());
}

#[test]
fn the_last_match_decides() {
    let d = parse(".x*:data,.x$a:initializers").unwrap();
    let s = Sections::new(&d);
    assert_eq!(s.kind(b".x$a"), Some(SectionKind::Initializers));
    assert_eq!(s.kind(b".x$b"), Some(SectionKind::Data));
    let d = parse(".x$a:initializers,.x*:data").unwrap();
    assert_eq!(Sections::new(&d).kind(b".x$a"), Some(SectionKind::Data));
}

#[test]
fn errors() {
    for bad in [
        "",
        ".x",
        ".x:code",
        ":data",
        "*:data",
        ".a*b:data",
        ".a**:data",
        ".x:data,",
        ".x:data,,.y:data",
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn shown_as_written() {
    let d = parse(".myinit$*:Initializers,a:b:data").unwrap();
    assert_eq!(d[0].to_string(), ".myinit$*:initializers");
    // (The kind is after the last colon.)
    assert_eq!(d[1].name, b"a:b");
    assert_eq!(d[1].to_string(), "a:b:data");
}
