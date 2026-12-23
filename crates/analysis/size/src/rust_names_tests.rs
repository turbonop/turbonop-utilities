use super::*;

fn of(raw: &str) -> Instantiation {
    instantiation(raw).unwrap_or_else(|| panic!("{raw}"))
}

#[test]
fn one_function_whatever_its_arguments() {
    let bytes = of("_RINvCs1_7sorting4sorthECs2_4shop");
    let words = of("_RINvCs1_7sorting4sortmECs3_7pricing");
    assert_eq!(bytes.function, "sorting[3]::vsort#0");
    assert_eq!(bytes.function, words.function);
    assert_eq!(bytes.generic, Generic::Yes);
    assert_eq!(bytes.by, Some(("shop".to_string(), 4)));
    assert_eq!(words.by, Some(("pricing".to_string(), 5)));
    // Another version of the crate: another function.
    assert_ne!(
        of("_RINvCs4_7sorting4sorthECs2_4shop").function,
        bytes.function
    );
    // LLVM's suffix, and Mach-O's underscore.
    assert_eq!(of("_RINvCs1_7sorting4sorthECs2_4shop.llvm.123"), bytes);
    assert_eq!(of("__RINvCs1_7sorting4sorthECs2_4shop"), bytes);
}

/// The instantiating crate can be a back reference to where it was named.
#[test]
fn back_references() {
    let i = of("_RINvCs1_7sorting4sortNtCs2_4shop4ItemEBl_");
    assert_eq!(i.by, Some(("shop".to_string(), 4)), "{i:?}");
}

#[test]
fn whether_generic() {
    // Not instantiated by anybody.
    assert_eq!(of("_RNvCs_4shop4main").generic, Generic::No);
    // `impl Item { fn new }` at home; one compiled where it is used.
    assert_eq!(of("_RNvMCs_4shopNtB2_4Item3new").generic, Generic::No);
    assert_eq!(
        of("_RNvMCs_4shopNtB2_4Item3newCs0_3app").generic,
        Generic::Unsaid
    );
    // `#[inline]`, in no impl.
    assert_eq!(of("_RNvCs_4shop4sizeCs0_3app").generic, Generic::No);
    // A trait's own method.
    assert_eq!(
        of("_RNvYNtCs_4shop4ItemNtCs1_5named5Named4nameB4_").generic,
        Generic::Yes
    );
    // A lifetime is no argument.
    assert_eq!(of("_RINvCs_4shop4mainL_E").generic, Generic::No);
}

#[test]
fn types_and_constants_are_skipped() {
    for arguments in [
        "h",
        "Ahj8_",
        "ASmj8_",
        "RSh",
        "RL_Sh",
        "TmmE",
        "FmmEu",
        "FUKCmEu",
        "FK6systemEu",
        "DNtCs_4core4SendEL_",
        "DINtCs_4core2FnTmEEp6OutputmEL_",
        "Kj10_",
        "Kin5_",
        "Kb1_",
        "Kp",
        "KRe616263_",
        "KVNtCs_4core4SomeTj1_E",
        "KVNtCs_4core4NoneU",
        "KVNtCs_4core1SS1aj1_E",
        "KAj1_j2_E",
    ] {
        let raw = format!("_RINvCs1_7sorting4sort{arguments}ECs2_4shop");
        let i = of(&raw);
        assert_eq!(i.function, "sorting[3]::vsort#0", "{raw}");
    }
}

#[test]
fn what_isnt_a_name() {
    let nested = format!("_RINvC1a1b{}E", "S".repeat(100_000));
    let paths = format!("_R{}", "Nv".repeat(100_000));
    // Each reference to the one before, twice: exponential, if followed.
    let mut bomb = String::from("_RINvC1a1bTmmE");
    for _ in 0..60 {
        let at = bomb.len() - 6;
        bomb.push_str(&format!("TB{at}_B{at}_E"));
    }
    for raw in [
        "",
        "_R",
        "__R",
        "_RC",
        "_RB_",
        "_RNvB_1a",
        "_RC5a",
        "_RNvC1a1bX",
        "_RCé",
        "_RC1é",
        "_RCszzzzzzzzzzzzzzzzzzz_1a",
        "_RINvC1a1b",
        "_ZN1a1bE",
        &nested,
        &paths,
        &bomb,
    ] {
        assert_eq!(instantiation(raw), None, "{}", &raw[..raw.len().min(40)]);
    }
}

#[test]
fn names_without_arguments() {
    for (name, without) in [
        ("sorting::sort::<u8>", "sorting::sort<_>"),
        ("sorting::sort<u32>(&mut [u32])", "sorting::sort<_>"),
        (
            "<alloc::vec::Vec<u8> as core::iter::Extend<&u8>>::extend::<fn(u8) -> u8>",
            "<alloc::vec::Vec<_> as core::iter::Extend<_>>::extend<_>",
        ),
        (
            "<(u8, u8) as core::fmt::Debug>::fmt",
            "<(u8, u8) as core::fmt::Debug>::fmt",
        ),
        (
            "core::fmt::impl$80::fmt<enum2$<core::option::Option<u8> > >(u8**)",
            "core::fmt::impl$80::fmt<_>",
        ),
        (
            "shop::main::{closure#0}<()>()",
            "shop::main::{closure#0}<_>",
        ),
        ("shop::main", "shop::main"),
        (
            "core::fmt::num::<impl core::fmt::Debug for u8>::fmt",
            "core::fmt::num::<impl core::fmt::Debug for u8>::fmt",
        ),
        ("a<b", "a<_"),
        ("", ""),
        (">>>", ">>>"),
    ] {
        assert_eq!(without_arguments(name), without, "{name}");
    }
    assert!(has_arguments("sorting::sort<u32>(&mut [u32])"));
    assert!(!has_arguments("shop::total(alloc::vec::Vec<u8>)"));
}

#[test]
fn names_without_parameters() {
    for (name, without) in [
        ("sorting::sort<u32>(&mut [u32])", "sorting::sort<u32>"),
        ("a::f<fn(u8) -> u8>(u8)", "a::f<fn(u8) -> u8>"),
        ("<(u8, u8) as a::T>::f", "<(u8, u8) as a::T>::f"),
        ("(", "("),
        ("", ""),
    ] {
        assert_eq!(without_parameters(name), without);
    }
}

#[test]
fn items_without_names() {
    for (name, shown) in [
        (
            "shop::checkout::async_fn_env$0",
            "shop::checkout::{async_fn_env#0}",
        ),
        (
            "core::fmt::impl$80::fmt<ref$<str$> >",
            "core::fmt::{impl#80}::fmt<ref$<str$> >",
        ),
        ("closure$12", "{closure#12}"),
        ("$1$2$", "$1$2$"),
        ("", ""),
    ] {
        assert_eq!(unnamed_items(name), shown);
    }
}

#[test]
fn what_names_have_in_common() {
    let common = |names: &[&str]| in_common(names.iter().copied());
    assert_eq!(common(&["a::b"]), "a::b");
    assert_eq!(common(&["a::b", "a::b"]), "a::b");
    assert_eq!(
        common(&["<&u8 as core::Debug>::fmt", "<&u32 as core::Debug>::fmt"]),
        "<&_ as core::Debug>::fmt"
    );
    assert_eq!(
        common(&[
            "<&a::Bc as T>::f",
            "<&a::Dc as T>::f",
            "<&x::y::Zc as T>::f"
        ]),
        "<&_ as T>::f"
    );
    assert_eq!(common(&["", "x"]), "_");
    assert_eq!(common(&["é(", "è("]), "_(");
}
