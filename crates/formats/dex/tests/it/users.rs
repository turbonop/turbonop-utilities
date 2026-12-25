//! What uses each id, against what dexdump's committed output shows each
//! method's instructions to name.

use std::collections::{BTreeMap, BTreeSet};

use turbonop_dex::Dex;
use turbonop_dex::users::{User, Users, users};

/// Each method of a class definition.
type Method = (u32, u32);

fn read(name: &str) -> (Vec<u8>, String) {
    let at = format!(
        "{}/../../../testdata/dex/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read(format!("{at}.txt")).unwrap();
    (
        std::fs::read(at).unwrap(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

/// The methods whose instructions name each `string@`, `type@`, `field@`,
/// and `method@`.
fn named_in(text: &str) -> BTreeMap<(&str, u32), BTreeSet<Method>> {
    let mut out: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    let (mut class, mut method) = (0, None);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Class #") {
            class = rest.split(' ').next().unwrap().parse().unwrap();
            method = None;
        } else if let Some(rest) = line.trim_start().strip_prefix("method_idx    : ") {
            method = Some((class, rest.trim().parse().unwrap()));
        } else if let Some((_, named)) = line.rsplit_once(" // ")
            && let Some((what, index)) = named.split_once('@')
            && ["string", "type", "field", "method"].contains(&what)
            && let Ok(index) = u32::from_str_radix(index.trim(), 16)
        {
            out.entry((what, index))
                .or_default()
                .insert(method.unwrap());
        }
    }
    out
}

fn of<'u>(users: &'u Users, what: &str) -> &'u [User] {
    match what {
        "string" => &users.strings,
        "type" => &users.types,
        "field" => &users.fields,
        _ => &users.methods,
    }
}

#[test]
fn users_agree_with_dexdump() {
    let mut alone = 0;
    for name in [
        "Sample-035.dex",
        "Sample-039.dex",
        "Sample-041.dex",
        "Handmade-039.dex",
    ] {
        let (data, text) = read(name);
        let users = users(&Dex::parse(&data).unwrap()).unwrap();
        let named = named_in(&text);
        assert!(!named.is_empty(), "{name}");
        for ((what, index), methods) in named {
            // (The hand-made file names some there aren't.)
            let Some(&user) = of(&users, what).get(index as usize) else {
                continue;
            };
            let classes: BTreeSet<u32> = methods.iter().map(|m| m.0).collect();
            match user {
                User::Method { class, method } => {
                    assert_eq!(
                        methods,
                        [(class, method)].into(),
                        "{name}: {what}@{index:x}"
                    );
                    alone += 1;
                }
                User::Class(class) => {
                    assert_eq!(classes, [class].into(), "{name}: {what}@{index:x}");
                }
                User::Several => {}
                User::None | User::Field { .. } => {
                    panic!(
                        "{name}: {what}@{index:x} is said to be {user:?}'s, and is {methods:?}'s"
                    )
                }
            }
        }
    }
    assert!(alone > 20, "{alone}");
}

/// d8's fixtures: a string only one method loads is its own, one that is a
/// name of several classes' members several's, and what d8 says of itself
/// is no one's.
#[test]
fn users_of_strings() {
    let (data, _) = read("Sample-039.dex");
    let dex = Dex::parse(&data).unwrap();
    let users = users(&dex).unwrap();
    let of = |text: &str| {
        let i = (0..dex.string_count()).find(|&i| dex.string(i).unwrap() == text);
        users.strings[i.unwrap() as usize]
    };
    let describe = User::Method {
        class: 1,
        method: 100,
    };
    assert_eq!(of("shape of area "), describe);
    assert_eq!(of("<init>"), User::Several);
    let mut nothing = (0..dex.string_count()).filter(|&i| users.strings[i as usize] == User::None);
    let marker = nothing.next().unwrap();
    assert!(dex.string(marker).unwrap().starts_with("~~D8{"));
    assert_eq!(nothing.next(), None);
    assert!(!users.types.contains(&User::None));
    assert!(!users.methods.contains(&User::None));
    assert!(users.type_lists.values().any(|&u| u == User::Several));
}

#[test]
fn users_and() {
    let field = User::Field { class: 1, field: 7 };
    let method = User::Method {
        class: 1,
        method: 7,
    };
    assert_eq!(User::None.and(field), field);
    assert_eq!(field.and(field), field);
    assert_eq!(field.and(method), User::Class(1));
    assert_eq!(method.and(User::Class(2)), User::Several);
    assert_eq!(User::Several.and(User::None), User::Several);
}
