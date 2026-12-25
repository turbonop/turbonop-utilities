//! A DEX file's strings, ids, and lists of types as those that alone use
//! them have them ([`super::Charge::ToUsers`]).

use turbonop_dex::users::{User, Users, users};
use turbonop_dex::value::parse_array_sized;
use turbonop_dex::{Dex, MapItemType, reader};
use turbonop_hash::Map;

use super::contents::{Contents, DEX_GROUP, Owner};
use super::dex::plural;

/// Where the classes that DEX files define, and their members, are in the
/// contents.
#[derive(Default)]
pub(super) struct Members {
    /// By the DEX file and the class definition.
    pub classes: Map<(u32, u32), u32>,
    /// By the class (of the contents) and the method index.
    pub methods: Map<(u32, u32), u32>,
    /// By the class (of the contents) and the field index.
    pub fields: Map<(u32, u32), u32>,
}

/// Whose something is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    Nothing,
    One(Owner),
    Several,
}

/// The items of a DEX file, or a container's, and whose they are. (A
/// container's DEX files share their strings' data.)
#[derive(Default)]
struct Claims(Map<(u64, u64, MapItemType), Claim>);

impl Claims {
    fn add(&mut self, c: &Contents, at: u64, size: u64, kind: MapItemType, claim: Claim) {
        let known = self.0.entry((at, size, kind)).or_insert(Claim::Nothing);
        *known = match (*known, claim) {
            (Claim::Nothing, one) | (one, Claim::Nothing) => one,
            (a, b) if a == b => a,
            (Claim::One(a), Claim::One(b)) if c.class_of(a) == c.class_of(b) => c
                .class_of(a)
                .map_or(Claim::Several, |c| Claim::One(Owner::Class(c))),
            _ => Claim::Several,
        };
    }
}

/// Adds to `c` the parts of `all`'s strings, ids, and lists of types, each
/// its user's: a class's or member's (which are `members`), or its table's.
/// Which of `all` it did so for: of the others, what uses each can't be
/// known.
pub(super) fn charge(c: &mut Contents, all: &[Dex<'_>], members: &Members) -> Vec<bool> {
    let mut claims = Claims::default();
    let mut done = Vec::with_capacity(all.len());
    for (unit, dex) in (0u32..).zip(all) {
        let read = users(dex);
        if let Err(e) = &read {
            c.uncharged.push(e.to_string());
        }
        done.push(read.is_ok());
        if let Ok(users) = read {
            of_dex(&mut claims, c, dex, &users, &|user| {
                claim(members, unit, user)
            });
        }
    }
    let mut parts: Vec<_> = claims.0.into_iter().collect();
    parts.sort_unstable_by_key(|((at, size, _), _)| (*at, std::cmp::Reverse(*size)));
    for ((at, size, kind), claim) in parts {
        let owner = match claim {
            Claim::One(owner) => owner,
            Claim::Several => c.other(DEX_GROUP, &format!("[{}]", plural(kind))),
            Claim::Nothing => c.other(DEX_GROUP, &format!("[{} nothing refers to]", plural(kind))),
        };
        c.part(at, size, owner);
    }
    done
}

fn claim(members: &Members, unit: u32, user: User) -> Claim {
    let class = match user {
        User::None => return Claim::Nothing,
        User::Several => return Claim::Several,
        User::Class(class) | User::Field { class, .. } | User::Method { class, .. } => class,
    };
    let Some(&class) = members.classes.get(&(unit, class)) else {
        return Claim::Several;
    };
    let member = match user {
        User::Field { field, .. } => members
            .fields
            .get(&(class, field))
            .map(|&f| Owner::Field(f)),
        User::Method { method, .. } => {
            let method = members.methods.get(&(class, method));
            method.map(|&m| Owner::Method(m))
        }
        _ => None,
    };
    Claim::One(member.unwrap_or(Owner::Class(class)))
}

fn of_dex(
    claims: &mut Claims,
    c: &Contents,
    dex: &Dex<'_>,
    users: &Users,
    claim: &dyn Fn(User) -> Claim,
) {
    use MapItemType as I;
    let mut add = |at: u64, size: u64, kind: I, user: User| {
        claims.add(c, at, size, kind, claim(user));
    };
    let h = dex.header();
    let table = |kind: I| {
        let map = dex.map().unwrap_or_default();
        map.iter().find(|i| i.kind == kind).map_or(0, |i| i.offset)
    };
    for (users, start, size, kind) in [
        (&users.strings, h.string_ids_off, 4, I::StringIdItem),
        (&users.types, h.type_ids_off, 4, I::TypeIdItem),
        (&users.protos, h.proto_ids_off, 12, I::ProtoIdItem),
        (&users.fields, h.field_ids_off, 8, I::FieldIdItem),
        (&users.methods, h.method_ids_off, 8, I::MethodIdItem),
        (
            &users.call_sites,
            table(I::CallSiteIdItem),
            4,
            I::CallSiteIdItem,
        ),
        (
            &users.method_handles,
            table(I::MethodHandleItem),
            8,
            I::MethodHandleItem,
        ),
    ] {
        for (i, user) in (0u64..).zip(users) {
            add(u64::from(start) + i * size, size, kind, *user);
        }
    }
    for (i, user) in (0u32..).zip(&users.strings) {
        if let Some((at, size)) = string_data(dex, i) {
            add(at, size, I::StringDataItem, *user);
        }
    }
    for (&at, user) in &users.type_lists {
        if let Ok(list) = dex.type_list(at) {
            add(u64::from(at), list.byte_size() as u64, I::TypeList, *user);
        }
    }
    for (i, user) in (0u32..).zip(&users.call_sites) {
        if let Ok(at) = dex.call_site_offset(i)
            && let Ok((_, size)) = parse_array_sized(dex.data(), at)
        {
            add(u64::from(at), u64::from(size), I::EncodedArrayItem, *user);
        }
    }
}

/// Where string `i`'s data are, and their size: their length, the bytes, and
/// the zero that ends them.
pub(super) fn string_data(dex: &Dex<'_>, i: u32) -> Option<(u64, u64)> {
    let at = dex.string_data_offset(i).ok()?;
    let (_, bytes) = dex.string_data(i).ok()?;
    let rest = dex.data().get(at as usize..)?;
    let (_, length) = reader::decode_uleb128(rest)?;
    Some((u64::from(at), (length + bytes.len() + 1) as u64))
}
