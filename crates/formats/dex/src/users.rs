//! What of a DEX file uses each of its ids, strings, and lists of types: a
//! field or method alone, or a class (by itself, or several of its
//! members), or several classes, or nothing.
//!
//! An id is used by what names it, and by what uses an id that does (a
//! method that calls another uses its method id, and that one's class, name,
//! and prototype). What a class names besides its members' own (its
//! superclass, its source file) it uses itself.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use turbonop_core::{Error, ErrorKind, Result};

use crate::annotations::{
    AnnotationsDirectory, annotation_item, annotation_set, annotation_set_ref_list,
};
use crate::debug::{DebugInfoItem, DebugOp};
use crate::insn::{self, IndexType, Kind};
use crate::value::{EncodedAnnotation, EncodedValue, parse_array_sized};
use crate::{Dex, MethodHandleKind, NO_INDEX};

/// What uses something.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum User {
    /// Nothing.
    #[default]
    None,
    /// A field alone.
    Field {
        /// The class that defines it (a class definition's index).
        class: u32,
        /// Its field index.
        field: u32,
    },
    /// A method alone.
    Method {
        /// The class that defines it (a class definition's index).
        class: u32,
        /// Its method index.
        method: u32,
    },
    /// A class itself, or several of its members (a class definition's
    /// index).
    Class(u32),
    /// Several classes.
    Several,
}

impl User {
    /// The class it is, or is of, if one.
    pub fn class(self) -> Option<u32> {
        match self {
            Self::Field { class, .. } | Self::Method { class, .. } | Self::Class(class) => {
                Some(class)
            }
            Self::None | Self::Several => None,
        }
    }

    /// What uses what this and `other` do.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, one) | (one, Self::None) => one,
            (a, b) if a == b => a,
            (a, b) => match (a.class(), b.class()) {
                (Some(a), Some(b)) if a == b => Self::Class(a),
                _ => Self::Several,
            },
        }
    }
}

/// What uses each id of a DEX file, by index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Users {
    /// Its strings: their ids and data.
    pub strings: Vec<User>,
    /// Its type ids.
    pub types: Vec<User>,
    /// Its prototype ids.
    pub protos: Vec<User>,
    /// Its field ids.
    pub fields: Vec<User>,
    /// Its method ids.
    pub methods: Vec<User>,
    /// Its call sites: their ids and arrays.
    pub call_sites: Vec<User>,
    /// Its method handles.
    pub method_handles: Vec<User>,
    /// Its prototypes' lists of parameters, by their offsets.
    pub type_lists: HashMap<u32, User>,
}

/// A table an index is into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Table {
    String,
    Type,
    Proto,
    Field,
    Method,
    CallSite,
    MethodHandle,
}

/// What something names, each once.
#[derive(Default)]
struct Names(Vec<(Table, u32)>);

impl Names {
    fn add(&mut self, table: Table, index: u32) {
        self.0.push((table, index));
    }

    fn string(&mut self, index: Option<u32>) {
        if let Some(i) = index {
            self.add(Table::String, i);
        }
    }

    fn value(&mut self, value: &EncodedValue) {
        use EncodedValue as V;
        match value {
            V::MethodType(i) => self.add(Table::Proto, *i),
            V::MethodHandle(i) => self.add(Table::MethodHandle, *i),
            V::String(i) => self.add(Table::String, *i),
            V::Type(i) => self.add(Table::Type, *i),
            V::Field(i) | V::Enum(i) => self.add(Table::Field, *i),
            V::Method(i) => self.add(Table::Method, *i),
            V::Array(all) => all.iter().for_each(|v| self.value(v)),
            V::Annotation(a) => self.annotation(a),
            V::Byte(_)
            | V::Short(_)
            | V::Char(_)
            | V::Int(_)
            | V::Long(_)
            | V::Float(_)
            | V::Double(_)
            | V::Null
            | V::Boolean(_) => {}
        }
    }

    fn annotation(&mut self, a: &EncodedAnnotation) {
        self.add(Table::Type, a.type_idx);
        for (name, value) in &a.elements {
            self.add(Table::String, *name);
            self.value(value);
        }
    }

    fn done(mut self) -> Vec<(Table, u32)> {
        self.0.sort_unstable();
        self.0.dedup();
        self.0
    }
}

/// Items by their offsets, and what uses each: several classes may share
/// one, which is then read once.
type Items = HashMap<u32, User>;

fn use_item(items: &mut Items, offset: u32, user: User) {
    if offset != 0 {
        let known = items.entry(offset).or_default();
        *known = known.and(user);
    }
}

/// What a class names itself, or its fields' and methods' declarations do,
/// and the items it has.
#[derive(Default)]
struct OfClass {
    names: Vec<(User, Vec<(Table, u32)>)>,
    code: Vec<(u32, User)>,
    annotation_sets: Vec<(u32, User)>,
    annotation_lists: Vec<(u32, User)>,
}

/// How much is read. (Items that overlap, as no compiler writes them, could
/// be many times the file.)
struct Budget {
    left: u64,
    spent: AtomicU64,
}

impl Budget {
    fn spend(&self, size: usize, offset: u32) -> Result<()> {
        let before = self.spent.fetch_add(size as u64, Ordering::Relaxed);
        if before.saturating_add(size as u64) > self.left {
            return Err(Error::new(
                ErrorKind::Malformed,
                u64::from(offset),
                "items that overlap",
            ));
        }
        Ok(())
    }
}

/// What uses each id of `dex`.
///
/// # Errors
///
/// If something that may name an id can't be read, or an instruction is one
/// whose index can't be told (an optimized DEX file's): then what uses an id
/// alone can't be known.
pub fn users(dex: &Dex<'_>) -> Result<Users> {
    /// The fewest items worth another thread.
    const MIN: usize = 64;
    let data = dex.data();
    let budget = Budget {
        left: (data.len() as u64).saturating_mul(8),
        spent: AtomicU64::new(0),
    };
    let classes = turbonop_par::map_range(dex.class_def_count() as usize, MIN, |i| {
        of_class(dex, u32::try_from(i).unwrap_or(u32::MAX), &budget)
    });
    let mut found = Users {
        strings: vec![User::None; dex.string_count() as usize],
        types: vec![User::None; dex.type_count() as usize],
        protos: vec![User::None; dex.proto_count() as usize],
        fields: vec![User::None; dex.field_count() as usize],
        methods: vec![User::None; dex.method_count() as usize],
        call_sites: vec![User::None; dex.call_site_count() as usize],
        method_handles: vec![User::None; dex.method_handle_count() as usize],
        type_lists: HashMap::new(),
    };
    let (mut code, mut sets, mut lists) = (Items::new(), Items::new(), Items::new());
    for class in classes {
        let class = class?;
        for (user, names) in class.names {
            found.all(user, &names);
        }
        for (from, to) in [
            (class.code, &mut code),
            (class.annotation_sets, &mut sets),
            (class.annotation_lists, &mut lists),
        ] {
            for (offset, user) in from {
                use_item(to, offset, user);
            }
        }
    }
    for (offset, user) in lists {
        let list = annotation_set_ref_list(data, offset)?;
        budget.spend(4 * list.len(), offset)?;
        for set in list {
            use_item(&mut sets, set, user);
        }
    }
    let mut annotations = Items::new();
    for (offset, user) in sets {
        let set = annotation_set(data, offset)?;
        budget.spend(4 * set.len(), offset)?;
        for a in set {
            use_item(&mut annotations, a, user);
        }
    }
    // Each on every core; then together.
    let each = |items: Items, read: &(dyn Fn(u32) -> Result<Names> + Sync)| {
        let items: Vec<(u32, User)> = items.into_iter().collect();
        turbonop_par::map(&items, MIN, |&(offset, user)| {
            Ok((user, read(offset)?.done()))
        })
    };
    let of_annotations = each(annotations, &|offset| {
        let a = annotation_item(data, offset)?;
        budget.spend(a.size as usize, offset)?;
        let mut names = Names::default();
        names.annotation(&a.annotation);
        Ok(names)
    });
    let mut debug = Items::new();
    for (&offset, &user) in &code {
        use_item(&mut debug, dex.code_item(offset)?.debug_info_off, user);
    }
    let of_code = each(code, &|offset| of_code(dex, offset, &budget));
    let of_debug = each(debug, &|offset| {
        let d = DebugInfoItem::parse(data, offset)?;
        budget.spend(d.size as usize, offset)?;
        Ok(of_debug(&d))
    });
    for one in of_annotations.into_iter().chain(of_code).chain(of_debug) {
        let (user, names): (User, Vec<_>) = one?;
        found.all(user, &names);
    }
    found.through(dex, &budget)?;
    Ok(found)
}

fn of_class(dex: &Dex<'_>, index: u32, budget: &Budget) -> Result<OfClass> {
    let mut out = OfClass::default();
    let class = dex.class_def(index)?;
    let itself = User::Class(index);
    let mut names = Names::default();
    names.add(Table::Type, class.class_idx);
    if class.superclass_idx != NO_INDEX {
        names.add(Table::Type, class.superclass_idx);
    }
    names.string((class.source_file_idx != NO_INDEX).then_some(class.source_file_idx));
    let interfaces = dex.interfaces(&class)?;
    budget.spend(interfaces.byte_size(), class.interfaces_off)?;
    for t in interfaces.iter() {
        names.add(Table::Type, u32::from(t));
    }
    let class_data = dex.class_data(&class)?;
    let mut statics = Vec::new();
    if let Some(d) = &class_data {
        budget.spend(d.size as usize, d.offset)?;
        for f in d.fields() {
            let user = User::Field {
                class: index,
                field: f.field_idx,
            };
            out.names.push((user, vec![(Table::Field, f.field_idx)]));
        }
        statics.extend(d.static_fields.iter().map(|f| f.field_idx));
        for m in d.methods() {
            let user = User::Method {
                class: index,
                method: m.method_idx,
            };
            out.names.push((user, vec![(Table::Method, m.method_idx)]));
            out.code.push((m.code_off, user));
        }
    }
    if class.static_values_off != 0 {
        let (values, size) = parse_array_sized(dex.data(), class.static_values_off)?;
        budget.spend(size as usize, class.static_values_off)?;
        for (i, v) in values.iter().enumerate() {
            // (Each is a static field's first value, in their order.)
            let user = statics.get(i).map_or(itself, |&field| User::Field {
                class: index,
                field,
            });
            let mut of_value = Names::default();
            of_value.value(v);
            out.names.push((user, of_value.done()));
        }
    }
    if class.annotations_off != 0 {
        let d = AnnotationsDirectory::parse(dex.data(), class.annotations_off)?;
        budget.spend(d.size as usize, d.offset)?;
        out.annotation_sets.push((d.class_annotations_off, itself));
        let of_method = |method| User::Method {
            class: index,
            method,
        };
        for &(field, offset) in &d.fields {
            let user = User::Field {
                class: index,
                field,
            };
            out.annotation_sets.push((offset, user));
        }
        for &(method, offset) in &d.methods {
            out.annotation_sets.push((offset, of_method(method)));
        }
        for &(method, offset) in &d.parameters {
            out.annotation_lists.push((offset, of_method(method)));
        }
    }
    out.names.push((itself, names.done()));
    Ok(out)
}

fn of_code(dex: &Dex<'_>, offset: u32, budget: &Budget) -> Result<Names> {
    let mut names = Names::default();
    let code = dex.code_item(offset)?;
    budget.spend(code.size as usize, offset)?;
    for i in insn::decode(code.insns) {
        let i = i?;
        if i.kind != Kind::Op {
            continue;
        }
        let table = match i.info().index {
            IndexType::None => continue,
            IndexType::String => Table::String,
            IndexType::Type => Table::Type,
            IndexType::Field => Table::Field,
            IndexType::Method => Table::Method,
            IndexType::MethodAndProto => {
                names.add(Table::Proto, i.h);
                Table::Method
            }
            IndexType::CallSite => Table::CallSite,
            IndexType::MethodHandle => Table::MethodHandle,
            IndexType::Proto => Table::Proto,
            IndexType::VtableOffset
            | IndexType::FieldOffset
            | IndexType::InlineMethod
            | IndexType::VerificationError => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    u64::from(offset),
                    "an optimized DEX file's instruction",
                ));
            }
        };
        if let Some(index) = i.index() {
            names.add(table, index);
        }
    }
    for h in &code.handlers {
        for &(ty, _) in &h.handlers {
            names.add(Table::Type, ty);
        }
    }
    Ok(names)
}

fn of_debug(d: &DebugInfoItem) -> Names {
    let mut names = Names::default();
    for &p in &d.parameter_names {
        names.string(p);
    }
    for op in &d.ops {
        match *op {
            DebugOp::StartLocal {
                name_idx,
                type_idx,
                signature_idx,
                ..
            } => {
                names.string(name_idx);
                names.string(signature_idx);
                if let Some(t) = type_idx {
                    names.add(Table::Type, t);
                }
            }
            DebugOp::SetFile(file) => names.string(file),
            _ => {}
        }
    }
    names
}

impl Users {
    fn all(&mut self, user: User, names: &[(Table, u32)]) {
        for &(table, index) in names {
            self.one(user, table, index);
        }
    }

    /// (An index past its table's end is a damaged file's: of nothing.)
    fn one(&mut self, user: User, table: Table, index: u32) {
        let table = match table {
            Table::String => &mut self.strings,
            Table::Type => &mut self.types,
            Table::Proto => &mut self.protos,
            Table::Field => &mut self.fields,
            Table::Method => &mut self.methods,
            Table::CallSite => &mut self.call_sites,
            Table::MethodHandle => &mut self.method_handles,
        };
        if let Some(known) = table.get_mut(index as usize) {
            *known = known.and(user);
        }
    }

    /// Who uses an id uses those it names: from the tables that name others
    /// to those that are named, each once.
    fn through(&mut self, dex: &Dex<'_>, budget: &Budget) -> Result<()> {
        let each = |table: &[User]| -> Vec<(u32, User)> {
            (0..)
                .zip(table.iter().copied())
                .filter(|(_, user)| *user != User::None)
                .collect()
        };
        for (i, user) in each(&self.call_sites) {
            let offset = dex.call_site_offset(i)?;
            let (values, size) = parse_array_sized(dex.data(), offset)?;
            budget.spend(size as usize, offset)?;
            let mut names = Names::default();
            for v in &values {
                names.value(v);
            }
            self.all(user, &names.done());
        }
        for (i, user) in each(&self.method_handles) {
            let handle = dex.method_handle(i)?;
            let kind = MethodHandleKind::from_u16(handle.kind);
            let table = match kind.map(MethodHandleKind::is_field) {
                Some(true) => Table::Field,
                Some(false) => Table::Method,
                None => {
                    return Err(Error::new(
                        ErrorKind::Unsupported,
                        u64::from(i),
                        "a method handle of an unknown kind",
                    ));
                }
            };
            self.one(user, table, u32::from(handle.field_or_method_idx));
        }
        for (i, user) in each(&self.methods) {
            let m = dex.method(i)?;
            self.one(user, Table::Type, u32::from(m.class_idx));
            self.one(user, Table::Proto, u32::from(m.proto_idx));
            self.one(user, Table::String, m.name_idx);
        }
        for (i, user) in each(&self.fields) {
            let f = dex.field(i)?;
            self.one(user, Table::Type, u32::from(f.class_idx));
            self.one(user, Table::Type, u32::from(f.type_idx));
            self.one(user, Table::String, f.name_idx);
        }
        for (i, user) in each(&self.protos) {
            let p = dex.proto(i)?;
            self.one(user, Table::String, p.shorty_idx);
            self.one(user, Table::Type, p.return_type_idx);
            use_item(&mut self.type_lists, p.parameters_off, user);
        }
        let lists: Vec<(u32, User)> = self.type_lists.iter().map(|(&o, &u)| (o, u)).collect();
        for (offset, user) in lists {
            let list = dex.type_list(offset)?;
            budget.spend(list.byte_size(), offset)?;
            for t in list.iter() {
                self.one(user, Table::Type, u32::from(t));
            }
        }
        for (i, user) in each(&self.types) {
            self.one(user, Table::String, dex.type_descriptor_idx(i)?);
        }
        Ok(())
    }
}
