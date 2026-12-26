//! A program compiled ahead of time, as what its image keeps for the
//! runtime says it.

use std::sync::OnceLock;

use turbonop_core::{Error, ErrorKind, Result};
use turbonop_hash::{Map, Set};
use turbonop_image::AnyImage;

use crate::header::{Header, Runtime, Section, section};
use crate::hydrate::Hydrated;
use crate::memory::{Memory, unmapped};
use crate::metadata::{Handle, Metadata, ScopeDefinition};
use crate::method_table::{Element, MethodTable};
use crate::names::{MethodName, TypeIdentity};
use crate::tables::{self, Resource, StackTraceMethod};

/// How deep types may nest in the names of instances.
const MAX_DEPTH: usize = 16;
/// No instance's name is longer.
const MAX_NAME: usize = 1 << 12;

/// A program that .NET compiled ahead of time (Native AOT): its image's
/// header for the runtime, and what that leads to, read as it is asked for.
#[derive(Debug)]
pub struct NativeAot<'d> {
    header: Header,
    memory: Memory<'d>,
    hydrated: Option<Hydrated<'d>>,
    metadata: Option<Metadata<'d>>,
    /// What can't be read, in words.
    problems: Vec<String>,
    functions: OnceLock<Vec<Function>>,
    types: OnceLock<Vec<Type>>,
}

/// A method's code, by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub address: u64,
    pub name: MethodName,
    /// Its type.
    pub owner: Option<TypeIdentity>,
    /// Whether stack traces leave it out.
    pub is_hidden: bool,
}

/// A type that the runtime has a method table of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Type {
    pub table: MethodTable,
    /// `None` if nothing in the image says.
    pub name: Option<String>,
    /// Its declaration: of an instance, its generic type's; of an array, its
    /// element's.
    pub identity: Option<TypeIdentity>,
}

/// An assembly whose types the metadata has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assembly {
    pub name: String,
    pub version: [u32; 4],
    pub types: usize,
    pub methods: usize,
    pub fields: usize,
}

impl<'d> NativeAot<'d> {
    /// The program that `image` is, if .NET compiled it ahead of time.
    pub fn find(image: &AnyImage<'d>) -> Option<Self> {
        let mut memory = Memory::of(image)?;
        let header = Header::find(image, &mut memory)?;
        let mut problems = Vec::new();
        let mut problem = |what: &str, e: &Error| problems.push(format!("{what}: {e}"));
        let runtime = header.runtime();
        let mut hydrated = None;
        let mut metadata = None;
        if let Some(runtime) = runtime {
            let data = header.section(section::DEHYDRATED_DATA);
            if let Some(data) = data.filter(|d| d.size != Some(0)) {
                match Hydrated::read(&memory, data, Some(runtime)) {
                    Ok(h) => hydrated = Some(h),
                    Err(e) => problem("dehydrated data", &e),
                }
            }
            if let Some(blob) = header.section(section::EMBEDDED_METADATA) {
                let bytes = memory.bytes(blob.address, blob.size.unwrap_or(0));
                match bytes.and_then(|b| Metadata::new(b, runtime)) {
                    Ok(m) => metadata = Some(m),
                    Err(e) => problem("metadata", &e),
                }
            }
        }
        Some(Self {
            header,
            memory,
            hydrated,
            metadata,
            problems,
            functions: OnceLock::new(),
            types: OnceLock::new(),
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The version of .NET that compiled it; `None` for one unknown here, of
    /// which only the header is read.
    pub fn runtime(&self) -> Option<Runtime> {
        self.header.runtime()
    }

    pub fn metadata(&self) -> Option<&Metadata<'d>> {
        self.metadata.as_ref()
    }

    /// How many bytes a pointer takes.
    pub fn pointer_size(&self) -> u32 {
        u32::from(self.memory.pointer_size())
    }

    /// What of it can't be read, in words.
    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    pub(crate) fn memory(&self) -> &Memory<'d> {
        &self.memory
    }

    /// The memory that the runtime writes as it starts, from the dehydrated
    /// data: where it starts and ends.
    pub fn hydrated(&self) -> Option<(u64, u64)> {
        let h = self.hydrated.as_ref()?;
        Some((h.start, h.start + h.len))
    }

    /// Which part of the dehydrated data, in the image, the runtime writes
    /// the memory from `start` to `end` from.
    pub fn dehydrated(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        self.hydrated.as_ref()?.source(start, end)
    }

    /// `N` bytes at `address`, once the runtime has started.
    pub(crate) fn array<const N: usize>(&self, address: u64) -> Result<[u8; N]> {
        match &self.hydrated {
            Some(h) if h.contains(address) => h.array(address).ok_or_else(|| unmapped(address)),
            _ => self.memory.array(address),
        }
    }

    pub(crate) fn word(&self, address: u64) -> Result<u32> {
        self.array(address).map(u32::from_le_bytes)
    }

    /// Where the pointer at `address` points: `None` for a null one.
    pub(crate) fn pointer(&self, address: u64) -> Result<Option<u64>> {
        let Some(h) = self.hydrated.as_ref().filter(|h| h.contains(address)) else {
            return self.memory.pointer(address);
        };
        if let Some(target) = h.target(&self.memory, address) {
            return Ok(Some(target));
        }
        let word: Option<[u8; 8]> = if self.memory.pointer_size() == 8 {
            h.array(address)
        } else {
            let word: Option<[u8; 4]> = h.array(address);
            word.map(|w| u64::from(u32::from_le_bytes(w)).to_le_bytes())
        };
        let word = word.ok_or_else(|| unmapped(address))?;
        Ok(self.memory.address_of(&word))
    }

    /// The address as far from `address` as the word there says: `None` for
    /// a zero.
    pub(crate) fn relative(&self, address: u64) -> Result<Option<u64>> {
        if let Some(h) = self.hydrated.as_ref().filter(|h| h.contains(address))
            && let Some(target) = h.target(&self.memory, address)
        {
            return Ok(Some(target));
        }
        let word: [u8; 4] = self.array(address)?;
        Ok((word != [0; 4]).then(|| crate::memory::relative(address, word)))
    }

    /// Where the program's data has an address that the image's relocations
    /// don't say, and which: what the runtime writes as it starts, and the
    /// tables by which its other tables name types and code.
    pub fn references(&self) -> Vec<(u64, u64)> {
        let hydrated = self.hydrated.as_ref();
        let mut out = hydrated.map_or_else(Vec::new, |h| h.targets(&self.memory));
        for id in [section::COMMON_FIXUPS_TABLE, section::NATIVE_REFERENCES] {
            let Some(address) = self.header.section(id).map(|s| s.address) else {
                continue;
            };
            let words = self
                .section_bytes(id)
                .unwrap_or_default()
                .as_chunks::<4>()
                .0;
            for (i, &word) in words.iter().enumerate() {
                let at = address + 4 * i as u64;
                if word != [0; 4] {
                    out.push((at, crate::memory::relative(at, word)));
                }
            }
        }
        out
    }

    /// Section `id`'s bytes in the file: none if the image has none.
    fn section_bytes(&self, id: u32) -> Result<&'d [u8]> {
        match self.header.section(id) {
            Some(Section {
                address,
                size: Some(size),
                ..
            }) => self.memory.bytes(address, size),
            _ => Ok(&[]),
        }
    }

    fn table_of(&self, id: u32) -> Option<tables::References<'d>> {
        let section = self.header.section(id)?;
        tables::references(&self.memory, section).ok()
    }

    /// The assemblies whose types the metadata has, with how many of each it
    /// has.
    ///
    /// # Errors
    ///
    /// If the metadata is damaged.
    pub fn assemblies(&self) -> Result<Vec<Assembly>> {
        let Some(metadata) = &self.metadata else {
            return Ok(Vec::new());
        };
        let scopes = metadata.scopes()?;
        scopes
            .into_iter()
            .map(|scope| {
                let s: ScopeDefinition = metadata.record(scope)?;
                let mut assembly = Assembly {
                    name: metadata.text(s.name)?.into_owned(),
                    version: [
                        s.major_version,
                        s.minor_version,
                        s.build_number,
                        s.revision_number,
                    ],
                    types: 0,
                    methods: 0,
                    fields: 0,
                };
                metadata.for_each_type(&s, &mut |_, t| {
                    assembly.types += 1;
                    assembly.methods += t.methods.len();
                    assembly.fields += t.fields.len();
                })?;
                Ok(assembly)
            })
            .collect()
    }

    /// The table that stack traces are written with, and what is damaged in
    /// it.
    pub fn stack_trace_methods(&self) -> (Vec<StackTraceMethod>, Option<Error>) {
        let Some(metadata) = &self.metadata else {
            return (Vec::new(), None);
        };
        let id = section::STACK_TRACE_METHOD_MAP;
        let address = self.header.section(id).map_or(0, |s| s.address);
        match self.section_bytes(id) {
            Ok([]) => (Vec::new(), None),
            Ok(data) => tables::stack_trace_methods(data, address, metadata),
            Err(e) => (Vec::new(), Some(e)),
        }
    }

    /// The program's methods with code that the image names, by address:
    /// each function that a stack trace names (all of .NET's, unless the
    /// program was built without), and those that reflection can call. More
    /// than one may be at an address: those whose code is alike.
    pub fn functions(&self) -> &[Function] {
        let functions: &Vec<Function> = turbonop_par::once(&self.functions, || {
            let Some(metadata) = &self.metadata else {
                return Vec::new();
            };
            let mut functions = self.traced(metadata);
            let known: Set<u64> = functions.iter().map(|f| f.address).collect();
            let mut more = self.invokable(metadata);
            more.retain(|f| !known.contains(&f.address));
            functions.append(&mut more);
            functions.retain(|f| {
                let section = self.memory.section(f.address);
                section.is_some_and(|s| s.executable)
            });
            functions.sort_by(|a, b| (a.address, &a.name).cmp(&(b.address, &b.name)));
            functions.dedup_by(|a, b| a.address == b.address && a.name == b.name);
            functions
        });
        functions
    }

    /// Those of the stack trace's table.
    fn traced(&self, metadata: &Metadata<'d>) -> Vec<Function> {
        let (mut methods, _) = self.stack_trace_methods();
        // (What the compiler made of no method, as what calls `Main`, has no
        // name.)
        methods.retain(|m| !m.name.is_null());
        // (Those of one type follow each other.)
        let mut owners: Vec<Handle> = methods.iter().map(|m| m.owner).collect();
        owners.dedup();
        let named = turbonop_par::map(&owners, 256, |&owner| {
            let identity = metadata.identity(owner).ok().flatten();
            (metadata.type_name(owner), identity)
        });
        let owners: Map<Handle, (String, Option<TypeIdentity>)> =
            owners.into_iter().zip(named).collect();
        turbonop_par::map(&methods, 512, |m| {
            let (owner, identity) = owners.get(&m.owner).cloned().unwrap_or_default();
            let arguments = m.arguments.and_then(|at| metadata.strings_at(at).ok());
            let arguments: Vec<_> = arguments
                .into_iter()
                .flatten()
                .map(|h| metadata.text(h).unwrap_or("?".into()))
                .collect();
            let generics = if arguments.is_empty() {
                String::new()
            } else {
                format!("<{}>", arguments.join(", "))
            };
            Function {
                address: self.code(m.address),
                name: MethodName {
                    owner,
                    name: metadata.text(m.name).unwrap_or("?".into()).into_owned(),
                    generics,
                    parameters: metadata.parameters(m.signature),
                },
                owner: identity,
                is_hidden: m.is_hidden,
            }
        })
    }

    /// Those that reflection can call.
    fn invokable(&self, metadata: &Metadata<'d>) -> Vec<Function> {
        let implied = self.runtime() >= Some(Runtime::Net10);
        let data = self.section_bytes(section::INVOKE_MAP).unwrap_or_default();
        let methods = tables::invokable(data, implied).unwrap_or_default();
        let Some(references) = self.table_of(section::COMMON_FIXUPS_TABLE) else {
            return Vec::new();
        };
        let found = methods.iter().filter_map(|m| {
            let owner = self.type_at(references.get(m.owner)?)?;
            let name = owner.name.as_deref()?;
            Some(Function {
                address: self.code(references.get(m.code)?),
                name: metadata.method_name(m.method, name).ok()?,
                owner: owner.identity.clone(),
                is_hidden: false,
            })
        });
        found.collect()
    }

    /// A function's address, without the bit that says it is T32's.
    fn code(&self, address: u64) -> u64 {
        if self.memory.pointer_size() == 4 {
            address & !1
        } else {
            address
        }
    }

    /// The types whose method tables the runtime's tables lead to, by
    /// address.
    pub fn types(&self) -> &[Type] {
        // (Named, for the oldest compiler: it takes the cell's type from what
        // is returned.)
        let types: &Vec<Type> = turbonop_par::once(&self.types, || self.read_types());
        types
    }

    /// The type whose method table is at `address`.
    pub fn type_at(&self, address: u64) -> Option<&Type> {
        let types = self.types();
        let i = types
            .binary_search_by_key(&address, |t| t.table.address)
            .ok()?;
        types.get(i)
    }

    fn read_types(&self) -> Vec<Type> {
        // (Nothing is known of another version's method tables.)
        if self.runtime().is_none() {
            return Vec::new();
        }
        let common = self.table_of(section::COMMON_FIXUPS_TABLE);
        let native = self.table_of(section::NATIVE_REFERENCES);
        let target = |table: Option<&tables::References<'_>>, i| table.and_then(|t| t.get(i));
        // The declared types'.
        let mut declared: Map<u64, Handle> = Map::default();
        let map = self.section_bytes(section::TYPE_MAP).unwrap_or_default();
        for [index, token] in tables::entries::<2>(map).unwrap_or_default() {
            if let (Some(at), Some(m)) = (target(common.as_ref(), index), &self.metadata) {
                declared.entry(at).or_insert(m.token(token));
            }
        }
        let mut found: Vec<u64> = declared.keys().copied().collect();
        // Arrays', pointers', and instances'.
        for (id, table) in [
            (section::ARRAY_MAP, &common),
            (section::POINTER_TYPE_MAP, &common),
            (section::BY_REF_TYPE_MAP, &common),
            (section::FUNCTION_POINTER_TYPE_MAP, &common),
            (section::GENERICS_HASHTABLE, &native),
        ] {
            let data = self.section_bytes(id).unwrap_or_default();
            let its = tables::entries::<1>(data).unwrap_or_default();
            found.extend(its.iter().filter_map(|&[i]| target(table.as_ref(), i)));
        }
        let tables = self.reachable(found);
        self.name_types(tables, &declared)
    }

    /// The method tables at `found`, and those they refer to.
    fn reachable(&self, mut found: Vec<u64>) -> Map<u64, MethodTable> {
        let mut tables: Map<u64, MethodTable> = Map::default();
        let mut seen: Set<u64> = Set::default();
        // (Method tables don't overlap: what a damaged image has more of
        // than there is room for isn't read.)
        let mut room: u64 = self.memory.sections().iter().map(|s| s.size).sum();
        while !found.is_empty() {
            let mut instances = Vec::new();
            while let Some(at) = found.pop() {
                if !seen.insert(at) {
                    continue;
                }
                let Ok(table) = MethodTable::read(self, at) else {
                    continue;
                };
                let Some(left) = room.checked_sub(table.end - table.address) else {
                    return tables;
                };
                room = left;
                found.extend(table.related);
                found.extend(table.interfaces.iter().flatten());
                if let Some((definition, _)) = table.generic {
                    found.push(definition);
                    instances.push(at);
                }
                tables.insert(at, table);
            }
            // (Their arguments, whose count their generic type says.)
            for at in instances {
                found.extend(self.arguments(&tables[&at], &tables));
            }
        }
        tables
    }

    /// The method tables of the arguments of `table`, an instance's.
    fn arguments(&self, table: &MethodTable, tables: &Map<u64, MethodTable>) -> Vec<u64> {
        let Some((definition, arguments)) = table.generic else {
            return Vec::new();
        };
        let count = tables
            .get(&definition)
            .filter(|d| d.is_generic_definition())
            .map_or(0, |d| d.parameters);
        match count {
            0 => Vec::new(),
            1 => vec![arguments],
            // (More than a type has makes no list.)
            2..=0xFFFF => (0..u64::from(count))
                .map(|i| self.relative(arguments + 4 * i).ok().flatten())
                .collect::<Option<Vec<u64>>>()
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn name_types(&self, tables: Map<u64, MethodTable>, declared: &Map<u64, Handle>) -> Vec<Type> {
        let metadata = self.metadata.as_ref();
        let identities: Map<u64, TypeIdentity> = declared
            .iter()
            .filter_map(|(&at, &h)| Some((at, metadata?.identity(h).ok()??)))
            .collect();
        let namer = Namer {
            program: self,
            tables: &tables,
            identities: &identities,
        };
        let mut addresses: Vec<u64> = tables.keys().copied().collect();
        addresses.sort_unstable();
        let named = turbonop_par::map(&addresses, 128, |&at| {
            let mut name = String::new();
            let is_known = match identities.get(&at) {
                Some(identity) => {
                    name.clone_from(&identity.name);
                    true
                }
                None => namer.write(at, &mut name, 0).is_some(),
            };
            (is_known.then_some(name), namer.identity(at))
        });
        let mut tables = tables;
        let mut types: Vec<Type> = Vec::with_capacity(addresses.len());
        for (at, (name, identity)) in addresses.into_iter().zip(named) {
            if let Some(table) = tables.remove(&at) {
                types.push(Type {
                    table,
                    name,
                    identity,
                });
            }
        }
        types
    }

    /// The files that the assemblies hold, which the program can still ask
    /// for.
    ///
    /// # Errors
    ///
    /// If their table is damaged.
    pub fn resources(&self) -> Result<Vec<Resource>> {
        let data = self.header.section(section::RESOURCE_DATA);
        let index = self.section_bytes(section::RESOURCE_INDEX)?;
        tables::resources(index, data.map_or(0, |s| s.address))
    }

    /// How many places the table of references `id` has.
    pub fn reference_count(&self, id: u32) -> usize {
        self.table_of(id).map_or(0, |r| r.len())
    }
}

/// What names types by their method tables.
struct Namer<'a, 'd> {
    program: &'a NativeAot<'d>,
    tables: &'a Map<u64, MethodTable>,
    identities: &'a Map<u64, TypeIdentity>,
}

impl Namer<'_, '_> {
    /// Writes the name, as in a signature, of the type whose method table is
    /// at `at`; `None` if a part of it isn't known.
    fn write(&self, at: u64, out: &mut String, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH || out.len() > MAX_NAME {
            return None;
        }
        if let Some(i) = self.identities.get(&at) {
            out.push_str(crate::names::primitive(&i.assembly, &i.name).unwrap_or(&i.name));
            return Some(());
        }
        let table = self.tables.get(&at)?;
        if let Some((definition, _)) = table.generic {
            out.push_str(&self.identities.get(&definition)?.name);
            out.push('<');
            let arguments = self.program.arguments(table, self.tables);
            if arguments.is_empty() {
                return None;
            }
            for (i, a) in arguments.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                self.write(a, out, depth + 1)?;
            }
            out.push('>');
            return Some(());
        }
        match table.element {
            Element::SzArray => {
                self.write(table.related?, out, depth + 1)?;
                out.push_str("[]");
            }
            Element::Array => {
                self.write(table.related?, out, depth + 1)?;
                // (Each dimension has a length and a lower bound, 32 bits
                // each, after what every array has.)
                let fixed = 3 * u32::from(self.program.memory.pointer_size());
                let rank = table.base_size.checked_sub(fixed)? / 8;
                out.push('[');
                (1..rank.min(32)).for_each(|_| out.push(','));
                out.push(']');
            }
            Element::ByReference => {
                self.write(table.related?, out, depth + 1)?;
                out.push('&');
            }
            Element::Pointer => {
                self.write(table.related?, out, depth + 1)?;
                out.push('*');
            }
            _ => return None,
        }
        Some(())
    }

    /// The declaration of the type whose method table is at `at`.
    fn identity(&self, mut at: u64) -> Option<TypeIdentity> {
        for _ in 0..MAX_DEPTH {
            if let Some(identity) = self.identities.get(&at) {
                return Some(identity.clone());
            }
            let table = self.tables.get(&at)?;
            at = match (table.generic, table.element) {
                (Some((definition, _)), _) => definition,
                (
                    None,
                    Element::SzArray | Element::Array | Element::ByReference | Element::Pointer,
                ) => table.related?,
                _ => return None,
            };
        }
        None
    }
}

impl Metadata<'_> {
    /// Calls `f` with each type `scope` defines, those nested in others too.
    ///
    /// # Errors
    ///
    /// If the metadata is damaged.
    pub fn for_each_type(
        &self,
        scope: &ScopeDefinition<'_>,
        f: &mut dyn FnMut(Handle, &crate::metadata::TypeDefinition),
    ) -> Result<()> {
        use crate::metadata::{NamespaceDefinition, TypeDefinition};
        let mut namespaces = vec![scope.root_namespace];
        let mut types = vec![scope.global_module_type];
        // (Each is in one place: a damaged one that is in itself would never
        // end.)
        let mut left = self.data().len();
        let mut count = || -> Result<()> {
            left = left.checked_sub(1).ok_or(Error::new(
                ErrorKind::Malformed,
                0,
                "namespaces or types in each other",
            ))?;
            Ok(())
        };
        while let Some(n) = namespaces.pop() {
            if n.is_null() {
                continue;
            }
            count()?;
            let n: NamespaceDefinition = self.record(n)?;
            namespaces.extend(n.namespaces);
            types.extend(n.types);
        }
        while let Some(handle) = types.pop() {
            if handle.is_null() {
                continue;
            }
            count()?;
            let t: TypeDefinition = self.record(handle)?;
            types.extend(&t.nested_types);
            f(handle, &t);
        }
        Ok(())
    }
}

impl NativeAot<'_> {
    /// Reads everything there is, for tests of damaged images.
    #[doc(hidden)]
    pub fn walk(&self) {
        let _ = self.assemblies();
        let _ = self.resources();
        let _ = self.stack_trace_methods();
        for f in self.functions() {
            let _ = f.name.to_string();
        }
        for t in self.types() {
            let _ = self.dehydrated(t.table.start, t.table.end);
        }
        for o in self.frozen_objects() {
            let _ = self.string(&o);
        }
        let Some(metadata) = &self.metadata else {
            return;
        };
        for scope in metadata.scopes().unwrap_or_default() {
            let Ok(scope) = metadata.record(scope) else {
                continue;
            };
            let _ = metadata.for_each_type(&scope, &mut |handle, ty| {
                let owner = metadata.type_name(handle);
                for &m in &ty.methods {
                    let _ = metadata.method_name(m, &owner);
                }
                for &a in &ty.custom_attributes {
                    let _ = metadata.attribute(a);
                }
                for &f in &ty.fields {
                    if let Ok(f) = metadata.record::<crate::metadata::FieldDefinition>(f) {
                        let _ = metadata.constant(f.default_value);
                    }
                }
            });
        }
    }
}
