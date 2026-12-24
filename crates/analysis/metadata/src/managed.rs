//! What a .NET assembly says of itself, as fields and as the lines written of
//! them.

use serde::Serialize;
use turbonop_clr::heaps::Guid;
use turbonop_clr::identity::AssemblyIdentity;
use turbonop_clr::r2r::NativeKind;
use turbonop_clr::tables::{
    ManifestResourceRow, MethodDebugInformationRow, ModuleRefRow, ModuleRow, TableId,
};
use turbonop_clr::{CliImage, EntryPoint, Metadata};
use turbonop_core::text::thousands as num;

use crate::summary::count;

/// What a .NET assembly, or a module of one, says of itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Managed {
    /// Which assembly it is; none, of a module without a manifest.
    pub identity: Option<Identity>,
    /// Its module's name.
    pub module_name: String,
    /// Its module's version ID, which each build has another of.
    pub module_version_id: Option<String>,
    /// The runtime its metadata names: `v4.0.30319`, since .NET Framework 4.
    pub metadata_version: String,
    /// What it was made for: `.NETCoreApp,Version=v8.0`.
    pub target_framework: Option<String>,
    /// Its header's flags that are set: `IL only`.
    pub header_flags: Vec<&'static str>,
    /// The method a program starts with, if one is IL.
    pub entry_method: Option<String>,
    /// Its strong name's signature: whether one is there, or room for one.
    pub strong_name: StrongName,
    /// The assemblies it refers to.
    pub assembly_references: Vec<Identity>,
    /// The native libraries its methods are declared to be in, and the
    /// modules it refers to.
    pub module_references: Vec<String>,
    /// Its resources.
    pub manifest_resources: Vec<ManifestResource>,
    /// The tables its metadata has.
    pub metadata_tables: Vec<MetadataTable>,
    /// Its native code, if it was compiled ahead of time.
    pub ready_to_run: Option<ReadyToRun>,
    /// Why that can't be read, if it can't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_to_run_error: Option<String>,
}

/// Which assembly is meant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    /// Its simple name.
    pub name: String,
    /// Its version, of four numbers.
    pub version: String,
    /// Its public key's token; none, if it has no key.
    pub public_key_token: Option<String>,
    /// Its language, if it is of one.
    pub culture: Option<String>,
}

/// What is where a strong name's signature is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StrongName {
    /// Nothing.
    None,
    /// Zeros: room for one.
    Reserved,
    /// One. (Whether it is right isn't looked at.)
    Signed,
}

/// A resource an assembly has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestResource {
    /// Its name.
    pub name: String,
    /// Its size; none, if it is in another file, or can't be read.
    pub size: Option<u64>,
    /// Whether other assemblies can use it.
    pub is_public: bool,
}

/// A table of metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataTable {
    /// Its name.
    pub name: &'static str,
    /// How many rows it has.
    pub row_count: u32,
}

/// The native code of an assembly compiled ahead of time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyToRun {
    /// Its format's version: `9.1`.
    pub format_version: String,
    /// The machine it is for.
    pub machine: String,
    /// The system it is for, if it isn't Windows.
    pub system: Option<&'static str>,
    /// What compiled it.
    pub compiler: Option<String>,
    /// The composite image that has its native code, if one does.
    pub composite_image: Option<String>,
    /// Its header's sections.
    pub section_count: usize,
    /// The methods it has native code of, but instances of generic ones.
    pub method_count: usize,
    /// The instances of generic methods it has native code of.
    pub instance_count: usize,
    /// Its native code's size.
    pub code_size: u64,
    /// The cells the runtime fills in as it runs.
    pub import_cell_count: usize,
    /// What of its tables is damaged.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

/// What a portable PDB says of itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortablePdb {
    /// Which build's it is: its assembly's debug directory says the same.
    pub guid: String,
    /// The rest of that: a time, or of a reproducible build a hash.
    pub stamp: u32,
    /// The source files.
    pub document_count: u32,
    /// The methods it has source lines of.
    pub method_count: usize,
    /// The tables it has.
    pub metadata_tables: Vec<MetadataTable>,
}

impl Identity {
    fn of(it: AssemblyIdentity) -> Self {
        Self {
            name: it.name,
            version: it.version.to_string(),
            public_key_token: it.public_key_token,
            culture: Some(it.culture).filter(|c| !c.is_empty()),
        }
    }
}

impl Managed {
    pub(crate) fn of(cli: &CliImage<'_>) -> Self {
        let md = cli.metadata();
        let (ready_to_run, ready_to_run_error) = match cli.native_image() {
            Ok(image) => (image.map(|i| ReadyToRun::of(cli, &i)), None),
            Err(e) => (None, Some(e.to_string())),
        };
        let modules = md.tables().iter::<ModuleRefRow>();
        let module: Option<ModuleRow> = md.row(1);
        Self {
            identity: md.identity().map(Identity::of),
            module_name: md.module_name().unwrap_or_default().into_owned(),
            module_version_id: module
                .and_then(|m| md.guids().get(m.mvid).ok()?)
                .map(|g| g.to_string()),
            metadata_version: md.version().into_owned(),
            target_framework: md.target_framework(),
            header_flags: cli.header().flag_names(),
            entry_method: match cli.entry_point() {
                EntryPoint::Token(t) => md.member_name(t).ok(),
                EntryPoint::None | EntryPoint::Native(_) => None,
            },
            strong_name: match cli.strong_name_signature() {
                Some(Ok(s)) if !s.is_zero() => StrongName::Signed,
                Some(Ok(_)) => StrongName::Reserved,
                Some(Err(_)) | None => StrongName::None,
            },
            assembly_references: md.assembly_references().map(Identity::of).collect(),
            module_references: modules
                .map(|(_, m)| md.string(m.name).into_owned())
                .collect(),
            manifest_resources: resources(cli, md),
            metadata_tables: tables(md),
            ready_to_run,
            ready_to_run_error,
        }
    }

    fn rows(&self, table: TableId) -> u32 {
        let its = self.metadata_tables.iter();
        let its = its.filter(|t| t.name == table.name());
        its.map(|t| t.row_count).sum()
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(match &self.identity {
            Some(it) => format!(
                "assembly {} {}, {} assembly references",
                it.name,
                it.version,
                self.assembly_references.len()
            ),
            None => format!("module {} (no assembly manifest)", self.module_name),
        });
        if let Some(framework) = &self.target_framework {
            out.push(format!("made for {framework}"));
        }
        out.push(format!(
            "{} types, {} methods, {} fields; {} type references, {} member references",
            self.rows(TableId::TypeDef),
            self.rows(TableId::MethodDef),
            self.rows(TableId::Field),
            self.rows(TableId::TypeRef),
            self.rows(TableId::MemberRef)
        ));
        out.push(tables_line(&self.metadata_tables));
        if let Some(e) = &self.ready_to_run_error {
            out.push(format!("ReadyToRun header unreadable: {e}"));
        }
        out.extend(self.ready_to_run.iter().flat_map(ReadyToRun::lines));
        out
    }
}

fn tables(md: &Metadata<'_>) -> Vec<MetadataTable> {
    let counts = md.row_counts().into_iter();
    let table = |(table, row_count): (TableId, u32)| MetadataTable {
        name: table.name(),
        row_count,
    };
    counts.map(table).collect()
}

fn tables_line(tables: &[MetadataTable]) -> String {
    let each: Vec<String> = tables
        .iter()
        .map(|t| format!("{} {}", t.name, t.row_count))
        .collect();
    format!("metadata tables: {}", each.join(", "))
}

impl PortablePdb {
    /// (None, of metadata that is no PDB's.)
    pub(crate) fn of(md: &Metadata<'_>) -> Option<Self> {
        let pdb = md.pdb()?;
        let (guid, stamp) = pdb.id.split_first_chunk::<16>()?;
        let methods = md.tables().iter::<MethodDebugInformationRow>();
        Some(Self {
            guid: Guid(*guid).to_string(),
            stamp: stamp.iter().rev().fold(0, |n, b| (n << 8) | u32::from(*b)),
            document_count: md.tables().rows(TableId::Document),
            method_count: methods.filter(|(_, m)| m.sequence_points.0 != 0).count(),
            metadata_tables: tables(md),
        })
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        vec![
            format!("{{{}}}, stamp {:08x}", self.guid.to_uppercase(), self.stamp),
            format!(
                "source lines of {}, in {}",
                count(self.method_count, "method", "methods"),
                count(self.document_count as usize, "file", "files")
            ),
            tables_line(&self.metadata_tables),
        ]
    }
}

fn resources(cli: &CliImage<'_>, md: &Metadata<'_>) -> Vec<ManifestResource> {
    /// `ManifestResourceAttributes.VisibilityMask` and `Public`.
    const VISIBILITY: u32 = 7;
    const PUBLIC: u32 = 1;
    let rows = md.tables().iter::<ManifestResourceRow>();
    rows.map(|(_, row)| ManifestResource {
        name: md.string(row.name).into_owned(),
        size: row
            .implementation
            .is_null()
            .then(|| cli.resource_at(row.offset).ok())
            .flatten()
            .map(|(data, _)| data.len() as u64),
        is_public: row.flags & VISIBILITY == PUBLIC,
    })
    .collect()
}

impl ReadyToRun {
    fn of(cli: &CliImage<'_>, image: &turbonop_clr::r2r::ReadyToRun<'_>) -> Self {
        let header = image.header();
        let (machine, system) = image.target();
        let of = |kind| image.methods().iter().filter(|m| m.kind == kind).count();
        let functions = image.functions().iter();
        Self {
            format_version: format!("{}.{}", header.major_version, header.minor_version),
            machine: machine.short_name().to_string(),
            system,
            compiler: cli.compiler_identifier(),
            composite_image: image.owner(),
            section_count: header.sections.len(),
            method_count: of(NativeKind::Method),
            instance_count: of(NativeKind::Instance),
            code_size: functions
                .filter_map(|f| f.end.map(|end| u64::from(end.saturating_sub(f.start))))
                .sum(),
            import_cell_count: image.cells().len(),
            problems: image.problems().iter().map(ToString::to_string).collect(),
        }
    }

    fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!(
            "ReadyToRun {} for {}{}, {} sections{}",
            self.format_version,
            self.machine,
            self.system.map_or_else(String::new, |s| format!(" {s}")),
            self.section_count,
            self.compiler
                .as_ref()
                .map_or_else(String::new, |c| format!(", {c}"))
        ));
        if let Some(owner) = &self.composite_image {
            out.push(format!("its native code is in {owner}"));
        }
        out.push(format!(
            "native code of {} and {} ({} bytes), {}",
            count(self.method_count, "method", "methods"),
            count(
                self.instance_count,
                "instance of generic ones",
                "instances of generic ones"
            ),
            num(self.code_size),
            count(self.import_cell_count, "import cell", "import cells")
        ));
        for problem in &self.problems {
            out.push(format!("its native tables are damaged: {problem}"));
        }
        out
    }
}
