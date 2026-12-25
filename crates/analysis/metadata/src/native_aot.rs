//! What a program that .NET compiled ahead of time (Native AOT) says of
//! itself.

use serde::Serialize;
use turbonop_core::text::thousands as num;
use turbonop_image::AnyImage;

use crate::summary::count;

/// A program with no IL in it, whose code and runtime are one native image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAot {
    /// The version of .NET that compiled it: `.NET 9`; `None` for one that
    /// isn't known here.
    pub runtime: Option<&'static str>,
    /// The version of its header's format: `10.1`.
    pub format_version: String,
    /// Its header's sections.
    pub section_count: usize,
    /// The assemblies whose types its metadata has.
    pub assemblies: Vec<NativeAotAssembly>,
    /// The functions whose methods its stack trace data names.
    pub named_function_count: usize,
    /// The types that the runtime has a method table of, as far as its
    /// tables lead to them.
    pub type_count: usize,
    /// What the metadata, for reflection and for stack traces, takes.
    pub metadata_size: u64,
    /// What of it can't be read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

/// An assembly that it was compiled from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAotAssembly {
    pub name: String,
    pub version: String,
    /// The types that its metadata has: not all that were compiled.
    pub type_count: usize,
}

impl NativeAot {
    /// What the image `data` says, if it is one.
    pub(crate) fn of(data: &[u8]) -> Option<Self> {
        use turbonop_native_aot::section;
        let image = AnyImage::parse(data).ok()?;
        let program = turbonop_native_aot::NativeAot::find(&image)?;
        let header = program.header();
        let mut problems = program.problems().to_vec();
        let assemblies = program.assemblies().unwrap_or_else(|e| {
            problems.push(format!("its assemblies: {e}"));
            Vec::new()
        });
        let (traced, damage) = program.stack_trace_methods();
        problems.extend(damage.map(|e| format!("its stack traces' table: {e}")));
        let size = |id| header.section(id).and_then(|s| s.size).unwrap_or(0);
        Some(Self {
            runtime: header.runtime().map(turbonop_native_aot::Runtime::name),
            format_version: format!("{}.{}", header.major_version, header.minor_version),
            section_count: header.sections.len(),
            assemblies: assemblies
                .into_iter()
                .map(|a| NativeAotAssembly {
                    name: a.name,
                    version: a.version.map(|n| n.to_string()).join("."),
                    type_count: a.types,
                })
                .collect(),
            named_function_count: traced.len(),
            type_count: program.types().len(),
            metadata_size: size(section::EMBEDDED_METADATA)
                .saturating_add(size(section::STACK_TRACE_METHOD_MAP)),
            problems,
        })
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!(
            "compiled ahead of time by {} (Native AOT, format {}), {}",
            self.runtime
                .unwrap_or("a version of .NET that isn't known here"),
            self.format_version,
            count(self.section_count, "section", "sections")
        ));
        if self.runtime.is_none() {
            return out;
        }
        if !self.assemblies.is_empty() {
            let names: Vec<&str> = self.assemblies.iter().map(|a| a.name.as_str()).collect();
            out.push(format!(
                "made of {}: {}",
                count(names.len(), "assembly", "assemblies"),
                names.join(", ")
            ));
        }
        out.push(format!(
            "it names {} and {}, with {} bytes of metadata",
            count(self.named_function_count, "function", "functions"),
            count(self.type_count, "type", "types"),
            num(self.metadata_size)
        ));
        out.extend(self.problems.iter().map(|p| format!("damaged: {p}")));
        out
    }
}
