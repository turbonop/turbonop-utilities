//! What an application's manifest says of it, as far as what installs it
//! asks.

use turbonop_core::Result;

use crate::table::Table;
use crate::value::Value;
use crate::xml::{self, Attribute, Document};

/// The resource ids of the attributes read here: what Android goes by.
mod id {
    pub const NAME: u32 = 0x0101_0003;
    pub const DEBUGGABLE: u32 = 0x0101_000F;
    pub const MIN_SDK: u32 = 0x0101_020C;
    pub const VERSION_CODE: u32 = 0x0101_021B;
    pub const VERSION_NAME: u32 = 0x0101_021C;
    pub const TARGET_SDK: u32 = 0x0101_0270;
    pub const MAX_SDK: u32 = 0x0101_0271;
    pub const EXTRACT_NATIVE_LIBS: u32 = 0x0101_04EA;
    pub const COMPILE_SDK: u32 = 0x0101_0572;
    pub const VERSION_CODE_MAJOR: u32 = 0x0101_0576;
}

/// An application's manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    /// Its package: the application's id.
    pub package: String,
    /// The split of an application that this APK is, if it is one
    /// (`config.arm64_v8a`).
    pub split: Option<String>,
    /// Its version's number: `versionCodeMajor`, if it has one, in the high
    /// half.
    pub version_code: Option<u64>,
    /// Its version, for people. (A reference to a resource that isn't in
    /// the table given is left as one: `@string/version`.)
    pub version_name: Option<String>,
    /// The least API level it runs on: a number, or a preview's name.
    pub min_sdk: Option<String>,
    /// The API level it was made for.
    pub target_sdk: Option<String>,
    /// The greatest it installs on.
    pub max_sdk: Option<String>,
    /// The API level it was compiled with.
    pub compile_sdk: Option<String>,
    /// Whether it can be debugged.
    pub debuggable: bool,
    /// Whether its native libraries are to be unpacked as it is installed;
    /// what it is, if it doesn't say, is the installer's to say (yes, of
    /// those made for before API level 23).
    pub extract_native_libs: Option<bool>,
    /// The permissions it asks for.
    pub permissions: Vec<String>,
    /// How many activities, services, receivers, and providers it has.
    pub components: [usize; 4],
}

impl Manifest {
    /// Reads the manifest `data`, of an APK, a bundle, or a library; `table` is the
    /// APK's resource table, if it has one.
    ///
    /// # Errors
    ///
    /// If it isn't XML (compiled, of either kind, or as it is written), or
    /// is damaged.
    pub fn parse(data: &[u8], table: Option<&Table<'_>>) -> Result<Self> {
        let document = if xml::is_compiled(data) {
            Document::parse(data)?
        } else if data.trim_ascii_start().starts_with(b"<") || data.starts_with(b"\xEF\xBB\xBF") {
            Document::parse_text(data)?
        } else {
            Document::parse_proto(data)?
        };
        Ok(Self::of(&document, table))
    }

    /// What `document` says.
    pub fn of(document: &Document, table: Option<&Table<'_>>) -> Self {
        let mut out = Self::default();
        let text = |a: &Attribute| shown(a, table);
        let number = |a: &Attribute| {
            let value = table.map_or(a.value, |t| t.resolve(a.value));
            value.integer().or_else(|| a.text.as_ref()?.parse().ok())
        };
        let truth = |a: &Attribute| match table.map_or(a.value, |t| t.resolve(a.value)) {
            Value::Boolean(v) => Some(v),
            _ => a.text.as_ref()?.parse().ok(),
        };
        for (depth, e) in document.elements() {
            match (depth, e.name.as_str()) {
                (0, "manifest") => {
                    out.package = e.plain("package").and_then(&text).unwrap_or_default();
                    out.split = e.plain("split").and_then(&text);
                    let major = e.android("versionCodeMajor", id::VERSION_CODE_MAJOR);
                    let major = major.and_then(number).unwrap_or(0);
                    out.version_code = e
                        .android("versionCode", id::VERSION_CODE)
                        .and_then(number)
                        .map(|code| u64::from(major) << 32 | u64::from(code));
                    out.version_name = e.android("versionName", id::VERSION_NAME).and_then(&text);
                    out.compile_sdk = e
                        .android("compileSdkVersion", id::COMPILE_SDK)
                        .and_then(&text);
                }
                (1, "uses-sdk") => {
                    let of = |name, id| e.android(name, id).and_then(&text);
                    out.min_sdk = of("minSdkVersion", id::MIN_SDK);
                    out.target_sdk = of("targetSdkVersion", id::TARGET_SDK);
                    out.max_sdk = of("maxSdkVersion", id::MAX_SDK);
                }
                (1, "uses-permission" | "uses-permission-sdk-23") => {
                    out.permissions
                        .extend(e.android("name", id::NAME).and_then(&text));
                }
                (1, "application") => {
                    let of = |name, id| e.android(name, id).and_then(truth);
                    out.debuggable = of("debuggable", id::DEBUGGABLE).unwrap_or(false);
                    out.extract_native_libs = of("extractNativeLibs", id::EXTRACT_NATIVE_LIBS);
                }
                (2, "activity") => out.components[0] += 1,
                (2, "service") => out.components[1] += 1,
                (2, "receiver") => out.components[2] += 1,
                (2, "provider") => out.components[3] += 1,
                _ => {}
            }
        }
        out
    }
}

/// An attribute's value for a person: a string, else the value; a
/// reference, by what it comes to in `table`, else as one.
fn shown(a: &Attribute, table: Option<&Table<'_>>) -> Option<String> {
    let value = table.map_or(a.value, |t| t.resolve(a.value));
    if let (Value::String(_), None) = (a.value, &a.text) {
        return None;
    }
    if a.value.reference().is_none() {
        return Some(a.text.clone().unwrap_or_else(|| value.to_string()));
    }
    if let Some(name) = &a.reference {
        return Some(format!("@{name}"));
    }
    Some(match value {
        Value::String(at) => table?.strings.get(at)?,
        value => value.to_string(),
    })
}
