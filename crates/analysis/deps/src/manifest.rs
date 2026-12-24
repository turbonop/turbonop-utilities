//! Side-by-side manifests: the assemblies an image depends on
//! (`<dependentAssembly><assemblyIdentity .../>`), the files an assembly has
//! (`<file name="..."/>`), and the versions a policy or a program's
//! configuration puts in place of others (`<bindingRedirect .../>`); and what
//! else a .NET program's configuration says of where its assemblies are.
//!
//! Read tag by tag, comments left out; what isn't one of these is passed
//! over. Bounded: the file to 2^20 bytes, each list to 2^12 entries.

/// The most of a manifest read.
const MAX_MANIFEST: usize = 1 << 20;
/// The most entries of a list kept.
const MAX_ENTRIES: usize = 1 << 12;

/// A version, `1.2.3.4`.
pub(crate) type Version = [u32; 4];

/// The version `text` names (its missing parts 0).
pub(crate) fn version(text: &str) -> Option<Version> {
    let mut out = [0; 4];
    let mut parts = text.trim().split('.');
    for slot in &mut out {
        match parts.next() {
            Some(p) => *slot = p.parse().ok()?,
            None => break,
        }
    }
    parts.next().is_none().then_some(out)
}

/// An assembly's name, as a manifest gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Assembly {
    /// Its type: `win32` of those that Windows' loader finds.
    pub kind: String,
    pub name: String,
    pub version: String,
    /// Its processor (`amd64`, `*`), lower case.
    pub arch: String,
    /// Its public key's token, lower case.
    pub token: String,
    /// Its language (`en-us`, `*`), lower case.
    pub language: String,
    /// Whether what depends on it does without (`optional="yes"`).
    pub optional: bool,
}

impl Assembly {
    /// How it's shown: its name and version.
    pub fn label(&self) -> String {
        format!("{} {}", self.name, self.version)
    }
}

/// A version of an assembly put in place of others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Redirect {
    pub assembly: Assembly,
    /// The versions replaced, from the first to the last.
    pub from: (Version, Version),
    pub to: String,
}

/// Where a .NET program's configuration says a version of an assembly is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeBase {
    pub assembly: Assembly,
    pub version: String,
    pub place: String,
}

/// What a manifest, or a configuration, says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Manifest {
    /// The assembly it is of.
    pub identity: Option<Assembly>,
    pub dependencies: Vec<Assembly>,
    pub files: Vec<String>,
    pub redirects: Vec<Redirect>,
    /// A .NET program's: `<codeBase>`s.
    pub code_bases: Vec<CodeBase>,
    /// The directories below the program's that assemblies are looked for
    /// in (`<probing privatePath="...">`).
    pub private_paths: Vec<String>,
    /// The runtimes it runs on, the first choice first
    /// (`<supportedRuntime version="...">`).
    pub runtimes: Vec<String>,
    /// Whether publishers' policies don't count (`<publisherPolicy
    /// apply="no">`, for all assemblies).
    pub without_policies: bool,
}

/// The manifest in `data` (UTF-8, or UTF-16 with a byte order mark), or
/// what of one can be read.
pub(crate) fn parse(data: &[u8]) -> Manifest {
    let data = &data[..data.len().min(MAX_MANIFEST)];
    let text = match data {
        [0xFF, 0xFE, rest @ ..] => String::from_utf16_lossy(
            &rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        ),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(data).into_owned(),
    };
    let mut out = Manifest::default();
    let mut optional = false;
    // The dependent assembly under way: whether in one, and its identity.
    let mut dependent: Option<Option<Assembly>> = None;
    let mut rest = text.as_str();
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        if let Some(comment) = rest.strip_prefix("!--") {
            rest = comment.find("-->").map_or("", |e| &comment[e + 3..]);
            continue;
        }
        let end = tag_end(rest);
        let tag = &rest[..end];
        rest = &rest[end..];
        let (close, tag) = match tag.strip_prefix('/') {
            Some(t) => (true, t),
            None => (false, tag),
        };
        let name = tag
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase();
        let get = |key: &str| attribute(tag, key).unwrap_or_default();
        match (local.as_str(), close) {
            ("dependency", false) => optional = get("optional").eq_ignore_ascii_case("yes"),
            ("dependency", true) => optional = false,
            ("dependentassembly", close) => dependent = (!close).then_some(None),
            ("assemblyidentity", false) => {
                let assembly = Assembly {
                    kind: get("type").to_ascii_lowercase(),
                    name: get("name"),
                    version: get("version"),
                    arch: get("processorarchitecture").to_ascii_lowercase(),
                    token: get("publickeytoken").to_ascii_lowercase(),
                    language: get("language").to_ascii_lowercase(),
                    optional,
                };
                if assembly.name.is_empty() {
                    continue;
                }
                match &mut dependent {
                    Some(identity) => {
                        *identity = Some(assembly.clone());
                        if out.dependencies.len() < MAX_ENTRIES
                            && !out.dependencies.contains(&assembly)
                        {
                            out.dependencies.push(assembly);
                        }
                    }
                    None => {
                        out.identity.get_or_insert(assembly);
                    }
                }
            }
            ("bindingredirect", false) => {
                let old = get("oldversion");
                let (first, last) = old.split_once('-').unwrap_or((&old, &old));
                if let (Some(Some(assembly)), Some(first), Some(last)) =
                    (&dependent, version(first), version(last))
                    && out.redirects.len() < MAX_ENTRIES
                {
                    out.redirects.push(Redirect {
                        assembly: assembly.clone(),
                        from: (first, last),
                        to: get("newversion"),
                    });
                }
            }
            ("codebase", false) => {
                if let Some(Some(assembly)) = &dependent
                    && out.code_bases.len() < MAX_ENTRIES
                {
                    out.code_bases.push(CodeBase {
                        assembly: assembly.clone(),
                        version: get("version"),
                        place: get("href"),
                    });
                }
            }
            ("probing", false) => {
                let paths = get("privatepath");
                let paths = paths.split(';').map(str::trim).filter(|p| !p.is_empty());
                let room = MAX_ENTRIES.saturating_sub(out.private_paths.len());
                out.private_paths
                    .extend(paths.take(room).map(str::to_string));
            }
            ("supportedruntime", false) => {
                if out.runtimes.len() < MAX_ENTRIES {
                    out.runtimes.push(get("version"));
                }
            }
            ("publisherpolicy", false) if dependent.is_none() => {
                out.without_policies = get("apply").eq_ignore_ascii_case("no");
            }
            ("file", false) => {
                let file = get("name");
                if !file.is_empty() && out.files.len() < MAX_ENTRIES {
                    out.files.push(file);
                }
            }
            _ => {}
        }
    }
    out
}

/// Where the tag that `text` starts in ends: its `>`, outside quotes.
fn tag_end(text: &str) -> usize {
    let mut quote = None;
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (None, '>') => return i,
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            _ => {}
        }
    }
    text.len()
}

/// The value of attribute `key` (lower case; case aside) in a tag's text.
fn attribute(tag: &str, key: &str) -> Option<String> {
    let mut rest = tag;
    loop {
        let equals = rest.find('=')?;
        let name = rest[..equals]
            .trim_end()
            .rsplit(|c: char| c.is_ascii_whitespace())
            .next()?;
        let value = rest[equals + 1..].trim_start();
        let quote = value.chars().next().filter(|&c| c == '"' || c == '\'')?;
        let value = &value[1..];
        let end = value.find(quote)?;
        if name.eq_ignore_ascii_case(key) {
            return Some(value[..end].trim().to_string());
        }
        rest = &value[end + 1..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMCTL: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Program" version="1.0.0.0"/>
  <trustInfo/>
  <!-- <dependency><dependentAssembly><assemblyIdentity name="Commented.Out"
       version="1.0.0.0"/></dependentAssembly></dependency> -->
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <asmv3:dependency optional='yes'><asmv3:dependentAssembly><asmv3:assemblyIdentity name='Other.Assembly' version='1.2.3.4' processorArchitecture='amd64' publicKeyToken='ABC'/></asmv3:dependentAssembly></asmv3:dependency>
</assembly>"#;

    #[test]
    fn dependent_assemblies() {
        let m = parse(COMCTL.as_bytes());
        assert_eq!(m.identity.as_ref().unwrap().name, "Program");
        let deps = &m.dependencies;
        assert_eq!(deps.len(), 2, "{deps:?}");
        assert_eq!(deps[0].name, "Microsoft.Windows.Common-Controls");
        assert_eq!(deps[0].version, "6.0.0.0");
        assert_eq!(deps[0].arch, "*");
        assert_eq!(deps[0].token, "6595b64144ccf1df");
        assert!(!deps[0].optional);
        assert_eq!(deps[1].name, "Other.Assembly");
        assert_eq!(deps[1].token, "abc");
        assert!(deps[1].optional);
        // UTF-16, with its mark.
        let mut wide = vec![0xFF, 0xFE];
        wide.extend(COMCTL.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(parse(&wide), m);
        // Hostile: unterminated, attributes without values, none at all.
        for bad in [
            "<dependentAssembly><assemblyIdentity name=",
            "<dependentAssembly",
            "<dependentAssembly><assemblyIdentity name='x",
            "<!-- ",
            "<",
            "</",
            "",
            "<\u{e9}=\u{e9} name=\u{e9}>",
        ] {
            assert!(parse(bad.as_bytes()).dependencies.is_empty(), "{bad}");
        }
        assert!(
            parse(b"<dependentAssembly><assemblyIdentity name=\"\"/>")
                .dependencies
                .is_empty()
        );
    }

    #[test]
    fn a_policy_and_an_assembly() {
        let m = parse(
            br#"<assembly><assemblyIdentity type="win32-policy" name="policy.9.0.Asm" version="9.0.3.0"/>
<dependency><dependentAssembly><assemblyIdentity name="Asm" publicKeyToken="aa"/>
<bindingRedirect oldVersion="9.0.0.0-9.0.2.5" newVersion="9.0.3.0"/>
<bindingRedirect oldVersion="9.0.2.9" newVersion="9.0.3.0"/>
<bindingRedirect oldVersion="all" newVersion="9.0.3.0"/>
</dependentAssembly></dependency><file name="a.dll" hash="x>y"/><file name="b.dll"/></assembly>"#,
        );
        assert_eq!(m.files, ["a.dll", "b.dll"]);
        let ranges: Vec<_> = m.redirects.iter().map(|r| r.from).collect();
        assert_eq!(
            ranges,
            [([9, 0, 0, 0], [9, 0, 2, 5]), ([9, 0, 2, 9], [9, 0, 2, 9])]
        );
        assert_eq!(m.redirects[0].assembly.name, "Asm");
        assert_eq!(m.redirects[0].to, "9.0.3.0");
    }

    #[test]
    fn a_dotnet_configuration() {
        let m = parse(
            br#"<configuration><startup><supportedRuntime version="v4.0" sku="x"/></startup>
<runtime><assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1"><publisherPolicy apply="no"/>
<probing privatePath="bin; x\y;"/><dependentAssembly><publisherPolicy apply="yes"/>
<assemblyIdentity name="Lib" publicKeyToken="AA" culture="neutral"/>
<codeBase version="2.0.0.0" href="v2/Lib.dll"/></dependentAssembly></assemblyBinding></runtime></configuration>"#,
        );
        assert_eq!(m.private_paths, ["bin", "x\\y"]);
        assert_eq!(m.runtimes, ["v4.0"]);
        assert!(m.without_policies);
        let base = &m.code_bases[0];
        assert_eq!((&*base.assembly.name, &*base.version), ("Lib", "2.0.0.0"));
        assert_eq!(base.place, "v2/Lib.dll");
    }

    #[test]
    fn versions() {
        assert_eq!(version("6.0.26100.1"), Some([6, 0, 26100, 1]));
        assert_eq!(version("6.0"), Some([6, 0, 0, 0]));
        assert_eq!(version("6.0.0.0.0"), None);
        assert_eq!(version("6.x"), None);
        assert_eq!(version(""), None);
    }
}
