//! What nothing uses of a .NET assembly: against tools/clr/Trim.cs, whose
//! names say what is used, and against the runtime, by what it ran.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use turbonop_clr::{CliImage, TableId, Token};
use turbonop_debuginfo::clr_backend::ClrInfo;
use turbonop_references::trimming::{Roots, Unused, Users, unused};

use turbonop_global_alloc as _;

fn testdata(name: &str) -> PathBuf {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/clr");
    Path::new(root).join(name)
}

/// What nothing uses of the assembly at `path`, and its methods' names.
fn of(path: &Path, users: Option<&Users>) -> (Unused, Vec<String>) {
    let data = std::fs::read(path).unwrap();
    let info = ClrInfo::parse(&data).unwrap();
    let roots = users.map_or(Roots::Own, Roots::Users);
    let found = unused(&info, roots).unwrap();
    (found, info.names().methods.clone())
}

/// The methods, of those in `ran` (tools/clr/Ran.cs' list) of the assembly
/// `file`, that are said not to be used.
fn wrong(ran: &str, file: &str, found: &Unused, names: &[String]) -> Vec<String> {
    let lines = ran.lines().filter_map(|l| l.split_once('\t'));
    let tokens = lines.filter(|(f, _)| *f == file);
    let rows: BTreeSet<u32> = tokens
        .map(|(_, t)| Token(u32::from_str_radix(t, 16).unwrap()).rid())
        .collect();
    assert!(!rows.is_empty(), "{file}");
    let wrong = found.methods.iter().filter(|m| rows.contains(m));
    wrong.map(|m| names[*m as usize - 1].clone()).collect()
}

#[test]
fn what_has_unused_in_its_name_is_unused() {
    let path = testdata("Trim.dll");
    let (found, names) = of(&path, None);
    let data = std::fs::read(&path).unwrap();
    let image = CliImage::parse_bytes(&data).unwrap().unwrap();
    let md = image.metadata();
    let with_il = |m: &u32| {
        let row = md.row::<turbonop_clr::tables::MethodDefRow>(*m);
        row.is_some_and(|r| r.rva != 0)
    };
    let all = (1..=md.tables().rows(TableId::MethodDef)).filter(with_il);
    let expected: Vec<&str> = all
        .map(|m| names[m as usize - 1].as_str())
        .filter(|n| {
            let others = ["Made::.ctor(string)", "Program::remove_Changed("];
            n.contains("Unused") || others.iter().any(|o| n.starts_with(o))
        })
        .collect();
    let methods = found.methods.iter();
    let methods: Vec<&str> = methods.map(|m| names[*m as usize - 1].as_str()).collect();
    assert_eq!(methods, expected);
    // (The table that only an unused method reads: twelve numbers.)
    assert_eq!(found.fields.len(), 1);
    let total: u64 = found.parts.iter().map(|p| p.1).sum();
    assert_eq!(total, found.size);
    // (A type nothing uses is one part, those in it too.)
    let square = found
        .parts
        .iter()
        .filter(|p| p.0.starts_with("UnusedSquare"));
    assert_eq!(square.count(), 1, "{:?}", found.parts);
}

/// Of an image compiled ahead of time, the native code too, by the map its
/// compiler wrote.
#[test]
fn native_code_of_what_is_unused() {
    let (il, _) = of(&testdata("Trim.dll"), None);
    let (compiled, _) = of(&testdata("crossgen/Trim.dll"), None);
    assert_eq!(compiled.methods, il.methods);
    assert_eq!(il.native_size, 0);
    assert_eq!(compiled.size, il.size + compiled.native_size);
    let map = std::fs::read_to_string(testdata("crossgen/Trim.map")).unwrap();
    let sizes = map.lines().filter_map(|l| {
        let mut parts = l.splitn(3, ' ');
        let (_, size, name) = (parts.next()?, parts.next()?, parts.next()?);
        let is_unused = ["Unused", "Made::.ctor(System.String)", "::remove_Changed("];
        let is_unused = is_unused.iter().any(|n| name.contains(n));
        is_unused.then(|| u64::from_str_radix(size, 16).unwrap())
    });
    assert_eq!(compiled.native_size, sizes.sum::<u64>());
}

#[test]
fn what_ran_is_used() {
    let ran = std::fs::read_to_string(testdata("Trim.ran.txt")).unwrap();
    let (found, names) = of(&testdata("Trim.dll"), None);
    assert_eq!(
        wrong(&ran, "Trim.dll", &found, &names),
        Vec::<String>::new()
    );
}

/// By what an assembly's users name, less of it is used than by what they can.
#[test]
fn a_library_is_used_by_what_its_users_name() {
    let path = testdata("../deps/dotnet/Lib-2.dll");
    let (own, _) = of(&path, None);
    let user = std::fs::read(testdata("../deps/dotnet/app.dll")).unwrap();
    let user = CliImage::parse_bytes(&user).unwrap().unwrap();
    let mut users = Users::default();
    users.add(&user, "Lib");
    assert_eq!(users.count, 1);
    let (by_users, names) = of(&path, Some(&users));
    assert!(own.methods.iter().all(|m| by_users.methods.contains(m)));
    let named: Vec<&str> = by_users
        .methods
        .iter()
        .map(|m| names[*m as usize - 1].as_str())
        .collect();
    assert!(!named.is_empty(), "{names:?}");
    // (One that doesn't refer to it says nothing.)
    let other = std::fs::read(testdata("Hello.exe")).unwrap();
    users.add(&CliImage::parse_bytes(&other).unwrap().unwrap(), "Lib");
    assert_eq!(users.count, 1);
}

/// By hand: what the runtime ran of the assembly `TRIMMING_ASSEMBLY`, as
/// tools/clr/Ran.cs listed it in `TRIMMING_RAN`, is used, by its own reckoning
/// or by those in the directory `TRIMMING_USERS`.
#[test]
#[ignore = "of assemblies given by hand"]
fn what_ran_of_an_assembly_is_used() {
    let var = |name| std::env::var(name).unwrap();
    let path = PathBuf::from(var("TRIMMING_ASSEMBLY"));
    let file = path.file_name().unwrap().to_str().unwrap();
    let users = std::env::var("TRIMMING_USERS").ok().map(|dir| {
        let mut users = Users::default();
        for entry in std::fs::read_dir(dir).unwrap() {
            let data = std::fs::read(entry.unwrap().path()).unwrap_or_default();
            if let Ok(Some(image)) = CliImage::parse_bytes(&data) {
                users.add(&image, file.trim_end_matches(".dll"));
            }
        }
        users
    });
    let started = std::time::Instant::now();
    let (found, names) = of(&path, users.as_ref());
    let took = started.elapsed();
    let ran = std::fs::read_to_string(var("TRIMMING_RAN")).unwrap();
    let wrong = wrong(&ran, file, &found, &names);
    println!(
        "{file}: {} methods, {} unused, {} bytes, {took:?}; {} of them ran",
        names.len(),
        found.methods.len(),
        found.size,
        wrong.len()
    );
    for name in &wrong {
        println!("  {name}");
    }
}

/// By hand: of .NET's own libraries in the directory `TRIMMING_FRAMEWORK`,
/// which .NET's build trims, how much is said not to be used.
#[test]
#[ignore = "of assemblies given by hand"]
fn little_is_left_of_what_is_trimmed() {
    let dir = std::env::var("TRIMMING_FRAMEWORK").unwrap();
    let mut all = (0usize, 0usize);
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let data = std::fs::read(&path).unwrap_or_default();
        if !matches!(CliImage::parse_bytes(&data), Ok(Some(i)) if !i.is_mixed()) {
            continue;
        }
        let (found, names) = of(&path, None);
        all = (all.0 + found.methods.len(), all.1 + names.len());
        if !found.methods.is_empty() {
            println!(
                "{}: {} of {}, {} bytes",
                path.display(),
                found.methods.len(),
                names.len(),
                found.size
            );
            for (name, size) in found.parts.iter().take(6) {
                println!("  {size:6} {name}");
            }
        }
    }
    println!("{} of {} methods", all.0, all.1);
}
