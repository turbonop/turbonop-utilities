//! What portable PDBs say besides lines: the constants and state machines of
//! `tools/clr/Debugging.cs`, as it has them; the imports, as
//! System.Reflection.Metadata reads them (the oracle's `using` lines); and
//! what the C# and Visual Basic compilers add for debuggers.

use std::path::PathBuf;

use turbonop_clr::pdb::constants::Constant;
use turbonop_clr::pdb::custom::{Await, Custom, EmbeddedSource, Kind, Lambdas, LocalSlot, Value};
use turbonop_clr::pdb::imports::{Target, imports};
use turbonop_clr::state_machine::{StateMachine, StateMachineKind};
use turbonop_clr::tables::{
    ImportScopeRow, LocalConstantRow, LocalVariableRow, MethodDefRow, TypeDefRow,
};
use turbonop_clr::{BlobIndex, CliImage, Metadata, TableId, Token};

fn testdata(name: &str) -> Vec<u8> {
    let of_clr = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/clr");
    std::fs::read(of_clr.join(name)).unwrap()
}

/// The method `ty::name`'s row.
fn method(md: &Metadata<'_>, ty: &str, name: &str) -> u32 {
    let rows = 1..=md.tables().rows(TableId::MethodDef);
    let mut its = rows.filter(|&m| {
        let row: MethodDefRow = md.row(m).unwrap();
        let owner: TypeDefRow = md.row(md.method_owner(m).unwrap()).unwrap();
        md.string(row.name) == name && md.string(owner.type_name) == ty
    });
    its.next().unwrap()
}

#[test]
fn constants_are_the_source_s() {
    let (image, pdb) = (testdata("Debugging.dll"), testdata("Debugging.pdb"));
    let cli = CliImage::parse_bytes(&image).unwrap().unwrap();
    let pdb = Metadata::parse(&pdb).unwrap();
    let types = Some(cli.metadata());
    let read = pdb.tables().iter::<LocalConstantRow>().map(|(_, row)| {
        let c = Constant::parse(&pdb, types, row.signature).unwrap();
        format!(
            "{} {} = {}",
            c.type_name(types),
            pdb.string(row.name),
            c.value
        )
    });
    let expected = [
        "bool yes = true",
        r"char letter = '\u20ac'",
        "int8 tiny = -5",
        "uint8 small = 250",
        "int16 brief = -30000",
        "uint16 word = 60000",
        "int32 count = -123456789",
        "uint32 size = 4000000000",
        "int64 big = -1234567890123456789",
        "uint64 huge = 18000000000000000000",
        "float32 half = 0.5",
        "float64 third = -2.25",
        r#"string text = "constant \"text\"\n""#,
        "string none = null",
        "object nothing = null",
        "[System.Runtime]System.Decimal money = -12345.678",
        "Debugging.Shade shade = 200",
        "[System.Runtime]System.Type type = null",
        "int32 inner = 7",
    ];
    assert_eq!(read.collect::<Vec<_>>(), expected);
}

/// `pdb`'s imports as `ClrDump.cs` writes them.
fn as_the_oracle(pdb: &Metadata<'_>) -> Vec<String> {
    let text = |b: BlobIndex| String::from_utf8(pdb.blob(b).unwrap().to_vec()).unwrap();
    let scopes = pdb.tables().iter::<ImportScopeRow>();
    let all = scopes.flat_map(|(_, scope)| imports(pdb.blob(scope.imports).unwrap()).unwrap());
    all.map(|import| {
        let has = usize::from(import.alias.is_some());
        let mut assembly = Token(0);
        let mut row = |rid| assembly = Token::new(TableId::AssemblyRef, rid);
        let (kind, ty, name) = match import.target {
            Target::Namespace(n) => ([1, 7][has], String::new(), text(n)),
            Target::AssemblyNamespace(rid, n) => {
                row(rid);
                ([2, 8][has], String::new(), text(n))
            }
            Target::Type(t) => ([3, 9][has], t.to_string(), String::new()),
            Target::XmlNamespace(n) => (4, String::new(), text(n)),
            Target::ExternAlias => (5, String::new(), String::new()),
            Target::Assembly(rid) => {
                row(rid);
                (6, String::new(), String::new())
            }
        };
        let alias = import.alias.map_or_else(String::new, text);
        format!("  using {kind} alias={alias} assembly={assembly} type={ty} namespace={name}")
    })
    .collect()
}

#[test]
fn imports_are_the_oracle_s() {
    for (name, count) in [("Debugging.pdb", 10), ("Sample.pdb", 6)] {
        let data = testdata(name);
        let dump = String::from_utf8(testdata(&format!("{name}.dump.txt"))).unwrap();
        let theirs = dump.lines().filter(|l| l.starts_with("  using "));
        let theirs: Vec<&str> = theirs.collect();
        assert_eq!(theirs.len(), count, "{name}");
        assert_eq!(as_the_oracle(&Metadata::parse(&data).unwrap()), theirs);
    }
}

/// Of the local `name`.
fn local(pdb: &Metadata<'_>, name: &str) -> Token {
    let mut all = pdb.tables().iter::<LocalVariableRow>();
    let (rid, _) = all.find(|(_, v)| pdb.string(v.name) == name).unwrap();
    Token::new(TableId::LocalVariable, rid)
}

#[test]
fn what_the_compiler_adds() {
    let (image, pdb) = (testdata("Debugging.dll"), testdata("Debugging.pdb"));
    let cli = CliImage::parse_bytes(&image).unwrap().unwrap();
    let md = cli.metadata();
    let pdb = Metadata::parse(&pdb).unwrap();
    let of = |token, kind| Custom::find(&pdb, token, kind);
    let of_method = |ty, name, kind| {
        let method = Token::new(TableId::MethodDef, method(md, ty, name));
        Custom::find(&pdb, method, kind)
    };
    let module = Token::new(TableId::Module, 1);

    // `dynamic late`, `List<dynamic> lates`, and `(int count, string name)`.
    let dynamic = |name| of(local(&pdb, name), Kind::DynamicLocal);
    assert_eq!(dynamic("late"), Some(Value::DynamicLocal(vec![true])));
    assert_eq!(
        dynamic("lates"),
        Some(Value::DynamicLocal(vec![false, true]))
    );
    assert_eq!(dynamic("named"), None);
    let names = vec!["count".to_owned(), "name".to_owned()];
    assert_eq!(
        of(local(&pdb, "named"), Kind::TupleElementNames),
        Some(Value::TupleElementNames(names))
    );

    let Some(Value::EmbeddedSource(EmbeddedSource::Deflated { size, .. })) =
        of(Token::new(TableId::Document, 1), Kind::EmbeddedSource)
    else {
        panic!("Debugging.cs is embedded");
    };
    let source = include_str!("../../../../../tools/clr/Debugging.cs");
    assert_eq!(size as usize, source.replace('\r', "").len());
    assert_eq!(
        of(Token::new(TableId::Document, 2), Kind::EmbeddedSource),
        None
    );
    let link = include_bytes!("../../../../../tools/clr/Debugging.sourcelink.json");
    let Some(Value::SourceLink(json)) = of(module, Kind::SourceLink) else {
        panic!("it has a source link");
    };
    assert_eq!(json.trim_ascii(), link.trim_ascii());

    let Some(Value::CompilationOptions(options)) = of(module, Kind::CompilationOptions) else {
        panic!("it has its options");
    };
    let option = |name: &str| options.iter().find(|o| o.0 == name).map(|o| &*o.1);
    assert_eq!(option("language"), Some("C#"));
    assert_eq!(option("output-kind"), Some("ConsoleApplication"));
    let Some(Value::CompilationReferences(references)) = of(module, Kind::CompilationReferences)
    else {
        panic!("it has its references");
    };
    let runtime = references.iter().find(|r| r.name == "System.Runtime.dll");
    let runtime = runtime.unwrap();
    assert_eq!(runtime.aliases, ["core", "global"]);
    assert!(runtime.is_assembly && !runtime.embeds_interop_types);

    // (`Adder` is the fifth method, and its closure is its body's.)
    let Some(Value::Lambdas(lambdas)) = of_method("Program", "Adder", Kind::Lambdas) else {
        panic!("Adder has lambdas");
    };
    let expected = Lambdas {
        method: Some(4),
        closures: vec![0],
        lambdas: vec![(71, 0), (106, 0)],
    };
    assert_eq!(lambdas, expected);
    // (Its `n`'s closure, and what it returns.)
    let Some(Value::LocalSlots(slots)) = of_method("Program", "Adder", Kind::LocalSlots) else {
        panic!("Adder has locals");
    };
    let slot = |kind| LocalSlot::Local {
        kind,
        syntax_offset: 0,
        ordinal: 0,
    };
    assert_eq!(slots, [slot(30), slot(21)]);
    let primary = of_method("Money", ".ctor", Kind::PrimaryConstructor);
    assert_eq!(primary, Some(Value::PrimaryConstructor));

    let forget = method(md, "<Forget>d__5", "MoveNext");
    let token = Token::new(TableId::MethodDef, forget);
    let only = Await {
        yields: 0x2D,
        resumes: 0x48,
        method: forget,
    };
    assert_eq!(
        of(token, Kind::AsyncStepping),
        Some(Value::AsyncStepping {
            catches: Some(0x6E),
            awaits: vec![only],
        })
    );
    // (`total`, what enumerates `tasks`, `task`, and `each`.)
    let sum = of_method("<SumAsync>d__2", "MoveNext", Kind::HoistedLocalScopes);
    let scopes = vec![(0, 0x1B0), (0, 0), (0x41, 0x104), (0x52, 0xEC)];
    assert_eq!(sum, Some(Value::HoistedLocalScopes(scopes)));
}

#[test]
fn state_machines() {
    let image = testdata("Debugging.dll");
    let cli = CliImage::parse_bytes(&image).unwrap().unwrap();
    let md = cli.metadata();
    let pdb = testdata("Debugging.pdb");
    let pdb = Metadata::parse(&pdb).unwrap();
    for (name, ty, kind) in [
        ("SumAsync", "<SumAsync>d__2", StateMachineKind::Async),
        ("Words", "<Words>d__3", StateMachineKind::Iterator),
        ("Forget", "<Forget>d__5", StateMachineKind::Async),
    ] {
        let kickoff = method(md, "Program", name);
        let move_next = method(md, ty, "MoveNext");
        let machine = Some(StateMachine {
            kind,
            kickoff,
            move_next,
        });
        assert_eq!(md.state_machine_of(kickoff), machine);
        assert_eq!(md.state_machine_in(move_next), machine);
        assert_eq!(md.state_machine_of(move_next), None);
        assert_eq!(md.state_machine_in(kickoff), None);
        // (The PDB says the same.)
        assert_eq!(pdb.kickoff_method(move_next), Some(kickoff));
    }
    assert_eq!(md.state_machine_of(method(md, "Program", "Adder")), None);
}
