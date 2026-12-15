use turbonop_pdb_write::merge::*;

/// [`turbonop_pdb_write::merge::merge`], which these records fit.
fn merge(sources: &[Source<'_>], roots: impl FnOnce(&[IndexMap]) -> Vec<IndicesFound>) -> Merged {
    turbonop_pdb_write::merge::merge(sources, roots).unwrap()
}

/// Roots that keep every record: each source's every index.
fn keep_all(maps: &[IndexMap]) -> Vec<IndicesFound> {
    let mut t = Vec::new();
    let mut i = Vec::new();
    for m in maps {
        if m.is_id.is_empty() {
            t.extend(&m.types);
            i.extend(&m.ids);
        } else {
            for (v, &id) in m.types.iter().zip(&m.is_id) {
                if id { i.push(*v) } else { t.push(*v) }
            }
        }
    }
    vec![(t, i)]
}

/// A whole record: length, kind, body (padded to 4 as compilers do).
fn rec(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    let n = (4 + body.len()).next_multiple_of(4);
    v.extend_from_slice(&u16::try_from(n - 2).unwrap().to_le_bytes());
    v.extend_from_slice(&kind.to_le_bytes());
    v.extend_from_slice(body);
    let pad = n - v.len();
    for q in 0..pad {
        v.push(0xF0 + u8::try_from(pad - q).unwrap());
    }
    v
}

fn ptr(to: u32) -> Vec<u8> {
    // LF_POINTER: referent, attributes (64-bit near pointer).
    let mut b = to.to_le_bytes().to_vec();
    b.extend_from_slice(&0x0001_000Cu32.to_le_bytes());
    rec(0x1002, &b)
}

fn arglist(args: &[u32]) -> Vec<u8> {
    let mut b = u32::try_from(args.len()).unwrap().to_le_bytes().to_vec();
    for a in args {
        b.extend_from_slice(&a.to_le_bytes());
    }
    rec(0x1201, &b)
}

fn procedure(ret: u32, args: u32) -> Vec<u8> {
    let mut b = ret.to_le_bytes().to_vec();
    b.extend_from_slice(&[0, 0]); // call convention, attributes
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&args.to_le_bytes());
    rec(0x1008, &b)
}

fn func_id(ty: u32, name: &str) -> Vec<u8> {
    let mut b = 0u32.to_le_bytes().to_vec(); // scope
    b.extend_from_slice(&ty.to_le_bytes());
    b.extend_from_slice(name.as_bytes());
    b.push(0);
    rec(0x1601, &b)
}

#[test]
fn same_records_merge_and_indices_renumber() {
    // Object A: int*, (int*), int f(int*), f's id.
    let a = [
        ptr(0x74),
        arglist(&[0x1000]),
        procedure(0x74, 0x1001),
        func_id(0x1002, "f"),
    ];
    // Object B: char* first (new), then the same as A, and g's id.
    let b = [
        ptr(0x70),
        ptr(0x74),
        arglist(&[0x1001]),
        procedure(0x74, 0x1002),
        func_id(0x1003, "g"),
        func_id(0x1003, "f"),
    ];
    let sources = [
        Source::Object(a.iter().map(Vec::as_slice).collect()),
        Source::Object(b.iter().map(Vec::as_slice).collect()),
    ];
    let m = merge(&sources, keep_all);
    assert!(m.maps.iter().all(|x| x.error.is_none()));
    // Types: A's three, then B's char*; ids: f, g.
    assert_eq!(m.types.offsets.len(), 4);
    assert_eq!(m.ids.offsets.len(), 2);
    assert_eq!(
        m.maps[0].types,
        [0x1000, 0x1001, 0x1002, 0x1000].map(MergedIndex::new)
    );
    assert_eq!(
        m.maps[1].types,
        [0x1003, 0x1000, 0x1001, 0x1002, 0x1001, 0x1000].map(MergedIndex::new)
    );
    // The procedure's argument list index, renumbered: B's (0x1002) is
    // A's (0x1001).
    let p = m.types.offsets[2] as usize;
    let args = u32::from_le_bytes(m.types.records[p + 12..p + 16].try_into().unwrap());
    assert_eq!(args, 0x1001);
    // g's id refers to the procedure type 0x1002.
    let g = m.ids.offsets[1] as usize;
    let ty = u32::from_le_bytes(m.ids.records[g + 8..g + 12].try_into().unwrap());
    assert_eq!(ty, 0x1002);
    assert_eq!(&m.ids.records[g + 12..g + 13], b"g");
}

/// A `.debug$T` section's records, packed where each starts, merge as
/// the same records as slices; a section whose signature isn't 4, or that
/// ends in a part of a record, has those that fit.
#[test]
fn a_sections_records_packed_merge_as_slices() {
    let a = [
        ptr(0x74),
        arglist(&[0x1000]),
        procedure(0x74, 0x1001),
        func_id(0x1002, "f"),
    ];
    let mut section = 4u32.to_le_bytes().to_vec();
    for r in &a {
        section.extend_from_slice(r);
    }
    let packed = ObjectRecords::of_section(&section);
    assert_eq!(packed.len(), a.len());
    assert!(packed.iter().eq(a.iter().map(Vec::as_slice)));
    let slices = merge(
        &[Source::Object(a.iter().map(Vec::as_slice).collect())],
        keep_all,
    );
    let from_section = merge(&[Source::Object(packed)], keep_all);
    assert_eq!(from_section.types.records, slices.types.records);
    assert_eq!(from_section.ids.records, slices.ids.records);
    assert_eq!(from_section.maps[0].types, slices.maps[0].types);
    // (A part of a record at the end: not one.)
    let cut = &section[..section.len() - 3];
    assert_eq!(ObjectRecords::of_section(cut).len(), a.len() - 1);
    // (Another signature: none.)
    let mut other = section.clone();
    other[0] = 1;
    assert!(ObjectRecords::of_section(&other).is_empty());
    assert!(ObjectRecords::of_section(&[]).is_empty());
}

#[test]
fn a_forward_reference_is_an_error() {
    let a = [arglist(&[0x1001]), ptr(0x74)];
    let m = merge(
        &[Source::Object(a.iter().map(Vec::as_slice).collect())],
        keep_all,
    );
    assert!(m.maps[0].error.is_some());
    assert_eq!(
        m.maps[0].map(SourceIndex::new(0x1000), false),
        MergedIndex::NONE
    );
    assert!(m.types.offsets.is_empty());
}

#[test]
fn pdb_sources_keep_their_spaces_apart() {
    let types = [ptr(0x74), arglist(&[0x1000]), procedure(0x74, 0x1001)];
    let ids = [func_id(0x1002, "f")];
    let obj = [ptr(0x74)];
    let sources = [
        Source::Object(obj.iter().map(Vec::as_slice).collect()),
        Source::Pdb {
            types: types.iter().map(Vec::as_slice).collect(),
            ids: ids.iter().map(Vec::as_slice).collect(),
            names: None,
        },
    ];
    let m = merge(&sources, keep_all);
    assert_eq!(
        m.maps[1].types,
        [0x1000, 0x1001, 0x1002].map(MergedIndex::new)
    );
    assert_eq!(m.maps[1].ids, [0x1000].map(MergedIndex::new));
    assert_eq!(
        m.maps[1].map(SourceIndex::new(0x1000), true),
        MergedIndex::new(0x1000)
    );
    assert_eq!(m.types.offsets.len(), 3);
}

/// A source hashed beforehand merges as it would have, in merge after
/// merge (as a warm link server's type servers do).
#[test]
fn prehashed_sources_merge_as_sources() {
    let types = [ptr(0x74), arglist(&[0x1000]), procedure(0x74, 0x1001)];
    let ids = [func_id(0x1002, "f")];
    let obj = [ptr(0x70), ptr(0x74)];
    let pdb = || Source::Pdb {
        types: types.iter().map(Vec::as_slice).collect(),
        ids: ids.iter().map(Vec::as_slice).collect(),
        names: None,
    };
    let object = || Source::Object(obj.iter().map(Vec::as_slice).collect());
    let plain = merge(&[object(), pdb()], keep_all);
    let kept = std::sync::Arc::new(Prehashed::new(pdb(), TypeHash::Folded));
    for _ in 0..2 {
        let m = prepare_inputs(
            vec![
                SourceOrPrehashed::Source(object()),
                SourceOrPrehashed::Prehashed(std::sync::Arc::clone(&kept)),
            ],
            TypeHash::Folded,
        )
        .finish(keep_all)
        .unwrap();
        assert_eq!(m.types.records, plain.types.records);
        assert_eq!(m.ids.records, plain.ids.records);
        assert_eq!(m.maps[1].types, plain.maps[1].types);
        assert_eq!(m.maps[1].ids, plain.maps[1].ids);
    }
}

/// A merged stream's records, one slice each.
fn records_of(s: &turbonop_pdb_write::merge::Stream) -> Vec<&[u8]> {
    let mut ends: Vec<usize> = s.offsets.iter().skip(1).map(|&o| o as usize).collect();
    ends.push(s.records.len());
    s.offsets
        .iter()
        .zip(ends)
        .map(|(&from, to)| &s.records[from as usize..to])
        .collect()
}

/// A merge's PDB, its records' hashes kept (`Merged::hashes`), merges in
/// the next merge as it would have hashed again (an incremental link's
/// last PDB, not hashed again).
#[test]
fn a_merges_kept_hashes_are_its_pdbs() {
    let types = [ptr(0x74), arglist(&[0x1000]), procedure(0x74, 0x1001)];
    let ids = [func_id(0x1002, "f")];
    let obj = [ptr(0x70), ptr(0x74), arglist(&[0x1001])];
    let first = merge(
        &[
            Source::Object(obj.iter().map(Vec::as_slice).collect()),
            Source::Pdb {
                types: types.iter().map(Vec::as_slice).collect(),
                ids: ids.iter().map(Vec::as_slice).collect(),
                names: None,
            },
        ],
        keep_all,
    );
    assert_eq!(first.hashes[0].len(), first.types.offsets.len());
    assert_eq!(first.hashes[1].len(), first.ids.offsets.len());
    let last = || Source::Pdb {
        types: records_of(&first.types).into_iter().collect(),
        ids: records_of(&first.ids).into_iter().collect(),
        names: None,
    };
    let next = [ptr(0x71), ptr(0x74)];
    let object = || Source::Object(next.iter().map(Vec::as_slice).collect());
    let plain = merge(&[last(), object()], keep_all);
    let kept = Prehashed::from_hashes(last(), first.hashes[0].clone(), first.hashes[1].clone())
        .expect("as many hashes as records");
    let m = prepare_inputs(
        vec![
            SourceOrPrehashed::Prehashed(std::sync::Arc::new(kept)),
            SourceOrPrehashed::Source(object()),
        ],
        TypeHash::Folded,
    )
    .finish(keep_all)
    .unwrap();
    assert_eq!(m.types.records, plain.types.records);
    assert_eq!(m.ids.records, plain.ids.records);
    assert_eq!(m.maps[1].types, plain.maps[1].types);
    // (Too few hashes: not a source's.)
    assert!(Prehashed::from_hashes(last(), Vec::new(), first.hashes[1].clone()).is_none());
}

/// A merge appending to a PDB known by its hashes alone (an incremental
/// link's last one, its records not read) emits just the records a merge
/// of the whole PDB would add after them, numbered as it would.
#[test]
fn a_merge_appends_to_a_known_pdb_what_a_whole_merge_would() {
    let obj = [
        ptr(0x70),
        ptr(0x74),
        arglist(&[0x1001]),
        procedure(0x74, 0x1002),
    ];
    let first = merge(
        &[Source::Object(obj.iter().map(Vec::as_slice).collect())],
        keep_all,
    );
    let last = || Source::Pdb {
        types: records_of(&first.types).into_iter().collect(),
        ids: records_of(&first.ids).into_iter().collect(),
        names: None,
    };
    // The next link's object: some records the last PDB has, some new.
    let next = [
        ptr(0x74),
        ptr(0x71),
        arglist(&[0x1001]),
        procedure(0x70, 0x1002),
    ];
    let object = || Source::Object(next.iter().map(Vec::as_slice).collect());
    let whole = merge(&[last(), object()], keep_all);
    let (n, m) = (first.types.offsets.len(), first.ids.offsets.len());
    let known = Prehashed::from_hashes(
        Source::Known {
            types: u32::try_from(n).unwrap(),
            ids: u32::try_from(m).unwrap(),
        },
        first.hashes[0].clone(),
        first.hashes[1].clone(),
    )
    .expect("as many hashes as records");
    let appended = prepare_inputs(
        vec![
            SourceOrPrehashed::Prehashed(std::sync::Arc::new(known)),
            SourceOrPrehashed::Source(object()),
        ],
        TypeHash::Folded,
    )
    .finish(keep_all)
    .unwrap();
    assert_eq!(
        appended.known,
        [u32::try_from(n).unwrap(), u32::try_from(m).unwrap()]
    );
    let tail = |s: &turbonop_pdb_write::merge::Stream, k: usize| {
        s.offsets
            .get(k)
            .map_or(&[][..], |&o| &s.records[o as usize..])
            .to_vec()
    };
    assert_eq!(appended.types.records, tail(&whole.types, n));
    assert_eq!(appended.ids.records, tail(&whole.ids, m));
    assert_eq!(appended.maps[1].types, whole.maps[1].types);
    assert!(appended.maps[1].error.is_none() && !appended.types.records.is_empty());
    // (And its hashes, all of them, for the next.)
    assert_eq!(appended.hashes, whole.hashes);
}

/// Known records' indices by hash, from a merge's hashes.
struct Table(std::collections::HashMap<u128, MergedIndex>);

impl KnownIndices for Table {
    fn index_of(&self, hash: u128) -> Option<MergedIndex> {
        self.0.get(&hash).copied()
    }
}

impl Table {
    fn of(hashes: &[Vec<u128>; 2]) -> Table {
        Table(
            hashes
                .iter()
                .flat_map(|h| h.iter().enumerate())
                .map(|(i, &h)| (h, MergedIndex::of_record(u32::try_from(i).unwrap())))
                .collect(),
        )
    }
}

/// A merge whose first source is a known table appends what a whole merge
/// would, maps the other sources' records as it does, and its hashes are
/// the new records' alone (each record its index, the known ones kept).
#[test]
fn a_merge_appends_to_a_known_table_what_a_whole_merge_would() {
    let obj = [
        ptr(0x70),
        ptr(0x74),
        arglist(&[0x1001]),
        procedure(0x74, 0x1002),
        func_id(0x1003, "f"),
    ];
    let first = merge(
        &[Source::Object(obj.iter().map(Vec::as_slice).collect())],
        keep_all,
    );
    let last = || Source::Pdb {
        types: records_of(&first.types).into_iter().collect(),
        ids: records_of(&first.ids).into_iter().collect(),
        names: None,
    };
    let next = [
        ptr(0x74),
        ptr(0x71),
        arglist(&[0x1001]),
        procedure(0x70, 0x1002),
        func_id(0x1003, "f"),
        func_id(0x1003, "g"),
    ];
    let object = || Source::Object(next.iter().map(Vec::as_slice).collect());
    let whole = merge(&[last(), object()], keep_all);
    let (n, m) = (first.types.offsets.len(), first.ids.offsets.len());
    let (n32, m32) = (u32::try_from(n).unwrap(), u32::try_from(m).unwrap());
    let known = Prehashed::known(n32, m32, Box::new(Table::of(&first.hashes)));
    let appended = prepare_inputs(
        vec![
            SourceOrPrehashed::Prehashed(std::sync::Arc::new(known)),
            SourceOrPrehashed::Source(object()),
        ],
        TypeHash::Folded,
    )
    .finish_all()
    .unwrap();
    assert_eq!(appended.known, [n32, m32]);
    let tail = |s: &turbonop_pdb_write::merge::Stream, k: usize| {
        s.offsets
            .get(k)
            .map_or(&[][..], |&o| &s.records[o as usize..])
            .to_vec()
    };
    assert_eq!(appended.types.records, tail(&whole.types, n));
    assert_eq!(appended.ids.records, tail(&whole.ids, m));
    assert_eq!(appended.maps[1].types, whole.maps[1].types);
    assert_eq!(appended.maps[1].ids, whole.maps[1].ids);
    assert_eq!(appended.hashes[0], whole.hashes[0][n..]);
    assert_eq!(appended.hashes[1], whole.hashes[1][m..]);
    // (Something new in both spaces, so that the base is tested in each.)
    assert!(!appended.types.records.is_empty() && !appended.ids.records.is_empty());
}

/// A merge that keeps every record without walking them is the merge whose
/// roots are every map's records.
#[test]
fn a_merge_keeping_all_is_one_rooted_in_every_record() {
    let a = [
        ptr(0x70),
        arglist(&[0x1000]),
        procedure(0x74, 0x1001),
        func_id(0x1002, "f"),
    ];
    let b = [
        ptr(0x71),
        ptr(0x70),
        arglist(&[0x1001, 0x1000]),
        procedure(0x70, 0x1002),
        func_id(0x1003, "g"),
        func_id(0x1003, "h"),
    ];
    let sources = || {
        vec![
            Source::Object(a.iter().map(Vec::as_slice).collect()),
            Source::Object(b.iter().map(Vec::as_slice).collect()),
        ]
    };
    let rooted = merge(&sources(), keep_all);
    let all = prepare_inputs(
        sources()
            .into_iter()
            .map(SourceOrPrehashed::Source)
            .collect(),
        TypeHash::Folded,
    )
    .finish_all()
    .unwrap();
    assert_eq!(records_of(&all.types), records_of(&rooted.types));
    assert_eq!(records_of(&all.ids), records_of(&rooted.ids));
    for (x, y) in all.maps.iter().zip(&rooted.maps) {
        assert_eq!(x.types, y.types);
        assert_eq!(x.ids, y.ids);
    }
    assert_eq!(all.hashes, rooted.hashes);
}

/// An object whose precompiled header's records' hashes are kept
/// (`Prehashed::with_prefix`) merges as the object hashed whole.
#[test]
fn an_object_with_its_headers_hashes_kept_merges_as_one_hashed_whole() {
    let pch = [ptr(0x70), arglist(&[0x1000]), procedure(0x74, 0x1001)];
    let own = [ptr(0x1002), func_id(0x1002, "f")];
    let records: Vec<&[u8]> = pch.iter().chain(&own).map(Vec::as_slice).collect();
    let header: Vec<&[u8]> = pch.iter().map(Vec::as_slice).collect();
    let prefix = hash_records(&header, TypeHash::Folded).unwrap();
    let whole = merge(&[Source::Object(records.clone().into())], keep_all);
    let kept = prepare_inputs(
        vec![SourceOrPrehashed::Prehashed(std::sync::Arc::new(
            Prehashed::with_prefix(records, &prefix, Vec::new(), TypeHash::Folded),
        ))],
        TypeHash::Folded,
    )
    .finish(keep_all)
    .unwrap();
    assert_eq!(records_of(&kept.types), records_of(&whole.types));
    assert_eq!(records_of(&kept.ids), records_of(&whole.ids));
    assert_eq!(kept.maps[0].types, whole.maps[0].types);
    assert_eq!(kept.hashes, whole.hashes);
}

/// A type server hashed on from its first records' hashes, kept
/// (`Prehashed::pdb_with_prefix`), merges as one hashed whole; and gives
/// all its hashes for the next.
#[test]
fn a_type_server_hashed_on_from_kept_hashes_merges_as_one_hashed_whole() {
    let obj = [
        ptr(0x70),
        ptr(0x74),
        arglist(&[0x1001]),
        procedure(0x74, 0x1002),
        func_id(0x1003, "f"),
        func_id(0x1003, "g"),
    ];
    let first = merge(
        &[Source::Object(obj.iter().map(Vec::as_slice).collect())],
        keep_all,
    );
    let server = || Source::Pdb {
        types: records_of(&first.types).into_iter().collect(),
        ids: records_of(&first.ids).into_iter().collect(),
        names: None,
    };
    let whole = merge(&[server()], keep_all);
    let (_, all) = Prehashed::pdb_with_prefix(
        server(),
        &[],
        &[],
        [Vec::new(), Vec::new()],
        TypeHash::Folded,
    )
    .unwrap();
    let all = all.unwrap();
    for (k, m) in [(0, 0), (2, 1), (all[0].len(), all[1].len())] {
        let (p, again) = Prehashed::pdb_with_prefix(
            server(),
            &all[0][..k],
            &all[1][..m],
            [Vec::new(), Vec::new()],
            TypeHash::Folded,
        )
        .unwrap();
        assert_eq!(again.unwrap(), all);
        let kept = prepare_inputs(
            vec![SourceOrPrehashed::Prehashed(std::sync::Arc::new(p))],
            TypeHash::Folded,
        )
        .finish(keep_all)
        .unwrap();
        assert_eq!(records_of(&kept.types), records_of(&whole.types));
        assert_eq!(records_of(&kept.ids), records_of(&whole.ids));
        assert_eq!(kept.hashes, whole.hashes);
    }
}

/// A type server's first records' indices fixed (the known PDB's they
/// were: kept from the last merge) merge as looked up: the same records
/// appended, the same maps, the same hashes; with some of them not fixed
/// (0) too.
#[test]
fn a_type_servers_fixed_indices_merge_as_looked_up() {
    let obj = [
        ptr(0x70),
        ptr(0x74),
        arglist(&[0x1001]),
        procedure(0x74, 0x1002),
        func_id(0x1003, "f"),
    ];
    let first = merge(
        &[Source::Object(obj.iter().map(Vec::as_slice).collect())],
        keep_all,
    );
    let next = [
        ptr(0x74),
        ptr(0x71),
        arglist(&[0x1001]),
        procedure(0x70, 0x1002),
        func_id(0x1003, "f"),
        func_id(0x1003, "g"),
    ];
    // (The server now: its records then, and more.)
    let grown = merge(
        &[
            Source::Object(obj.iter().map(Vec::as_slice).collect()),
            Source::Object(next.iter().map(Vec::as_slice).collect()),
        ],
        keep_all,
    );
    let server = || Source::Pdb {
        types: records_of(&grown.types).into_iter().collect(),
        ids: records_of(&grown.ids).into_iter().collect(),
        names: None,
    };
    let (n, m) = (first.types.offsets.len(), first.ids.offsets.len());
    let (n32, m32) = (u32::try_from(n).unwrap(), u32::try_from(m).unwrap());
    let run = |fixed: [Vec<MergedIndex>; 2]| {
        let known = Prehashed::known(n32, m32, Box::new(Table::of(&first.hashes)));
        let (p, _) =
            Prehashed::pdb_with_prefix(server(), &[], &[], fixed, TypeHash::Folded).unwrap();
        prepare_inputs(
            vec![
                SourceOrPrehashed::Prehashed(std::sync::Arc::new(known)),
                SourceOrPrehashed::Prehashed(std::sync::Arc::new(p)),
            ],
            TypeHash::Folded,
        )
        .finish_all()
        .unwrap()
    };
    let looked_up = run([Vec::new(), Vec::new()]);
    let fixed = [
        looked_up.maps[1].types[..n].to_vec(),
        looked_up.maps[1].ids[..m].to_vec(),
    ];
    assert!(
        fixed[0]
            .iter()
            .chain(&fixed[1])
            .all(|v| v.record().is_some())
    );
    let mut some = fixed.clone();
    some[0][1] = MergedIndex::NONE;
    some[1][0] = MergedIndex::NONE;
    for f in [fixed, some] {
        let got = run(f);
        assert_eq!(got.types.records, looked_up.types.records);
        assert_eq!(got.ids.records, looked_up.ids.records);
        assert_eq!(got.maps[1].types, looked_up.maps[1].types);
        assert_eq!(got.maps[1].ids, looked_up.maps[1].ids);
        assert_eq!(got.hashes, looked_up.hashes);
    }
    // (Something new in both spaces.)
    assert!(!looked_up.types.records.is_empty() && !looked_up.ids.records.is_empty());
}

/// Many sources (hashed and binned in batches of them): each record's
/// index its first occurrence's, in source order, as with a few; and the
/// same with some of them hashed beforehand (a batch with sources it
/// doesn't hash).
#[test]
fn many_sources_merge_in_order_of_first_occurrence() {
    // Source s: a pointer to simple type a(s), one to b(s), and an argument
    // list of its first pointer.
    let a = |s: u32| 0x10 + s % 37;
    let b = |s: u32| 0x40 + (s * 7) % 53;
    let n = 5000u32;
    let records: Vec<[Vec<u8>; 3]> = (0..n)
        .map(|s| [ptr(a(s)), ptr(b(s)), arglist(&[0x1000])])
        .collect();
    let source = |s: usize| Source::Object(records[s].iter().map(Vec::as_slice).collect());
    // The expected indices: each distinct record's first occurrence.
    #[derive(PartialEq, Eq, Hash, Clone, Copy)]
    enum Key {
        Ptr(u32),
        Args(u32),
    }
    let mut first: std::collections::HashMap<Key, MergedIndex> = std::collections::HashMap::new();
    let mut expected: Vec<[MergedIndex; 3]> = Vec::new();
    for s in 0..n {
        let mut index = |k: Key| {
            let next = MergedIndex::of_record(u32::try_from(first.len()).unwrap());
            *first.entry(k).or_insert(next)
        };
        expected.push([
            index(Key::Ptr(a(s))),
            index(Key::Ptr(b(s))),
            index(Key::Args(a(s))),
        ]);
    }
    let sources: Vec<Source<'_>> = (0..n as usize).map(source).collect();
    let plain = merge(&sources, keep_all);
    assert_eq!(plain.types.offsets.len(), first.len());
    for (s, want) in expected.iter().enumerate() {
        assert!(plain.maps[s].error.is_none());
        assert_eq!(plain.maps[s].types, want, "source {s}");
    }
    // Some hashed beforehand: every 97th.
    let mixed = prepare_inputs(
        (0..n as usize)
            .map(|s| {
                if s % 97 == 5 {
                    SourceOrPrehashed::Prehashed(std::sync::Arc::new(Prehashed::new(
                        source(s),
                        TypeHash::Folded,
                    )))
                } else {
                    SourceOrPrehashed::Source(source(s))
                }
            })
            .collect(),
        TypeHash::Folded,
    )
    .finish(keep_all)
    .unwrap();
    assert_eq!(mixed.types.records, plain.types.records);
    for s in 0..n as usize {
        assert_eq!(mixed.maps[s].types, plain.maps[s].types, "source {s}");
    }
}

/// An object's records with clang's hashes (`.debug$H`) merge as the same
/// records hashed: one object's of each, every record the other's.
#[test]
fn records_with_clangs_hashes_merge_as_records_hashed() {
    let a = [
        ptr(0x74),
        arglist(&[0x1000]),
        procedure(0x74, 0x1001),
        func_id(0x1002, "f"),
    ];
    let mut section = 4u32.to_le_bytes().to_vec();
    for r in &a {
        section.extend_from_slice(r);
    }
    let global = turbonop_pdb_write::ghash::of_object(a.iter().map(Vec::as_slice)).unwrap();
    let mut debug_h = turbonop_pdb_write::ghash::MAGIC.to_le_bytes().to_vec();
    debug_h.extend_from_slice(&[0, 0, 2, 0]);
    for h in &global {
        debug_h.extend_from_slice(&h.to_le_bytes());
    }
    let hashed = merge(
        &[Source::Object(a.iter().map(Vec::as_slice).collect())],
        keep_all,
    );
    let sources = [
        Source::Object(a.iter().map(Vec::as_slice).collect()),
        Source::Object(ObjectRecords::of_section(&section).with_global_hashes(&debug_h)),
    ];
    // (Clang's hashes, taken; and ours, made: the same.)
    for kind in [TypeHash::Global, TypeHash::Folded] {
        let both = prepare_hashed_by(&sources, kind).finish(keep_all).unwrap();
        assert_eq!(both.types.records, hashed.types.records);
        assert_eq!(both.ids.records, hashed.ids.records);
        assert_eq!(both.maps[1].types, both.maps[0].types);
    }
    // (Hashes for fewer records than it has: not taken; the same.)
    let short = &debug_h[..debug_h.len() - 8];
    let one = prepare_hashed_by(
        &[Source::Object(
            ObjectRecords::of_section(&section).with_global_hashes(short),
        )],
        TypeHash::Global,
    )
    .finish(keep_all)
    .unwrap();
    assert_eq!(one.types.records, hashed.types.records);
    // (A hash taken as it is: a wrong one, a record not the same as its
    // twin, kept apart.)
    let mut wrong = debug_h.clone();
    wrong[8] ^= 1;
    let apart = prepare_hashed_by(
        &[
            Source::Object(a.iter().map(Vec::as_slice).collect()),
            Source::Object(ObjectRecords::of_section(&section).with_global_hashes(&wrong)),
        ],
        TypeHash::Global,
    )
    .finish(keep_all)
    .unwrap();
    assert!(apart.types.records.len() > hashed.types.records.len());
}

/// Clang's hashes for a merge whose records mostly came with them; else
/// ours.
#[test]
fn clangs_hashes_where_most_records_have_them() {
    assert_eq!(TypeHash::for_records(0, 0), TypeHash::Folded);
    assert_eq!(TypeHash::for_records(0, 10), TypeHash::Folded);
    assert_eq!(TypeHash::for_records(29, 10), TypeHash::Folded);
    assert_eq!(TypeHash::for_records(30, 10), TypeHash::Global);
    assert_eq!(TypeHash::for_records(10, 0), TypeHash::Global);
}

/// What [`RecordsOut`] is given, kept: each piece filled apart.
struct Pieces {
    sizes: &'static [usize],
    bytes: std::sync::Mutex<Vec<u8>>,
}

impl RecordsOut for Pieces {
    fn records(&self, len: usize, _: &[u32], fill: &(dyn Fn(usize, &mut [u8]) + Sync)) {
        let mut out = vec![0u8; len];
        let (mut at, mut k) = (0, 0);
        while at < len {
            let n = self.sizes[k % self.sizes.len()].min(len - at);
            fill(at, &mut out[at..at + n]);
            at += n;
            k += 1;
        }
        *self.bytes.lock().unwrap() = out;
    }
}

/// A merge's type records given out as they are made, filled by pieces
/// that start and end within records, are the records it would hold;
/// and their hashes and tags the same.
#[test]
fn records_given_out_by_pieces_are_those_held() {
    // An enum of `int` named for its source's group, then pointers.
    let enumeration = |name: &str| {
        let mut b = 0u16.to_le_bytes().to_vec(); // count
        b.extend_from_slice(&0u16.to_le_bytes()); // properties
        b.extend_from_slice(&0x74u32.to_le_bytes()); // underlying type
        b.extend_from_slice(&0u32.to_le_bytes()); // field list
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        rec(0x1507, &b)
    };
    let n = 600u32;
    let records: Vec<Vec<Vec<u8>>> = (0..n)
        .map(|s| {
            vec![
                enumeration(&format!("E{}_{}", s % 41, "x".repeat((s % 9) as usize))),
                ptr(0x10 + s % 31),
                ptr(0x1000),
                arglist(&[0x1001, 0x1000]),
            ]
        })
        .collect();
    let sources = || -> Vec<SourceOrPrehashed<'_>> {
        records
            .iter()
            .map(|r| {
                SourceOrPrehashed::Source(Source::Object(r.iter().map(Vec::as_slice).collect()))
            })
            .collect()
    };
    let claiming = |maps: &[IndexMap], claim: &Claim| -> Vec<Vec<(bool, WinnerId)>> {
        keep_all(maps)
            .iter()
            .map(|(t, i)| {
                let t = t.iter().filter_map(|&x| claim.claim(x, false));
                let i = i.iter().filter_map(|&x| claim.claim(x, true));
                t.chain(i).collect()
            })
            .collect()
    };
    let held = prepare_inputs(sources(), TypeHash::Folded)
        .finish_claiming(claiming)
        .unwrap();
    assert!(held.tags.hashes.len() >= 41);
    for sizes in [&[1usize][..], &[7, 13, 1000], &[13]] {
        let out = Pieces {
            sizes,
            bytes: std::sync::Mutex::new(Vec::new()),
        };
        let given = prepare_inputs(sources(), TypeHash::Folded)
            .finish_claiming_into(claiming, &out)
            .unwrap();
        assert!(given.types.records.is_empty());
        assert_eq!(*out.bytes.lock().unwrap(), held.types.records, "{sizes:?}");
        assert_eq!(given.types.offsets, held.types.offsets);
        assert_eq!(given.types.hashes, held.types.hashes);
        assert_eq!(given.tags.at, held.tags.at);
        assert_eq!(given.tags.hashes, held.tags.hashes);
        assert_eq!(given.ids.records, held.ids.records);
    }
}

/// A record as long as its length's 16 bits can say is kept as it is (its
/// padded length couldn't be said); one a byte shorter needs no padding;
/// others are padded. The records after it are found, and refer to it.
#[test]
fn the_longest_records_are_kept() {
    for (len, kept) in [
        (0xFFFF_usize, 0xFFFF_usize),
        (0xFFFE, 0xFFFE),
        (0xFFFD, 0xFFFE),
        (0xFFFB, 0xFFFE),
    ] {
        // LF_STRUCTURE of no members, its name filling the record.
        let mut long = u16::try_from(len).unwrap().to_le_bytes().to_vec();
        long.extend_from_slice(&0x1505u16.to_le_bytes());
        long.extend_from_slice(&[0; 2 + 2 + 4 + 4 + 4 + 2]);
        long.resize(2 + len - 1, b'N');
        long.push(0);
        let section = [&4u32.to_le_bytes()[..], &long, &ptr(0x1000)].concat();
        let sources = [Source::Object(ObjectRecords::of_section(&section))];
        let merged = merge(&sources, keep_all);
        assert!(merged.maps[0].error.is_none());
        assert_eq!(merged.types.offsets, [0, u32::try_from(2 + kept).unwrap()]);
        let records = records_of(&merged.types);
        assert_eq!(records[0][..2], u16::try_from(kept).unwrap().to_le_bytes());
        assert_eq!(records[0][2..2 + len], long[2..]);
        assert_eq!(records[1], ptr(0x1000));
    }
}
