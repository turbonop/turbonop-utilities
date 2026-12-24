//! Unit tests: the bit reader, abbreviations of every kind, `BLOCKINFO`,
//! blocks, records, streams and wrappers, the symbol table; and hostile
//! inputs (every fixture truncated and corrupted). (The IR's are
//! turbonop-llvm-module's.)

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::bitstream::{
    Abbrev, AbbrevOp, BitReader, Cursor, Entry, Stream, StreamKind, Writer, char6,
};
use crate::dump::{DumpOptions, analyze};
use crate::symtab::{Symtab, flags};
use crate::tables::*;

fn char6_code(c: u8) -> u64 {
    (0..64).find(|&v| char6(v) == c).unwrap()
}

// The bit reader.

#[test]
fn bits_and_vbrs() {
    let mut w = Writer::new();
    w.fixed(5, 3);
    w.fixed(0x1234_5678_9ABC_DEF0, 64);
    w.fixed(1, 1);
    w.vbr(0, 6);
    w.vbr(31, 6);
    w.vbr(32, 6);
    w.vbr(u64::MAX, 6);
    w.vbr(1_000_000, 4);
    let data = w.finish();
    let mut r = BitReader::new(&data);
    assert_eq!(r.read(3).unwrap(), 5);
    assert_eq!(r.read(64).unwrap(), 0x1234_5678_9ABC_DEF0);
    assert_eq!(r.read(1).unwrap(), 1);
    assert_eq!(r.vbr(6).unwrap(), 0);
    assert_eq!(r.vbr(6).unwrap(), 31);
    assert_eq!(r.vbr(6).unwrap(), 32);
    assert_eq!(r.vbr(6).unwrap(), u64::MAX);
    assert_eq!(r.vbr32(4).unwrap(), 1_000_000);
    assert_eq!(r.read(0).unwrap(), 0);
    r.align32();
    assert!(r.at_end());
    assert!(r.read(1).is_err());
    assert!(r.seek(r.len_bits() + 1).is_err());
}

#[test]
fn unterminated_vbrs() {
    // Every chunk continues: 64 bits of value and more.
    let data = [0xFF; 32];
    assert!(BitReader::new(&data).vbr(6).is_err());
    assert!(BitReader::new(&data).vbr32(6).is_err());
    assert!(BitReader::new(&data[..2]).vbr(6).is_err());
    assert!(BitReader::new(&data).vbr(0).is_err());
    assert!(BitReader::new(&data).vbr(33).is_err());
    assert!(BitReader::new(&data).read(65).is_err());
}

#[test]
fn char6_table() {
    let all: Vec<u8> = (0..64).map(char6).collect();
    assert_eq!(
        &all,
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._"
    );
}

// Abbreviations and records.

#[test]
fn abbreviated_records_of_every_kind() {
    let mut w = Writer::new();
    w.enter_block(8, 4);
    w.define_abbrev(&[
        AbbrevOp::Literal(7),
        AbbrevOp::Fixed(3),
        AbbrevOp::Vbr(4),
        AbbrevOp::Char6,
        AbbrevOp::Literal(99),
        AbbrevOp::Array,
        AbbrevOp::Fixed(8),
    ]);
    w.define_abbrev(&[AbbrevOp::Fixed(5), AbbrevOp::Array, AbbrevOp::Char6]);
    w.define_abbrev(&[AbbrevOp::Literal(1), AbbrevOp::Vbr(6), AbbrevOp::Blob]);
    w.define_abbrev(&[AbbrevOp::Literal(2), AbbrevOp::Array, AbbrevOp::Vbr(3)]);
    // Abbreviation 4: code 7, fixed 6, VBR 300, char6 'Z', literal, [1, 2, 255].
    w.fixed(4, 4);
    w.fixed(6, 3);
    w.vbr(300, 4);
    w.fixed(char6_code(b'Z'), 6);
    w.vbr(3, 6);
    for v in [1, 2, 255] {
        w.fixed(v, 8);
    }
    // Abbreviation 5: code 17 (fixed), char6 "a.b_9".
    w.fixed(5, 4);
    w.fixed(17, 5);
    w.vbr(5, 6);
    for c in *b"a.b_9" {
        w.fixed(char6_code(c), 6);
    }
    // Abbreviation 6: code 1, VBR 1234, blob "hello" (aligned, padded).
    w.fixed(6, 4);
    w.vbr(1234, 6);
    w.vbr(5, 6);
    w.align32();
    for c in *b"hello" {
        w.fixed(u64::from(c), 8);
    }
    w.align32();
    // Abbreviation 7: an empty array.
    w.fixed(7, 4);
    w.vbr(0, 6);
    w.record(42, &[1, 2, u64::MAX]);
    w.end_block();
    let data = w.finish();
    let mut c = Cursor::new(&data, 0).unwrap();
    assert_eq!(c.advance().unwrap(), Entry::SubBlock(8));
    let h = c.enter_block(8).unwrap();
    assert_eq!(h.abbrev_width, 4);
    assert_eq!(h.end(), data.len() as u64 * 8);
    assert_eq!(c.block_id(), Some(8));
    let mut ops = Vec::new();
    fn next<'d>(c: &mut Cursor<'d>, ops: &mut Vec<u64>) -> crate::bitstream::RecordHead<'d> {
        ops.clear();
        let Entry::Record(a) = c.advance().unwrap() else {
            panic!()
        };
        c.read_record(a, ops).unwrap()
    }
    let r = next(&mut c, &mut ops);
    assert_eq!((r.code, r.blob), (7, None));
    assert_eq!(ops, [6, 300, u64::from(b'Z'), 99, 1, 2, 255]);
    let r = next(&mut c, &mut ops);
    assert_eq!(r.code, 17);
    assert_eq!(
        ops,
        b"a.b_9".iter().map(|&b| u64::from(b)).collect::<Vec<_>>()
    );
    let r = next(&mut c, &mut ops);
    assert_eq!((r.code, r.blob), (1, Some(&b"hello"[..])));
    assert_eq!(ops, [1234]);
    let r = next(&mut c, &mut ops);
    assert_eq!(r.code, 2);
    assert!(ops.is_empty());
    let r = next(&mut c, &mut ops);
    assert_eq!(r.code, 42);
    assert_eq!(ops, [1, 2, u64::MAX]);
    assert_eq!(c.advance().unwrap(), Entry::EndBlock);
    assert!(c.at_end());
    assert_eq!(c.depth(), 0);
}

fn abbrev_of(f: impl FnOnce(&mut Writer)) -> Result<Abbrev, turbonop_core::Error> {
    let mut w = Writer::new();
    f(&mut w);
    let data = w.finish();
    Abbrev::read(&mut BitReader::new(&data))
}

#[test]
fn abbreviation_definitions() {
    // Fixed(0) and VBR(0) are literal zeros.
    let a = abbrev_of(|w| {
        w.vbr(2, 5);
        w.fixed(0, 1);
        w.fixed(1, 3);
        w.vbr(0, 5);
        w.fixed(0, 1);
        w.fixed(2, 3);
        w.vbr(0, 5);
    })
    .unwrap();
    assert_eq!(a.ops, [AbbrevOp::Literal(0), AbbrevOp::Literal(0)]);
    // Too wide a field.
    let wide = abbrev_of(|w| {
        w.vbr(1, 5);
        w.fixed(0, 1);
        w.fixed(1, 3);
        w.vbr(33, 5);
    });
    assert!(wide.is_err());
    // An encoding that doesn't exist.
    let bad = abbrev_of(|w| {
        w.vbr(1, 5);
        w.fixed(0, 1);
        w.fixed(7, 3);
    });
    assert!(bad.is_err());
    // No operands; truncated.
    assert!(abbrev_of(|w| w.vbr(0, 5)).is_err());
    assert!(abbrev_of(|w| w.vbr(3, 5)).is_err());
}

#[test]
fn malformed_records() {
    // An array that isn't second to last; an array of arrays; a blob past
    // the end; an abbreviation that starts with an array; an unknown ID.
    let cases: [&dyn Fn(&mut Writer); 5] = [
        &|w| {
            w.define_abbrev(&[
                AbbrevOp::Literal(1),
                AbbrevOp::Array,
                AbbrevOp::Fixed(1),
                AbbrevOp::Fixed(1),
            ]);
            w.fixed(4, 3);
            w.vbr(0, 6);
        },
        &|w| {
            w.define_abbrev(&[AbbrevOp::Literal(1), AbbrevOp::Array, AbbrevOp::Array]);
            w.fixed(4, 3);
            w.vbr(1, 6);
        },
        &|w| {
            w.define_abbrev(&[AbbrevOp::Literal(1), AbbrevOp::Blob]);
            w.fixed(4, 3);
            w.vbr(1000, 6);
        },
        &|w| {
            w.define_abbrev(&[AbbrevOp::Array, AbbrevOp::Fixed(1)]);
            w.fixed(4, 3);
        },
        &|w| w.fixed(7, 3),
    ];
    for (i, case) in cases.iter().enumerate() {
        let mut w = Writer::new();
        w.enter_block(8, 3);
        case(&mut w);
        w.fixed(0, 64);
        let data = w.finish();
        let mut c = Cursor::new(&data, 0).unwrap();
        c.advance().unwrap();
        c.enter_block(8).unwrap();
        let mut ops = Vec::new();
        let r = c.advance().and_then(|e| match e {
            Entry::Record(a) => c.read_record(a, &mut ops).map(|_| ()),
            _ => Ok(()),
        });
        assert!(r.is_err(), "case {i}");
    }
}

#[test]
fn block_info_applies_to_later_blocks() {
    let mut w = Writer::new();
    w.enter_block(BLOCKINFO_BLOCK_ID, 2);
    w.record(BLOCKINFO_CODE_SETBID, &[9]);
    w.define_abbrev(&[AbbrevOp::Literal(5), AbbrevOp::Fixed(4)]);
    w.text(BLOCKINFO_CODE_BLOCKNAME, b"NINE");
    w.record(
        BLOCKINFO_CODE_SETRECORDNAME,
        &[5, u64::from(b'F'), u64::from(b'V')],
    );
    w.end_block();
    w.enter_block(9, 3);
    // Abbreviation 4 is BLOCKINFO's.
    w.fixed(4, 3);
    w.fixed(11, 4);
    // A nested block, skipped.
    w.enter_block(10, 2);
    w.record(1, &[1]);
    w.end_block();
    w.end_block();
    let data = w.finish();
    let mut c = Cursor::new(&data, 0).unwrap();
    assert_eq!(c.advance().unwrap(), Entry::SubBlock(0));
    let info = c.read_block_info().unwrap();
    assert_eq!(info.block_name(9), Some(&b"NINE"[..]));
    assert_eq!(info.record_name(9, 5), Some(&b"FV"[..]));
    assert_eq!(info.get(9).unwrap().abbrevs.len(), 1);
    c.set_block_info(alloc::sync::Arc::new(info));
    assert_eq!(c.advance().unwrap(), Entry::SubBlock(9));
    c.enter_block(9).unwrap();
    let mut ops = Vec::new();
    let Entry::Record(a) = c.advance().unwrap() else {
        panic!()
    };
    assert_eq!(a, 4);
    let r = c.read_record(a, &mut ops).unwrap();
    assert_eq!((r.code, ops.as_slice()), (5, &[11][..]));
    assert_eq!(c.advance().unwrap(), Entry::SubBlock(10));
    c.skip_block().unwrap();
    assert_eq!(c.advance().unwrap(), Entry::EndBlock);

    // The dump names them (in a stream of another kind).
    let mut out = Vec::new();
    let mut stream = b"XYZW".to_vec();
    stream.extend_from_slice(&data);
    analyze(&stream, &DumpOptions::default(), None, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("<BLOCKINFO_BLOCK/>\n<NINE NumWords="),
        "{text}"
    );
    assert!(text.contains("  <FV abbrevid=4 op0=11/>"), "{text}");
    assert!(
        text.contains("  <UnknownBlock10 NumWords=1 BlockCodeSize=2>"),
        "{text}"
    );
    assert!(text.contains("Stream type: unknown"), "{text}");
}

#[test]
fn malformed_block_info() {
    let cases: [fn(&mut Writer); 3] = [
        // An abbreviation, or a name, before SETBID; an empty SETBID.
        |w| w.define_abbrev(&[AbbrevOp::Literal(1)]),
        |w| w.text(BLOCKINFO_CODE_BLOCKNAME, b"X"),
        |w| w.record(BLOCKINFO_CODE_SETBID, &[]),
    ];
    for f in cases {
        let mut w = Writer::new();
        w.enter_block(BLOCKINFO_BLOCK_ID, 2);
        f(&mut w);
        w.end_block();
        let data = w.finish();
        let mut c = Cursor::new(&data, 0).unwrap();
        c.advance().unwrap();
        assert!(c.read_block_info().is_err());
    }
}

#[test]
fn blocks_and_their_ends() {
    // END_BLOCK at the top level.
    let mut w = Writer::new();
    w.fixed(0, 2);
    let data = w.finish();
    assert!(Cursor::new(&data, 0).unwrap().advance().is_err());
    // A zero abbreviation width, and one too wide.
    for width in [0, 33] {
        let mut w = Writer::new();
        w.fixed(u64::from(ENTER_SUBBLOCK), 2);
        w.vbr(8, 8);
        w.vbr(width, 4);
        w.align32();
        w.fixed(1, 32);
        w.fixed(0, 32);
        let data = w.finish();
        let mut c = Cursor::new(&data, 0).unwrap();
        c.advance().unwrap();
        assert!(c.enter_block(8).is_err());
    }
    // A block longer than the stream.
    let mut w = Writer::new();
    w.enter_block(8, 3);
    w.end_block();
    let mut data = w.finish();
    data[4] = 200;
    let mut c = Cursor::new(&data, 0).unwrap();
    c.advance().unwrap();
    assert!(c.skip_block().is_err());
    // A block that never ends.
    let mut w = Writer::new();
    w.enter_block(8, 3);
    w.record(1, &[]);
    let data = w.finish();
    let mut c = Cursor::new(&data, 0).unwrap();
    c.advance().unwrap();
    c.enter_block(8).unwrap();
    let mut ops = Vec::new();
    let Entry::Record(a) = c.advance().unwrap() else {
        panic!()
    };
    c.read_record(a, &mut ops).unwrap();
    // Padding reads as END_BLOCK (code 0): the block ends, the stream
    // doesn't hold more.
    assert_eq!(c.advance().unwrap(), Entry::EndBlock);
    assert!(c.at_end());
}

#[test]
fn streams_and_wrappers() {
    for (magic, kind) in [
        (*b"BC\xC0\xDE", StreamKind::LlvmIr),
        (*b"DIAG", StreamKind::ClangDiagnostics),
        (*b"RMRK", StreamKind::Remarks),
        (*b"CPCH", StreamKind::ClangAst),
        (*b"ABCD", StreamKind::Unknown),
    ] {
        let s = Stream::new(&magic).unwrap();
        assert_eq!((s.kind, s.magic), (kind, magic));
        assert!(s.top_blocks().is_empty());
    }
    assert!(Stream::new(b"BC").is_err());
    let mut wrapped = Vec::new();
    for v in [0x0B17_C0DE_u32, 0, 20, 4, 7] {
        wrapped.extend_from_slice(&v.to_le_bytes());
    }
    wrapped.extend_from_slice(b"BC\xC0\xDE");
    let s = Stream::new(&wrapped).unwrap();
    assert_eq!(s.kind, StreamKind::LlvmIr);
    assert_eq!(s.offset, 20);
    assert_eq!(s.wrapper.unwrap().cpu_type, 7);
    // A wrapper that claims more than there is.
    wrapped[12] = 8;
    assert!(Stream::new(&wrapped).is_err());
    assert!(Stream::new(&wrapped[..12]).is_err());
}

#[test]
fn symbol_tables() {
    // A header, one module of two symbols (the second with an Uncommon),
    // a comdat, and strings.
    let strtab = b"producertriplesrcnameirnamecomdatsection";
    let at = |s: &[u8]| -> [u32; 2] {
        let at = strtab.windows(s.len()).position(|w| w == s).unwrap();
        [u32::try_from(at).unwrap(), u32::try_from(s.len()).unwrap()]
    };
    let mut words: Vec<u32> = vec![4];
    words.extend(at(b"producer"));
    let modules = 76;
    let comdats = modules + 12;
    let symbols = comdats + 12;
    let uncommons = symbols + 48;
    words.extend([modules, 1, comdats, 1, symbols, 2, uncommons, 1]);
    words.extend(at(b"triple"));
    words.extend(at(b"src"));
    words.extend([0, 0, 0, 0]);
    assert_eq!(words.len() * 4, 76);
    words.extend([0, 2, 0]);
    words.extend(at(b"comdat"));
    words.push(2);
    words.extend(at(b"name"));
    words.extend(at(b"irname"));
    words.extend([
        u32::MAX,
        flags::GLOBAL | flags::EXECUTABLE | (1 << flags::VISIBILITY_SHIFT),
    ]);
    words.extend(at(b"name"));
    words.extend([0, 0, 0, flags::GLOBAL | flags::COMMON | flags::HAS_UNCOMMON]);
    words.extend([16, 0, 8, 0, 0]);
    words.extend(at(b"section"));
    let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let st = Symtab::new(&data, strtab);
    assert!(st.is_valid());
    assert_eq!(st.version(), Some(4));
    assert_eq!(st.producer(), b"producer");
    assert_eq!(st.target_triple(), b"triple");
    assert_eq!(st.source_filename(), b"src");
    assert!(st.dependent_libraries().is_empty());
    assert_eq!(st.comdats()[0].name, b"comdat");
    assert_eq!(st.comdats()[0].selection, 2);
    let syms = st.symbols();
    assert_eq!(syms.len(), 2);
    assert_eq!(
        (syms[0].ir_name, syms[0].comdat, syms[0].visibility()),
        (&b"irname"[..], None, 1)
    );
    assert!(syms[0].has(flags::EXECUTABLE));
    assert_eq!(
        (syms[1].common_size, syms[1].common_align, syms[1].section),
        (16, 8, &b"section"[..])
    );
    assert_eq!(syms[1].comdat, Some(0));
    // Truncated: nothing read out of range.
    for n in 0..data.len() {
        let st = Symtab::new(&data[..n], strtab);
        let _ = (
            st.symbols(),
            st.comdats(),
            st.modules(),
            st.producer(),
            st.dependent_libraries(),
        );
    }
    assert_eq!(Symtab::new(&data, b"").symbols()[0].name, b"");
}

// Hostile inputs.

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/llvm-bitcode");
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            let n = p.file_name()?.to_str()?.to_string();
            let text = n.ends_with(".txt") || n.ends_with(".ll") || n.ends_with(".md");
            (!text).then(|| (n, std::fs::read(&p).unwrap()))
        })
        .collect();
    out.sort();
    assert!(out.len() >= 14);
    out
}

/// Everything the crate reads from `data`, for a hostile input.
fn exercise(data: &[u8]) {
    let mut out = Vec::new();
    let _ = analyze(data, &DumpOptions::default(), Some("x"), &mut out);
    for (_, b) in crate::split(data) {
        let _ = crate::read_symtab(b).map(|s| s.map(|s| (s.symbols(), s.comdats())));
    }
    if let Ok(o) = crate::ObjectFile::parse(data) {
        let _ = turbonop_object::ObjectView::symbols(&o).count();
    }
    if let Ok(s) = Stream::new(data) {
        for b in s.top_blocks() {
            let _ = crate::Identification::read(s.data, &b);
            let _ = crate::top_level_blob(s.data, &b);
        }
    }
}

#[test]
fn truncated_everywhere() {
    for (_, data) in fixtures() {
        // Every length near the start and end, and a spread between.
        let step = (data.len() / 40).max(1);
        let lens = (0..data.len().min(24))
            .chain((0..data.len()).step_by(step))
            .chain(data.len().saturating_sub(24)..data.len());
        for n in lens {
            exercise(&data[..n]);
        }
    }
}

#[test]
fn corrupted_everywhere() {
    // Deterministic: an xorshift's choice of bits flipped, bytes zeroed,
    // words set to all ones, bytes bumped, a few at a time.
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for (_, data) in fixtures() {
        let len = data.len() as u64;
        for _ in 0..30 {
            let mut d = data.clone();
            for _ in 0..1 + next() % 4 {
                let at = usize::try_from(next() % len).unwrap();
                match next() % 4 {
                    0 => d[at] ^= 1 << (next() % 8),
                    1 => d[at] = 0,
                    2 => {
                        let end = (at + 4).min(d.len());
                        d[at..end].fill(0xFF);
                    }
                    _ => d[at] = d[at].wrapping_add(1),
                }
            }
            exercise(&d);
        }
    }
}

#[test]
fn deep_nesting() {
    // Blocks nested far deeper than any real stream's: nothing recurses
    // to overflow the stack.
    let mut w = Writer::ir();
    for _ in 0..20_000 {
        w.enter_block(60, 2);
    }
    for _ in 0..20_000 {
        w.end_block();
    }
    let data = w.finish();
    let mut out = Vec::new();
    analyze(&data, &DumpOptions::default(), None, &mut out).unwrap();
}
