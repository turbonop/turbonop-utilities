use super::*;

mod arm32;

fn node(start: u64, end: u64, code: bool) -> Node {
    Node { start, end, code }
}

fn refs(arch: Arch, code: &[u8], at: u64) -> Vec<(u64, u64, Via)> {
    let mut out = Vec::new();
    scan(arch, code, at, &mut out);
    out.iter().map(|r| (r.from, r.to, r.via)).collect()
}

#[test]
fn x86_64_calls_branches_and_addresses() {
    let code = [
        0xE8, 0x0B, 0x00, 0x00, 0x00, // 1000: call 1010
        0x48, 0x8D, 0x05, 0xF4, 0x0F, 0x00, 0x00, // 1005: lea rax, [rip+0FF4h] -> 2000
        0x74, 0x02, // 100c: je 1010
        0xEB, 0x00, // 100e: jmp 1010
        0xFF, 0x15, 0xEA, 0x1F, 0x00, 0x00, // 1010: call [rip+1FEAh] -> 3000
        0x48, 0x8B, 0x04, 0xC5, 0, 0x40, 0, 0, // 1016: mov rax, [rax*8+4000h]: no
        0xFF, 0xD0, // 101e: call rax: no
    ];
    assert_eq!(
        refs(Arch::X64, &code, 0x1000),
        [
            (0x1000, 0x1010, Via::Call),
            (0x1005, 0x2000, Via::AddressOf),
            (0x100C, 0x1010, Via::Jump),
            (0x100E, 0x1010, Via::Jump),
            (0x1010, 0x3000, Via::Address),
        ]
    );
}

/// MSVC's x64 tables: a register holding the image's address, plus the
/// table's offset from it; the register forgotten when written.
#[test]
fn x86_64_tables_by_image_offset() {
    let code = [
        0x4C, 0x8D, 0x0D, 0xF9, 0xEF, 0xFF, 0xFF, // 1000: lea r9, [rip-1007h] -> 0
        0x41, 0x8B, 0x84, 0x89, 0x00, 0x50, 0x00, 0x00, // 1007: mov eax, [r9+rcx*4+5000h]
        0x42, 0x0F, 0xB6, 0x84, 0x09, 0x00, 0x60, 0x00,
        0x00, // 100f: movzx eax, byte [rcx+r9+6000h]
        0x49, 0x8D, 0x81, 0xFF, 0x6F, 0x00, 0x00, // 1018: lea rax, [r9+6FFFh]
        0xE8, 0x00, 0x00, 0x00, 0x00, // 101f: call 1024 (r9 still the base)
        0x41, 0x8B, 0x01, // 1024: mov eax, [r9]: no displacement, no table
        0x4D, 0x31, 0xC9, // 1027: xor r9, r9
        0x41, 0x8B, 0x84, 0x89, 0x00, 0x07, 0x00, 0x00, // 102a: mov eax, [r9+rcx*4+700h]: no
        // 1032: mov eax, [r9+rcx*4+7000h]: past the first page, it held the
        // image's address before (a jump table's case could reach this).
        0x41, 0x8B, 0x84, 0x89, 0x00, 0x70, 0x00, 0x00,
    ];
    let got = refs_with_base(&code, 0x1000, 0);
    assert_eq!(
        got,
        [
            (0x1007, 0x5000, Via::Address),
            (0x100F, 0x6000, Via::Address),
            (0x1018, 0x6FFF, Via::AddressOf),
            (0x101F, 0x1024, Via::Call),
            (0x1032, 0x7000, Via::Address),
        ]
    );
    // The table's offset scaled, the image's address added after.
    let scaled = [
        0x48, 0x8D, 0x15, 0xF9, 0xEF, 0xFF, 0xFF, // 1000: lea rdx, [rip-1007h] -> 0
        0x48, 0x8D, 0x04, 0x85, 0x00, 0x80, 0x00, 0x00, // 1007: lea rax, [rax*4+8000h]
        0x48, 0x01, 0xD0, // 100f: add rax, rdx
    ];
    assert_eq!(
        refs_with_base(&scaled, 0x1000, 0),
        [(0x1007, 0x8000, Via::AddressOf)]
    );
    // And unscaled: an index, plus the offset of a table from 1 on.
    let offset = [
        0x48, 0x8D, 0x15, 0xF9, 0xEF, 0xFF, 0xFF, // 1000: lea rdx, [rip-1007h] -> 0
        0x48, 0x8D, 0x80, 0xFF, 0x7F, 0x00, 0x00, // 1007: lea rax, [rax+7FFFh]
        0x48, 0x01, 0xD0, // 100e: add rax, rdx
    ];
    assert_eq!(
        refs_with_base(&offset, 0x1000, 0),
        [(0x1007, 0x7FFF, Via::AddressOf)]
    );
    assert_eq!(refs_with_base(&offset[7..], 0x1000, 0), []);
    // A jump ahead carries the register past code that overwrites it.
    let jumped = [
        0x48, 0x8D, 0x0D, 0xF9, 0xEF, 0xFF, 0xFF, // 1000: lea rcx, [rip-1007h] -> 0
        0x74, 0x08, // 1007: je 1011
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00, // 1009: lea rcx, [rip+0] (not the base)
        0xC3, // 1010: ret
        0x0F, 0xB7, 0x84, 0x41, 0xA0, 0x82, 0x00,
        0x00, // 1011: movzx eax, word [rcx+rax*2+82A0h]
    ];
    assert_eq!(
        refs_with_base(&jumped, 0x1000, 0),
        [
            (0x1007, 0x1011, Via::Jump),
            (0x1009, 0x1010, Via::AddressOf),
            (0x1011, 0x82A0, Via::Address),
        ]
    );
    // With no register holding it, an index without a base is no table.
    assert_eq!(refs_with_base(&scaled[7..], 0x1000, 0), []);
    // Without the image's address, none of the tables.
    assert_eq!(
        refs(Arch::X64, &code, 0x1000),
        [(0x101F, 0x1024, Via::Call)]
    );
    // A lea of anything else is no base.
    let code = [
        0x4C, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00, // lea r9, [rip+0] -> 1007
        0x41, 0x8B, 0x84, 0x89, 0x00, 0x50, 0x00, 0x00, // mov eax, [r9+rcx*4+5000h]
    ];
    assert_eq!(
        refs_with_base(&code, 0x1000, 0),
        [(0x1000, 0x1007, Via::AddressOf)]
    );
}

fn refs_with_base(code: &[u8], at: u64, base: u64) -> Vec<(u64, u64, Via)> {
    let mut out = Vec::new();
    scan_image(Arch::X64, Mode::default(), code, at, Some(base), &mut out);
    out.iter().map(|r| (r.from, r.to, r.via)).collect()
}

#[test]
fn x86_code_stops_at_what_does_not_decode() {
    // call; then bytes that are no instruction (a jump table, say).
    let code = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x0F, 0xFF];
    assert_eq!(refs(Arch::X86, &code, 0x400), [(0x400, 0x405, Via::Call)]);
    assert_eq!(refs(Arch::X86, &[], 0x400), []);
    // 32-bit code's absolute addresses are relocations', not the scan's.
    let code = [0xB8, 0x00, 0x20, 0x40, 0x00]; // mov eax, 402000h
    assert_eq!(refs(Arch::X86, &code, 0x401000), []);
}

#[test]
fn arm64_branches_and_pages() {
    let words: [u32; 8] = [
        0x9400_0004, // 1000: bl 1010
        0x1400_0003, // 1004: b 1010
        0xB400_0040, // 1008: cbz x0, 1010
        0x5400_0020, // 100c: b.eq 1010
        0x3600_0000, // 1010: tbz w0, #0, 1010
        0xF000_0001, // 1014: adrp x1, 4000 (pc page 1000 + 3 pages)
        0x9100_4021, // 1018: add x1, x1, #0x10 -> 4010
        0xD65F_03C0, // 101c: ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(
        refs(Arch::Arm64, &code, 0x1000),
        [
            (0x1000, 0x1010, Via::Call),
            (0x1004, 0x1010, Via::Jump),
            (0x1008, 0x1010, Via::Jump),
            (0x100C, 0x1010, Via::Jump),
            (0x1010, 0x1010, Via::Jump),
            (0x1018, 0x4010, Via::AddressOf),
        ]
    );
    // Backward branches.
    let back = 0x17FF_FFFFu32.to_le_bytes(); // b .-4
    assert_eq!(
        refs(Arch::Arm64, &back, 0x2000),
        [(0x2000, 0x1FFC, Via::Jump)]
    );
}

#[test]
fn nodes_by_address() {
    let b = Builder::new(vec![
        node(0x300, 0x400, false),
        node(0x100, 0x200, true),
        node(0x200, 0x200, true),  // empty
        node(0x320, 0x330, false), // nested in 0x300
    ]);
    let starts: Vec<u64> = b.nodes().iter().map(|n| n.start).collect();
    assert_eq!(starts, [0x100, 0x200, 0x300, 0x320]);
    assert_eq!(b.node_at(0x100), Some(0));
    assert_eq!(b.node_at(0x1FF), Some(0));
    assert_eq!(
        b.node_at(0x200),
        None,
        "end is exclusive; empty holds nothing"
    );
    assert_eq!(b.node_at(0x325), Some(3), "the inner node");
    assert_eq!(b.node_at(0x330), Some(2), "past the inner, the outer");
    assert_eq!(b.node_at(0x400), None);
    assert_eq!(b.node_at(0), None);
    assert_eq!(b.node_starting_at(0x200), Some(1));
    assert_eq!(b.node_starting_at(0x201), None);
}

/// A call into a node's middle is dropped (control flow, or data decoded
/// as code); an address into one is kept.
#[test]
fn code_edges_to_nodes() {
    let code = [
        0xE8, 0xFB, 0x0F, 0x00, 0x00, // 1000: call 2000
        0xE8, 0xF7, 0x0F, 0x00, 0x00, // 1005: call 2001 (middle)
        0x48, 0x8D, 0x05, 0xF2, 0x0F, 0x00, 0x00, // 100a: lea rax, [2003]
        0xE8, 0xF1, 0xFF, 0xFF, 0xFF, // 1011: call 1007 (itself)
    ];
    let mut b = Builder::new(vec![node(0x1000, 0x1016, true), node(0x2000, 0x2010, true)]);
    b.code(0, Arch::X64, &code);
    let g = b.finish();
    // The call and the address to 2000 dedupe to the call.
    assert_eq!(g.references(0), [(1, Edge::Call)]);
    assert_eq!(g.referrers(1), [(0, Edge::Call)]);
    assert_eq!(g.referrers(0), []);
    assert_eq!(g.edge_count(), 1);
}

/// An address computed just before a node means it, even inside another;
/// one accessed there is the other's.
#[test]
fn addresses_just_before_a_node() {
    let code = [
        0x48, 0x8D, 0x05, 0xF2, 0x0F, 0x00, 0x00, // 1000: lea rax, [1FF9h] (2000 - 7)
        0x8B, 0x05, 0xF2, 0x0F, 0x00, 0x00, // 1007: mov eax, [1FFFh]
        0x48, 0x8D, 0x05, 0xF9, 0x1F, 0x00, 0x00, // 100d: lea rax, [3014h]: in a gap
    ];
    let mut b = Builder::new(vec![
        node(0x1000, 0x1014, true),
        node(0x1F00, 0x2000, false), // packed against the next
        node(0x2000, 0x2100, false),
        node(0x3018, 0x3100, false), // after a gap
    ]);
    b.code(0, Arch::X64, &code);
    let g = b.finish();
    assert_eq!(
        g.references(0),
        [(1, Edge::Address), (2, Edge::Address), (3, Edge::Address)]
    );
    // A computed address at a node's start means that node alone, even
    // with another just after it.
    let mut b = Builder::new(vec![
        node(0x1000, 0x1007, true),
        node(0x2000, 0x2003, true),
        node(0x2004, 0x2008, true),
    ]);
    b.code(0, Arch::X64, &[0x48, 0x8D, 0x05, 0xF9, 0x0F, 0x00, 0x00]); // lea rax, [2000h]
    assert_eq!(b.finish().references(0), [(1, Edge::Address)]);
    // Bytes nothing names just before a function are not the function.
    let mut b = Builder::new(vec![node(0x1000, 0x1007, true), node(0x2004, 0x2008, true)]);
    b.code(0, Arch::X64, &[0x48, 0x8D, 0x05, 0xF9, 0x0F, 0x00, 0x00]); // lea rax, [2000h]
    assert_eq!(b.finish().references(0), []);
    // The load alone keeps only the node it reads.
    let mut b = Builder::new(vec![
        node(0x1000, 0x1014, true),
        node(0x1F00, 0x2000, false),
        node(0x2000, 0x2100, false),
    ]);
    b.code(0, Arch::X64, &code[7..13]);
    let g = b.finish();
    assert_eq!(g.references(0), [(1, Edge::Address)]);
}

#[test]
fn reach_and_chains() {
    // 0 -> 1 -> 2 -> 3, 0 -> 3 (shorter), 4 <-> 5 (a cycle, unreached),
    // 6 a second root -> 2.
    let nodes = (0..7).map(|i| node(i * 16, i * 16 + 16, true)).collect();
    let mut b = Builder::new(nodes);
    b.edge(0, 1, Edge::Call);
    b.edge(1, 2, Edge::Pointer);
    b.edge(2, 3, Edge::Jump);
    b.edge(0, 3, Edge::Address);
    b.edge(4, 5, Edge::Call);
    b.edge(5, 4, Edge::Call);
    b.edge(6, 2, Edge::Attached);
    b.edge(6, 6, Edge::Call); // dropped
    b.edge_at(0x48, 0x50, Edge::Call); // 4 -> 5 again
    b.edge_at(0x48, 0x1000, Edge::Call); // to nothing: dropped
    let g = b.finish();
    assert_eq!(g.edge_count(), 7);
    let r = g.reach(&[0, 6]);
    for i in 0..4 {
        assert!(r.is_reached(i), "{i}");
    }
    assert!(!r.is_reached(4) && !r.is_reached(5));
    assert!(r.is_root(0) && r.is_root(6) && !r.is_root(1));
    assert_eq!(r.chain(3), Some((0, vec![(Edge::Address, 3)])));
    // 2 is one step from the second root, two from the first.
    assert_eq!(r.chain(2), Some((6, vec![(Edge::Attached, 2)])));
    assert_eq!(r.chain(1), Some((0, vec![(Edge::Call, 1)])));
    assert_eq!(
        g.reach(&[0]).chain(2),
        Some((0, vec![(Edge::Call, 1), (Edge::Pointer, 2)]))
    );
    assert_eq!(r.chain(0), Some((0, vec![])));
    assert_eq!(r.chain(4), None);
    // Roots given twice, or none.
    assert!(g.reach(&[0, 0]).is_root(0));
    assert!(!g.reach(&[]).is_reached(0));
}

/// A node split where it is referred to: each piece reaches only what its
/// own pointers do.
#[test]
fn split_nodes() {
    // 0: code; 1: unlabeled data at 0x100-0x140 holding two "vtables"
    // (0x100 and 0x120), each pointing to its own function (2, 3); 4: code
    // that refers to neither.
    let mut b = Builder::new(vec![
        node(0x0, 0x10, true),
        node(0x100, 0x140, false),
        node(0x200, 0x210, true),
        node(0x300, 0x310, true),
        node(0x400, 0x410, true),
    ]);
    b.split(1);
    b.edge_at(0x8, 0x120, Edge::Address); // 0 refers to the second
    b.edge_at(0x108, 0x200, Edge::Pointer); // the first points to 2
    b.edge_at(0x128, 0x300, Edge::Pointer); // the second points to 3
    b.edge_at(0x130, 0x400, Edge::Pointer); // and to 4
    b.edge(0, 4, Edge::Call); // by index: not split, unaffected
    let g = b.finish();
    let starts: Vec<(u64, u64)> = g.nodes().iter().map(|n| (n.start, n.end)).collect();
    assert_eq!(
        starts,
        [
            (0, 0x10),
            (0x100, 0x120),
            (0x120, 0x140),
            (0x200, 0x210),
            (0x300, 0x310),
            (0x400, 0x410)
        ]
    );
    assert_eq!(g.pieces(1), 1..3);
    assert_eq!(g.pieces(0), 0..1);
    assert_eq!(g.pieces(4), 5..6);
    assert_eq!(g.origin(2), 1);
    assert_eq!(g.origin(5), 4);
    let r = g.reach(&[0]);
    assert!(r.is_reached(2) && r.is_reached(4) && r.is_reached(5));
    // The first piece, and what only it points to, are not.
    assert!(!r.is_reached(1) && !r.is_reached(3));
    assert_eq!(g.references(1), [(3, Edge::Pointer)]);
    // A node to split that nothing refers into stays whole.
    let mut b = Builder::new(vec![node(0, 0x10, false), node(0x10, 0x20, true)]);
    b.split(0);
    b.edge_at(0x4, 0x10, Edge::Pointer);
    let g = b.finish();
    assert_eq!(g.nodes().len(), 2);
    assert_eq!(g.references(0), [(1, Edge::Pointer)]);
}

#[test]
fn duplicate_edges_keep_the_strongest_kind() {
    let mut b = Builder::new(vec![node(0, 1, true), node(1, 2, true)]);
    b.edge(0, 1, Edge::Attached);
    b.edge(0, 1, Edge::Address);
    b.edge(0, 1, Edge::Call);
    let g = b.finish();
    assert_eq!(g.references(0), [(1, Edge::Call)]);
    assert_eq!(Edge::Call.verb(), "calls");
}

/// Hostile input: random bytes as code never panic.
#[test]
fn random_code() {
    let mut x = 0x1234_5678_9ABC_DEF0u64;
    let mut bytes = vec![0u8; 4096];
    for b in &mut bytes {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x.to_le_bytes()[0];
    }
    let mut b = Builder::new(vec![
        node(0, 4096, true),
        node(u64::MAX - 8, u64::MAX, false),
    ]);
    for arch in [Arch::X86, Arch::X64, Arch::Arm64] {
        b.code(0, arch, &bytes);
        b.code(1, arch, &bytes[..8]);
    }
    b.finish();
}

/// PowerPC (64-bit, ELFv2): the TOC pointer computed from r12 at the
/// global entry (the TOC pointer: no reference), then TOC-relative loads and stores (`addis` and a
/// displacement); calls to a function's local entry, and to another.
#[test]
fn powerpc_toc_relative() {
    // tools/elf's program.c's _start, ppc64le.
    let words: [u32; 21] = [
        0x3c4c_0002, // addis 2, 12, 2
        0x3842_8068, // addi 2, 2, -32664
        0x7c08_02a6, // mflr 0
        0xf821_ffe1, // stdu 1, -32(1)
        0xf801_0030, // std 0, 48(1)
        0x3c62_0001, // addis 3, 2, 1
        0xe863_800a, // lwa 3, -32760(3): counter
        0x4bff_ff1d, // bl compute+8
        0x3c82_0001, // addis 4, 2, 1
        0x9864_8010, // stb 3, -32752(4): buffer
        0x4bff_ffb9, // bl optional_hook
        0x6000_0000, // nop
        0x3c8d_0000, // addis 4, 13, 0
        0x8084_9000, // lwz 4, -28672(4): a TLS offset
        0x7c64_1a14, // add 3, 4, 3
        0x3c82_0001, // addis 4, 2, 1
        0x9064_9010, // stw 3, -28656(4): hidden_state
        0x6000_0000, // nop
        0x6000_0000, // nop
        0x6000_0000, // nop
        0x4800_0000, // b .
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut out = Vec::new();
    scan_image(
        Arch::PowerPc64,
        Mode::default(),
        &code,
        0x1001_0340,
        None,
        &mut out,
    );
    let got: Vec<(u64, u64, Via)> = out.iter().map(|r| (r.from, r.to, r.via)).collect();
    assert_eq!(
        got,
        [
            (0x1001_0358, 0x1003_03b0, Via::Address),
            (0x1001_035c, 0x1001_0278, Via::Call),
            (0x1001_0364, 0x1003_03b8, Via::Address),
            (0x1001_0368, 0x1001_0320, Via::Call),
            (0x1001_0380, 0x1003_13b8, Via::Address),
            (0x1001_0390, 0x1001_0390, Via::Jump),
        ]
    );
}

/// MIPS64 (n64, little-endian): 64-bit addresses built in six
/// instructions (`lui`, `daddiu`, `dsll`, `daddiu`, `dsll`, and their
/// use), one computed (a pointer) and one loaded from.
#[test]
fn mips64_addresses() {
    // tools/elf's program.c's compute, mips64el.
    let words: [u32; 16] = [
        0x1880_002e, // blez $4, ...
        0x0000_0000, // nop
        0x3c01_0000, // lui $1, 0x0
        0x6421_0000, // daddiu $1, $1, 0x0
        0x0001_0c38, // dsll $1, $1, 0x10
        0x6421_0001, // daddiu $1, $1, 0x1
        0x0001_0c38, // dsll $1, $1, 0x10
        0x2482_ffff, // addiu $2, $4, -0x1
        0x3c03_0000, // lui $3, 0x0
        0x7c45_f803, // dext $5, $2, 0x0, 0x20
        0x6424_030c, // daddiu $4, $1, 0x30c: message
        0x6461_0000, // daddiu $1, $3, 0x0
        0x0001_0c38, // dsll $1, $1, 0x10
        0x6421_0004, // daddiu $1, $1, 0x4
        0x0001_0c38, // dsll $1, $1, 0x10
        0x8c23_14a0, // lw $3, 0x14a0($1): hidden_state
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut out = Vec::new();
    scan_image(
        Arch::Mips64,
        Mode::default(),
        &code,
        0x2_0320,
        None,
        &mut out,
    );
    let mut got: Vec<(u64, u64, Via)> = out.iter().map(|r| (r.from, r.to, r.via)).collect();
    got.sort_unstable_by_key(|r| r.0);
    assert_eq!(
        got,
        [
            (0x2_0320, 0x2_03dc, Via::Jump),
            (0x2_0348, 0x1_030c, Via::AddressOf),
            (0x2_035c, 0x4_14a0, Via::Address),
        ]
    );
}

#[test]
fn x64_non_pie_code_s_absolute_addresses() {
    // A static executable's code below 2 GiB (GCC, -fno-pie): tables by
    // their absolute addresses, indexed or not, and an address moved into a
    // register; small displacements are offsets, not addresses.
    let code = [
        0x03, 0x04, 0xBD, 0x20, 0x20, 0x40, 0x00, // add eax, [rdi*4 + 402020h]
        0x0F, 0xBE, 0x80, 0x00, 0x20, 0x40, 0x00, // movsx eax, byte [rax + 402000h]
        0xBE, 0x40, 0x20, 0x40, 0x00, // mov esi, 402040h
        0x8B, 0x04, 0xBD, 0x10, 0x00, 0x00, 0x00, // mov eax, [rdi*4 + 10h]
        0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
        0x64, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x01, 0x00, // mov eax, fs:[10000h]
    ];
    assert_eq!(
        refs(Arch::X64, &code, 0x401000),
        [
            (0x401000, 0x402020, Via::Address),
            (0x401007, 0x402000, Via::Address),
            (0x40100E, 0x402040, Via::AddressOf),
        ]
    );
}

/// The generic sweep: an address computed into an argument register is
/// reported when the call clobbers it; after the call, the register holds
/// nothing known (no stale reference from it).
#[test]
fn riscv_calls_clobber_arguments() {
    let words: [u32; 4] = [
        0x0000_1517, // 1000: auipc a0, 1 -> 0x2000 (an upper part)
        0x0105_0513, // 1004: addi a0, a0, 16 -> 0x2010
        0x00c0_00ef, // 1008: jal ra, 0x1014 (a call, a0 its argument)
        0x0085_3583, // 100c: ld a1, 8(a0): a0 the call's result
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(
        refs(Arch::RiscV64, &code, 0x1000),
        [
            (0x1004, 0x2010, Via::AddressOf),
            (0x1008, 0x1014, Via::Call)
        ]
    );
}

/// What a program's linker relaxed to `gp`, whose value the image says; and
/// 64-bit PowerPC's `r2`, in a function that doesn't set it up.
#[test]
fn from_the_global_pointer() {
    let run = |arch, big, words: &[u32]| {
        let bytes = |w: &u32| {
            if big {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            }
        };
        let code: Vec<u8> = words.iter().flat_map(bytes).collect();
        let mode = Mode {
            global_pointer: Some(0x3_0000),
            ..Mode::endian(big)
        };
        let mut out = Vec::new();
        assert!(crate::scan_with(arch, mode, &code, 0x1000, None, 0, &Memory::NONE, &mut out) > 0);
        let refs = out.iter().map(|r| (r.from, r.to, r.via));
        refs.collect::<Vec<_>>()
    };
    let words = [
        0xff01_8513, // 1000: addi a0, gp, -16
        0x0081_a583, // 1004: lw a1, 8(gp)
        0x0000_8067, // 1008: ret
    ];
    assert_eq!(
        run(Arch::RiscV64, false, &words),
        [
            (0x1000, 0x2_fff0, Via::AddressOf),
            (0x1004, 0x3_0008, Via::Address)
        ]
    );
    let words = [
        0x3d42_ffff, // 1000: addis r10, r2, -1
        0x808a_0010, // 1004: lwz r4, 16(r10)
        0x4e80_0020, // 1008: blr
    ];
    assert_eq!(
        run(Arch::PowerPc64, true, &words),
        [(0x1004, 0x2_0010, Via::Address)]
    );
}

/// The generic sweep: an object's address one instruction names (`lea`):
/// its fields' accesses are the object's, its address's reference the
/// one; past a return, a register holds nothing known (a funclet's code
/// after it).
#[test]
fn x86_64_objects_fields_and_returns() {
    let code = [
        0x48, 0x8D, 0x0D, 0x00, 0x01, 0x00, 0x00, // 1000: lea rcx, [rip+100h] -> 1107
        0x48, 0x8B, 0x41, 0x08, // 1007: mov rax, [rcx+8]: the object's
        0xC3, // 100b: ret
        0x48, 0x8B, 0x41, 0x10, // 100c: mov rax, [rcx+10h]: rcx unknown
    ];
    assert_eq!(
        refs(Arch::X64, &code, 0x1000),
        [(0x1000, 0x1107, Via::AddressOf)]
    );
}

/// In position-independent code a constant is a number: LLVM makes one
/// from another a register holds (`lea rsi, [r15 + 20002h]`), and an image
/// linked at 0 has something at every small address.
#[test]
fn x86_64_position_independent_code_s_constants() {
    let code = [
        0x49, 0x8D, 0xB7, 0x02, 0x00, 0x02, 0x00, // 1000: lea rsi, [r15+20002h]
        0xBE, 0x00, 0x00, 0x02, 0x00, // 1007: mov esi, 20000h
        0x48, 0x8D, 0x0D, 0x00, 0x01, 0x00, 0x00, // 100c: lea rcx, [rip+100h] -> 1113
        0xC3,
    ];
    let scan = |position_independent| {
        let mode = Mode {
            position_independent,
            ..Mode::default()
        };
        let mut out = Vec::new();
        scan_image(Arch::X64, mode, &code, 0x1000, None, &mut out);
        out.iter().map(|r| r.to).collect::<Vec<u64>>()
    };
    assert_eq!(scan(true), [0x1113]);
    assert_eq!(scan(false), [0x2_0002, 0x2_0000, 0x1113]);
}

/// The instructions whose bits hold an address's parts: a PC-relative
/// upper part and its completion, an absolute one's (`lui`) and the load
/// that completes it.
#[test]
fn riscv_address_parts() {
    let words: [u32; 4] = [
        0x0000_1517, // 1000: auipc a0, 1
        0x0105_0513, // 1004: addi a0, a0, 16 -> 0x2010
        0x0002_05b7, // 1008: lui a1, 0x20 -> 0x20000
        0x0085_b603, // 100c: ld a2, 8(a1) -> 0x20008
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let (mut out, mut parts) = (Vec::new(), Vec::new());
    assert!(crate::scan_parts(
        Arch::RiscV64,
        Mode::default(),
        &code,
        0x1000,
        None,
        0,
        &Memory::NONE,
        &mut out,
        &mut parts,
    ));
    let got: Vec<(u64, u64, Via)> = out.iter().map(|r| (r.from, r.to, r.via)).collect();
    assert_eq!(
        got,
        [
            (0x1004, 0x2010, Via::AddressOf),
            (0x100c, 0x2_0008, Via::Address)
        ]
    );
    let parts: Vec<(u64, u64, bool)> = parts
        .iter()
        .map(|p| (p.instruction, p.to, p.relative))
        .collect();
    // (auipc's and its addi's, from the PC; lui's, a constant's.)
    assert_eq!(
        parts,
        [
            (0x1000, 0x2010, true),
            (0x1004, 0x2010, true),
            (0x1008, 0x2_0008, false)
        ]
    );
}

/// What refers to a jump in no node (an incremental link's table of them)
/// means the node it goes to: a call, an address, a pointer, and a root.
#[test]
fn jumps_forward() {
    let code = [
        0xE8, 0x3B, 0x00, 0x00, 0x00, // 1000: call 1040
        0x48, 0x8D, 0x05, 0x39, 0x00, 0x00, 0x00, // 1005: lea rax, [1045h]
    ];
    let mut b = Builder::new(vec![
        node(0x1000, 0x100C, true),
        node(0x2000, 0x2010, true),
        node(0x2010, 0x2020, true),
        node(0x3000, 0x3008, false),
    ]);
    b.forward(0x1040, 0x2000);
    b.forward(0x1045, 0x2010);
    b.code(0, Arch::X64, &code);
    b.edge_at(0x3000, 0x1045, Edge::Pointer);
    assert_eq!(b.node_at(0x1040), Some(1));
    assert_eq!(b.missed().count(), 0);
    let g = b.finish();
    assert_eq!(g.references(0), [(1, Edge::Call), (2, Edge::Address)]);
    assert_eq!(g.references(3), [(2, Edge::Pointer)]);
    assert_eq!(g.node_starting_at(0x1045), Some(2));
    assert_eq!(g.forwarded(0x1040), Some(0x2000));
    assert_eq!(g.forwarded(0x1041), None);
}

/// A function no symbol gives, added once code is seen to call it: the
/// call is then to it, and every edge made before is between the nodes it
/// was.
#[test]
fn nodes_inserted_later() {
    let code = [
        0xE8, 0x1B, 0x00, 0x00, 0x00, // 1000: call 1020 (no node)
        0xE8, 0x36, 0x00, 0x00, 0x00, // 1005: call 1040
    ];
    let mut b = Builder::new(vec![node(0x1000, 0x100A, true), node(0x1040, 0x1050, true)]);
    b.code(0, Arch::X64, &code);
    let missed: Vec<u64> = b.missed().map(|r| r.to).collect();
    assert_eq!(missed, [0x1020]);
    let added = [node(0x0FF0, 0x1000, true), node(0x1020, 0x1030, true)];
    assert_eq!(b.insert(Arch::X64, &added), [0, 2]);
    assert_eq!(b.insert(Arch::X64, &[]), []);
    assert_eq!(b.missed().count(), 0);
    let g = b.finish();
    assert_eq!(g.references(1), [(2, Edge::Call), (3, Edge::Call)]);
    assert_eq!(g.references(0), []);
}

/// 32-bit ARM's code is T32 but for what [`Builder::a32`] says is A32,
/// little-endian or big.
#[test]
fn arm_code_in_a32() {
    let words: [u32; 2] = [
        0xEB00_003E, // 1000: bl 1100
        0xEAFF_FFFD, // 1004: b 1000 (itself)
    ];
    let little: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let big: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    let calls = |a32: bool, is_big: bool, code: &[u8]| {
        let mut b = Builder::new(vec![node(0x1000, 0x1008, true), node(0x1100, 0x1110, true)]);
        if a32 {
            b.a32([0x1000].into_iter().collect());
        }
        b.mode(Mode {
            big: is_big,
            arm_big_code: is_big,
            ..Mode::default()
        });
        b.code(0, Arch::Arm, code);
        b.finish().references(0).to_vec()
    };
    assert_eq!(calls(true, false, &little), [(1, Edge::Call)]);
    assert_eq!(calls(true, true, &big), [(1, Edge::Call)]);
    assert_eq!(calls(false, false, &little), []);
}

/// 32-bit x86's position-independent code: the address its `call` of the
/// next instruction leaves on the stack, popped, is what its data and
/// functions are offsets from.
#[test]
fn i386_position_independent_addresses() {
    let code = [
        0xE8, 0x00, 0x00, 0x00, 0x00, // 1000: call 1005
        0x5B, // 1005: pop ebx
        0x81, 0xC3, 0xFB, 0x1F, 0x00, 0x00, // 1006: add ebx, 1FFBh -> 3000
        0x8D, 0x83, 0x10, 0x00, 0x00, 0x00, // 100c: lea eax, [ebx+10h]
        0x8B, 0x8B, 0x20, 0x01, 0x00, 0x00, // 1012: mov ecx, [ebx+120h]
        0xC3,
    ];
    let to: Vec<u64> = refs(Arch::X86, &code, 0x1000).iter().map(|r| r.1).collect();
    assert!(to.contains(&0x3010), "{to:x?}");
    assert!(to.contains(&0x3120), "{to:x?}");
}

/// 32-bit x86's constants are addresses only where the caller says no
/// relocation would say so (an image linked at its address).
#[test]
fn i386_absolute_addresses() {
    let code = [
        0xB8, 0x10, 0x20, 0x40, 0x00, // 401000: mov eax, 402010h
        0x68, 0x20, 0x20, 0x40, 0x00, // 401005: push 402020h
        0xC7, 0x44, 0x24, 0x04, 0x30, 0x20, 0x40, 0x00, // mov dword [esp+4], 402030h
        0x81, 0xF9, 0x40, 0x20, 0x40, 0x00, // cmp ecx, 402040h
        0x81, 0xC1, 0x50, 0x20, 0x40, 0x00, // add ecx, 402050h: a number
        0xC3,
    ];
    let to = |x86_absolute| {
        let mode = Mode {
            x86_absolute,
            ..Mode::default()
        };
        let mut out = Vec::new();
        scan_image(Arch::X86, mode, &code, 0x40_1000, None, &mut out);
        out.iter().map(|r| r.to).collect::<Vec<u64>>()
    };
    assert_eq!(to(true), [0x40_2010, 0x40_2020, 0x40_2030, 0x40_2040]);
    assert_eq!(to(false), []);
}

/// A copy of the GOT's address in a register calls keep is there past a
/// return, whose epilogue restored the caller's value; but not once
/// something else was put in it.
#[test]
fn a_base_past_a_return() {
    let code = |restored: &[u8]| {
        let mut code = vec![
            0xE8, 0x00, 0x00, 0x00, 0x00, // 1000: call 1005
            0x5B, // 1005: pop ebx
            0x81, 0xC3, 0xFB, 0x1F, 0x00, 0x00, // 1006: add ebx, 1FFBh -> 3000
            0x89, 0xDE, // 100c: mov esi, ebx
            0x31, 0xDB, // 100e: xor ebx, ebx
            0x8B, 0x74, 0x24, 0x10, // 1010: mov esi, [esp+10h]
        ];
        code.extend_from_slice(restored);
        code.extend([
            0xC3, // ret
            0x8D, 0x86, 0x10, 0x00, 0x00, 0x00, // lea eax, [esi+10h]
            0x8D, 0x83, 0x20, 0x00, 0x00, 0x00, // lea eax, [ebx+20h]
            0x50, // push eax
            0xC3,
        ]);
        code
    };
    let to = |code: &[u8]| -> Vec<u64> {
        let refs = refs(Arch::X86, code, 0x1000);
        refs.iter().map(|r| r.1).collect()
    };
    assert!(to(&code(&[])).contains(&0x3010));
    // (Nor is what was put in the first lost by copying it.)
    assert!(to(&code(&[])).contains(&0x3020));
    // (A `call eax` between: no epilogue wrote it.)
    assert!(!to(&code(&[0xFF, 0xD0])).contains(&0x3010));
}

/// 32-bit PowerPC's `.got2` is reached from where the code is, by a
/// register calls keep: its address is no reference, and is known past a
/// return.
#[test]
fn powerpc_base_of_the_link_register() {
    let code: Vec<u8> = [
        0x429f_0005u32, // 1000: bcl 20, 31, 0x1004
        0x7fc8_02a6,    // 1004: mflr 30
        0x3fde_0003,    // 1008: addis 30, 30, 3
        0x3bde_47e4,    // 100c: addi 30, 30, 18404 -> 357e8
        0x83c1_0008,    // 1010: lwz 30, 8(1)
        0x4e80_0020,    // 1014: blr
        0x807e_8000,    // 1018: lwz 3, -32768(30)
        0x4e80_0020,    // 101c: blr
    ]
    .iter()
    .flat_map(|w| w.to_be_bytes())
    .collect();
    let mode = Mode {
        big: true,
        ..Mode::default()
    };
    let mut out = Vec::new();
    scan_image(Arch::PowerPc, mode, &code, 0x1000, None, &mut out);
    let to: Vec<(u64, u64)> = out.iter().map(|r| (r.from, r.to)).collect();
    // (`bcl` is of its own next instruction.)
    assert_eq!(to, [(0x1000, 0x1004), (0x1018, 0x2_d7e8)]);
}
/// 64-bit PowerPC's `r2`, made in two steps from `r12`, is there past a
/// return, whether or not the image says what it is.
#[test]
fn powerpc_toc_past_a_return() {
    let words = [
        0x3c4c_0002u32, // 1000: addis r2, r12, 2
        0x3842_4eb8,    // 1004: addi r2, r2, 0x4eb8 -> 25eb8
        0x4e80_0020,    // 1008: blr
        0x3c62_ffff,    // 100c: addis r3, r2, -1
        0x3863_1290,    // 1010: addi r3, r3, 0x1290
        0x38a3_0058,    // 1014: addi r5, r3, 0x58
        0x3863_0048,    // 1018: addi r3, r3, 0x48: along what it refers to
        0x3c82_ffff,    // 101c: addis r4, r2, -1
        0x3884_1290,    // 1020: addi r4, r4, 0x1290
        0x3884_0048,    // 1024: addi r4, r4, 0x48: what is meant
        0x4e80_0020,    // 1028: blr
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    for global_pointer in [None, Some(0x2_5eb8)] {
        let mode = Mode {
            global_pointer,
            ..Mode::default()
        };
        let mut out = Vec::new();
        scan_image(Arch::PowerPc64, mode, &code, 0x1000, None, &mut out);
        let to: Vec<u64> = out.iter().map(|r| r.to).collect();
        assert_eq!(
            to,
            [0x1_7148, 0x1_71a0, 0x1_7148, 0x1_7190],
            "{global_pointer:?}"
        );
    }
}

/// An array's element, by an index added to the upper part of its address
/// before the rest completes it: the array.
#[test]
fn an_index_added_to_an_upper_part() {
    let words = [
        0x0000_35b7u32, // 1000: lui a1, 3
        0x0002_55b7,    // 1004: lui a1, 0x25
        0x00b5_0533,    // 1008: add a0, a0, a1
        0x0105_2503,    // 100c: lw a0, 16(a0)
        0x0000_8067,    // 1010: ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let refs = refs(Arch::RiscV64, &code, 0x1000);
    assert_eq!(refs, [(0x100c, 0x2_5010, Via::Address)]);
}

/// What a constructor does: its class's table's address into the object.
#[test]
fn addresses_stored() {
    let stored = |arch, code: &[u8], bias| {
        let mut held = Vec::new();
        let mode = Mode::default();
        let none = Memory::NONE;
        crate::scan_held(arch, mode, code, 0x1000, None, bias, &none, &mut held);
        let stored = held.into_iter().filter(|h| h.stored);
        stored.map(|h| h.address).collect::<Vec<_>>()
    };
    let x64 = [
        0x48, 0x8D, 0x05, 0xF9, 0x0F, 0x00, 0x00, // 1000: lea rax, [2000h]
        0x48, 0x8D, 0x15, 0xF2, 0x1F, 0x00, 0x00, // 1007: lea rdx, [3000h]
        0x48, 0x89, 0x01, // 100e: mov [rcx], rax
        0x48, 0x89, 0x51, 0x08, // 1011: mov [rcx+8], rdx: stored
        0x48, 0x8B, 0xC1, // 1015: mov rax, rcx
        0x48, 0x89, 0x02, // 1018: mov [rdx], rax: not an address
    ];
    assert_eq!(stored(Arch::X64, &x64, 0), [0x2000, 0x3000]);
    assert_eq!(stored(Arch::X64, &x64[..17], 0), [0x2000]);
    // What it names; not an address computed from another's: lea rax,
    // [2000h]; add rax, 10h; add rcx, 8.
    let computed = [
        0x48, 0x8D, 0x05, 0xF9, 0x0F, 0x00, 0x00, 0x48, 0x83, 0xC0, 0x10, 0x48, 0x83, 0xC1, 0x08,
    ];
    let mut held = Vec::new();
    let (mode, none) = (Mode::default(), Memory::NONE);
    crate::scan_held(
        Arch::X64,
        mode,
        &computed,
        0x1000,
        None,
        0,
        &none,
        &mut held,
    );
    let named = crate::Held {
        address: 0x2000,
        stored: false,
    };
    assert_eq!(held, [named]);
    // A constant, in 32-bit code: mov dword ptr [ecx], 402000h.
    let x86 = [0xC7, 0x01, 0x00, 0x20, 0x40, 0x00];
    assert_eq!(stored(Arch::X86, &x86, 0x40_0000), [0x2000]);
    // adrp x8, 2000h; add x8, x8, #10h; stp x8, xzr, [x0]
    let arm64 = [0x9000_0008_u32 | 1 << 29, 0x9100_4108, 0xA900_7C08];
    let arm64: Vec<u8> = arm64.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(stored(Arch::Arm64, &arm64, 0), [0x2010]);
}
