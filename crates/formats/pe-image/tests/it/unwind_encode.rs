//! Unwind information built and edited, then encoded: the forms the
//! encoders choose, the references they report, and what they refuse.
//! (`unwind_round_trip.rs` checks real records decode and encode back;
//! turbonop-unwind's `unwind_encoding.rs` that edited ones unwind alike.)

use turbonop_pe_image::exception::{
    Arm64EpilogScope, Arm64Epilogs, Arm64PackedUnwind, Arm64Unwind, Arm64UnwindCode,
    UnwindDataError, UnwindHandler, UnwindReferences, X64ChainedFunction, X64Epilogs, X64Frame,
    X64PrologOperation, X64Unwind, X64UnwindOperation, X64UnwindTail,
};

fn encoded_x64(unwind: &X64Unwind) -> (Vec<u8>, UnwindReferences) {
    let mut out = vec![0xAA; 3];
    let references = unwind.encode(&mut out).unwrap();
    let bytes = out.split_off(3);
    assert_eq!(bytes.len(), unwind.encoded_len());
    assert_eq!(X64Unwind::decode(&bytes).as_ref(), Ok(unwind));
    (bytes, references)
}

fn encoded_arm64(unwind: &Arm64Unwind) -> (Vec<u8>, UnwindReferences) {
    let mut out = Vec::new();
    let references = unwind.encode(&mut out).unwrap();
    assert_eq!(out.len(), unwind.encoded_len());
    (out, references)
}

/// A function's prolog: `push rbp; push rbx; sub rsp, 0x28; lea rbp,
/// [rsp+0x20]`.
fn x64_prolog() -> Vec<X64PrologOperation> {
    let at = |code_offset, operation| X64PrologOperation {
        code_offset,
        operation,
    };
    vec![
        at(11, X64UnwindOperation::SetFramePointer { offset: 0x20 }),
        at(6, X64UnwindOperation::allocate(0x28)),
        at(2, X64UnwindOperation::PushNonvolatile { register: 3 }),
        at(1, X64UnwindOperation::PushNonvolatile { register: 5 }),
    ]
}

#[test]
fn x64_handler_and_its_data() {
    let unwind = X64Unwind {
        version: 1,
        prolog_size: 11,
        frame: Some(X64Frame {
            register: 5,
            offset: 0x20,
        }),
        epilogs: None,
        operations: x64_prolog(),
        padding: 0,
        tail: X64UnwindTail::Handler {
            exception: true,
            termination: true,
            handler: UnwindHandler {
                routine: 0x1234,
                data: vec![1, 2, 3, 4, 5],
            },
        },
    };
    let (bytes, references) = encoded_x64(&unwind);
    assert_eq!(
        bytes,
        [
            0x19, 11, 4, 0x25, // version 1, both handlers; frame rbp + 0x20
            11, 0x23, 6, 0x42, 2, 0x30, 1, 0x50, // the codes
            0x34, 0x12, 0, 0, 1, 2, 3, 4, 5,
        ]
    );
    assert_eq!(
        references,
        UnwindReferences {
            handler: Some(12),
            handler_data: Some(16),
            chained_function: None,
        }
    );
    assert_eq!(X64Unwind::size(&bytes), Some(16));
}

#[test]
fn x64_chained_information() {
    let mut unwind = X64Unwind::chained(X64ChainedFunction {
        begin: 0x1000,
        end: 0x1080,
        unwind: 0x5000,
    });
    let (bytes, references) = encoded_x64(&unwind);
    assert_eq!(
        bytes,
        [
            0x21, 0, 0, 0, // version 1, CHAININFO
            0, 0x10, 0, 0, 0x80, 0x10, 0, 0, 0, 0x50, 0, 0
        ]
    );
    assert_eq!(references.chained_function, Some(4));
    assert_eq!(references.handler, None);
    // A fragment that saves one more register, with an odd count of codes:
    // padded to an even one.
    unwind.prolog_size = 1;
    unwind.operations.push(X64PrologOperation {
        code_offset: 1,
        operation: X64UnwindOperation::PushNonvolatile { register: 12 },
    });
    let (bytes, references) = encoded_x64(&unwind);
    assert_eq!(&bytes[..8], [0x21, 1, 1, 0, 1, 0xC0, 0, 0]);
    assert_eq!(references.chained_function, Some(8));
}

#[test]
fn x64_version_2_epilogs() {
    // Three epilogs of 6 bytes in a function 0x100 long, the last at the
    // end: it is flagged, the others listed nearest the end first, and a
    // 0 pads the epilog codes to four.
    let epilogs = X64Epilogs::new(6, 0x100, &[0x40, 0xFA, 0x80]).unwrap();
    assert_eq!(
        epilogs,
        X64Epilogs {
            size: 6,
            last_at_end: true,
            distances: vec![0x80, 0xC0, 0],
        }
    );
    assert_eq!(epilogs.starts(0x100), [0xFA, 0x80, 0x40]);
    let mut unwind = X64Unwind {
        version: 2,
        prolog_size: 11,
        frame: None,
        epilogs: Some(epilogs),
        operations: x64_prolog()[1..].to_vec(),
        padding: 0,
        tail: X64UnwindTail::None,
    };
    let (bytes, _) = encoded_x64(&unwind);
    assert_eq!(
        bytes[..12],
        [0x02, 11, 7, 0, 6, 0x16, 0x80, 0x06, 0xC0, 0x06, 0, 0x06]
    );
    // Moved: none at the end now, and one far away (a distance's high
    // nibble is in the info).
    unwind
        .set_epilog_starts(0x1000, &[0x10, 0x800, 0xF00])
        .unwrap();
    let (bytes, _) = encoded_x64(&unwind);
    assert_eq!(
        bytes[..12],
        [0x02, 11, 7, 0, 6, 0x06, 0x00, 0x16, 0x00, 0x86, 0xF0, 0xF6]
    );
    // Too far from the end to list.
    assert_eq!(
        unwind.set_epilog_starts(0x2000, &[0x10]),
        Err(UnwindDataError::OutOfRange("epilog distance"))
    );
    // Version 1 lists none.
    unwind.version = 1;
    assert_eq!(
        unwind.encode(&mut Vec::new()),
        Err(UnwindDataError::OutOfRange("epilogs in version 1"))
    );
}

#[test]
fn x64_operation_forms() {
    let large = |size| X64UnwindOperation::allocate(size);
    assert_eq!(
        large(0x80),
        X64UnwindOperation::AllocateSmall { size: 0x80 }
    );
    assert_eq!(
        large(0x88),
        X64UnwindOperation::AllocateLarge {
            size: 0x88,
            unscaled: false
        }
    );
    assert_eq!(
        large(0x8_0000),
        X64UnwindOperation::AllocateLarge {
            size: 0x8_0000,
            unscaled: true
        }
    );
    let unwind = X64Unwind {
        version: 1,
        prolog_size: 40,
        frame: None,
        epilogs: None,
        operations: [
            X64UnwindOperation::SaveXmm128 {
                register: 6,
                offset: 0x10_0000,
                far: true,
            },
            X64UnwindOperation::SaveXmm128 {
                register: 7,
                offset: 0x20,
                far: false,
            },
            X64UnwindOperation::SaveNonvolatile {
                register: 3,
                offset: 0x30,
                far: false,
            },
            large(0x8_0000),
            X64UnwindOperation::PushMachineFrame { error_code: true },
        ]
        .into_iter()
        .map(|operation| X64PrologOperation {
            code_offset: 4,
            operation,
        })
        .collect(),
        padding: 0,
        tail: X64UnwindTail::None,
    };
    let (bytes, _) = encoded_x64(&unwind);
    assert_eq!(bytes[2], 11);
    // Values the codes can't hold.
    for (operation, what) in [
        (
            X64UnwindOperation::AllocateSmall { size: 0x88 },
            "small allocation",
        ),
        (
            X64UnwindOperation::SaveXmm128 {
                register: 6,
                offset: 0x18,
                far: false,
            },
            "XMM save offset",
        ),
        (
            X64UnwindOperation::PushNonvolatile { register: 16 },
            "register",
        ),
    ] {
        let mut bad = unwind.clone();
        bad.operations[0].operation = operation;
        assert_eq!(
            bad.encode(&mut Vec::new()),
            Err(UnwindDataError::OutOfRange(what))
        );
    }
}

#[test]
fn x64_what_decoding_refuses() {
    // Version 3; unknown flags; an operation (7) not defined; a code whose
    // slots run past the count.
    let refused: [(&[u8], UnwindDataError); 5] = [
        (&[0x03, 0, 0, 0], UnwindDataError::Unsupported("version")),
        (&[0x41, 0, 0, 0], UnwindDataError::Unsupported("flags")),
        (
            &[0x01, 0, 2, 0, 0, 0x07, 0, 0],
            UnwindDataError::Unsupported("operation"),
        ),
        (
            &[0x01, 0, 1, 0, 4, 0x01, 0, 0],
            UnwindDataError::Unsupported("an operation's slots past the count"),
        ),
        (&[0x09, 0, 0, 0, 1], UnwindDataError::Truncated),
    ];
    for (bytes, error) in refused {
        assert_eq!(X64Unwind::decode(bytes), Err(error), "{bytes:02X?}");
    }
}

/// What a compiler leaves in the slot after an odd count is kept (Native
/// AOT's: its runtime's data starts there).
#[test]
fn x64_padding_is_kept() {
    let bytes = [0x01, 4, 1, 0, 4, 0x30, 0, 9];
    let mut unwind = X64Unwind::decode(&bytes).unwrap();
    assert_eq!(unwind.padding, 0x0900);
    let mut out = Vec::new();
    unwind.encode(&mut out).unwrap();
    assert_eq!(out, bytes);
    // (With no codes, there is no slot for it.)
    unwind.operations.clear();
    assert_eq!(
        unwind.encode(&mut Vec::new()),
        Err(UnwindDataError::OutOfRange("padding of an even count"))
    );
}

#[test]
fn arm64_codes_encode_as_they_decode() {
    // Every first byte, with operands that fit. (Not the reserved codes
    // with bytes after them, which the code leaves out.)
    for b0 in (0..=0xFFu8).filter(|b| !(0xF8..=0xFB).contains(b)) {
        let bytes = [b0, 0x12, 0x34, 0x56, 0x78];
        let (code, len) = Arm64UnwindCode::decode(&bytes).unwrap();
        assert_eq!(code.encoded_len(), len);
        let mut out = Vec::new();
        code.encode(&mut out).unwrap();
        assert_eq!(out, bytes[..len], "{code:?}");
    }
    let refused = [
        Arm64UnwindCode::AllocS { size: 512 },
        Arm64UnwindCode::AllocM { size: 8 },
        Arm64UnwindCode::SaveFpLrX { offset: 0 },
        Arm64UnwindCode::SaveRegX {
            reg: 0,
            offset: 264,
        },
        Arm64UnwindCode::SaveFregp { reg: 8, offset: 0 },
        Arm64UnwindCode::Reserved { op: 0xF8 },
        Arm64UnwindCode::Reserved { op: 0xE4 },
    ];
    for code in refused {
        assert!(code.encode(&mut Vec::new()).is_err(), "{code:?}");
    }
}

/// `stp fp, lr, [sp, #-0x20]!; mov fp, sp` ... `ldp fp, lr, [sp], #0x20;
/// ret`, as codes: `set_fp; save_fplr_x 0x20; end`, the epilog from
/// index 1.
fn arm64_function(length: u32) -> Arm64Unwind {
    let mut unwind = Arm64Unwind {
        function_length: length,
        version: 0,
        extended_header: false,
        epilogs: Arm64Epilogs::AtEnd { code_index: 1 },
        codes: vec![
            Arm64UnwindCode::SetFp,
            Arm64UnwindCode::SaveFpLrX { offset: 0x20 },
            Arm64UnwindCode::End,
        ],
        handler: None,
    };
    unwind.complete_layout();
    unwind
}

#[test]
fn arm64_epilogs_moved() {
    let mut unwind = arm64_function(0x40);
    assert_eq!(unwind.codes.len(), 4);
    assert_eq!(unwind.prolog_instructions(), 2);
    assert_eq!(unwind.epilog_instructions(1), Some(2));
    assert_eq!(unwind.epilog_starts(), Some(vec![(0x38, 1)]));
    let (bytes, _) = encoded_arm64(&unwind);
    // Length 0x10 words, E, code index 1, one code word.
    assert_eq!(bytes, [0x10, 0, 0x60, 0x08, 0xE1, 0x83, 0xE4, 0xE3]);
    // Away from the end: a scope.
    unwind.set_epilog_start_offsets(&[0x20]).unwrap();
    assert_eq!(
        unwind.epilogs,
        Arm64Epilogs::Scopes(vec![Arm64EpilogScope {
            start_offset: 0x20,
            condition: 0,
            start_index: 1,
        }])
    );
    let (bytes, _) = encoded_arm64(&unwind);
    assert_eq!(
        bytes,
        [
            0x10, 0, 0x40, 0x08, 0x08, 0, 0x40, 0x00, 0xE1, 0x83, 0xE4, 0xE3
        ]
    );
    assert_eq!(Arm64Unwind::decode(&bytes).as_ref(), Ok(&unwind));
    // Back at the end: E again, when asked.
    unwind.set_epilog_start_offsets(&[0x38]).unwrap();
    assert!(unwind.pack_single_epilog());
    assert_eq!(unwind.epilogs, Arm64Epilogs::AtEnd { code_index: 1 });
    assert!(!unwind.pack_single_epilog());
    // Scopes stay sorted by start.
    unwind.epilogs = Arm64Epilogs::Scopes(vec![
        Arm64EpilogScope {
            start_offset: 0x10,
            condition: 0,
            start_index: 1,
        },
        Arm64EpilogScope {
            start_offset: 0x30,
            condition: 0,
            start_index: 0,
        },
    ]);
    unwind.set_epilog_start_offsets(&[0x28, 0x18]).unwrap();
    assert_eq!(unwind.epilog_starts(), Some(vec![(0x18, 0), (0x28, 1)]));
    assert_eq!(
        unwind.set_epilog_start_offsets(&[0x28]),
        Err(UnwindDataError::OutOfRange("count of epilog starts"))
    );
}

#[test]
fn arm64_header_takes_its_second_word_when_counts_overflow() {
    // 40 epilogs: more than five bits count.
    let mut unwind = arm64_function(0x1000);
    unwind.epilogs = Arm64Epilogs::Scopes(
        (0..40)
            .map(|i| Arm64EpilogScope {
                start_offset: 0x10 + 0x40 * i,
                condition: 0,
                start_index: 1,
            })
            .collect(),
    );
    let (bytes, _) = encoded_arm64(&unwind);
    assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()) >> 22, 0);
    assert_eq!(
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        40 | 1 << 16
    );
    let decoded = Arm64Unwind::decode(&bytes).unwrap();
    assert!(decoded.extended_header);
    let mut expected = unwind.clone();
    expected.extended_header = true;
    assert_eq!(decoded, expected);
    // 40 code words: more than five bits count; and an E index past 31.
    let mut unwind = arm64_function(0x1000);
    unwind.codes = vec![Arm64UnwindCode::Nop; 156];
    unwind.codes.extend([
        Arm64UnwindCode::End,
        Arm64UnwindCode::Nop,
        Arm64UnwindCode::Nop,
        Arm64UnwindCode::Nop,
    ]);
    unwind.epilogs = Arm64Epilogs::AtEnd { code_index: 100 };
    let (bytes, _) = encoded_arm64(&unwind);
    assert_eq!(
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        100 | 40 << 16
    );
    assert_eq!(bytes.len(), 8 + 160);
    // Too many code words for even the second word.
    unwind.codes = vec![Arm64UnwindCode::Nop; 1024 + 4];
    assert_eq!(
        unwind.encode(&mut Vec::new()),
        Err(UnwindDataError::OutOfRange("code words"))
    );
    // No epilogs and no codes: the second word, as the counts must not
    // both be 0 in the first.
    let empty = Arm64Unwind {
        function_length: 8,
        version: 0,
        extended_header: false,
        epilogs: Arm64Epilogs::Scopes(Vec::new()),
        codes: Vec::new(),
        handler: None,
    };
    let (bytes, _) = encoded_arm64(&empty);
    assert_eq!(bytes, [2, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn arm64_handler_reference() {
    let mut unwind = arm64_function(0x40);
    unwind.handler = Some(UnwindHandler {
        routine: 0xABCD,
        data: vec![9, 9],
    });
    let (bytes, references) = encoded_arm64(&unwind);
    assert_eq!(references.handler, Some(8));
    assert_eq!(references.handler_data, Some(12));
    assert_eq!(bytes[2] & 0x10, 0x10);
    assert_eq!(bytes[8..], [0xCD, 0xAB, 0, 0, 9, 9]);
    assert_eq!(Arm64Unwind::size(&bytes), Some(12));
    assert_eq!(Arm64Unwind::decode(&bytes), Ok(unwind));
}

#[test]
fn arm64_fragments() {
    let prolog = [
        Arm64UnwindCode::SetFp,
        Arm64UnwindCode::SaveRegp {
            reg: 0,
            offset: 0xF0,
        },
        Arm64UnwindCode::SaveFpLrX { offset: 0x100 },
    ];
    // The documentation's region 3: no prolog, no epilog.
    let fragment = Arm64Unwind::fragment(0x80, &prolog, &[]);
    assert_eq!(fragment.prolog_instructions(), 0);
    assert_eq!(fragment.epilogs, Arm64Epilogs::AtEnd { code_index: 0 });
    assert_eq!(fragment.epilog_instructions(0), Some(0));
    let (bytes, _) = encoded_arm64(&fragment);
    assert_eq!(
        bytes,
        [
            0x20, 0, 0x20, 0x10, 0xE5, 0xE1, 0xC8, 0x1E, 0x9F, 0xE4, 0xE3, 0xE3
        ]
    );
    assert_eq!(Arm64Unwind::decode(&bytes).as_ref(), Ok(&fragment));
    // Region 2: an epilog, its codes from the `set_fp`.
    let fragment = Arm64Unwind::fragment(0x80, &prolog, &[0x70]);
    assert_eq!(fragment.epilog_starts(), Some(vec![(0x70, 1)]));
    assert_eq!(fragment.epilog_instructions(1), Some(4));
}

#[test]
fn arm64_packed_data() {
    // The documentation's example 1: RegI 1, CR 3, frame 2080, length 492.
    let packed = Arm64PackedUnwind::decode(0x416101ED).unwrap();
    assert_eq!(packed.function_length, 492);
    assert_eq!(packed.frame_size, 2080);
    assert_eq!(packed.encode(), Ok(0x416101ED));
    let xdata = packed.to_xdata().unwrap();
    // str x19, [sp, #-16]!; sub sp, sp, #0x810; stp fp, lr, [sp];
    // mov fp, sp: the epilog the prolog's codes from the `save_fplr`.
    assert_eq!(
        xdata.codes[..5],
        [
            Arm64UnwindCode::SetFp,
            Arm64UnwindCode::SaveFpLr { offset: 0 },
            Arm64UnwindCode::AllocM { size: 0x810 },
            Arm64UnwindCode::SaveRegX { reg: 0, offset: 16 },
            Arm64UnwindCode::End,
        ]
    );
    assert_eq!(xdata.epilogs, Arm64Epilogs::AtEnd { code_index: 1 });
    // Flag 2: a fragment.
    let fragment = Arm64PackedUnwind { flag: 2, ..packed }.to_xdata().unwrap();
    assert_eq!(fragment.codes[0], Arm64UnwindCode::EndC);
    assert_eq!(fragment.prolog_instructions(), 0);
    // Out of range.
    let bad = Arm64PackedUnwind {
        frame_size: 8,
        ..packed
    };
    assert_eq!(
        bad.encode(),
        Err(UnwindDataError::OutOfRange("packed frame size"))
    );
}
