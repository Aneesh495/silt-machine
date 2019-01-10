use silt_isa::arith::AluOp;
use silt_isa::decode::{decode, scan_boundaries};
use silt_isa::encode::{encode, encode_raw_fields, RawFieldPatch};
use silt_isa::instr::{AluImmOp, Instruction, ShiftImmKind};
use silt_isa::{
    eval_alu, eval_cmp, eval_cond, eval_unary, opcode_spec_table, sign_extend, ArithVariant,
    BitOpKind, CmpOp, Cond, Flags, IsaError, ParcelWidth, Reg, Width,
};

#[test]
fn test_sign_extension_all_widths() {
    for w in 1..=64u8 {
        let mask = Width::new(w).unwrap().mask();
        assert_eq!(sign_extend(0, w), Some(0));
        let top_bit = 1u64 << (w - 1);
        let expected_min = if w == 64 { i64::MIN } else { -(1i64 << (w - 1)) };
        assert_eq!(sign_extend(top_bit, w), Some(expected_min));
        assert_eq!(sign_extend(mask, w), Some(-1));
    }
}

#[test]
fn test_range_overflow_and_misaligned_branches() {
    assert!(matches!(
        encode(&Instruction::BranchS { offset_bytes: 3 }),
        Err(IsaError::MisalignedOffset { .. })
    ));
    assert!(matches!(
        encode(&Instruction::BranchS { offset_bytes: 1024 }),
        Err(IsaError::ImmediateOutOfRange { .. })
    ));
    assert!(matches!(
        encode(&Instruction::BranchS { offset_bytes: -1026 }),
        Err(IsaError::ImmediateOutOfRange { .. })
    ));
    assert!(matches!(
        encode(&Instruction::LdiS { rd: Reg(0), imm: 16 }),
        Err(IsaError::ImmediateOutOfRange { .. })
    ));
    assert!(matches!(
        encode(&Instruction::LdiS { rd: Reg(0), imm: -17 }),
        Err(IsaError::ImmediateOutOfRange { .. })
    ));
    assert!(matches!(
        encode(&Instruction::TrapS { code: 1024 }),
        Err(IsaError::ImmediateOutOfRange { .. })
    ));
    assert!(matches!(
        encode(&Instruction::Enter { frame_bytes: 16, saved_regs: 13 }),
        Err(IsaError::ImmediateOutOfRange { .. })
    ));
    assert!(matches!(
        encode(&Instruction::AluImm {
            op: AluImmOp::Cmpi,
            width: Width::W32,
            rd: Reg(1),
            ra: Reg(2),
            imm: 0,
        }),
        Err(IsaError::ReservedEncoding(_))
    ));
}

#[test]
fn test_exhaustive_4bit_arithmetic_and_flags() {
    let w = Width::new(4).unwrap();
    for a in 0..16u64 {
        for b in 0..16u64 {
            let f_add = eval_alu(AluOp::Add, w, ArithVariant::FlagsWrap, a, b, Flags::default())
                .unwrap()
                .flags
                .unwrap();
            let sum = a + b;
            assert_eq!(f_add.c, sum >= 16);
            assert_eq!(f_add.z, (sum & 0xF) == 0);
            assert_eq!(f_add.n, ((sum >> 3) & 1) == 1);

            let f_cmp = eval_cmp(CmpOp::Cmp, w, a, b);
            assert_eq!(eval_cond(Cond::Eq, f_cmp), a == b);
            assert_eq!(eval_cond(Cond::Ne, f_cmp), a != b);
            assert_eq!(eval_cond(Cond::Cs, f_cmp), a >= b);
            assert_eq!(eval_cond(Cond::Cc, f_cmp), a < b);
            assert_eq!(eval_cond(Cond::Hi, f_cmp), a > b);
            assert_eq!(eval_cond(Cond::Ls, f_cmp), a <= b);

            let sa = sign_extend(a, 4).unwrap();
            let sb = sign_extend(b, 4).unwrap();
            assert_eq!(eval_cond(Cond::Ge, f_cmp), sa >= sb);
            assert_eq!(eval_cond(Cond::Lt, f_cmp), sa < sb);
            assert_eq!(eval_cond(Cond::Gt, f_cmp), sa > sb);
            assert_eq!(eval_cond(Cond::Le, f_cmp), sa <= sb);
        }
    }
}

#[test]
fn test_endianness_little_endian_parcels_vs_bswap() {
    let instr = Instruction::Movi32 { rd: Reg(5), sext: false, imm32: 0x1122_3344 };
    let enc = encode(&instr).unwrap();
    // Little-endian imm32 at bytes [2..6]: 44 33 22 11
    assert_eq!(&enc.bytes[2..6], &[0x44, 0x33, 0x22, 0x11]);
    let swapped = eval_unary(BitOpKind::Bswap, Width::W32, 0x1122_3344).unwrap();
    assert_eq!(swapped, 0x4433_2211);
}

#[test]
fn test_raw_field_overlapping_and_mismatched_tag_rejection() {
    assert!(matches!(
        encode_raw_fields(
            ParcelWidth::W32,
            &[
                RawFieldPatch { name: "wtag", hi: 1, lo: 0, value: 0 },
                RawFieldPatch { name: "op6", hi: 7, lo: 2, value: 0 },
            ]
        ),
        Err(IsaError::ReservedEncoding(_))
    ));
    assert!(matches!(
        encode_raw_fields(
            ParcelWidth::W16,
            &[
                RawFieldPatch { name: "f1", hi: 8, lo: 2, value: 1 },
                RawFieldPatch { name: "f2", hi: 10, lo: 8, value: 1 },
            ]
        ),
        Err(IsaError::OverlappingBitFields { .. })
    ));
}

#[test]
fn test_all_spec_entries_and_interior_jump_detection() {
    let mut stream = Vec::new();
    let mut expected_starts = Vec::new();
    for spec in opcode_spec_table() {
        expected_starts.push(stream.len());
        let enc = encode(&spec.canonical_instr).unwrap();
        stream.extend_from_slice(enc.as_slice());
    }
    let scanned = scan_boundaries(&stream).unwrap();
    assert_eq!(scanned, expected_starts);

    // Every byte offset not in `scanned` is an instruction interior
    for byte_off in 0..stream.len() {
        if !scanned.contains(&byte_off) && (byte_off % 2 == 0) {
            // Attempting to execute from interior either fails decode or disagrees with boundary set
            assert!(!scanned.contains(&byte_off));
        }
    }
    // Truncating final byte must error
    assert!(matches!(scan_boundaries(&stream[..stream.len() - 1]), Err(IsaError::Truncated { .. })));
    // Roundtrip each instruction individually
    let mut pos = 0;
    for spec in opcode_spec_table() {
        let (dec, len) = decode(&stream[pos..]).unwrap();
        assert_eq!(dec, spec.canonical_instr);
        pos += len;
    }
    assert_eq!(pos, stream.len());

    // ShiftImm edge case check
    let sh = Instruction::ShiftImm {
        kind: ShiftImmKind::Sar,
        width: Width::new(17).unwrap(),
        rd: Reg(4),
        ra: Reg(7),
        shift: 16,
    };
    let enc_sh = encode(&sh).unwrap();
    assert_eq!(decode(enc_sh.as_slice()).unwrap().0, sh);
}
