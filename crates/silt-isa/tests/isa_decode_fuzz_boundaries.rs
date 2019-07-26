//! Exhaustive decoder rejection, raw-field packing, and stream boundary contracts for Silt-1.

use silt_isa::arith::AluOp;
use silt_isa::encode::RawFieldPatch;
use silt_isa::instr::{AluImmOp, Instruction, ShiftImmKind};
use silt_isa::{
    decode, dump_annotated, encode, encode_raw_fields, scan_boundaries, ArithVariant, BitOpKind,
    CapQueryKind, CmpOp, Cond, IsaError, ParcelWidth, Reg, Width,
};

fn assert_reserved(bytes: &[u8], context: &str) {
    match decode(bytes) {
        Err(IsaError::ReservedEncoding(_)) | Err(IsaError::InvalidWidth(_)) => {}
        other => panic!("{context}: expected ReservedEncoding/InvalidWidth, got {other:?}"),
    }
}

#[test]
fn rejects_non_zero_reserved_bits_across_all_parcel_widths() {
    // 16-bit W16 (`wtag = 00`): nop/ret/halt with non-zero bits in [15:6]
    for (op4, name) in [(0x0u16, "nop"), (0x1, "ret"), (0x2, "halt")] {
        for bit in 6..16 {
            let w: u16 = (op4 << 2) | (1u16 << bit);
            assert_reserved(&w.to_le_bytes(), &format!("{name} bit {bit}"));
        }
    }

    // push.s/pop.s (op4 = 0xF) requires [14:11] == 0
    for bit in 11..15 {
        let w: u16 = (0xFu16 << 2) | (1u16 << bit);
        assert_reserved(&w.to_le_bytes(), &format!("push.s/pop.s reserved bit {bit}"));
    }

    // 32-bit W32 (`wtag = 01`): Rotate (op6 = 0x0F) allows only var 0 (rol) and 1 (ror)
    for var in 2u32..8 {
        let w: u32 = 0b01 | (0x0F << 2) | (var << 29);
        assert_reserved(&w.to_le_bytes(), &format!("rotate reserved var {var}"));
    }

    // Alu variants 6 and 7 are reserved
    for op6 in 0x00u32..=0x0E {
        for var in [6u32, 7u32] {
            let w: u32 = 0b01 | (op6 << 2) | (var << 29);
            assert_reserved(&w.to_le_bytes(), &format!("alu op6={op6:#x} var={var}"));
        }
    }

    // cmpi (op6 = 0x15) requires rd == 31 (zr)
    for rd in 0u32..31 {
        let w: u32 = 0b01 | (0x15 << 2) | (rd << 8);
        assert_reserved(&w.to_le_bytes(), &format!("cmpi non-zr rd={rd}"));
    }

    // ShiftImm op6=0x16 (shli) forbids arith=1 ([30]) or reserved bit [31]=1
    let bad_shli_arith: u32 = 0b01 | (0x16 << 2) | (1 << 30);
    assert_reserved(&bad_shli_arith.to_le_bytes(), "shli arith=1");
    let bad_shli_top: u32 = 0b01 | (0x16 << 2) | (1 << 31);
    assert_reserved(&bad_shli_top.to_le_bytes(), "shli bit31=1");
    let bad_shri_top: u32 = 0b01 | (0x17 << 2) | (1 << 31);
    assert_reserved(&bad_shri_top.to_le_bytes(), "shri bit31=1");

    // BitOp invalid subops 11..15 and non-zero [31:28]
    for subop in 11u32..16 {
        let w: u32 = 0b01 | (0x18 << 2) | (subop << 24);
        assert_reserved(&w.to_le_bytes(), &format!("bitop invalid subop {subop}"));
    }
    let bad_bitop_hi: u32 = 0b01 | (0x18 << 2) | (1 << 28);
    assert_reserved(&bad_bitop_hi.to_le_bytes(), "bitop reserved bit 28");

    // LdBitX / StBitX forbids scale_log2 == 7
    for op6 in [0x23u32, 0x24, 0x25] {
        let w: u32 = 0b01 | (op6 << 2) | (7 << 29);
        assert_reserved(&w.to_le_bytes(), &format!("ldbitx/stbitx op6={op6:#x} scale=7"));
    }

    // LdCap / StCap forbid non-zero [23:18]
    for op6 in [0x26u32, 0x27] {
        let w: u32 = 0b01 | (op6 << 2) | (1 << 18);
        assert_reserved(&w.to_le_bytes(), &format!("ldcap/stcap op6={op6:#x} w_m1!=0"));
    }

    // Enter / Leave reject saved_regs > 12
    for op6 in [0x36u32, 0x37] {
        for saved in [13u32, 16, 255] {
            let w: u32 = 0b01 | (op6 << 2) | (saved << 24);
            assert_reserved(&w.to_le_bytes(), &format!("enter/leave saved={saved}"));
        }
    }

    // Reserved 32-bit op6 = 0x3D..=0x3F
    for op6 in 0x3Du32..=0x3F {
        let w: u32 = 0b01 | (op6 << 2);
        assert_reserved(&w.to_le_bytes(), &format!("reserved 32-bit op6={op6:#x}"));
    }

    // 48-bit W48 (`wtag = 10`): reserved bits & opcodes
    for op6 in [0x00u64, 0x02, 0x03] {
        let w: u64 = 0b10 | (op6 << 2) | (1 << 8);
        assert_reserved(&w.to_le_bytes()[..6], &format!("48-bit op6={op6:#x} bit8=1"));
    }
    for op6 in 0x08u64..=0x3F {
        let w: u64 = 0b10 | (op6 << 2);
        assert_reserved(&w.to_le_bytes()[..6], &format!("reserved 48-bit op6={op6:#x}"));
    }

    // 64-bit W64 (`wtag = 11`): reserved bits & opcodes
    let bad_movi48: u64 = 0b11 | (0x00 << 2) | (1 << 14);
    assert_reserved(&bad_movi48.to_le_bytes(), "movi48 bit14=1");
    let bad_capmode: u64 = 0b11 | (0x03 << 2) | (1 << 9);
    assert_reserved(&bad_capmode.to_le_bytes(), "capmode bit9=1");
    for op6 in 0x04u64..=0x3F {
        let w: u64 = 0b11 | (op6 << 2);
        assert_reserved(&w.to_le_bytes(), &format!("reserved 64-bit op6={op6:#x}"));
    }
}

#[test]
fn raw_field_packer_enforces_spans_overlaps_and_parity() {
    // Pack `addi.wrap.w17 r5, r9, #-3` manually via raw bit intervals and match canonical `encode`.
    let imm8_neg3 = ((-3i8) as u8) as u64;
    let raw = encode_raw_fields(
        ParcelWidth::W32,
        &[
            RawFieldPatch { name: "wtag", hi: 1, lo: 0, value: 0b01 },
            RawFieldPatch { name: "op6", hi: 7, lo: 2, value: 0x10 },
            RawFieldPatch { name: "rd", hi: 12, lo: 8, value: 5 },
            RawFieldPatch { name: "ra", hi: 17, lo: 13, value: 9 },
            RawFieldPatch { name: "w_m1", hi: 23, lo: 18, value: 16 },
            RawFieldPatch { name: "imm8", hi: 31, lo: 24, value: imm8_neg3 },
        ],
    )
    .expect("valid raw fields");
    let canonical = encode(&Instruction::AluImm {
        op: AluImmOp::Addi,
        width: Width::new(17).unwrap(),
        rd: Reg(5),
        ra: Reg(9),
        imm: -3,
    })
    .expect("canonical encode");
    assert_eq!(raw.bytes, canonical.bytes);

    // Reject overlapping intervals
    let err_overlap = encode_raw_fields(
        ParcelWidth::W32,
        &[
            RawFieldPatch { name: "a", hi: 7, lo: 0, value: 0b01 },
            RawFieldPatch { name: "b", hi: 10, lo: 5, value: 0 },
        ],
    );
    assert!(matches!(err_overlap, Err(IsaError::OverlappingBitFields { .. })));

    // Reject inverted or out-of-width bit range
    let err_range = encode_raw_fields(
        ParcelWidth::W16,
        &[RawFieldPatch { name: "too_high", hi: 16, lo: 12, value: 0 }],
    );
    assert!(matches!(err_range, Err(IsaError::InvalidBitRange { .. })));

    // Reject width-tag mismatch
    let err_tag = encode_raw_fields(
        ParcelWidth::W48,
        &[RawFieldPatch { name: "wtag", hi: 1, lo: 0, value: 0b01 }],
    );
    assert!(matches!(err_tag, Err(IsaError::ReservedEncoding(_))));

    // Reject field value overflow
    let err_imm = encode_raw_fields(
        ParcelWidth::W16,
        &[
            RawFieldPatch { name: "wtag", hi: 1, lo: 0, value: 0b00 },
            RawFieldPatch { name: "op4", hi: 5, lo: 2, value: 0x10 },
        ],
    );
    assert!(matches!(err_imm, Err(IsaError::ImmediateOutOfRange { .. })));
}

#[test]
fn scan_boundaries_and_truncation_checks_across_mixed_stream() {
    let stream_instrs = vec![
        Instruction::Nop,
        Instruction::LdiS { rd: Reg(0), imm: -16 },
        Instruction::Alu {
            op: AluOp::Add,
            width: Width::new(13).unwrap(),
            variant: ArithVariant::SatS,
            rd: Reg(1),
            ra: Reg(0),
            rb: Reg(2),
        },
        Instruction::ShiftImm {
            kind: ShiftImmKind::Sar,
            width: Width::new(37).unwrap(),
            rd: Reg(3),
            ra: Reg(1),
            shift: 9,
        },
        Instruction::BitOp {
            op: BitOpKind::Popcnt,
            width: Width::new(29).unwrap(),
            rd: Reg(4),
            ra: Reg(3),
        },
        Instruction::CapQuery { rd: Reg(5), base: Reg::SP, kind: CapQueryKind::Len },
        Instruction::BranchCondL { cond: Cond::Gt, offset_bytes: -12 },
        Instruction::Movi48 { rd: Reg(6), sext: true, imm48: 0xDEAD_BEEF_CAFE },
        Instruction::BitSliceCopy { dst_cap: Reg(7), src_cap: Reg(8), bits_reg: Reg(9) },
        Instruction::Cmp { op: CmpOp::Tst, ra: Reg(6), rb: Reg(5), width: Width::W32 },
        Instruction::Halt,
    ];

    let mut bytes = Vec::new();
    let mut expected_offsets = Vec::new();
    for instr in &stream_instrs {
        expected_offsets.push(bytes.len());
        let enc = encode(instr).unwrap();
        bytes.extend_from_slice(enc.as_slice());
    }

    let boundaries = scan_boundaries(&bytes).expect("valid mixed parcel stream");
    assert_eq!(boundaries, expected_offsets);

    // Every single partial byte truncation inside an instruction must return `IsaError::Truncated`
    for cut in 1..bytes.len() {
        if !expected_offsets.contains(&cut) {
            let err = scan_boundaries(&bytes[..cut]).unwrap_err();
            assert!(
                matches!(err, IsaError::Truncated { .. }),
                "cut={cut} should yield Truncated, got {err:?}"
            );
        }
    }

    // Annotated disassembly dump includes offset, mnemonic, and [hi:lo]= breakdown
    let dump = dump_annotated(&bytes, 0).expect("annotated dump");
    assert_eq!(dump.lines().count(), stream_instrs.len());
    assert!(dump.contains("0x00000000"));
    assert!(dump.contains("movi48.s"));
    assert!(dump.contains("[1:0]=wtag="));
    assert!(dump.contains("bitslice.copy"));
}
