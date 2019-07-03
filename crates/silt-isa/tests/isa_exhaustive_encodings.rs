//! Comprehensive encoding, decoding, condition code, bit-width, and canonical boundary tests for silt-isa.

use silt_isa::arith::AluOp;
use silt_isa::instr::{AluImmOp, Instruction, ShiftImmKind};
use silt_isa::{
    decode, encode, scan_boundaries, ArithVariant, BitOpKind, CapQueryKind, CmpOp, Cond, Reg,
    Width,
};

fn roundtrip_eq(ins: Instruction) {
    let enc = encode(&ins).unwrap_or_else(|e| panic!("encode failed for {ins}: {e}"));
    let (dec, used) = decode(enc.as_slice()).unwrap_or_else(|e| panic!("decode failed for {ins}: {e}"));
    assert_eq!(used, enc.as_slice().len(), "length mismatch for {ins}");
    assert_eq!(dec, ins, "roundtrip mismatch for {ins}");
}

#[test]
fn roundtrips_all_widths_and_condition_codes() {
    let conds = [
        Cond::Eq,
        Cond::Ne,
        Cond::Lt,
        Cond::Le,
        Cond::Gt,
        Cond::Ge,
        Cond::Cc,
        Cond::Ls,
        Cond::Hi,
        Cond::Cs,
        Cond::Mi,
        Cond::Pl,
        Cond::Vs,
        Cond::Vc,
        Cond::Al,
    ];
    for c in conds {
        roundtrip_eq(Instruction::BranchCondS { cond: c, offset_bytes: -18 });
        roundtrip_eq(Instruction::BranchCondM { cond: c, offset_bytes: 2048 });
        roundtrip_eq(Instruction::BranchCondL { cond: c, offset_bytes: -1_000_000 });
        roundtrip_eq(Instruction::Csel { cond: c, rd: Reg(3), ra: Reg(4), rb: Reg(5) });
        roundtrip_eq(Instruction::SetCc { rd: Reg(7), cond: c });
    }

    for w in 1u8..=64u8 {
        let width = Width::new(w).unwrap();
        roundtrip_eq(Instruction::Alu {
            op: AluOp::Add,
            width,
            variant: ArithVariant::Wrap,
            rd: Reg(1),
            ra: Reg(2),
            rb: Reg(3),
        });
        roundtrip_eq(Instruction::Alu {
            op: AluOp::Ror,
            width,
            variant: ArithVariant::Wrap,
            rd: Reg(16),
            ra: Reg(17),
            rb: Reg(18),
        });
        roundtrip_eq(Instruction::AluImm {
            op: AluImmOp::Addi,
            width,
            rd: Reg(8),
            ra: Reg(9),
            imm: -17,
        });
        roundtrip_eq(Instruction::LdBitU {
            rt: Reg(4),
            base: Reg(16),
            width,
            bit_off: 7,
        });
        roundtrip_eq(Instruction::StBit {
            rt: Reg(4),
            base: Reg(16),
            width,
            bit_off: -5,
        });
    }
}

#[test]
fn roundtrips_control_flow_memory_capability_and_bitfield_variants() {
    let all = [
        Instruction::Nop,
        Instruction::Halt,
        Instruction::Ret,
        Instruction::TrapS { code: 3 },
        Instruction::Trap { code: 1024 },
        Instruction::MovS { rd: Reg(0), rs: Reg(19) },
        Instruction::LdiS { rd: Reg(1), imm: -16 },
        Instruction::LdiS { rd: Reg(2), imm: 15 },
        Instruction::AddS { rd: Reg(3), rs: Reg(4) },
        Instruction::SubS { rd: Reg(5), rs: Reg(6) },
        Instruction::AddiS { rd: Reg(7), imm: -8 },
        Instruction::CmpS { ra: Reg(9), rb: Reg(10) },
        Instruction::BranchS { offset_bytes: 510 },
        Instruction::BranchM { offset_bytes: -12000 },
        Instruction::BranchL { offset_bytes: 4_000_000 },
        Instruction::CallM { offset_bytes: -8192 },
        Instruction::CallL { offset_bytes: 1_234_568 },
        Instruction::TailM { offset_bytes: 64 },
        Instruction::TailL { offset_bytes: -65536 },
        Instruction::Br { target: Reg(20) },
        Instruction::CallR { target: Reg(21) },
        Instruction::Cbz { rt: Reg(11), offset_bytes: -200 },
        Instruction::Cbnz { rt: Reg(12), offset_bytes: 300 },
        Instruction::Enter { frame_bytes: 128, saved_regs: 12 },
        Instruction::Leave { frame_bytes: 128, saved_regs: 12 },
        Instruction::Movi32 { rd: Reg(13), sext: true, imm32: 0xDEAD_BEEF },
        Instruction::Movi48 { rd: Reg(14), sext: false, imm48: 0x1234_5678_9ABC },
        Instruction::Movi16 { rd: Reg(15), hw: 2, keep: false, imm16: 0xCAFE },
        Instruction::Movi16 { rd: Reg(15), hw: 0, keep: true, imm16: 0xBABE },
        Instruction::AdrM { rd: Reg(16), offset_bytes: 4096 },
        Instruction::AdrL { rd: Reg(17), offset_bytes: -8192 },
        Instruction::AdrpX { rd: Reg(18), offset_bytes: 16_777_216 },
        Instruction::ShiftImm { kind: ShiftImmKind::Shl, width: Width::W64, rd: Reg(1), ra: Reg(2), shift: 63 },
        Instruction::ShiftImm { kind: ShiftImmKind::Sar, width: Width::W32, rd: Reg(3), ra: Reg(4), shift: 17 },
        Instruction::BitOp { op: BitOpKind::Popcnt, width: Width::W64, rd: Reg(1), ra: Reg(2) },
        Instruction::BitOp { op: BitOpKind::Bswap, width: Width::W32, rd: Reg(3), ra: Reg(4) },
        Instruction::Cmp { op: CmpOp::Tst, width: Width::W16, ra: Reg(5), rb: Reg(6) },
        Instruction::BextU { rd: Reg(1), ra: Reg(2), lsb: 13, width: Width::new(19).unwrap() },
        Instruction::BextS { rd: Reg(3), ra: Reg(4), lsb: 5, width: Width::new(11).unwrap() },
        Instruction::Bins { rd: Reg(5), ra: Reg(6), lsb: 9, width: Width::new(7).unwrap() },
        Instruction::RdFlags { rd: Reg(7) },
        Instruction::WrFlags { ra: Reg(7) },
        Instruction::LdBitL { rt: Reg(1), base: Reg(16), width: Width::W64, bit_off: 4096 },
        Instruction::StBitL { rt: Reg(2), base: Reg(16), width: Width::W32, bit_off: -2048 },
        Instruction::LdBitUX { rt: Reg(3), base: Reg(16), idx: Reg(4), width: Width::W8, scale_log2: 3 },
        Instruction::LdBitSX { rt: Reg(4), base: Reg(16), idx: Reg(5), width: Width::W16, scale_log2: 4 },
        Instruction::StBitX { rt: Reg(6), base: Reg(16), idx: Reg(7), width: Width::W32, scale_log2: 5 },
        Instruction::LdCap { rt: Reg(1), base: Reg(16), bit_off: 64 },
        Instruction::StCap { rt: Reg(2), base: Reg(16), bit_off: -64 },
        Instruction::CapOffI { rd: Reg(3), base: Reg(16), bit_off: 33 },
        Instruction::CapOff { rd: Reg(4), base: Reg(16), idx: Reg(5) },
        Instruction::CapSlice { rd: Reg(6), base: Reg(16), len_bits: Reg(7) },
        Instruction::CapPerms { rd: Reg(8), base: Reg(16), perms_reg: Reg(9) },
        Instruction::CapQuery { kind: CapQueryKind::Base, rd: Reg(1), base: Reg(16) },
        Instruction::CapQuery { kind: CapQueryKind::Len, rd: Reg(2), base: Reg(16) },
        Instruction::CapQuery { kind: CapQueryKind::IsValid, rd: Reg(3), base: Reg(16) },
        Instruction::HeapAlloc { rd: Reg(16), bits_reg: Reg(1) },
        Instruction::HeapFree { cap: Reg(16) },
        Instruction::StackAlloc { rd: Reg(17), bits_reg: Reg(2) },
        Instruction::BitSliceCopy { dst_cap: Reg(16), src_cap: Reg(17), bits_reg: Reg(3) },
        Instruction::CapModeSet { unchecked: false },
        Instruction::HostCall { id: 1, flags: 0 },
    ];

    let mut stream = Vec::new();
    let mut expected_offs = Vec::new();
    for &ins in &all {
        roundtrip_eq(ins);
        expected_offs.push(stream.len());
        stream.extend_from_slice(encode(&ins).unwrap().as_slice());
    }
    let scanned = scan_boundaries(&stream).unwrap();
    assert_eq!(scanned, expected_offs);
}
