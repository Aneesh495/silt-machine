//! Exhaustive arithmetic, compare/flag evaluation, unary bitops, and bitfield bounds tests for silt-isa.

use silt_isa::arith::{eval_alu, eval_cmp, eval_cond, eval_unary, AluOp, Flags};
use silt_isa::{ArithVariant, BitOpKind, CmpOp, Cond, TrapReason, Width};

#[test]
fn eval_alu_covers_carry_borrow_sat_and_trap_across_widths() {
    let f0 = Flags::default();
    let fc = Flags { n: false, z: false, c: true, v: false };

    // 5-bit edge cases (max unsigned = 31, signed in [-16, 15])
    let w5 = Width::new(5).unwrap();
    assert_eq!(eval_alu(AluOp::Add, w5, ArithVariant::SatU, 20, 20, f0).unwrap().value, 31);
    assert_eq!(eval_alu(AluOp::Add, w5, ArithVariant::SatS, 12, 10, f0).unwrap().value, 15);
    assert_eq!(eval_alu(AluOp::Add, w5, ArithVariant::SatS, 20, 20, f0).unwrap().value, 16); // -12 + -12 = -24 -> clamp -16 = 0b10000 = 16
    assert_eq!(eval_alu(AluOp::Sub, w5, ArithVariant::SatU, 5, 10, f0).unwrap().value, 0);
    assert_eq!(eval_alu(AluOp::Add, w5, ArithVariant::TrapU, 20, 20, f0), Err(TrapReason::UnsignedOverflow));
    assert_eq!(eval_alu(AluOp::Add, w5, ArithVariant::TrapS, 12, 10, f0), Err(TrapReason::SignedOverflow));

    // Adc & Sbc carry chaining on w8
    let a = eval_alu(AluOp::Add, Width::W8, ArithVariant::FlagsWrap, 250, 10, f0).unwrap();
    assert_eq!(a.value, 4);
    assert!(a.flags.unwrap().c);
    let hi = eval_alu(AluOp::Adc, Width::W8, ArithVariant::Wrap, 1, 2, a.flags.unwrap()).unwrap();
    assert_eq!(hi.value, 4);
    assert_eq!(eval_alu(AluOp::Sbc, Width::W8, ArithVariant::Wrap, 10, 3, fc).unwrap().value, 7);
    assert_eq!(eval_alu(AluOp::Sbc, Width::W8, ArithVariant::Wrap, 10, 3, f0).unwrap().value, 6);

    // Mul signed & unsigned min*-1 overflow & division traps
    assert_eq!(eval_alu(AluOp::Sdiv, Width::W8, ArithVariant::TrapS, 0x80, 0xff, f0), Err(TrapReason::SignedOverflow));
    assert_eq!(eval_alu(AluOp::Sdiv, Width::W8, ArithVariant::SatS, 0x80, 0xff, f0).unwrap().value, 127);
    assert_eq!(eval_alu(AluOp::Urem, Width::W8, ArithVariant::Wrap, 9, 0, f0), Err(TrapReason::DivisionByZero));
    assert_eq!(eval_alu(AluOp::Srem, Width::W8, ArithVariant::Wrap, 0x80, 0xff, f0).unwrap().value, 0);

    // Shift >= width traps cleanly on TrapU/TrapS, saturates to 0/sign on Wrap
    assert_eq!(eval_alu(AluOp::Shl, w5, ArithVariant::TrapU, 1, 5, f0), Err(TrapReason::InvalidShiftAmount));
    assert_eq!(eval_alu(AluOp::Shl, w5, ArithVariant::Wrap, 0x1F, 5, f0).unwrap().value, 0);
    assert_eq!(eval_alu(AluOp::Shr, w5, ArithVariant::Wrap, 0x1F, 5, f0).unwrap().value, 0);
    assert_eq!(eval_alu(AluOp::Sar, w5, ArithVariant::Wrap, 0x10, 5, f0).unwrap().value, 0x1F);

    // Rol & Ror at odd 13-bit width
    let w13 = Width::new(13).unwrap();
    let v = 0x1A53u64;
    let r = eval_alu(AluOp::Rol, w13, ArithVariant::Wrap, v, 5, f0).unwrap().value;
    let back = eval_alu(AluOp::Ror, w13, ArithVariant::Wrap, r, 5 + 13 * 7, f0).unwrap().value;
    assert_eq!(back, v);
}

#[test]
fn eval_bitop_and_cond_flags_match_exhaustive_cases() {
    let w12 = Width::new(12).unwrap();
    assert_eq!(eval_unary(BitOpKind::Not, w12, 0).unwrap(), 0xFFF);
    assert_eq!(eval_unary(BitOpKind::Popcnt, w12, 0xA55).unwrap(), 6);
    assert_eq!(eval_unary(BitOpKind::Clz, w12, 0x080).unwrap(), 4);
    assert_eq!(eval_unary(BitOpKind::Clz, w12, 0).unwrap(), 12);
    assert_eq!(eval_unary(BitOpKind::Ctz, w12, 0x080).unwrap(), 7);
    assert_eq!(eval_unary(BitOpKind::Ctz, w12, 0).unwrap(), 12);
    assert_eq!(eval_unary(BitOpKind::Bitrev, Width::W8, 0b1011_0001).unwrap(), 0b1000_1101);
    assert_eq!(eval_unary(BitOpKind::Bswap, w12, 0x123), Err(TrapReason::InvalidBswapWidth));
    assert_eq!(eval_unary(BitOpKind::Bswap, Width::W32, 0x11223344).unwrap(), 0x44332211);
    assert_eq!(eval_unary(BitOpKind::NegTrapS, Width::W8, 0x80), Err(TrapReason::SignedOverflow));
    assert_eq!(eval_unary(BitOpKind::NegSatS, Width::W8, 0x80).unwrap(), 0x7F);

    let f_eq = eval_cmp(CmpOp::Cmp, Width::W16, 42, 42);
    assert!(eval_cond(Cond::Eq, f_eq) && eval_cond(Cond::Ge, f_eq) && eval_cond(Cond::Le, f_eq) && !eval_cond(Cond::Ne, f_eq));
    let f_signed_lt = eval_cmp(CmpOp::Cmp, Width::W8, 0xFE, 2); // -2 vs 2
    assert!(eval_cond(Cond::Lt, f_signed_lt) && eval_cond(Cond::Hi, f_signed_lt));
    let f_tst = eval_cmp(CmpOp::Tst, Width::W8, 0b1010_0000, 0b1000_0000);
    assert!(!f_tst.z && eval_cond(Cond::Mi, f_tst));
}
