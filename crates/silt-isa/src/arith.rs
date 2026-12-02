//! Exact width-parameterized arithmetic, flag, comparison, and bit-field semantics.
//! All operations use widened u128/i128 intermediates to eliminate host UB.

use crate::{sign_extend, ArithVariant, BitOpKind, CmpOp, Cond, Width};

/// Architectural NZCV flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags {
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
}

impl Flags {
    pub const fn pack(self) -> u64 {
        ((self.n as u64) << 3)
            | ((self.z as u64) << 2)
            | ((self.c as u64) << 1)
            | (self.v as u64)
    }

    pub const fn unpack(bits: u64) -> Self {
        Self {
            n: (bits & 0b1000) != 0,
            z: (bits & 0b0100) != 0,
            c: (bits & 0b0010) != 0,
            v: (bits & 0b0001) != 0,
        }
    }
}

/// Deterministic architectural trap reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrapReason {
    SignedOverflow,
    UnsignedOverflow,
    DivisionByZero,
    InvalidShiftAmount,
    InvalidBswapWidth,
    ExplicitTrap(u16),
    FuelExhausted,
    UnalignedAccess,
    OutOfBounds,
    PermissionDenied,
    DanglingCapability,
    CapabilityForgery,
    InvalidJumpTarget,
    ReservedOpcode,
    HostCallDenied(u16),
    HostCallFailed(i32),
    InvalidInstructionPointer,
}

impl std::fmt::Display for TrapReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignedOverflow => write!(f, "signed overflow trap"),
            Self::UnsignedOverflow => write!(f, "unsigned overflow trap"),
            Self::DivisionByZero => write!(f, "division by zero trap"),
            Self::InvalidShiftAmount => write!(f, "invalid shift/rotate amount"),
            Self::InvalidBswapWidth => write!(f, "bswap requires byte-multiple width"),
            Self::ExplicitTrap(code) => write!(f, "explicit trap #{code}"),
            Self::FuelExhausted => write!(f, "execution fuel exhausted"),
            Self::UnalignedAccess => write!(f, "unaligned memory/capability access"),
            Self::OutOfBounds => write!(f, "bit-memory out of bounds"),
            Self::PermissionDenied => write!(f, "capability permission denied"),
            Self::DanglingCapability => write!(f, "dangling or freed capability"),
            Self::CapabilityForgery => write!(f, "capability provenance violation"),
            Self::InvalidJumpTarget => write!(f, "invalid jump/call target"),
            Self::ReservedOpcode => write!(f, "reserved or illegal instruction"),
            Self::HostCallDenied(id) => write!(f, "hostcall #{id} denied by capability"),
            Self::HostCallFailed(err) => write!(f, "hostcall failed with errno {err}"),
            Self::InvalidInstructionPointer => write!(f, "instruction pointer out of code bounds"),
        }
    }
}

/// Result of evaluating a width-typed ALU instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AluResult {
    pub value: u64,
    pub flags: Option<Flags>,
}

/// Evaluates an architectural condition predicate against `flags`.
#[inline]
pub const fn eval_cond(cond: Cond, flags: Flags) -> bool {
    match cond {
        Cond::Eq => flags.z,
        Cond::Ne => !flags.z,
        Cond::Cs => flags.c,
        Cond::Cc => !flags.c,
        Cond::Mi => flags.n,
        Cond::Pl => !flags.n,
        Cond::Vs => flags.v,
        Cond::Vc => !flags.v,
        Cond::Hi => flags.c && !flags.z,
        Cond::Ls => !(flags.c && !flags.z),
        Cond::Ge => flags.n == flags.v,
        Cond::Lt => flags.n != flags.v,
        Cond::Gt => !flags.z && (flags.n == flags.v),
        Cond::Le => flags.z || (flags.n != flags.v),
        Cond::Al => true,
        Cond::Nv => false,
    }
}

#[inline]
const fn signed_bounds(width: Width) -> (i128, i128) {
    let w = width.bits();
    if w == 64 {
        (i64::MIN as i128, i64::MAX as i128)
    } else {
        let min = -(1i128 << (w - 1));
        let max = (1i128 << (w - 1)) - 1;
        (min, max)
    }
}

#[inline]
const fn unsigned_max(width: Width) -> u128 {
    width.mask() as u128
}

#[inline]
fn sign_bit_set(val: u64, width: Width) -> bool {
    ((val >> (width.bits() - 1)) & 1) != 0
}

#[inline]
fn sext_i128(val: u64, width: Width) -> i128 {
    sign_extend(val, width.bits()).unwrap_or(0) as i128
}

/// ALU binary operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AluOp {
    Add,
    Sub,
    Adc,
    Sbc,
    Mul,
    Udiv,
    Sdiv,
    Urem,
    Srem,
    And,
    Orr,
    Eor,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
}

/// Evaluates any 2-operand width-typed ALU operation without host UB.
pub fn eval_alu(
    op: AluOp,
    width: Width,
    variant: ArithVariant,
    a_raw: u64,
    b_raw: u64,
    in_flags: Flags,
) -> Result<AluResult, TrapReason> {
    let mask = width.mask();
    let a = a_raw & mask;
    let b = b_raw & mask;

    match op {
        AluOp::Add | AluOp::Adc => {
            let cin: u128 = if op == AluOp::Adc && in_flags.c { 1 } else { 0 };
            let usum = (a as u128) + (b as u128) + cin;
            let ssum = sext_i128(a, width) + sext_i128(b, width) + (cin as i128);
            let wrapped = (usum as u64) & mask;
            let carry = usum > unsigned_max(width);
            let (smin, smax) = signed_bounds(width);
            let overflow = ssum < smin || ssum > smax;
            apply_variant(wrapped, usum, ssum, carry, overflow, width, variant)
        }
        AluOp::Sub | AluOp::Sbc => {
            // Standard ARM-style borrow: SBC computes a + ~b + C (within width)
            let cin: u128 = if op == AluOp::Sub {
                1
            } else if in_flags.c {
                1
            } else {
                0
            };
            let inv_b = (!b) & mask;
            let usum = (a as u128) + (inv_b as u128) + cin;
            let wrapped = (usum as u64) & mask;
            let carry = usum > unsigned_max(width); // no-borrow = C == 1
            let borrow_sub = if op == AluOp::Sub { 0i128 } else if in_flags.c { 0 } else { 1 };
            let sdiff = sext_i128(a, width) - sext_i128(b, width) - borrow_sub;
            let (smin, smax) = signed_bounds(width);
            let overflow = sdiff < smin || sdiff > smax;
            let udiff_ovf = (a as u128) < (b as u128) + (borrow_sub as u128);
            match variant {
                ArithVariant::Wrap => Ok(AluResult { value: wrapped, flags: None }),
                ArithVariant::FlagsWrap => Ok(AluResult {
                    value: wrapped,
                    flags: Some(Flags {
                        n: sign_bit_set(wrapped, width),
                        z: wrapped == 0,
                        c: carry,
                        v: overflow,
                    }),
                }),
                ArithVariant::SatU => {
                    let sat = if udiff_ovf { 0 } else { wrapped };
                    Ok(AluResult { value: sat, flags: None })
                }
                ArithVariant::SatS => {
                    let sat = clamp_signed(sdiff, width);
                    Ok(AluResult { value: sat, flags: None })
                }
                ArithVariant::TrapU => {
                    if udiff_ovf {
                        Err(TrapReason::UnsignedOverflow)
                    } else {
                        Ok(AluResult { value: wrapped, flags: None })
                    }
                }
                ArithVariant::TrapS => {
                    if overflow {
                        Err(TrapReason::SignedOverflow)
                    } else {
                        Ok(AluResult { value: wrapped, flags: None })
                    }
                }
            }
        }
        AluOp::Mul => {
            let uprod = (a as u128) * (b as u128);
            let sprod = sext_i128(a, width) * sext_i128(b, width);
            let wrapped = (uprod as u64) & mask;
            let carry = uprod > unsigned_max(width);
            let (smin, smax) = signed_bounds(width);
            let overflow = sprod < smin || sprod > smax;
            apply_variant(wrapped, uprod, sprod, carry, overflow, width, variant)
        }
        AluOp::Udiv => {
            if b == 0 {
                if variant == ArithVariant::SatU {
                    return Ok(AluResult { value: 0, flags: None });
                }
                return Err(TrapReason::DivisionByZero);
            }
            let q = (a / b) & mask;
            Ok(AluResult {
                value: q,
                flags: if variant == ArithVariant::FlagsWrap {
                    Some(Flags { n: sign_bit_set(q, width), z: q == 0, c: false, v: false })
                } else {
                    None
                },
            })
        }
        AluOp::Sdiv => {
            let sa = sext_i128(a, width);
            let sb = sext_i128(b, width);
            if sb == 0 {
                return Err(TrapReason::DivisionByZero);
            }
            let (smin, smax) = signed_bounds(width);
            if sa == smin && sb == -1 {
                return match variant {
                    ArithVariant::TrapS | ArithVariant::TrapU => Err(TrapReason::SignedOverflow),
                    ArithVariant::SatS => Ok(AluResult { value: (smax as u64) & mask, flags: None }),
                    _ => Ok(AluResult { value: (smin as u64) & mask, flags: None }),
                };
            }
            let q = ((sa / sb) as u64) & mask;
            Ok(AluResult {
                value: q,
                flags: if variant == ArithVariant::FlagsWrap {
                    Some(Flags { n: sign_bit_set(q, width), z: q == 0, c: false, v: false })
                } else {
                    None
                },
            })
        }
        AluOp::Urem => {
            if b == 0 {
                return Err(TrapReason::DivisionByZero);
            }
            Ok(AluResult { value: (a % b) & mask, flags: None })
        }
        AluOp::Srem => {
            let sa = sext_i128(a, width);
            let sb = sext_i128(b, width);
            if sb == 0 {
                return Err(TrapReason::DivisionByZero);
            }
            let (smin, _) = signed_bounds(width);
            if sa == smin && sb == -1 {
                return Ok(AluResult { value: 0, flags: None });
            }
            Ok(AluResult { value: ((sa % sb) as u64) & mask, flags: None })
        }
        AluOp::And | AluOp::Orr | AluOp::Eor => {
            let res = match op {
                AluOp::And => a & b,
                AluOp::Orr => a | b,
                AluOp::Eor => a ^ b,
                _ => unreachable!(),
            } & mask;
            let flags = if variant == ArithVariant::FlagsWrap {
                Some(Flags { n: sign_bit_set(res, width), z: res == 0, c: false, v: false })
            } else {
                None
            };
            Ok(AluResult { value: res, flags })
        }
        AluOp::Shl | AluOp::Shr | AluOp::Sar => {
            let w = width.bits() as u64;
            let sh_raw = b_raw;
            if (variant == ArithVariant::TrapU || variant == ArithVariant::TrapS) && sh_raw >= w {
                return Err(TrapReason::InvalidShiftAmount);
            }
            let val = if sh_raw >= w {
                match op {
                    AluOp::Shl | AluOp::Shr => 0,
                    AluOp::Sar => {
                        if sign_bit_set(a, width) {
                            mask
                        } else {
                            0
                        }
                    }
                    _ => unreachable!(),
                }
            } else {
                let sh = sh_raw as u32;
                match op {
                    AluOp::Shl => (a.wrapping_shl(sh)) & mask,
                    AluOp::Shr => (a >> sh) & mask,
                    AluOp::Sar => ((sext_i128(a, width) >> sh) as u64) & mask,
                    _ => unreachable!(),
                }
            };
            let flags = if variant == ArithVariant::FlagsWrap {
                Some(Flags { n: sign_bit_set(val, width), z: val == 0, c: false, v: false })
            } else {
                None
            };
            Ok(AluResult { value: val, flags })
        }
        AluOp::Rol | AluOp::Ror => {
            let w = width.bits() as u32;
            let rot = (b_raw % (w as u64)) as u32;
            let val = if rot == 0 {
                a
            } else if op == AluOp::Rol {
                ((a << rot) | (a >> (w - rot))) & mask
            } else {
                ((a >> rot) | (a << (w - rot))) & mask
            };
            Ok(AluResult { value: val, flags: None })
        }
    }
}

fn clamp_signed(v: i128, width: Width) -> u64 {
    let (smin, smax) = signed_bounds(width);
    let clamped = if v < smin {
        smin
    } else if v > smax {
        smax
    } else {
        v
    };
    (clamped as u64) & width.mask()
}

fn apply_variant(
    wrapped: u64,
    uval: u128,
    sval: i128,
    carry: bool,
    overflow: bool,
    width: Width,
    variant: ArithVariant,
) -> Result<AluResult, TrapReason> {
    match variant {
        ArithVariant::Wrap => Ok(AluResult { value: wrapped, flags: None }),
        ArithVariant::FlagsWrap => Ok(AluResult {
            value: wrapped,
            flags: Some(Flags {
                n: sign_bit_set(wrapped, width),
                z: wrapped == 0,
                c: carry,
                v: overflow,
            }),
        }),
        ArithVariant::SatU => {
            let umax = unsigned_max(width);
            let sat = if uval > umax { umax as u64 } else { wrapped };
            Ok(AluResult { value: sat, flags: None })
        }
        ArithVariant::SatS => Ok(AluResult { value: clamp_signed(sval, width), flags: None }),
        ArithVariant::TrapU => {
            if carry {
                Err(TrapReason::UnsignedOverflow)
            } else {
                Ok(AluResult { value: wrapped, flags: None })
            }
        }
        ArithVariant::TrapS => {
            if overflow {
                Err(TrapReason::SignedOverflow)
            } else {
                Ok(AluResult { value: wrapped, flags: None })
            }
        }
    }
}

/// Evaluates comparison instructions (`CMP`, `TST`, `CMN`) at explicit bit width.
pub fn eval_cmp(op: CmpOp, width: Width, a_raw: u64, b_raw: u64) -> Flags {
    let dummy = Flags::default();
    match op {
        CmpOp::Cmp => {
            eval_alu(AluOp::Sub, width, ArithVariant::FlagsWrap, a_raw, b_raw, dummy)
                .expect("FlagsWrap sub never traps")
                .flags
                .unwrap()
        }
        CmpOp::Tst => {
            eval_alu(AluOp::And, width, ArithVariant::FlagsWrap, a_raw, b_raw, dummy)
                .expect("FlagsWrap and never traps")
                .flags
                .unwrap()
        }
        CmpOp::Cmn => {
            eval_alu(AluOp::Add, width, ArithVariant::FlagsWrap, a_raw, b_raw, dummy)
                .expect("FlagsWrap add never traps")
                .flags
                .unwrap()
        }
    }
}

/// Evaluates unary bit-manipulation instructions.
pub fn eval_unary(op: BitOpKind, width: Width, a_raw: u64) -> Result<u64, TrapReason> {
    let mask = width.mask();
    let a = a_raw & mask;
    let w = width.bits();
    match op {
        BitOpKind::Not => Ok((!a) & mask),
        BitOpKind::NegWrap => Ok((0u64.wrapping_sub(a)) & mask),
        BitOpKind::NegSatS => {
            let sa = sext_i128(a, width);
            Ok(clamp_signed(-sa, width))
        }
        BitOpKind::NegTrapS => {
            let sa = sext_i128(a, width);
            let (smin, smax) = signed_bounds(width);
            if -sa < smin || -sa > smax {
                Err(TrapReason::SignedOverflow)
            } else {
                Ok(((-sa) as u64) & mask)
            }
        }
        BitOpKind::Clz => {
            if a == 0 {
                Ok(w as u64)
            } else {
                let top_pad = 64 - (w as u32);
                Ok((a.leading_zeros() - top_pad) as u64)
            }
        }
        BitOpKind::Ctz => {
            if a == 0 {
                Ok(w as u64)
            } else {
                Ok(a.trailing_zeros() as u64)
            }
        }
        BitOpKind::Popcnt => Ok(a.count_ones() as u64),
        BitOpKind::Bitrev => {
            let rev64 = a.reverse_bits();
            Ok((rev64 >> (64 - w)) & mask)
        }
        BitOpKind::Bswap => {
            if w % 8 != 0 {
                return Err(TrapReason::InvalidBswapWidth);
            }
            let nbytes = (w / 8) as usize;
            let mut out = 0u64;
            for i in 0..nbytes {
                let byte = (a >> (i * 8)) & 0xFF;
                out |= byte << ((nbytes - 1 - i) * 8);
            }
            Ok(out & mask)
        }
        BitOpKind::Zext => Ok(a),
        BitOpKind::Sext => Ok(sext_i128(a, width) as u64),
    }
}

/// Evaluates `BEXTU`, `BEXTS`, and `BINS`.
pub fn eval_bitfield(
    kind: BitFieldOp,
    dst_raw: u64,
    src_raw: u64,
    lsb: u8,
    width: Width,
) -> u64 {
    let mask = width.mask();
    let shifted = if lsb >= 64 { 0 } else { src_raw >> lsb };
    let field = shifted & mask;
    match kind {
        BitFieldOp::ExtractU => field,
        BitFieldOp::ExtractS => sign_extend(field, width.bits()).unwrap_or(0) as u64,
        BitFieldOp::Insert => {
            if lsb >= 64 {
                dst_raw
            } else {
                let placed_mask = mask.wrapping_shl(lsb as u32);
                let placed_val = (src_raw & mask).wrapping_shl(lsb as u32);
                (dst_raw & !placed_mask) | placed_val
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitFieldOp {
    ExtractU,
    ExtractS,
    Insert,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_small_width_3bit_add_sub() {
        let w = Width::new(3).unwrap();
        let f0 = Flags::default();
        for a in 0..8u64 {
            for b in 0..8u64 {
                let wrap = eval_alu(AluOp::Add, w, ArithVariant::Wrap, a, b, f0).unwrap();
                assert_eq!(wrap.value, (a + b) & 0b111);

                let satu = eval_alu(AluOp::Add, w, ArithVariant::SatU, a, b, f0).unwrap();
                assert_eq!(satu.value, (a + b).min(7));

                let trapu = eval_alu(AluOp::Add, w, ArithVariant::TrapU, a, b, f0);
                if a + b > 7 {
                    assert_eq!(trapu, Err(TrapReason::UnsignedOverflow));
                } else {
                    assert_eq!(trapu.unwrap().value, a + b);
                }

                let sa = sign_extend(a, 3).unwrap();
                let sb = sign_extend(b, 3).unwrap();
                let sats = eval_alu(AluOp::Add, w, ArithVariant::SatS, a, b, f0).unwrap();
                let clamped = (sa + sb).clamp(-4, 3);
                assert_eq!(sign_extend(sats.value, 3).unwrap(), clamped);

                let traps = eval_alu(AluOp::Add, w, ArithVariant::TrapS, a, b, f0);
                if sa + sb < -4 || sa + sb > 3 {
                    assert_eq!(traps, Err(TrapReason::SignedOverflow));
                } else {
                    assert_eq!(sign_extend(traps.unwrap().value, 3).unwrap(), sa + sb);
                }
            }
        }
    }

    #[test]
    fn exhaustive_1bit_flags_and_ops() {
        let w = Width::W1;
        let f0 = Flags::default();
        // 1-bit signed values are 0 and -1 (0b1)
        assert_eq!(eval_alu(AluOp::Add, w, ArithVariant::TrapS, 1, 1, f0), Err(TrapReason::SignedOverflow));
        assert_eq!(eval_alu(AluOp::Add, w, ArithVariant::SatS, 1, 1, f0).unwrap().value, 1);
        assert_eq!(eval_unary(BitOpKind::NegTrapS, w, 1), Err(TrapReason::SignedOverflow));
        assert_eq!(eval_unary(BitOpKind::Clz, w, 0).unwrap(), 1);
        assert_eq!(eval_unary(BitOpKind::Clz, w, 1).unwrap(), 0);
    }

    #[test]
    fn unary_and_bitfield_checks() {
        let w12 = Width::new(12).unwrap();
        assert_eq!(eval_unary(BitOpKind::Bitrev, w12, 0b1011_0000_0001).unwrap(), 0b1000_0000_1101);
        assert_eq!(eval_unary(BitOpKind::Bswap, w12, 0x123), Err(TrapReason::InvalidBswapWidth));
        assert_eq!(eval_unary(BitOpKind::Bswap, Width::W16, 0x1234).unwrap(), 0x3412);
        let ins = eval_bitfield(BitFieldOp::Insert, 0xFFFF_0000, 0xABC, 4, w12);
        assert_eq!(ins, 0xFFFF_ABC0);
        assert_eq!(eval_bitfield(BitFieldOp::ExtractU, 0, ins, 4, w12), 0xABC);
        assert_eq!(eval_bitfield(BitFieldOp::ExtractS, 0, ins, 4, w12), (-1348i64) as u64);
    }
}
