//! Canonical Silt-1 decoder, instruction-boundary scanner, and bit-interval dump formatter.

use crate::arith::AluOp;
use crate::instr::{AluImmOp, Instruction, ShiftImmKind};
use crate::{
    sign_extend, ArithVariant, BitOpKind, CapQueryKind, CmpOp, Cond, IsaError, ParcelWidth, Reg,
    Width,
};

/// Single decoded bit-field span within an instruction word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitFieldSpan {
    pub name: &'static str,
    pub hi: u8,
    pub lo: u8,
    pub raw_value: u64,
}

/// Decoded instruction paired with its exact byte offset, bytes, and bit-field breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedUnit {
    pub offset: usize,
    pub bytes: Vec<u8>,
    pub instr: Instruction,
    pub fields: Vec<BitFieldSpan>,
}

/// Decodes one instruction from `bytes`, returning `(Instruction, byte_len)`.
pub fn decode(bytes: &[u8]) -> Result<(Instruction, usize), IsaError> {
    if bytes.len() < 2 {
        return Err(IsaError::Truncated { needed_bytes: 2, actual_bytes: bytes.len() });
    }
    let p0 = u16::from_le_bytes([bytes[0], bytes[1]]);
    let pw = ParcelWidth::from_tag((p0 & 0b11) as u8).unwrap();
    let needed = pw.byte_len();
    if bytes.len() < needed {
        return Err(IsaError::Truncated { needed_bytes: needed, actual_bytes: bytes.len() });
    }

    let instr = match pw {
        ParcelWidth::W16 => decode16(p0)?,
        ParcelWidth::W32 => {
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            decode32(w)?
        }
        ParcelWidth::W48 => {
            let mut buf = [0u8; 8];
            buf[..6].copy_from_slice(&bytes[..6]);
            let w = u64::from_le_bytes(buf);
            decode48(w)?
        }
        ParcelWidth::W64 => {
            let w = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            decode64(w)?
        }
    };
    Ok((instr, needed))
}

#[inline]
fn bits(val: u64, lo: u8, len: u8) -> u64 {
    let mask = if len == 64 { u64::MAX } else { (1u64 << len) - 1 };
    (val >> lo) & mask
}

#[inline]
fn reg(idx: u64) -> Reg {
    Reg((idx & 0x1F) as u8)
}

#[inline]
fn sxt_parcel_off(raw: u64, bits_len: u8) -> i32 {
    (sign_extend(raw, bits_len).unwrap_or(0) * 2) as i32
}

fn decode16(p0: u16) -> Result<Instruction, IsaError> {
    let op4 = (p0 >> 2) & 0xF;
    let rest = p0 >> 6;
    match op4 {
        0x0 => {
            if rest != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in nop"));
            }
            Ok(Instruction::Nop)
        }
        0x1 => {
            if rest != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in ret"));
            }
            Ok(Instruction::Ret)
        }
        0x2 => {
            if rest != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in halt"));
            }
            Ok(Instruction::Halt)
        }
        0x3 => Ok(Instruction::TrapS { code: rest }),
        0x4 => Ok(Instruction::MovS { rd: reg(bits(p0 as u64, 6, 5)), rs: reg(bits(p0 as u64, 11, 5)) }),
        0x5 => Ok(Instruction::LdiS {
            rd: reg(bits(p0 as u64, 6, 5)),
            imm: sign_extend(bits(p0 as u64, 11, 5), 5).unwrap() as i8,
        }),
        0x6 => Ok(Instruction::AddS { rd: reg(bits(p0 as u64, 6, 5)), rs: reg(bits(p0 as u64, 11, 5)) }),
        0x7 => Ok(Instruction::SubS { rd: reg(bits(p0 as u64, 6, 5)), rs: reg(bits(p0 as u64, 11, 5)) }),
        0x8 => Ok(Instruction::AddiS {
            rd: reg(bits(p0 as u64, 6, 5)),
            imm: sign_extend(bits(p0 as u64, 11, 5), 5).unwrap() as i8,
        }),
        0x9 => Ok(Instruction::CmpS { ra: reg(bits(p0 as u64, 6, 5)), rb: reg(bits(p0 as u64, 11, 5)) }),
        0xA => Ok(Instruction::AndS { rd: reg(bits(p0 as u64, 6, 5)), rs: reg(bits(p0 as u64, 11, 5)) }),
        0xB => Ok(Instruction::OrrS { rd: reg(bits(p0 as u64, 6, 5)), rs: reg(bits(p0 as u64, 11, 5)) }),
        0xC => Ok(Instruction::EorS { rd: reg(bits(p0 as u64, 6, 5)), rs: reg(bits(p0 as u64, 11, 5)) }),
        0xD => Ok(Instruction::BranchS { offset_bytes: sxt_parcel_off(rest as u64, 10) as i16 }),
        0xE => {
            let cond = Cond::from_u8(bits(p0 as u64, 6, 4) as u8)?;
            let off = sxt_parcel_off(bits(p0 as u64, 10, 6), 6) as i16;
            Ok(Instruction::BranchCondS { cond, offset_bytes: off })
        }
        0xF => {
            if bits(p0 as u64, 11, 4) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in push.s/pop.s"));
            }
            let r = reg(bits(p0 as u64, 6, 5));
            if bits(p0 as u64, 15, 1) == 0 {
                Ok(Instruction::PushS { rs: r })
            } else {
                Ok(Instruction::PopS { rd: r })
            }
        }
        _ => unreachable!(),
    }
}

fn decode32(w32: u32) -> Result<Instruction, IsaError> {
    let w = w32 as u64;
    let op6 = bits(w, 2, 6) as u8;
    match op6 {
        0x00..=0x0F => {
            let rd = reg(bits(w, 8, 5));
            let ra = reg(bits(w, 13, 5));
            let rb = reg(bits(w, 18, 5));
            let width = Width::from_m1(bits(w, 23, 6) as u8)?;
            let var_raw = bits(w, 29, 3) as u8;
            if op6 == 0x0F {
                let op = match var_raw {
                    0 => AluOp::Rol,
                    1 => AluOp::Ror,
                    _ => return Err(IsaError::ReservedEncoding("reserved rotate variant")),
                };
                return Ok(Instruction::Alu {
                    op,
                    width,
                    variant: ArithVariant::Wrap,
                    rd,
                    ra,
                    rb,
                });
            }
            let variant = ArithVariant::from_u8(var_raw)?;
            let op = match op6 {
                0x00 => AluOp::Add,
                0x01 => AluOp::Sub,
                0x02 => AluOp::Adc,
                0x03 => AluOp::Sbc,
                0x04 => AluOp::Mul,
                0x05 => AluOp::Udiv,
                0x06 => AluOp::Sdiv,
                0x07 => AluOp::Urem,
                0x08 => AluOp::Srem,
                0x09 => AluOp::And,
                0x0A => AluOp::Orr,
                0x0B => AluOp::Eor,
                0x0C => AluOp::Shl,
                0x0D => AluOp::Shr,
                0x0E => AluOp::Sar,
                _ => unreachable!(),
            };
            Ok(Instruction::Alu { op, width, variant, rd, ra, rb })
        }
        0x10..=0x15 => {
            let rd = reg(bits(w, 8, 5));
            let ra = reg(bits(w, 13, 5));
            let width = Width::from_m1(bits(w, 18, 6) as u8)?;
            let imm8 = bits(w, 24, 8);
            let (op, imm) = match op6 {
                0x10 => (AluImmOp::Addi, sign_extend(imm8, 8).unwrap() as i16),
                0x11 => (AluImmOp::Subi, sign_extend(imm8, 8).unwrap() as i16),
                0x12 => (AluImmOp::Andi, imm8 as i16),
                0x13 => (AluImmOp::Orri, imm8 as i16),
                0x14 => (AluImmOp::Eori, imm8 as i16),
                0x15 => {
                    if rd.0 != 31 {
                        return Err(IsaError::ReservedEncoding("cmpi rd field must be zr (31)"));
                    }
                    (AluImmOp::Cmpi, sign_extend(imm8, 8).unwrap() as i16)
                }
                _ => unreachable!(),
            };
            Ok(Instruction::AluImm { op, width, rd, ra, imm })
        }
        0x16 | 0x17 => {
            let rd = reg(bits(w, 8, 5));
            let ra = reg(bits(w, 13, 5));
            let width = Width::from_m1(bits(w, 18, 6) as u8)?;
            let shift = bits(w, 24, 6) as u8;
            let arith = bits(w, 30, 1) != 0;
            if bits(w, 31, 1) != 0 || (op6 == 0x16 && arith) {
                return Err(IsaError::ReservedEncoding("non-zero reserved bit in shift immediate"));
            }
            let kind = match (op6, arith) {
                (0x16, false) => ShiftImmKind::Shl,
                (0x17, false) => ShiftImmKind::Shr,
                (0x17, true) => ShiftImmKind::Sar,
                _ => unreachable!(),
            };
            Ok(Instruction::ShiftImm { kind, width, rd, ra, shift })
        }
        0x18 => {
            if bits(w, 28, 4) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in bitop"));
            }
            Ok(Instruction::BitOp {
                op: BitOpKind::from_u8(bits(w, 24, 4) as u8)?,
                width: Width::from_m1(bits(w, 18, 6) as u8)?,
                rd: reg(bits(w, 8, 5)),
                ra: reg(bits(w, 13, 5)),
            })
        }
        0x19 => {
            if bits(w, 29, 3) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in cmp"));
            }
            Ok(Instruction::Cmp {
                op: CmpOp::from_u8(bits(w, 8, 5) as u8)?,
                ra: reg(bits(w, 13, 5)),
                rb: reg(bits(w, 18, 5)),
                width: Width::from_m1(bits(w, 23, 6) as u8)?,
            })
        }
        0x1A => {
            if bits(w, 27, 5) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in csel"));
            }
            Ok(Instruction::Csel {
                rd: reg(bits(w, 8, 5)),
                ra: reg(bits(w, 13, 5)),
                rb: reg(bits(w, 18, 5)),
                cond: Cond::from_u8(bits(w, 23, 4) as u8)?,
            })
        }
        0x1B => Ok(Instruction::Movi16 {
            rd: reg(bits(w, 8, 5)),
            hw: bits(w, 13, 2) as u8,
            keep: bits(w, 15, 1) != 0,
            imm16: bits(w, 16, 16) as u16,
        }),
        0x1C..=0x1E => {
            if bits(w, 30, 2) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in bitfield"));
            }
            let rd = reg(bits(w, 8, 5));
            let ra = reg(bits(w, 13, 5));
            let lsb = bits(w, 18, 6) as u8;
            let width = Width::from_m1(bits(w, 24, 6) as u8)?;
            match op6 {
                0x1C => Ok(Instruction::BextU { rd, ra, lsb, width }),
                0x1D => Ok(Instruction::BextS { rd, ra, lsb, width }),
                0x1E => Ok(Instruction::Bins { rd, ra, lsb, width }),
                _ => unreachable!(),
            }
        }
        0x1F => {
            if bits(w, 22, 10) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in flags op"));
            }
            let subop = bits(w, 8, 5);
            let r = reg(bits(w, 13, 5));
            let cbits = bits(w, 18, 4) as u8;
            match subop {
                0 => {
                    if cbits != 0 {
                        return Err(IsaError::ReservedEncoding("non-zero cond in rdflags"));
                    }
                    Ok(Instruction::RdFlags { rd: r })
                }
                1 => {
                    if cbits != 0 {
                        return Err(IsaError::ReservedEncoding("non-zero cond in wrflags"));
                    }
                    Ok(Instruction::WrFlags { ra: r })
                }
                2 => Ok(Instruction::SetCc { rd: r, cond: Cond::from_u8(cbits)? }),
                _ => Err(IsaError::ReservedEncoding("reserved flags subop")),
            }
        }
        0x20..=0x22 => {
            let rt = reg(bits(w, 8, 5));
            let base = reg(bits(w, 13, 5));
            let width = Width::from_m1(bits(w, 18, 6) as u8)?;
            let bit_off = sign_extend(bits(w, 24, 8), 8).unwrap() as i8;
            match op6 {
                0x20 => Ok(Instruction::LdBitU { rt, base, width, bit_off }),
                0x21 => Ok(Instruction::LdBitS { rt, base, width, bit_off }),
                0x22 => Ok(Instruction::StBit { rt, base, width, bit_off }),
                _ => unreachable!(),
            }
        }
        0x23..=0x25 => {
            let rt = reg(bits(w, 8, 5));
            let base = reg(bits(w, 13, 5));
            let idx = reg(bits(w, 18, 5));
            let width = Width::from_m1(bits(w, 23, 6) as u8)?;
            let scale_log2 = bits(w, 29, 3) as u8;
            if scale_log2 > 6 {
                return Err(IsaError::ReservedEncoding("reserved scale_log2 == 7"));
            }
            match op6 {
                0x23 => Ok(Instruction::LdBitUX { rt, base, idx, width, scale_log2 }),
                0x24 => Ok(Instruction::LdBitSX { rt, base, idx, width, scale_log2 }),
                0x25 => Ok(Instruction::StBitX { rt, base, idx, width, scale_log2 }),
                _ => unreachable!(),
            }
        }
        0x26 | 0x27 => {
            if bits(w, 18, 6) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero w_m1 in ldcap/stcap"));
            }
            let rt = reg(bits(w, 8, 5));
            let base = reg(bits(w, 13, 5));
            let bit_off = sign_extend(bits(w, 24, 8), 8).unwrap() as i8;
            if op6 == 0x26 {
                Ok(Instruction::LdCap { rt, base, bit_off })
            } else {
                Ok(Instruction::StCap { rt, base, bit_off })
            }
        }
        0x28 => {
            if bits(w, 23, 9) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in cap.off"));
            }
            Ok(Instruction::CapOff { rd: reg(bits(w, 8, 5)), base: reg(bits(w, 13, 5)), idx: reg(bits(w, 18, 5)) })
        }
        0x29 => {
            if bits(w, 18, 6) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in cap.offi"));
            }
            Ok(Instruction::CapOffI {
                rd: reg(bits(w, 8, 5)),
                base: reg(bits(w, 13, 5)),
                bit_off: sign_extend(bits(w, 24, 8), 8).unwrap() as i8,
            })
        }
        0x2A => {
            if bits(w, 23, 9) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in cap.slice"));
            }
            Ok(Instruction::CapSlice {
                rd: reg(bits(w, 8, 5)),
                base: reg(bits(w, 13, 5)),
                len_bits: reg(bits(w, 18, 5)),
            })
        }
        0x2B => {
            if bits(w, 23, 9) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in cap.perms"));
            }
            Ok(Instruction::CapPerms {
                rd: reg(bits(w, 8, 5)),
                base: reg(bits(w, 13, 5)),
                perms_reg: reg(bits(w, 18, 5)),
            })
        }
        0x2C => {
            if bits(w, 22, 10) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in cap.query"));
            }
            Ok(Instruction::CapQuery {
                rd: reg(bits(w, 8, 5)),
                base: reg(bits(w, 13, 5)),
                kind: CapQueryKind::from_u8(bits(w, 18, 4) as u8)?,
            })
        }
        0x2D => {
            if bits(w, 18, 14) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in stack.alloc"));
            }
            Ok(Instruction::StackAlloc { rd: reg(bits(w, 8, 5)), bits_reg: reg(bits(w, 13, 5)) })
        }
        0x2E => {
            if bits(w, 18, 14) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in heap.alloc"));
            }
            Ok(Instruction::HeapAlloc { rd: reg(bits(w, 8, 5)), bits_reg: reg(bits(w, 13, 5)) })
        }
        0x2F => {
            if bits(w, 13, 19) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in heap.free"));
            }
            Ok(Instruction::HeapFree { cap: reg(bits(w, 8, 5)) })
        }
        0x30 => Ok(Instruction::BranchM { offset_bytes: sxt_parcel_off(bits(w, 8, 24), 24) }),
        0x31 => Ok(Instruction::BranchCondM {
            cond: Cond::from_u8(bits(w, 8, 4) as u8)?,
            offset_bytes: sxt_parcel_off(bits(w, 12, 20), 20),
        }),
        0x32 => Ok(Instruction::CallM { offset_bytes: sxt_parcel_off(bits(w, 8, 24), 24) }),
        0x33 => {
            if bits(w, 13, 19) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in callr"));
            }
            Ok(Instruction::CallR { target: reg(bits(w, 8, 5)) })
        }
        0x34 => {
            if bits(w, 13, 19) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in br"));
            }
            Ok(Instruction::Br { target: reg(bits(w, 8, 5)) })
        }
        0x35 => Ok(Instruction::TailM { offset_bytes: sxt_parcel_off(bits(w, 8, 24), 24) }),
        0x36 => {
            let saved_regs = bits(w, 24, 8) as u8;
            if saved_regs > 12 {
                return Err(IsaError::ReservedEncoding("enter saved_regs > 12"));
            }
            Ok(Instruction::Enter { frame_bytes: bits(w, 8, 16) as u16, saved_regs })
        }
        0x37 => {
            let saved_regs = bits(w, 24, 8) as u8;
            if saved_regs > 12 {
                return Err(IsaError::ReservedEncoding("leave saved_regs > 12"));
            }
            Ok(Instruction::Leave { frame_bytes: bits(w, 8, 16) as u16, saved_regs })
        }
        0x38 => Ok(Instruction::HostCall { id: bits(w, 8, 16) as u16, flags: bits(w, 24, 8) as u8 }),
        0x39 => {
            if bits(w, 24, 8) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in trap"));
            }
            Ok(Instruction::Trap { code: bits(w, 8, 16) as u16 })
        }
        0x3A => Ok(Instruction::Cbz {
            rt: reg(bits(w, 8, 5)),
            offset_bytes: sxt_parcel_off(bits(w, 13, 19), 19),
        }),
        0x3B => Ok(Instruction::Cbnz {
            rt: reg(bits(w, 8, 5)),
            offset_bytes: sxt_parcel_off(bits(w, 13, 19), 19),
        }),
        0x3C => Ok(Instruction::AdrM {
            rd: reg(bits(w, 8, 5)),
            offset_bytes: sign_extend(bits(w, 13, 19), 19).unwrap() as i32,
        }),
        0x3D..=0x3F => Err(IsaError::ReservedEncoding("reserved 32-bit opcode family")),
        _ => unreachable!(),
    }
}

fn decode48(w: u64) -> Result<Instruction, IsaError> {
    let op6 = bits(w, 2, 6) as u8;
    match op6 {
        0x00 => {
            if bits(w, 8, 8) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in b.l"));
            }
            Ok(Instruction::BranchL { offset_bytes: sxt_parcel_off(bits(w, 16, 32), 32) })
        }
        0x01 => {
            if bits(w, 12, 4) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in bcc.l"));
            }
            Ok(Instruction::BranchCondL {
                cond: Cond::from_u8(bits(w, 8, 4) as u8)?,
                offset_bytes: sxt_parcel_off(bits(w, 16, 32), 32),
            })
        }
        0x02 => {
            if bits(w, 8, 8) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in call.l"));
            }
            Ok(Instruction::CallL { offset_bytes: sxt_parcel_off(bits(w, 16, 32), 32) })
        }
        0x03 => {
            if bits(w, 8, 8) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in tail.l"));
            }
            Ok(Instruction::TailL { offset_bytes: sxt_parcel_off(bits(w, 16, 32), 32) })
        }
        0x04 => {
            if bits(w, 14, 2) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in movi32"));
            }
            Ok(Instruction::Movi32 {
                rd: reg(bits(w, 8, 5)),
                sext: bits(w, 13, 1) != 0,
                imm32: bits(w, 16, 32) as u32,
            })
        }
        0x05 => {
            if bits(w, 13, 3) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in adr.l"));
            }
            Ok(Instruction::AdrL {
                rd: reg(bits(w, 8, 5)),
                offset_bytes: sign_extend(bits(w, 16, 32), 32).unwrap() as i32,
            })
        }
        0x06 | 0x07 => {
            if bits(w, 13, 3) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in ldbit.l/stbit.l"));
            }
            let rt = reg(bits(w, 8, 5));
            let base = reg(bits(w, 16, 5));
            let width = Width::from_m1(bits(w, 21, 6) as u8)?;
            let bit_off = sign_extend(bits(w, 27, 21), 21).unwrap() as i32;
            if op6 == 0x06 {
                Ok(Instruction::LdBitL { rt, base, width, bit_off })
            } else {
                Ok(Instruction::StBitL { rt, base, width, bit_off })
            }
        }
        _ => Err(IsaError::ReservedEncoding("reserved 48-bit opcode")),
    }
}

fn decode64(w: u64) -> Result<Instruction, IsaError> {
    let op6 = bits(w, 2, 6) as u8;
    match op6 {
        0x00 => {
            if bits(w, 14, 2) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in movi48"));
            }
            Ok(Instruction::Movi48 {
                rd: reg(bits(w, 8, 5)),
                sext: bits(w, 13, 1) != 0,
                imm48: bits(w, 16, 48),
            })
        }
        0x01 => {
            if bits(w, 13, 3) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in adrp.x"));
            }
            Ok(Instruction::AdrpX {
                rd: reg(bits(w, 8, 5)),
                offset_bytes: sign_extend(bits(w, 16, 48), 48).unwrap(),
            })
        }
        0x02 => {
            if bits(w, 23, 41) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in bitslice.copy"));
            }
            Ok(Instruction::BitSliceCopy {
                dst_cap: reg(bits(w, 8, 5)),
                src_cap: reg(bits(w, 13, 5)),
                bits_reg: reg(bits(w, 18, 5)),
            })
        }
        0x03 => {
            if bits(w, 9, 55) != 0 {
                return Err(IsaError::ReservedEncoding("non-zero reserved bits in capmode"));
            }
            Ok(Instruction::CapModeSet { unchecked: bits(w, 8, 1) != 0 })
        }
        _ => Err(IsaError::ReservedEncoding("reserved 64-bit opcode")),
    }
}

/// Scans an entire code byte buffer and returns all valid instruction start byte offsets.
pub fn scan_boundaries(code: &[u8]) -> Result<Vec<usize>, IsaError> {
    let mut offsets = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let (_, len) = decode(&code[pc..])?;
        offsets.push(pc);
        pc += len;
    }
    Ok(offsets)
}

/// Extracts bit-field breakdown for a decoded instruction.
pub fn extract_fields(bytes: &[u8]) -> Result<Vec<BitFieldSpan>, IsaError> {
    if bytes.len() < 2 {
        return Err(IsaError::Truncated { needed_bytes: 2, actual_bytes: bytes.len() });
    }
    let p0 = u16::from_le_bytes([bytes[0], bytes[1]]);
    let pw = ParcelWidth::from_tag((p0 & 0b11) as u8).unwrap();
    let needed = pw.byte_len();
    if bytes.len() < needed {
        return Err(IsaError::Truncated { needed_bytes: needed, actual_bytes: bytes.len() });
    }
    let mut buf = [0u8; 8];
    buf[..needed].copy_from_slice(&bytes[..needed]);
    let w = u64::from_le_bytes(buf);
    let mut out = vec![BitFieldSpan { name: "wtag", hi: 1, lo: 0, raw_value: bits(w, 0, 2) }];

    match pw {
        ParcelWidth::W16 => {
            let op4 = bits(w, 2, 4);
            out.push(BitFieldSpan { name: "op4", hi: 5, lo: 2, raw_value: op4 });
            match op4 {
                0x3 => out.push(BitFieldSpan { name: "code10", hi: 15, lo: 6, raw_value: bits(w, 6, 10) }),
                0x4 | 0x6 | 0x7 | 0x9..=0xC => {
                    out.push(BitFieldSpan { name: "ra", hi: 10, lo: 6, raw_value: bits(w, 6, 5) });
                    out.push(BitFieldSpan { name: "rb", hi: 15, lo: 11, raw_value: bits(w, 11, 5) });
                }
                0x5 | 0x8 => {
                    out.push(BitFieldSpan { name: "rd", hi: 10, lo: 6, raw_value: bits(w, 6, 5) });
                    out.push(BitFieldSpan { name: "simm5", hi: 15, lo: 11, raw_value: bits(w, 11, 5) });
                }
                0xD => out.push(BitFieldSpan { name: "simm10", hi: 15, lo: 6, raw_value: bits(w, 6, 10) }),
                0xE => {
                    out.push(BitFieldSpan { name: "cond4", hi: 9, lo: 6, raw_value: bits(w, 6, 4) });
                    out.push(BitFieldSpan { name: "simm6", hi: 15, lo: 10, raw_value: bits(w, 10, 6) });
                }
                0xF => {
                    out.push(BitFieldSpan { name: "reg", hi: 10, lo: 6, raw_value: bits(w, 6, 5) });
                    out.push(BitFieldSpan { name: "dir", hi: 15, lo: 15, raw_value: bits(w, 15, 1) });
                }
                _ => out.push(BitFieldSpan { name: "zero", hi: 15, lo: 6, raw_value: bits(w, 6, 10) }),
            }
        }
        ParcelWidth::W32 => {
            let op6 = bits(w, 2, 6);
            out.push(BitFieldSpan { name: "op6", hi: 7, lo: 2, raw_value: op6 });
            match op6 {
                0x00..=0x0F => {
                    out.push(BitFieldSpan { name: "rd", hi: 12, lo: 8, raw_value: bits(w, 8, 5) });
                    out.push(BitFieldSpan { name: "ra", hi: 17, lo: 13, raw_value: bits(w, 13, 5) });
                    out.push(BitFieldSpan { name: "rb", hi: 22, lo: 18, raw_value: bits(w, 18, 5) });
                    out.push(BitFieldSpan { name: "w_m1", hi: 28, lo: 23, raw_value: bits(w, 23, 6) });
                    out.push(BitFieldSpan { name: "var", hi: 31, lo: 29, raw_value: bits(w, 29, 3) });
                }
                0x10..=0x17 => {
                    out.push(BitFieldSpan { name: "rd", hi: 12, lo: 8, raw_value: bits(w, 8, 5) });
                    out.push(BitFieldSpan { name: "ra", hi: 17, lo: 13, raw_value: bits(w, 13, 5) });
                    out.push(BitFieldSpan { name: "w_m1", hi: 23, lo: 18, raw_value: bits(w, 18, 6) });
                    out.push(BitFieldSpan { name: "imm8", hi: 31, lo: 24, raw_value: bits(w, 24, 8) });
                }
                0x1C..=0x1E => {
                    out.push(BitFieldSpan { name: "rd", hi: 12, lo: 8, raw_value: bits(w, 8, 5) });
                    out.push(BitFieldSpan { name: "ra", hi: 17, lo: 13, raw_value: bits(w, 13, 5) });
                    out.push(BitFieldSpan { name: "lsb", hi: 23, lo: 18, raw_value: bits(w, 18, 6) });
                    out.push(BitFieldSpan { name: "w_m1", hi: 29, lo: 24, raw_value: bits(w, 24, 6) });
                }
                0x20..=0x22 | 0x26..=0x27 | 0x29 => {
                    out.push(BitFieldSpan { name: "rt", hi: 12, lo: 8, raw_value: bits(w, 8, 5) });
                    out.push(BitFieldSpan { name: "base", hi: 17, lo: 13, raw_value: bits(w, 13, 5) });
                    out.push(BitFieldSpan { name: "w_m1", hi: 23, lo: 18, raw_value: bits(w, 18, 6) });
                    out.push(BitFieldSpan { name: "off8", hi: 31, lo: 24, raw_value: bits(w, 24, 8) });
                }
                0x30 | 0x32 | 0x35 => {
                    out.push(BitFieldSpan { name: "simm24", hi: 31, lo: 8, raw_value: bits(w, 8, 24) });
                }
                0x31 => {
                    out.push(BitFieldSpan { name: "cond4", hi: 11, lo: 8, raw_value: bits(w, 8, 4) });
                    out.push(BitFieldSpan { name: "simm20", hi: 31, lo: 12, raw_value: bits(w, 12, 20) });
                }
                0x3A..=0x3C => {
                    out.push(BitFieldSpan { name: "reg", hi: 12, lo: 8, raw_value: bits(w, 8, 5) });
                    out.push(BitFieldSpan { name: "simm19", hi: 31, lo: 13, raw_value: bits(w, 13, 19) });
                }
                _ => {
                    out.push(BitFieldSpan { name: "payload", hi: 31, lo: 8, raw_value: bits(w, 8, 24) });
                }
            }
        }
        ParcelWidth::W48 => {
            let op6 = bits(w, 2, 6);
            out.push(BitFieldSpan { name: "op6", hi: 7, lo: 2, raw_value: op6 });
            match op6 {
                0x06 | 0x07 => {
                    out.push(BitFieldSpan { name: "rt", hi: 12, lo: 8, raw_value: bits(w, 8, 5) });
                    out.push(BitFieldSpan { name: "base", hi: 20, lo: 16, raw_value: bits(w, 16, 5) });
                    out.push(BitFieldSpan { name: "w_m1", hi: 26, lo: 21, raw_value: bits(w, 21, 6) });
                    out.push(BitFieldSpan { name: "off21", hi: 47, lo: 27, raw_value: bits(w, 27, 21) });
                }
                _ => {
                    out.push(BitFieldSpan { name: "hdr", hi: 15, lo: 8, raw_value: bits(w, 8, 8) });
                    out.push(BitFieldSpan { name: "imm32", hi: 47, lo: 16, raw_value: bits(w, 16, 32) });
                }
            }
        }
        ParcelWidth::W64 => {
            let op6 = bits(w, 2, 6);
            out.push(BitFieldSpan { name: "op6", hi: 7, lo: 2, raw_value: op6 });
            out.push(BitFieldSpan { name: "hdr", hi: 15, lo: 8, raw_value: bits(w, 8, 8) });
            out.push(BitFieldSpan { name: "imm48", hi: 63, lo: 16, raw_value: bits(w, 16, 48) });
        }
    }
    Ok(out)
}

/// Formats an annotated byte dump showing exact offsets, raw bytes, mnemonic, and bit intervals.
pub fn dump_annotated(code: &[u8], base_addr: u64) -> Result<String, IsaError> {
    let mut out = String::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let (instr, len) = decode(&code[pc..])?;
        let slice = &code[pc..pc + len];
        let hex = slice.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
        let fields = extract_fields(slice)?;
        let fstr = fields
            .iter()
            .map(|f| format!("[{}:{}]={}=0x{:x}", f.hi, f.lo, f.name, f.raw_value))
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&format!(
            "0x{:08x} (+{:04x}) | {:<23} | {:<34} | {}\n",
            base_addr + (pc as u64),
            pc,
            hex,
            instr.to_string(),
            fstr
        ));
        pc += len;
    }
    Ok(out)
}
