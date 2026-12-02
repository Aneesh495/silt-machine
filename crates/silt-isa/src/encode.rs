//! Canonical Silt-1 instruction encoder and raw bit-field packer.

use crate::arith::AluOp;
use crate::instr::{AluImmOp, Instruction, ShiftImmKind};
use crate::{IsaError, ParcelWidth};

/// Encoded Silt-1 instruction bytes (2, 4, 6, or 8 bytes, little-endian parcels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedInstr {
    pub bytes: Vec<u8>,
    pub width: ParcelWidth,
}

impl EncodedInstr {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        self.bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
    }
}

/// Bit-field specification for raw `@bits` / `enc[...]` assembly form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawFieldPatch {
    pub name: &'static str,
    pub hi: u8,
    pub lo: u8,
    pub value: u64,
}

/// Packs explicit `[hi:lo]` bit fields into an instruction of `width`, rejecting overlaps and overflows.
pub fn encode_raw_fields(
    width: ParcelWidth,
    fields: &[RawFieldPatch],
) -> Result<EncodedInstr, IsaError> {
    let max_bit = width.bit_len() as u8;
    let mut occupied_mask: u64 = 0;
    let mut word: u64 = 0;

    for f in fields {
        if f.hi < f.lo || f.hi >= max_bit {
            return Err(IsaError::InvalidBitRange { hi: f.hi, lo: f.lo, max_bit });
        }
        let span = (f.hi - f.lo) + 1;
        let field_mask = if span == 64 { u64::MAX } else { (1u64 << span) - 1 };
        if f.value > field_mask {
            return Err(IsaError::ImmediateOutOfRange {
                field: f.name,
                value: f.value as i128,
                min: 0,
                max: field_mask as i128,
            });
        }
        let shifted_mask = field_mask << f.lo;
        if (occupied_mask & shifted_mask) != 0 {
            return Err(IsaError::OverlappingBitFields {
                field_a: f.name,
                field_b: "previously written field",
            });
        }
        occupied_mask |= shifted_mask;
        word |= f.value << f.lo;
    }

    // Ensure parcel tag in [1:0] matches declared width
    if (word & 0b11) != (width as u64) {
        return Err(IsaError::ReservedEncoding("raw field width tag [1:0] mismatches declared width"));
    }

    let bytes = word.to_le_bytes()[..width.byte_len()].to_vec();
    Ok(EncodedInstr { bytes, width })
}

#[inline]
fn pack_signed(field: &'static str, val: i64, bits: u8) -> Result<u64, IsaError> {
    let min = -(1i128 << (bits - 1));
    let max = (1i128 << (bits - 1)) - 1;
    let v = val as i128;
    if v < min || v > max {
        return Err(IsaError::ImmediateOutOfRange { field, value: v, min, max });
    }
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    Ok((val as u64) & mask)
}

#[inline]
fn pack_parcel_offset(field: &'static str, offset_bytes: i64, bits: u8) -> Result<u64, IsaError> {
    if offset_bytes & 1 != 0 {
        return Err(IsaError::MisalignedOffset { field, offset_bytes });
    }
    pack_signed(field, offset_bytes >> 1, bits)
}

#[inline]
fn alu_op_code(op: AluOp) -> u8 {
    match op {
        AluOp::Add => 0x00,
        AluOp::Sub => 0x01,
        AluOp::Adc => 0x02,
        AluOp::Sbc => 0x03,
        AluOp::Mul => 0x04,
        AluOp::Udiv => 0x05,
        AluOp::Sdiv => 0x06,
        AluOp::Urem => 0x07,
        AluOp::Srem => 0x08,
        AluOp::And => 0x09,
        AluOp::Orr => 0x0A,
        AluOp::Eor => 0x0B,
        AluOp::Shl => 0x0C,
        AluOp::Shr => 0x0D,
        AluOp::Sar => 0x0E,
        AluOp::Rol | AluOp::Ror => 0x0F,
    }
}

/// Encodes a canonical `Instruction` into little-endian Silt-1 parcel bytes.
pub fn encode(instr: &Instruction) -> Result<EncodedInstr, IsaError> {
    match instr {
        // --- 16-bit class (tag 00) ---
        Instruction::Nop => Ok(enc16(0x0 << 2)),
        Instruction::Ret => Ok(enc16(0x1 << 2)),
        Instruction::Halt => Ok(enc16(0x2 << 2)),
        Instruction::TrapS { code } => {
            if *code >= 1024 {
                return Err(IsaError::ImmediateOutOfRange {
                    field: "trap.s code",
                    value: *code as i128,
                    min: 0,
                    max: 1023,
                });
            }
            Ok(enc16((0x3 << 2) | (*code << 6)))
        }
        Instruction::MovS { rd, rs } => Ok(enc16_r2(0x4, rd.0, rs.0)),
        Instruction::LdiS { rd, imm } => {
            let p = pack_signed("ldi.s imm5", *imm as i64, 5)? as u16;
            Ok(enc16((0x5 << 2) | ((rd.0 as u16) << 6) | (p << 11)))
        }
        Instruction::AddS { rd, rs } => Ok(enc16_r2(0x6, rd.0, rs.0)),
        Instruction::SubS { rd, rs } => Ok(enc16_r2(0x7, rd.0, rs.0)),
        Instruction::AddiS { rd, imm } => {
            let p = pack_signed("addi.s imm5", *imm as i64, 5)? as u16;
            Ok(enc16((0x8 << 2) | ((rd.0 as u16) << 6) | (p << 11)))
        }
        Instruction::CmpS { ra, rb } => Ok(enc16_r2(0x9, ra.0, rb.0)),
        Instruction::AndS { rd, rs } => Ok(enc16_r2(0xA, rd.0, rs.0)),
        Instruction::OrrS { rd, rs } => Ok(enc16_r2(0xB, rd.0, rs.0)),
        Instruction::EorS { rd, rs } => Ok(enc16_r2(0xC, rd.0, rs.0)),
        Instruction::BranchS { offset_bytes } => {
            let p = pack_parcel_offset("b.s offset", *offset_bytes as i64, 10)? as u16;
            Ok(enc16((0xD << 2) | (p << 6)))
        }
        Instruction::BranchCondS { cond, offset_bytes } => {
            let p = pack_parcel_offset("bcc.s offset", *offset_bytes as i64, 6)? as u16;
            Ok(enc16((0xE << 2) | ((*cond as u16) << 6) | (p << 10)))
        }
        Instruction::PushS { rs } => Ok(enc16((0xF << 2) | ((rs.0 as u16) << 6))),
        Instruction::PopS { rd } => Ok(enc16((0xF << 2) | ((rd.0 as u16) << 6) | (1 << 15))),

        // --- 32-bit class (tag 01) ---
        Instruction::Alu { op, width, variant, rd, ra, rb } => {
            let op6 = alu_op_code(*op) as u32;
            let var_bits: u32 = match op {
                AluOp::Rol => 0,
                AluOp::Ror => 1,
                _ => *variant as u32,
            };
            if *op == AluOp::Udiv && (*variant as u8) > 1 && *variant != crate::ArithVariant::FlagsWrap {
                // Allowed: Wrap(0), SatU(1), FlagsWrap(5)
            }
            let w = 1u32
                | (op6 << 2)
                | ((rd.0 as u32) << 8)
                | ((ra.0 as u32) << 13)
                | ((rb.0 as u32) << 18)
                | ((width.m1() as u32) << 23)
                | (var_bits << 29);
            Ok(enc32(w))
        }
        Instruction::AluImm { op, width, rd, ra, imm } => {
            let (op6, imm8) = match op {
                AluImmOp::Addi => (0x10u32, pack_signed("addi imm8", *imm as i64, 8)? as u32),
                AluImmOp::Subi => (0x11u32, pack_signed("subi imm8", *imm as i64, 8)? as u32),
                AluImmOp::Andi => (0x12u32, pack_u8("andi imm8", *imm)?),
                AluImmOp::Orri => (0x13u32, pack_u8("orri imm8", *imm)?),
                AluImmOp::Eori => (0x14u32, pack_u8("eori imm8", *imm)?),
                AluImmOp::Cmpi => {
                    if rd.0 != 31 {
                        return Err(IsaError::ReservedEncoding("cmpi rd field must be zr (31)"));
                    }
                    (0x15u32, pack_signed("cmpi imm8", *imm as i64, 8)? as u32)
                }
            };
            let w = 1u32
                | (op6 << 2)
                | ((rd.0 as u32) << 8)
                | ((ra.0 as u32) << 13)
                | ((width.m1() as u32) << 18)
                | (imm8 << 24);
            Ok(enc32(w))
        }
        Instruction::ShiftImm { kind, width, rd, ra, shift } => {
            if *shift >= 64 {
                return Err(IsaError::ImmediateOutOfRange {
                    field: "shift",
                    value: *shift as i128,
                    min: 0,
                    max: 63,
                });
            }
            let (op6, imm_field) = match kind {
                ShiftImmKind::Shl => (0x16u32, *shift as u32),
                ShiftImmKind::Shr => (0x17u32, *shift as u32),
                ShiftImmKind::Sar => (0x17u32, (*shift as u32) | (1 << 6)),
            };
            let w = 1u32
                | (op6 << 2)
                | ((rd.0 as u32) << 8)
                | ((ra.0 as u32) << 13)
                | ((width.m1() as u32) << 18)
                | (imm_field << 24);
            Ok(enc32(w))
        }
        Instruction::BitOp { op, width, rd, ra } => {
            let w = 1u32
                | (0x18 << 2)
                | ((rd.0 as u32) << 8)
                | ((ra.0 as u32) << 13)
                | ((width.m1() as u32) << 18)
                | ((*op as u32) << 24);
            Ok(enc32(w))
        }
        Instruction::Cmp { op, width, ra, rb } => {
            let w = 1u32
                | (0x19 << 2)
                | ((*op as u32) << 8)
                | ((ra.0 as u32) << 13)
                | ((rb.0 as u32) << 18)
                | ((width.m1() as u32) << 23);
            Ok(enc32(w))
        }
        Instruction::Csel { cond, rd, ra, rb } => {
            let w = 1u32
                | (0x1A << 2)
                | ((rd.0 as u32) << 8)
                | ((ra.0 as u32) << 13)
                | ((rb.0 as u32) << 18)
                | ((*cond as u32) << 23);
            Ok(enc32(w))
        }
        Instruction::Movi16 { rd, hw, keep, imm16 } => {
            if *hw > 3 {
                return Err(IsaError::ImmediateOutOfRange {
                    field: "hw",
                    value: *hw as i128,
                    min: 0,
                    max: 3,
                });
            }
            let w = 1u32
                | (0x1B << 2)
                | ((rd.0 as u32) << 8)
                | ((*hw as u32) << 13)
                | ((*keep as u32) << 15)
                | ((*imm16 as u32) << 16);
            Ok(enc32(w))
        }
        Instruction::BextU { rd, ra, lsb, width }
        | Instruction::BextS { rd, ra, lsb, width }
        | Instruction::Bins { rd, ra, lsb, width } => {
            if *lsb >= 64 {
                return Err(IsaError::ImmediateOutOfRange {
                    field: "lsb",
                    value: *lsb as i128,
                    min: 0,
                    max: 63,
                });
            }
            let op6 = match instr {
                Instruction::BextU { .. } => 0x1Cu32,
                Instruction::BextS { .. } => 0x1Du32,
                Instruction::Bins { .. } => 0x1Eu32,
                _ => unreachable!(),
            };
            let w = 1u32
                | (op6 << 2)
                | ((rd.0 as u32) << 8)
                | ((ra.0 as u32) << 13)
                | ((*lsb as u32) << 18)
                | ((width.m1() as u32) << 24);
            Ok(enc32(w))
        }
        Instruction::RdFlags { rd } => Ok(enc32(1 | (0x1F << 2) | ((rd.0 as u32) << 13))),
        Instruction::WrFlags { ra } => {
            Ok(enc32(1 | (0x1F << 2) | (1 << 8) | ((ra.0 as u32) << 13)))
        }
        Instruction::SetCc { rd, cond } => {
            Ok(enc32(1 | (0x1F << 2) | (2 << 8) | ((rd.0 as u32) << 13) | ((*cond as u32) << 18)))
        }

        // Bit-addressable memory & capability ops
        Instruction::LdBitU { rt, base, width, bit_off } => {
            Ok(enc_mem_bit(0x20, rt.0, base.0, width.m1(), *bit_off))
        }
        Instruction::LdBitS { rt, base, width, bit_off } => {
            Ok(enc_mem_bit(0x21, rt.0, base.0, width.m1(), *bit_off))
        }
        Instruction::StBit { rt, base, width, bit_off } => {
            Ok(enc_mem_bit(0x22, rt.0, base.0, width.m1(), *bit_off))
        }
        Instruction::LdBitUX { rt, base, idx, width, scale_log2 } => {
            enc_mem_idx(0x23, rt.0, base.0, idx.0, width.m1(), *scale_log2)
        }
        Instruction::LdBitSX { rt, base, idx, width, scale_log2 } => {
            enc_mem_idx(0x24, rt.0, base.0, idx.0, width.m1(), *scale_log2)
        }
        Instruction::StBitX { rt, base, idx, width, scale_log2 } => {
            enc_mem_idx(0x25, rt.0, base.0, idx.0, width.m1(), *scale_log2)
        }
        Instruction::LdCap { rt, base, bit_off } => {
            Ok(enc_mem_bit(0x26, rt.0, base.0, 0, *bit_off))
        }
        Instruction::StCap { rt, base, bit_off } => {
            Ok(enc_mem_bit(0x27, rt.0, base.0, 0, *bit_off))
        }
        Instruction::CapOff { rd, base, idx } => {
            Ok(enc32(1 | (0x28 << 2) | ((rd.0 as u32) << 8) | ((base.0 as u32) << 13) | ((idx.0 as u32) << 18)))
        }
        Instruction::CapOffI { rd, base, bit_off } => {
            Ok(enc_mem_bit(0x29, rd.0, base.0, 0, *bit_off))
        }
        Instruction::CapSlice { rd, base, len_bits } => {
            Ok(enc32(1 | (0x2A << 2) | ((rd.0 as u32) << 8) | ((base.0 as u32) << 13) | ((len_bits.0 as u32) << 18)))
        }
        Instruction::CapPerms { rd, base, perms_reg } => {
            Ok(enc32(1 | (0x2B << 2) | ((rd.0 as u32) << 8) | ((base.0 as u32) << 13) | ((perms_reg.0 as u32) << 18)))
        }
        Instruction::CapQuery { kind, rd, base } => {
            Ok(enc32(1 | (0x2C << 2) | ((rd.0 as u32) << 8) | ((base.0 as u32) << 13) | ((*kind as u32) << 18)))
        }
        Instruction::StackAlloc { rd, bits_reg } => {
            Ok(enc32(1 | (0x2D << 2) | ((rd.0 as u32) << 8) | ((bits_reg.0 as u32) << 13)))
        }
        Instruction::HeapAlloc { rd, bits_reg } => {
            Ok(enc32(1 | (0x2E << 2) | ((rd.0 as u32) << 8) | ((bits_reg.0 as u32) << 13)))
        }
        Instruction::HeapFree { cap } => Ok(enc32(1 | (0x2F << 2) | ((cap.0 as u32) << 8))),

        // Control flow & system (32-bit)
        Instruction::BranchM { offset_bytes } => {
            let p = pack_parcel_offset("b.m offset", *offset_bytes as i64, 24)? as u32;
            Ok(enc32(1 | (0x30 << 2) | (p << 8)))
        }
        Instruction::BranchCondM { cond, offset_bytes } => {
            let p = pack_parcel_offset("bcc.m offset", *offset_bytes as i64, 20)? as u32;
            Ok(enc32(1 | (0x31 << 2) | ((*cond as u32) << 8) | (p << 12)))
        }
        Instruction::CallM { offset_bytes } => {
            let p = pack_parcel_offset("call.m offset", *offset_bytes as i64, 24)? as u32;
            Ok(enc32(1 | (0x32 << 2) | (p << 8)))
        }
        Instruction::CallR { target } => Ok(enc32(1 | (0x33 << 2) | ((target.0 as u32) << 8))),
        Instruction::Br { target } => Ok(enc32(1 | (0x34 << 2) | ((target.0 as u32) << 8))),
        Instruction::TailM { offset_bytes } => {
            let p = pack_parcel_offset("tail.m offset", *offset_bytes as i64, 24)? as u32;
            Ok(enc32(1 | (0x35 << 2) | (p << 8)))
        }
        Instruction::Enter { frame_bytes, saved_regs } => {
            if *saved_regs > 12 {
                return Err(IsaError::ImmediateOutOfRange {
                    field: "saved_regs",
                    value: *saved_regs as i128,
                    min: 0,
                    max: 12,
                });
            }
            Ok(enc32(1 | (0x36 << 2) | ((*frame_bytes as u32) << 8) | ((*saved_regs as u32) << 24)))
        }
        Instruction::Leave { frame_bytes, saved_regs } => {
            if *saved_regs > 12 {
                return Err(IsaError::ImmediateOutOfRange {
                    field: "saved_regs",
                    value: *saved_regs as i128,
                    min: 0,
                    max: 12,
                });
            }
            Ok(enc32(1 | (0x37 << 2) | ((*frame_bytes as u32) << 8) | ((*saved_regs as u32) << 24)))
        }
        Instruction::HostCall { id, flags } => {
            Ok(enc32(1 | (0x38 << 2) | ((*id as u32) << 8) | ((*flags as u32) << 24)))
        }
        Instruction::Trap { code } => Ok(enc32(1 | (0x39 << 2) | ((*code as u32) << 8))),
        Instruction::Cbz { rt, offset_bytes } => {
            let p = pack_parcel_offset("cbz offset", *offset_bytes as i64, 19)? as u32;
            Ok(enc32(1 | (0x3A << 2) | ((rt.0 as u32) << 8) | (p << 13)))
        }
        Instruction::Cbnz { rt, offset_bytes } => {
            let p = pack_parcel_offset("cbnz offset", *offset_bytes as i64, 19)? as u32;
            Ok(enc32(1 | (0x3B << 2) | ((rt.0 as u32) << 8) | (p << 13)))
        }
        Instruction::AdrM { rd, offset_bytes } => {
            let p = pack_parcel_offset("adr.m offset", *offset_bytes as i64, 19)? as u32;
            Ok(enc32(1 | (0x3C << 2) | ((rd.0 as u32) << 8) | (p << 13)))
        }

        // --- 48-bit class (tag 10) ---
        Instruction::BranchL { offset_bytes } => {
            let p = pack_parcel_offset("b.l offset", *offset_bytes as i64, 32)?;
            Ok(enc48(2 | (0x00 << 2) | (p << 16)))
        }
        Instruction::BranchCondL { cond, offset_bytes } => {
            let p = pack_parcel_offset("bcc.l offset", *offset_bytes as i64, 32)?;
            Ok(enc48(2 | (0x01 << 2) | ((*cond as u64) << 8) | (p << 16)))
        }
        Instruction::CallL { offset_bytes } => {
            let p = pack_parcel_offset("call.l offset", *offset_bytes as i64, 32)?;
            Ok(enc48(2 | (0x02 << 2) | (p << 16)))
        }
        Instruction::TailL { offset_bytes } => {
            let p = pack_parcel_offset("tail.l offset", *offset_bytes as i64, 32)?;
            Ok(enc48(2 | (0x03 << 2) | (p << 16)))
        }
        Instruction::Movi32 { rd, sext, imm32 } => {
            let v = 2u64
                | (0x04 << 2)
                | ((rd.0 as u64) << 8)
                | ((*sext as u64) << 13)
                | ((*imm32 as u64) << 16);
            Ok(enc48(v))
        }
        Instruction::AdrL { rd, offset_bytes } => {
            let p = pack_parcel_offset("adr.l offset", *offset_bytes as i64, 32)?;
            Ok(enc48(2 | (0x05 << 2) | ((rd.0 as u64) << 8) | (p << 16)))
        }
        Instruction::LdBitL { rt, base, width, bit_off } => {
            let imm21 = pack_signed("ldbit.l off", *bit_off as i64, 21)?;
            let v = 2u64
                | (0x06 << 2)
                | ((rt.0 as u64) << 8)
                | ((base.0 as u64) << 16)
                | ((width.m1() as u64) << 21)
                | (imm21 << 27);
            Ok(enc48(v))
        }
        Instruction::StBitL { rt, base, width, bit_off } => {
            let imm21 = pack_signed("stbit.l off", *bit_off as i64, 21)?;
            let v = 2u64
                | (0x07 << 2)
                | ((rt.0 as u64) << 8)
                | ((base.0 as u64) << 16)
                | ((width.m1() as u64) << 21)
                | (imm21 << 27);
            Ok(enc48(v))
        }

        // --- 64-bit class (tag 11) ---
        Instruction::Movi48 { rd, sext, imm48 } => {
            if *imm48 >= (1u64 << 48) {
                return Err(IsaError::ImmediateOutOfRange {
                    field: "movi48 imm48",
                    value: *imm48 as i128,
                    min: 0,
                    max: ((1i128 << 48) - 1),
                });
            }
            let v = 3u64
                | (0x00 << 2)
                | ((rd.0 as u64) << 8)
                | ((*sext as u64) << 13)
                | (*imm48 << 16);
            Ok(enc64(v))
        }
        Instruction::AdrpX { rd, offset_bytes } => {
            let p = pack_parcel_offset("adrp.x offset", *offset_bytes, 48)?;
            let v = 3u64 | (0x01 << 2) | ((rd.0 as u64) << 8) | (p << 16);
            Ok(enc64(v))
        }
        Instruction::BitSliceCopy { dst_cap, src_cap, bits_reg } => {
            let v = 3u64
                | (0x02 << 2)
                | ((dst_cap.0 as u64) << 8)
                | ((src_cap.0 as u64) << 13)
                | ((bits_reg.0 as u64) << 18);
            Ok(enc64(v))
        }
        Instruction::CapModeSet { unchecked } => {
            let v = 3u64 | (0x03 << 2) | ((*unchecked as u64) << 8);
            Ok(enc64(v))
        }
    }
}

fn pack_u8(field: &'static str, imm: i16) -> Result<u32, IsaError> {
    if !(0..=255).contains(&imm) {
        Err(IsaError::ImmediateOutOfRange { field, value: imm as i128, min: 0, max: 255 })
    } else {
        Ok(imm as u32)
    }
}

fn enc16(v: u16) -> EncodedInstr {
    EncodedInstr { bytes: v.to_le_bytes().to_vec(), width: ParcelWidth::W16 }
}

fn enc16_r2(op4: u16, ra: u8, rb: u8) -> EncodedInstr {
    enc16((op4 << 2) | ((ra as u16) << 6) | ((rb as u16) << 11))
}

fn enc32(v: u32) -> EncodedInstr {
    EncodedInstr { bytes: v.to_le_bytes().to_vec(), width: ParcelWidth::W32 }
}

fn enc48(v: u64) -> EncodedInstr {
    EncodedInstr { bytes: v.to_le_bytes()[..6].to_vec(), width: ParcelWidth::W48 }
}

fn enc64(v: u64) -> EncodedInstr {
    EncodedInstr { bytes: v.to_le_bytes().to_vec(), width: ParcelWidth::W64 }
}

fn enc_mem_bit(op6: u32, rt: u8, base: u8, w_m1: u8, bit_off: i8) -> EncodedInstr {
    let imm8 = (bit_off as u8) as u32;
    enc32(1 | (op6 << 2) | ((rt as u32) << 8) | ((base as u32) << 13) | ((w_m1 as u32) << 18) | (imm8 << 24))
}

fn enc_mem_idx(
    op6: u32,
    rt: u8,
    base: u8,
    idx: u8,
    w_m1: u8,
    scale_log2: u8,
) -> Result<EncodedInstr, IsaError> {
    if scale_log2 > 6 {
        return Err(IsaError::ImmediateOutOfRange {
            field: "scale_log2",
            value: scale_log2 as i128,
            min: 0,
            max: 6,
        });
    }
    Ok(enc32(
        1 | (op6 << 2)
            | ((rt as u32) << 8)
            | ((base as u32) << 13)
            | ((idx as u32) << 18)
            | ((w_m1 as u32) << 23)
            | ((scale_log2 as u32) << 29),
    ))
}
