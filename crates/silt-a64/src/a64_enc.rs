//! Original AArch64 (A64) 32-bit instruction encoder and emission buffer.

use silt_isa::Cond;

/// AArch64 general-purpose register index (0..=30, plus 31 = SP or XZR depending on instruction).
pub type A64Reg = u8;

pub const X0: A64Reg = 0;
pub const X1: A64Reg = 1;
pub const X2: A64Reg = 2;
pub const X3: A64Reg = 3;
pub const X8: A64Reg = 8;
pub const X16: A64Reg = 16;
pub const X17: A64Reg = 17;
pub const X19: A64Reg = 19;
pub const X20: A64Reg = 20;
pub const X28: A64Reg = 28;
pub const X29_FP: A64Reg = 29;
pub const X30_LR: A64Reg = 30;
pub const XZR_SP: A64Reg = 31;

/// Maps Silt Cond to ARMv8 A64 4-bit condition code.
pub const fn a64_cond(c: Cond) -> u8 {
    match c {
        Cond::Eq => 0x0,
        Cond::Ne => 0x1,
        Cond::Cs => 0x2,
        Cond::Cc => 0x3,
        Cond::Mi => 0x4,
        Cond::Pl => 0x5,
        Cond::Vs => 0x6,
        Cond::Vc => 0x7,
        Cond::Hi => 0x8,
        Cond::Ls => 0x9,
        Cond::Ge => 0xA,
        Cond::Lt => 0xB,
        Cond::Gt => 0xC,
        Cond::Le => 0xD,
        Cond::Al => 0xE,
        Cond::Nv => 0xF,
    }
}

#[derive(Debug, Default, Clone)]
pub struct A64Assembler {
    pub code: Vec<u8>,
}

impl A64Assembler {
    pub fn new() -> Self {
        Self { code: Vec::new() }
    }

    #[inline]
    pub fn pos(&self) -> usize {
        self.code.len()
    }

    #[inline]
    pub fn emit(&mut self, insn: u32) -> usize {
        let off = self.code.len();
        self.code.extend_from_slice(&insn.to_le_bytes());
        off
    }

    pub fn patch_u32(&mut self, offset: usize, insn: u32) {
        self.code[offset..offset + 4].copy_from_slice(&insn.to_le_bytes());
    }

    pub fn nop(&mut self) -> usize {
        self.emit(0xd503_201f)
    }

    pub fn svc(&mut self, imm16: u16) -> usize {
        self.emit(0xd400_0001 | ((imm16 as u32) << 5))
    }

    pub fn brk(&mut self, imm16: u16) -> usize {
        self.emit(0xd420_0000 | ((imm16 as u32) << 5))
    }

    pub fn ret(&mut self, rn: A64Reg) -> usize {
        self.emit(0xd65f_0000 | (((rn & 31) as u32) << 5))
    }

    pub fn br(&mut self, rn: A64Reg) -> usize {
        self.emit(0xd61f_0000 | (((rn & 31) as u32) << 5))
    }

    pub fn blr(&mut self, rn: A64Reg) -> usize {
        self.emit(0xd63f_0000 | (((rn & 31) as u32) << 5))
    }

    pub fn b_off(&mut self, byte_delta: i32) -> usize {
        let imm26 = ((byte_delta >> 2) as u32) & 0x03ff_ffff;
        self.emit(0x1400_0000 | imm26)
    }

    pub fn bl_off(&mut self, byte_delta: i32) -> usize {
        let imm26 = ((byte_delta >> 2) as u32) & 0x03ff_ffff;
        self.emit(0x9400_0000 | imm26)
    }

    pub fn b_cond_off(&mut self, cond: u8, byte_delta: i32) -> usize {
        let imm19 = ((byte_delta >> 2) as u32) & 0x7ffff;
        self.emit(0x5400_0000 | (imm19 << 5) | ((cond & 15) as u32))
    }

    pub fn cbz(&mut self, rt: A64Reg, byte_delta: i32) -> usize {
        let imm19 = ((byte_delta >> 2) as u32) & 0x7ffff;
        self.emit(0xb400_0000 | (imm19 << 5) | ((rt & 31) as u32))
    }

    pub fn cbnz(&mut self, rt: A64Reg, byte_delta: i32) -> usize {
        let imm19 = ((byte_delta >> 2) as u32) & 0x7ffff;
        self.emit(0xb500_0000 | (imm19 << 5) | ((rt & 31) as u32))
    }

    pub fn tbz(&mut self, rt: A64Reg, bit: u8, byte_delta: i32) -> usize {
        let b5 = ((bit >> 5) & 1) as u32;
        let b40 = (bit & 31) as u32;
        let imm14 = ((byte_delta >> 2) as u32) & 0x3fff;
        self.emit(0x3600_0000 | (b5 << 31) | (b40 << 19) | (imm14 << 5) | ((rt & 31) as u32))
    }

    pub fn tbnz(&mut self, rt: A64Reg, bit: u8, byte_delta: i32) -> usize {
        let b5 = ((bit >> 5) & 1) as u32;
        let b40 = (bit & 31) as u32;
        let imm14 = ((byte_delta >> 2) as u32) & 0x3fff;
        self.emit(0x3700_0000 | (b5 << 31) | (b40 << 19) | (imm14 << 5) | ((rt & 31) as u32))
    }

    pub fn adr(&mut self, rd: A64Reg, byte_delta: i32) -> usize {
        let immlo = (byte_delta as u32) & 3;
        let immhi = ((byte_delta >> 2) as u32) & 0x7ffff;
        self.emit(0x1000_0000 | (immlo << 29) | (immhi << 5) | ((rd & 31) as u32))
    }

    pub fn adrp(&mut self, rd: A64Reg, page_delta: i32) -> usize {
        let immlo = (page_delta as u32) & 3;
        let immhi = ((page_delta >> 2) as u32) & 0x7ffff;
        self.emit(0x9000_0000 | (immlo << 29) | (immhi << 5) | ((rd & 31) as u32))
    }

    pub fn movz(&mut self, rd: A64Reg, imm16: u16, hw: u8) -> usize {
        self.emit(0xd280_0000 | (((hw & 3) as u32) << 21) | ((imm16 as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn movk(&mut self, rd: A64Reg, imm16: u16, hw: u8) -> usize {
        self.emit(0xf280_0000 | (((hw & 3) as u32) << 21) | ((imm16 as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn movn(&mut self, rd: A64Reg, imm16: u16, hw: u8) -> usize {
        self.emit(0x9280_0000 | (((hw & 3) as u32) << 21) | ((imm16 as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn mov_imm64(&mut self, rd: A64Reg, val: u64) {
        if val <= 0xFFFF {
            self.movz(rd, val as u16, 0);
            return;
        }
        let inv = !val;
        if inv <= 0xFFFF {
            self.movn(rd, inv as u16, 0);
            return;
        }
        let mut first = true;
        for hw in 0..4u8 {
            let chunk = ((val >> (hw * 16)) & 0xFFFF) as u16;
            if chunk != 0 || (hw == 0 && val == 0) {
                if first {
                    self.movz(rd, chunk, hw);
                    first = false;
                } else {
                    self.movk(rd, chunk, hw);
                }
            }
        }
        if first {
            self.movz(rd, 0, 0);
        }
    }

    pub fn mov_reg(&mut self, rd: A64Reg, rm: A64Reg) -> usize {
        self.orr_reg(rd, XZR_SP, rm)
    }

    pub fn mov_sp(&mut self, rd: A64Reg, rn: A64Reg) -> usize {
        self.add_imm(rd, rn, 0, false)
    }

    pub fn add_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x8b00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn adds_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xab00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn sub_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xcb00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn subs_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xeb00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn cmp_reg(&mut self, rn: A64Reg, rm: A64Reg) -> usize {
        self.subs_reg(XZR_SP, rn, rm)
    }

    pub fn adc_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9a00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn sbc_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xda00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn add_imm(&mut self, rd: A64Reg, rn: A64Reg, imm12: u16, shift12: bool) -> usize {
        let sh = if shift12 { 1u32 << 22 } else { 0 };
        self.emit(0x9100_0000 | sh | (((imm12 & 0xfff) as u32) << 10) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn sub_imm(&mut self, rd: A64Reg, rn: A64Reg, imm12: u16, shift12: bool) -> usize {
        let sh = if shift12 { 1u32 << 22 } else { 0 };
        self.emit(0xd100_0000 | sh | (((imm12 & 0xfff) as u32) << 10) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn cmp_imm(&mut self, rn: A64Reg, imm12: u16) -> usize {
        self.emit(0xf100_0000 | (((imm12 & 0xfff) as u32) << 10) | (((rn & 31) as u32) << 5) | (XZR_SP as u32))
    }

    pub fn and_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x8a00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn ands_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xea00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn orr_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xaa00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn mvn_reg(&mut self, rd: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xaa20_0000 | (((rm & 31) as u32) << 16) | ((XZR_SP as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn eor_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xca00_0000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn mul_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9b00_7c00 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn msub_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg, ra: A64Reg) -> usize {
        self.emit(0x9b00_8000 | (((rm & 31) as u32) << 16) | (((ra & 31) as u32) << 10) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn udiv_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9ac0_0800 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn sdiv_reg(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9ac0_0c00 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn lslv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9ac0_2000 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn lsrv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9ac0_2400 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn asrv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9ac0_2800 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn rorv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9ac0_2c00 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn clz(&mut self, rd: A64Reg, rn: A64Reg) -> usize {
        self.emit(0xdac0_1000 | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn rbit(&mut self, rd: A64Reg, rn: A64Reg) -> usize {
        self.emit(0xdac0_0000 | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn rev64(&mut self, rd: A64Reg, rn: A64Reg) -> usize {
        self.emit(0xdac0_0c00 | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn lsl_imm(&mut self, rd: A64Reg, rn: A64Reg, shift: u8) -> usize {
        let s = shift & 63;
        if s == 0 {
            return self.mov_reg(rd, rn);
        }
        let immr = ((64 - s) & 63) as u32;
        let imms = (63 - s) as u32;
        self.emit(0xd340_0000 | (immr << 16) | (imms << 10) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn lsr_imm(&mut self, rd: A64Reg, rn: A64Reg, shift: u8) -> usize {
        let s = (shift & 63) as u32;
        self.emit(0xd340_fc00 | (s << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn asr_imm(&mut self, rd: A64Reg, rn: A64Reg, shift: u8) -> usize {
        let s = (shift & 63) as u32;
        self.emit(0x9340_fc00 | (s << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn ubfx(&mut self, rd: A64Reg, rn: A64Reg, lsb: u8, width: u8) -> usize {
        let immr = (lsb & 63) as u32;
        let imms = ((lsb + width - 1) & 63) as u32;
        self.emit(0xd340_0000 | (immr << 16) | (imms << 10) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn sbfx(&mut self, rd: A64Reg, rn: A64Reg, lsb: u8, width: u8) -> usize {
        let immr = (lsb & 63) as u32;
        let imms = ((lsb + width - 1) & 63) as u32;
        self.emit(0x9340_0000 | (immr << 16) | (imms << 10) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn bfi(&mut self, rd: A64Reg, rn: A64Reg, lsb: u8, width: u8) -> usize {
        let immr = ((64 - (lsb & 63)) & 63) as u32;
        let imms = ((width - 1) & 63) as u32;
        self.emit(0xb340_0000 | (immr << 16) | (imms << 10) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn csel(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg, cond: u8) -> usize {
        self.emit(0x9a80_0000 | (((rm & 31) as u32) << 16) | (((cond & 15) as u32) << 12) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn csinv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg, cond: u8) -> usize {
        self.emit(0xda80_0000 | (((rm & 31) as u32) << 16) | (((cond & 15) as u32) << 12) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn cset(&mut self, rd: A64Reg, cond: u8) -> usize {
        let inv_cond = (cond ^ 1) & 15;
        self.emit(0x9a9f_07e0 | ((inv_cond as u32) << 12) | ((rd & 31) as u32))
    }

    pub fn umulh(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9bc0_7c00 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn smulh(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x9b40_7c00 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rd & 31) as u32))
    }

    pub fn msr_nzcv(&mut self, rt: A64Reg) -> usize {
        self.emit(0xd51b_4200 | ((rt & 31) as u32))
    }

    pub fn ldr_u64_imm(&mut self, rt: A64Reg, rn: A64Reg, uimm_bytes: u16) -> usize {
        let imm12 = ((uimm_bytes >> 3) & 0xfff) as u32;
        self.emit(0xf940_0000 | (imm12 << 10) | (((rn & 31) as u32) << 5) | ((rt & 31) as u32))
    }

    pub fn str_u64_imm(&mut self, rt: A64Reg, rn: A64Reg, uimm_bytes: u16) -> usize {
        let imm12 = ((uimm_bytes >> 3) & 0xfff) as u32;
        self.emit(0xf900_0000 | (imm12 << 10) | (((rn & 31) as u32) << 5) | ((rt & 31) as u32))
    }

    pub fn ldr_u32_imm(&mut self, wt: A64Reg, rn: A64Reg, uimm_bytes: u16) -> usize {
        let imm12 = ((uimm_bytes >> 2) & 0xfff) as u32;
        self.emit(0xb940_0000 | (imm12 << 10) | (((rn & 31) as u32) << 5) | ((wt & 31) as u32))
    }

    pub fn str_u32_imm(&mut self, wt: A64Reg, rn: A64Reg, uimm_bytes: u16) -> usize {
        let imm12 = ((uimm_bytes >> 2) & 0xfff) as u32;
        self.emit(0xb900_0000 | (imm12 << 10) | (((rn & 31) as u32) << 5) | ((wt & 31) as u32))
    }

    pub fn ldr_u64_reg(&mut self, rt: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xf860_6800 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rt & 31) as u32))
    }

    pub fn str_u64_reg(&mut self, rt: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0xf820_6800 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rt & 31) as u32))
    }

    pub fn ldrb_reg(&mut self, rt: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x3860_6800 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rt & 31) as u32))
    }

    pub fn strb_reg(&mut self, rt: A64Reg, rn: A64Reg, rm: A64Reg) -> usize {
        self.emit(0x3820_6800 | (((rm & 31) as u32) << 16) | (((rn & 31) as u32) << 5) | ((rt & 31) as u32))
    }

    pub fn ldp_post(&mut self, rt1: A64Reg, rt2: A64Reg, rn: A64Reg, imm_bytes: i16) -> usize {
        let imm7 = (((imm_bytes >> 3) as u32) & 0x7f) << 15;
        self.emit(0xa8c0_0000 | imm7 | (((rt2 & 31) as u32) << 10) | (((rn & 31) as u32) << 5) | ((rt1 & 31) as u32))
    }

    pub fn stp_pre(&mut self, rt1: A64Reg, rt2: A64Reg, rn: A64Reg, imm_bytes: i16) -> usize {
        let imm7 = (((imm_bytes >> 3) as u32) & 0x7f) << 15;
        self.emit(0xa980_0000 | imm7 | (((rt2 & 31) as u32) << 10) | (((rn & 31) as u32) << 5) | ((rt1 & 31) as u32))
    }
}
