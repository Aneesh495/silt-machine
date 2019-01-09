//! Closed Silt-1 opcode specification table, formal small-step rules, and canonical hex fixtures.

use crate::arith::AluOp;
use crate::decode::decode;
use crate::encode::encode;
use crate::instr::{AluImmOp, Instruction, ShiftImmKind};
use crate::{ArithVariant, BitOpKind, CapQueryKind, CmpOp, Cond, ParcelWidth, Reg, Width};

/// Specification entry for one Silt-1 instruction form.
#[derive(Debug, Clone)]
pub struct OpcodeSpec {
    pub id: &'static str,
    pub family: &'static str,
    pub width: ParcelWidth,
    pub opcode_tag: u8,
    pub layout: &'static str,
    pub small_step_rule: &'static str,
    pub canonical_instr: Instruction,
    pub canonical_hex: &'static str,
}

/// Returns the closed Silt-1 specification table with canonical hex fixtures for every opcode.
pub fn opcode_spec_table() -> Vec<OpcodeSpec> {
    let r1 = Reg(1);
    let r2 = Reg(2);
    let r3 = Reg(3);
    vec![
        // 16-bit compact family
        spec("nop", "compact", ParcelWidth::W16, 0x0, "[15:6]=0, [5:2]=0, [1:0]=00", "PC <- PC + 2", Instruction::Nop, "00 00"),
        spec("ret", "compact", ParcelWidth::W16, 0x1, "[15:6]=0, [5:2]=1, [1:0]=00", "PC <- LR; validate code boundary", Instruction::Ret, "04 00"),
        spec("halt", "compact", ParcelWidth::W16, 0x2, "[15:6]=0, [5:2]=2, [1:0]=00", "State <- Halted(r0)", Instruction::Halt, "08 00"),
        spec("trap.s", "compact", ParcelWidth::W16, 0x3, "[15:6]=code10, [5:2]=3, [1:0]=00", "Trap(ExplicitTrap(code10))", Instruction::TrapS { code: 7 }, "cc 01"),
        spec("mov.s", "compact", ParcelWidth::W16, 0x4, "[15:11]=rs, [10:6]=rd, [5:2]=4, [1:0]=00", "R[rd] <- R[rs]", Instruction::MovS { rd: r1, rs: r2 }, "50 10"),
        spec("ldi.s", "compact", ParcelWidth::W16, 0x5, "[15:11]=simm5, [10:6]=rd, [5:2]=5, [1:0]=00", "R[rd] <- sext5(simm5)", Instruction::LdiS { rd: r1, imm: -3 }, "54 e8"),
        spec("add.s", "compact", ParcelWidth::W16, 0x6, "[15:11]=rs, [10:6]=rd, [5:2]=6, [1:0]=00", "R[rd] <- wrap64(R[rd] + R[rs])", Instruction::AddS { rd: r1, rs: r2 }, "58 10"),
        spec("sub.s", "compact", ParcelWidth::W16, 0x7, "[15:11]=rs, [10:6]=rd, [5:2]=7, [1:0]=00", "R[rd] <- wrap64(R[rd] - R[rs])", Instruction::SubS { rd: r1, rs: r2 }, "5c 10"),
        spec("addi.s", "compact", ParcelWidth::W16, 0x8, "[15:11]=simm5, [10:6]=rd, [5:2]=8, [1:0]=00", "R[rd] <- wrap64(R[rd] + sext5(simm5))", Instruction::AddiS { rd: r1, imm: 5 }, "60 28"),
        spec("cmp.s", "compact", ParcelWidth::W16, 0x9, "[15:11]=rb, [10:6]=ra, [5:2]=9, [1:0]=00", "FLAGS <- cmp64(R[ra], R[rb])", Instruction::CmpS { ra: r1, rb: r2 }, "64 10"),
        spec("and.s", "compact", ParcelWidth::W16, 0xA, "[15:11]=rs, [10:6]=rd, [5:2]=10, [1:0]=00", "R[rd] <- R[rd] & R[rs]", Instruction::AndS { rd: r1, rs: r2 }, "68 10"),
        spec("orr.s", "compact", ParcelWidth::W16, 0xB, "[15:11]=rs, [10:6]=rd, [5:2]=11, [1:0]=00", "R[rd] <- R[rd] | R[rs]", Instruction::OrrS { rd: r1, rs: r2 }, "6c 10"),
        spec("eor.s", "compact", ParcelWidth::W16, 0xC, "[15:11]=rs, [10:6]=rd, [5:2]=12, [1:0]=00", "R[rd] <- R[rd] ^ R[rs]", Instruction::EorS { rd: r1, rs: r2 }, "70 10"),
        spec("b.s", "compact", ParcelWidth::W16, 0xD, "[15:6]=simm10, [5:2]=13, [1:0]=00", "PC <- PC + 2*sext10(simm10)", Instruction::BranchS { offset_bytes: 8 }, "34 01"),
        spec("bcc.s", "compact", ParcelWidth::W16, 0xE, "[15:10]=simm6, [9:6]=cond4, [5:2]=14, [1:0]=00", "if cond(FLAGS) PC <- PC + 2*sext6(simm6) else PC+2", Instruction::BranchCondS { cond: Cond::Eq, offset_bytes: 4 }, "38 08"),
        spec("push.s", "compact", ParcelWidth::W16, 0xF, "[15]=0, [14:11]=0, [10:6]=rs, [5:2]=15, [1:0]=00", "SP.off -= 64; stbit.w64 R[rs], [SP]", Instruction::PushS { rs: r1 }, "7c 00"),
        spec("pop.s", "compact", ParcelWidth::W16, 0xF, "[15]=1, [14:11]=0, [10:6]=rd, [5:2]=15, [1:0]=00", "R[rd] <- ldbit.u.w64 [SP]; SP.off += 64", Instruction::PopS { rd: r1 }, "7c 80"),

        // 32-bit ALU family
        spec("add", "alu3", ParcelWidth::W32, 0x00, "[31:29]=var, [28:23]=w_m1, [22:18]=rb, [17:13]=ra, [12:8]=rd, [7:2]=0x00, [1:0]=01", "R[rd],FLAGS? <- add_W(R[ra], R[rb], var)", Instruction::Alu { op: AluOp::Add, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "01 41 8c 0f"),
        spec("sub", "alu3", ParcelWidth::W32, 0x01, "FmtR3W", "R[rd],FLAGS? <- sub_W(R[ra], R[rb], var)", Instruction::Alu { op: AluOp::Sub, width: Width::W16, variant: ArithVariant::FlagsWrap, rd: r1, ra: r2, rb: r3 }, "05 41 8c a7"),
        spec("adc", "alu3", ParcelWidth::W32, 0x02, "FmtR3W", "R[rd],FLAGS? <- add_W(R[ra], R[rb], C)", Instruction::Alu { op: AluOp::Adc, width: Width::W64, variant: ArithVariant::FlagsWrap, rd: r1, ra: r2, rb: r3 }, "09 41 8c bf"),
        spec("sbc", "alu3", ParcelWidth::W32, 0x03, "FmtR3W", "R[rd],FLAGS? <- sub_W(R[ra], R[rb], borrow)", Instruction::Alu { op: AluOp::Sbc, width: Width::W64, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "0d 41 8c 1f"),
        spec("mul", "alu3", ParcelWidth::W32, 0x04, "FmtR3W", "R[rd],FLAGS? <- mul_W(R[ra], R[rb], var)", Instruction::Alu { op: AluOp::Mul, width: Width::W8, variant: ArithVariant::SatU, rd: r1, ra: r2, rb: r3 }, "11 41 8c 23"),
        spec("udiv", "alu3", ParcelWidth::W32, 0x05, "FmtR3W", "R[rd] <- udiv_W(R[ra], R[rb]) or trap0", Instruction::Alu { op: AluOp::Udiv, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "15 41 8c 0f"),
        spec("sdiv", "alu3", ParcelWidth::W32, 0x06, "FmtR3W", "R[rd] <- sdiv_W(R[ra], R[rb]) or trap", Instruction::Alu { op: AluOp::Sdiv, width: Width::W32, variant: ArithVariant::TrapS, rd: r1, ra: r2, rb: r3 }, "19 41 8c 8f"),
        spec("urem", "alu3", ParcelWidth::W32, 0x07, "FmtR3W", "R[rd] <- urem_W(R[ra], R[rb])", Instruction::Alu { op: AluOp::Urem, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "1d 41 8c 0f"),
        spec("srem", "alu3", ParcelWidth::W32, 0x08, "FmtR3W", "R[rd] <- srem_W(R[ra], R[rb])", Instruction::Alu { op: AluOp::Srem, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "21 41 8c 0f"),
        spec("and", "alu3", ParcelWidth::W32, 0x09, "FmtR3W", "R[rd] <- (R[ra] & R[rb]) & mask(W)", Instruction::Alu { op: AluOp::And, width: Width::new(13).unwrap(), variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "25 41 0c 06"),
        spec("orr", "alu3", ParcelWidth::W32, 0x0A, "FmtR3W", "R[rd] <- (R[ra] | R[rb]) & mask(W)", Instruction::Alu { op: AluOp::Orr, width: Width::W64, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "29 41 8c 1f"),
        spec("eor", "alu3", ParcelWidth::W32, 0x0B, "FmtR3W", "R[rd] <- (R[ra] ^ R[rb]) & mask(W)", Instruction::Alu { op: AluOp::Eor, width: Width::W64, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "2d 41 8c 1f"),
        spec("shl", "alu3", ParcelWidth::W32, 0x0C, "FmtR3W", "R[rd] <- shl_W(R[ra], R[rb])", Instruction::Alu { op: AluOp::Shl, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "31 41 8c 0f"),
        spec("shr", "alu3", ParcelWidth::W32, 0x0D, "FmtR3W", "R[rd] <- shr_W(R[ra], R[rb])", Instruction::Alu { op: AluOp::Shr, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "35 41 8c 0f"),
        spec("sar", "alu3", ParcelWidth::W32, 0x0E, "FmtR3W", "R[rd] <- sar_W(R[ra], R[rb])", Instruction::Alu { op: AluOp::Sar, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "39 41 8c 0f"),
        spec("rol", "alu3", ParcelWidth::W32, 0x0F, "FmtR3W var=0", "R[rd] <- rotl_W(R[ra], R[rb])", Instruction::Alu { op: AluOp::Rol, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "3d 41 8c 0f"),
        spec("ror", "alu3", ParcelWidth::W32, 0x0F, "FmtR3W var=1", "R[rd] <- rotr_W(R[ra], R[rb])", Instruction::Alu { op: AluOp::Ror, width: Width::W32, variant: ArithVariant::Wrap, rd: r1, ra: r2, rb: r3 }, "3d 41 8c 2f"),

        // 32-bit Immediate ALU & Shifts
        spec("addi", "alui", ParcelWidth::W32, 0x10, "FmtR2WI", "R[rd] <- wrap_W(R[ra] + sext8(imm8))", Instruction::AluImm { op: AluImmOp::Addi, width: Width::W64, rd: r1, ra: r2, imm: 10 }, "41 41 fc 0a"),
        spec("subi", "alui", ParcelWidth::W32, 0x11, "FmtR2WI", "R[rd] <- wrap_W(R[ra] - sext8(imm8))", Instruction::AluImm { op: AluImmOp::Subi, width: Width::W64, rd: r1, ra: r2, imm: 4 }, "45 41 fc 04"),
        spec("andi", "alui", ParcelWidth::W32, 0x12, "FmtR2WI", "R[rd] <- (R[ra] & uimm8) & mask(W)", Instruction::AluImm { op: AluImmOp::Andi, width: Width::W64, rd: r1, ra: r2, imm: 0xff }, "49 41 fc ff"),
        spec("orri", "alui", ParcelWidth::W32, 0x13, "FmtR2WI", "R[rd] <- (R[ra] | uimm8) & mask(W)", Instruction::AluImm { op: AluImmOp::Orri, width: Width::W64, rd: r1, ra: r2, imm: 1 }, "4d 41 fc 01"),
        spec("eori", "alui", ParcelWidth::W32, 0x14, "FmtR2WI", "R[rd] <- (R[ra] ^ uimm8) & mask(W)", Instruction::AluImm { op: AluImmOp::Eori, width: Width::W64, rd: r1, ra: r2, imm: 3 }, "51 41 fc 03"),
        spec("cmpi", "alui", ParcelWidth::W32, 0x15, "FmtR2WI rd=zr", "FLAGS <- cmp_W(R[ra], sext8(imm8))", Instruction::AluImm { op: AluImmOp::Cmpi, width: Width::W64, rd: Reg::ZR, ra: r1, imm: 0 }, "55 3f fc 00"),
        spec("shli", "shifti", ParcelWidth::W32, 0x16, "FmtR2WI", "R[rd] <- shl_W(R[ra], shift6)", Instruction::ShiftImm { kind: ShiftImmKind::Shl, width: Width::W64, rd: r1, ra: r2, shift: 3 }, "59 41 fc 03"),
        spec("shri", "shifti", ParcelWidth::W32, 0x17, "FmtR2WI arith=0", "R[rd] <- shr_W(R[ra], shift6)", Instruction::ShiftImm { kind: ShiftImmKind::Shr, width: Width::W64, rd: r1, ra: r2, shift: 3 }, "5d 41 fc 03"),
        spec("sari", "shifti", ParcelWidth::W32, 0x17, "FmtR2WI arith=1", "R[rd] <- sar_W(R[ra], shift6)", Instruction::ShiftImm { kind: ShiftImmKind::Sar, width: Width::W64, rd: r1, ra: r2, shift: 3 }, "5d 41 fc 43"),

        // Unary, Compare, Select, Movi16, Bitfields, Flags
        spec("bitop", "unary", ParcelWidth::W32, 0x18, "[27:24]=subop, [23:18]=w_m1", "R[rd] <- bitop_W(R[ra])", Instruction::BitOp { op: BitOpKind::Popcnt, width: Width::W64, rd: r1, ra: r2 }, "61 41 fc 06"),
        spec("cmp", "cmp", ParcelWidth::W32, 0x19, "[28:23]=w_m1, [22:18]=rb, [17:13]=ra, [12:8]=subop", "FLAGS <- cmpop_W(R[ra], R[rb])", Instruction::Cmp { op: CmpOp::Cmp, width: Width::W64, ra: r1, rb: r2 }, "65 20 88 1f"),
        spec("csel", "select", ParcelWidth::W32, 0x1A, "[26:23]=cond4, [22:18]=rb, [17:13]=ra, [12:8]=rd", "R[rd] <- cond(FLAGS) ? R[ra] : R[rb]", Instruction::Csel { cond: Cond::Eq, rd: r1, ra: r2, rb: r3 }, "69 41 0c 00"),
        spec("movi16", "imm16", ParcelWidth::W32, 0x1B, "[31:16]=imm16, [15]=keep, [14:13]=hw, [12:8]=rd", "R[rd] <- movz/movk(imm16 << hw*16)", Instruction::Movi16 { rd: r1, hw: 0, keep: false, imm16: 0x1234 }, "6d 01 34 12"),
        spec("bextu", "bitfield", ParcelWidth::W32, 0x1C, "[29:24]=w_m1, [23:18]=lsb, [17:13]=ra, [12:8]=rd", "R[rd] <- (R[ra] >> lsb) & mask(W)", Instruction::BextU { rd: r1, ra: r2, lsb: 5, width: Width::new(11).unwrap() }, "71 41 14 0a"),
        spec("bexts", "bitfield", ParcelWidth::W32, 0x1D, "FmtBitField", "R[rd] <- sext_W((R[ra] >> lsb) & mask(W))", Instruction::BextS { rd: r1, ra: r2, lsb: 5, width: Width::new(11).unwrap() }, "75 41 14 0a"),
        spec("bins", "bitfield", ParcelWidth::W32, 0x1E, "FmtBitField", "R[rd][lsb+W-1:lsb] <- R[ra][W-1:0]", Instruction::Bins { rd: r1, ra: r2, lsb: 5, width: Width::new(11).unwrap() }, "79 41 14 0a"),
        spec("flags", "flags", ParcelWidth::W32, 0x1F, "[21:18]=cond, [17:13]=reg, [12:8]=subop", "Read/Write/Predicate FLAGS", Instruction::SetCc { rd: r1, cond: Cond::Lt }, "7d 22 2c 00"),

        // Bit-addressable memory & capability operations
        spec("ldbit.u", "bitmem", ParcelWidth::W32, 0x20, "FmtMemBit", "R[rt] <- zext(mem_bits(R[base], off, W))", Instruction::LdBitU { rt: r1, base: r2, width: Width::new(13).unwrap(), bit_off: 5 }, "81 41 30 05"),
        spec("ldbit.s", "bitmem", ParcelWidth::W32, 0x21, "FmtMemBit", "R[rt] <- sext_W(mem_bits(R[base], off, W))", Instruction::LdBitS { rt: r1, base: r2, width: Width::new(13).unwrap(), bit_off: 5 }, "85 41 30 05"),
        spec("stbit", "bitmem", ParcelWidth::W32, 0x22, "FmtMemBit", "mem_bits(R[base], off, W) <- R[rt][W-1:0]", Instruction::StBit { rt: r1, base: r2, width: Width::new(13).unwrap(), bit_off: 5 }, "89 41 30 05"),
        spec("ldbit.ux", "bitmem", ParcelWidth::W32, 0x23, "FmtMemIdx", "R[rt] <- zext(mem_bits(R[base], R[idx]<<s, W))", Instruction::LdBitUX { rt: r1, base: r2, idx: r3, width: Width::W8, scale_log2: 3 }, "8d 41 8c 63"),
        spec("ldbit.sx", "bitmem", ParcelWidth::W32, 0x24, "FmtMemIdx", "R[rt] <- sext_W(mem_bits(R[base], R[idx]<<s, W))", Instruction::LdBitSX { rt: r1, base: r2, idx: r3, width: Width::W8, scale_log2: 3 }, "91 41 8c 63"),
        spec("stbit.x", "bitmem", ParcelWidth::W32, 0x25, "FmtMemIdx", "mem_bits(R[base], R[idx]<<s, W) <- R[rt][W-1:0]", Instruction::StBitX { rt: r1, base: r2, idx: r3, width: Width::W8, scale_log2: 3 }, "95 41 8c 63"),
        spec("ldcap", "cap", ParcelWidth::W32, 0x26, "FmtMemBit w=0", "R[rt] <- CapSlot(R[base], off)", Instruction::LdCap { rt: r1, base: r2, bit_off: 0 }, "99 41 00 00"),
        spec("stcap", "cap", ParcelWidth::W32, 0x27, "FmtMemBit w=0", "CapSlot(R[base], off) <- R[rt]", Instruction::StCap { rt: r1, base: r2, bit_off: 0 }, "9d 41 00 00"),
        spec("cap.off", "cap", ParcelWidth::W32, 0x28, "[22:18]=idx, [17:13]=base, [12:8]=rd", "R[rd] <- cap_offset(R[base], R[idx])", Instruction::CapOff { rd: r1, base: r2, idx: r3 }, "a1 41 0c 00"),
        spec("cap.offi", "cap", ParcelWidth::W32, 0x29, "FmtMemBit w=0", "R[rd] <- cap_offset(R[base], simm8)", Instruction::CapOffI { rd: r1, base: r2, bit_off: 16 }, "a5 41 00 10"),
        spec("cap.slice", "cap", ParcelWidth::W32, 0x2A, "[22:18]=len, [17:13]=base, [12:8]=rd", "R[rd] <- narrow_cap(R[base], R[len])", Instruction::CapSlice { rd: r1, base: r2, len_bits: r3 }, "a9 41 0c 00"),
        spec("cap.perms", "cap", ParcelWidth::W32, 0x2B, "[22:18]=mask, [17:13]=base, [12:8]=rd", "R[rd] <- attenuate_perms(R[base], R[mask])", Instruction::CapPerms { rd: r1, base: r2, perms_reg: r3 }, "ad 41 0c 00"),
        spec("cap.query", "cap", ParcelWidth::W32, 0x2C, "[21:18]=kind, [17:13]=base, [12:8]=rd", "R[rd] <- query(R[base], kind)", Instruction::CapQuery { kind: CapQueryKind::Len, rd: r1, base: r2 }, "b1 41 08 00"),
        spec("stack.alloc", "cap", ParcelWidth::W32, 0x2D, "[17:13]=bits_reg, [12:8]=rd", "R[rd] <- alloc_stack_bits(R[bits_reg])", Instruction::StackAlloc { rd: r1, bits_reg: r2 }, "b5 41 00 00"),
        spec("heap.alloc", "cap", ParcelWidth::W32, 0x2E, "[17:13]=bits_reg, [12:8]=rd", "R[rd] <- alloc_heap_bits(R[bits_reg])", Instruction::HeapAlloc { rd: r1, bits_reg: r2 }, "b9 41 00 00"),
        spec("heap.free", "cap", ParcelWidth::W32, 0x2F, "[12:8]=cap", "free_heap_region(R[cap]); bump gen", Instruction::HeapFree { cap: r1 }, "bd 01 00 00"),

        // Control flow & system (32-bit)
        spec("b.m", "branch", ParcelWidth::W32, 0x30, "[31:8]=simm24", "PC <- PC + 2*sext24(simm24)", Instruction::BranchM { offset_bytes: 16 }, "c1 08 00 00"),
        spec("bcc.m", "branch", ParcelWidth::W32, 0x31, "[31:12]=simm20, [11:8]=cond4", "if cond(FLAGS) PC <- PC + 2*sext20(simm20)", Instruction::BranchCondM { cond: Cond::Ne, offset_bytes: 16 }, "c5 81 00 00"),
        spec("call.m", "branch", ParcelWidth::W32, 0x32, "[31:8]=simm24", "LR <- PC + 4; PC <- PC + 2*sext24(simm24)", Instruction::CallM { offset_bytes: 32 }, "c9 10 00 00"),
        spec("callr", "branch", ParcelWidth::W32, 0x33, "[12:8]=target", "LR <- PC + 4; jump validated code boundary R[target]", Instruction::CallR { target: r1 }, "cd 01 00 00"),
        spec("br", "branch", ParcelWidth::W32, 0x34, "[12:8]=target", "jump validated code boundary R[target]", Instruction::Br { target: r1 }, "d1 01 00 00"),
        spec("tail.m", "branch", ParcelWidth::W32, 0x35, "[31:8]=simm24", "PC <- PC + 2*sext24(simm24)", Instruction::TailM { offset_bytes: 32 }, "d5 10 00 00"),
        spec("enter", "frame", ParcelWidth::W32, 0x36, "[31:24]=saved, [23:8]=frame_bytes", "push fp,lr + saved; push frame cap", Instruction::Enter { frame_bytes: 32, saved_regs: 2 }, "d9 20 00 02"),
        spec("leave", "frame", ParcelWidth::W32, 0x37, "[31:24]=saved, [23:8]=frame_bytes", "invalidate stack subcaps; pop saved + fp,lr", Instruction::Leave { frame_bytes: 32, saved_regs: 2 }, "dd 20 00 02"),
        spec("hostcall", "sys", ParcelWidth::W32, 0x38, "[31:24]=flags, [23:8]=id", "dispatch capability-checked hostcall", Instruction::HostCall { id: 1, flags: 0 }, "e1 01 00 00"),
        spec("trap", "sys", ParcelWidth::W32, 0x39, "[23:8]=code", "Trap(ExplicitTrap(code))", Instruction::Trap { code: 42 }, "e5 2a 00 00"),
        spec("cbz", "branch", ParcelWidth::W32, 0x3A, "[31:13]=simm19, [12:8]=rt", "if R[rt] == 0 PC <- PC + 2*sext19(simm19)", Instruction::Cbz { rt: r1, offset_bytes: 12 }, "e9 c1 00 00"),
        spec("cbnz", "branch", ParcelWidth::W32, 0x3B, "[31:13]=simm19, [12:8]=rt", "if R[rt] != 0 PC <- PC + 2*sext19(simm19)", Instruction::Cbnz { rt: r1, offset_bytes: 12 }, "ed c1 00 00"),
        spec("adr.m", "addr", ParcelWidth::W32, 0x3C, "[31:13]=simm19, [12:8]=rd", "R[rd] <- cap(PC + 2*sext19(simm19))", Instruction::AdrM { rd: r1, offset_bytes: 16 }, "f1 01 01 00"),

        // 48-bit long class
        spec("b.l", "branch_l", ParcelWidth::W48, 0x00, "[47:16]=simm32, [15:8]=0, [7:2]=0, [1:0]=10", "PC <- PC + 2*sext32(simm32)", Instruction::BranchL { offset_bytes: 0x20000 }, "02 00 00 00 01 00"),
        spec("bcc.l", "branch_l", ParcelWidth::W48, 0x01, "[47:16]=simm32, [15:12]=0, [11:8]=cond4", "if cond(FLAGS) PC <- PC + 2*sext32(simm32)", Instruction::BranchCondL { cond: Cond::Ge, offset_bytes: 0x20000 }, "06 0a 00 00 01 00"),
        spec("call.l", "branch_l", ParcelWidth::W48, 0x02, "[47:16]=simm32", "LR <- PC + 6; PC <- PC + 2*sext32(simm32)", Instruction::CallL { offset_bytes: 0x20000 }, "0a 00 00 00 01 00"),
        spec("tail.l", "branch_l", ParcelWidth::W48, 0x03, "[47:16]=simm32", "PC <- PC + 2*sext32(simm32)", Instruction::TailL { offset_bytes: 0x20000 }, "0e 00 00 00 01 00"),
        spec("movi32", "imm_l", ParcelWidth::W48, 0x04, "[47:16]=imm32, [13]=sext, [12:8]=rd", "R[rd] <- zext/sext(imm32)", Instruction::Movi32 { rd: r1, sext: false, imm32: 0x1234_5678 }, "12 01 78 56 34 12"),
        spec("adr.l", "addr_l", ParcelWidth::W48, 0x05, "[47:16]=simm32, [12:8]=rd", "R[rd] <- cap(PC + 2*sext32(simm32))", Instruction::AdrL { rd: r1, offset_bytes: 0x20000 }, "16 01 00 00 01 00"),
        spec("ldbit.l", "bitmem_l", ParcelWidth::W48, 0x06, "[47:27]=simm21, [26:21]=w_m1, [20:16]=base, [12:8]=rt", "R[rt] <- zext(mem_bits(R[base], simm21, W))", Instruction::LdBitL { rt: r1, base: r2, width: Width::W16, bit_off: 1024 }, "1a 01 e2 01 20 00"),
        spec("stbit.l", "bitmem_l", ParcelWidth::W48, 0x07, "[47:27]=simm21, [26:21]=w_m1, [20:16]=base, [12:8]=rt", "mem_bits(R[base], simm21, W) <- R[rt][W-1:0]", Instruction::StBitL { rt: r1, base: r2, width: Width::W16, bit_off: 1024 }, "1e 01 e2 01 20 00"),

        // 64-bit extended class
        spec("movi48", "imm_x", ParcelWidth::W64, 0x00, "[63:16]=imm48, [13]=sext, [12:8]=rd", "R[rd] <- zext/sext(imm48)", Instruction::Movi48 { rd: r1, sext: false, imm48: 0x1234_5678_9ABC }, "03 01 bc 9a 78 56 34 12"),
        spec("adrp.x", "addr_x", ParcelWidth::W64, 0x01, "[63:16]=simm48, [12:8]=rd", "R[rd] <- cap(PC + 2*sext48(simm48))", Instruction::AdrpX { rd: r1, offset_bytes: 0x1_0000_0000 }, "07 01 00 00 00 80 00 00"),
        spec("bitslice.copy", "bitmem_x", ParcelWidth::W64, 0x02, "[22:18]=bits, [17:13]=src, [12:8]=dst", "copy R[bits] bits from R[src] to R[dst]", Instruction::BitSliceCopy { dst_cap: r1, src_cap: r2, bits_reg: r3 }, "0b 41 0c 00 00 00 00 00"),
        spec("capmode", "sys_x", ParcelWidth::W64, 0x03, "[8]=unchecked, [7:2]=3, [1:0]=11", "Mode <- unchecked ? Unchecked : Safe", Instruction::CapModeSet { unchecked: true }, "0f 01 00 00 00 00 00 00"),
    ]
}

fn spec(
    id: &'static str,
    family: &'static str,
    width: ParcelWidth,
    opcode_tag: u8,
    layout: &'static str,
    small_step_rule: &'static str,
    canonical_instr: Instruction,
    canonical_hex: &'static str,
) -> OpcodeSpec {
    OpcodeSpec {
        id,
        family,
        width,
        opcode_tag,
        layout,
        small_step_rule,
        canonical_instr,
        canonical_hex,
    }
}

/// Verifies every entry in the closed opcode table round-trips through `encode` and `decode`.
pub fn verify_spec_table() -> Result<(), String> {
    for entry in opcode_spec_table() {
        let enc = encode(&entry.canonical_instr)
            .map_err(|e| format!("spec {}: encode failed: {e}", entry.id))?;
        if enc.width != entry.width {
            return Err(format!("spec {}: width mismatch", entry.id));
        }
        let hex = enc.to_hex();
        if hex != entry.canonical_hex {
            return Err(format!(
                "spec {}: canonical hex mismatch: got `{hex}`, expected `{}`",
                entry.id, entry.canonical_hex
            ));
        }
        let (dec, len) = decode(enc.as_slice())
            .map_err(|e| format!("spec {}: decode failed: {e}", entry.id))?;
        if len != enc.bytes.len() || dec != entry.canonical_instr {
            return Err(format!("spec {}: roundtrip decode mismatch: got {dec:?}", entry.id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{dump_annotated, scan_boundaries};
    use crate::encode::{encode_raw_fields, RawFieldPatch};

    #[test]
    fn verify_all_canonical_opcodes_and_hex_fixtures() {
        if let Err(err) = verify_spec_table() {
            panic!("{err}");
        }
    }

    #[test]
    fn raw_bit_fields_match_mnemonic_encoding() {
        let mnemonic = encode(&Instruction::AddS { rd: Reg(1), rs: Reg(2) }).unwrap();
        let raw = encode_raw_fields(
            ParcelWidth::W16,
            &[
                RawFieldPatch { name: "wtag", hi: 1, lo: 0, value: 0 },
                RawFieldPatch { name: "op4", hi: 5, lo: 2, value: 0x6 },
                RawFieldPatch { name: "rd", hi: 10, lo: 6, value: 1 },
                RawFieldPatch { name: "rs", hi: 15, lo: 11, value: 2 },
            ],
        )
        .unwrap();
        assert_eq!(mnemonic, raw);
    }

    #[test]
    fn reject_overlapping_fields_and_reserved_and_truncated() {
        let ov = encode_raw_fields(
            ParcelWidth::W16,
            &[
                RawFieldPatch { name: "a", hi: 5, lo: 0, value: 0 },
                RawFieldPatch { name: "b", hi: 7, lo: 4, value: 1 },
            ],
        );
        assert!(matches!(ov, Err(crate::IsaError::OverlappingBitFields { .. })));

        // Truncated 32-bit instruction (tag=01, only 2 bytes)
        assert!(matches!(decode(&[0x01, 0x00]), Err(crate::IsaError::Truncated { .. })));
        // Reserved 32-bit op6=0x3F
        assert!(matches!(
            decode(&[0xFD, 0x00, 0x00, 0x00]),
            Err(crate::IsaError::ReservedEncoding(_))
        ));
        // Non-zero reserved bits in NOP
        assert!(matches!(
            decode(&[0x40, 0x00]),
            Err(crate::IsaError::ReservedEncoding(_))
        ));
    }

    #[test]
    fn boundary_scan_and_annotated_dump() {
        let prog = [
            Instruction::Nop,
            Instruction::Movi32 { rd: Reg(1), sext: false, imm32: 0xDEAD_BEEF },
            Instruction::LdBitU { rt: Reg(2), base: Reg(1), width: Width::new(13).unwrap(), bit_off: 5 },
            Instruction::Halt,
        ];
        let mut bytes = Vec::new();
        for i in &prog {
            bytes.extend_from_slice(&encode(i).unwrap().bytes);
        }
        let bounds = scan_boundaries(&bytes).unwrap();
        assert_eq!(bounds, vec![0, 2, 8, 12]);
        assert!(!bounds.contains(&4)); // instruction interior!
        let dump = dump_annotated(&bytes, 0x1000).unwrap();
        assert!(dump.contains("0x00001002 (+0002)"));
        assert!(dump.contains("ldbit.u.w13"));
    }
}
