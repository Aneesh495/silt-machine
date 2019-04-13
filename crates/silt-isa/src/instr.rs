//! Canonical Silt-1 instruction AST across 16-bit, 32-bit, 48-bit, and 64-bit parcel widths.

use crate::arith::AluOp;
use crate::{ArithVariant, BitOpKind, CapQueryKind, CmpOp, Cond, ParcelWidth, Reg, Width};

/// Size class for relaxable branch/address instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BranchForm {
    Short,  // 16-bit (B.S, BCC.S)
    Medium, // 32-bit (B.M, BCC.M, CALL.M, TAIL.M, ADR.M)
    Long,   // 48-bit (B.L, BCC.L, CALL.L, TAIL.L, ADR.L)
}

/// Shift/rotate direction for immediate shifts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShiftImmKind {
    Shl,
    Shr,
    Sar,
}

/// Immediate binary ALU ops in 32-bit `FmtR2WI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AluImmOp {
    Addi,
    Subi,
    Andi,
    Orri,
    Eori,
    Cmpi,
}

/// Canonical instruction representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    // --- 16-bit compact class (tag 00) ---
    Nop,
    Ret,
    Halt,
    TrapS { code: u16 },
    MovS { rd: Reg, rs: Reg },
    LdiS { rd: Reg, imm: i8 },
    AddS { rd: Reg, rs: Reg },
    SubS { rd: Reg, rs: Reg },
    AddiS { rd: Reg, imm: i8 },
    CmpS { ra: Reg, rb: Reg },
    AndS { rd: Reg, rs: Reg },
    OrrS { rd: Reg, rs: Reg },
    EorS { rd: Reg, rs: Reg },
    BranchS { offset_bytes: i16 },
    BranchCondS { cond: Cond, offset_bytes: i16 },
    PushS { rs: Reg },
    PopS { rd: Reg },

    // --- 32-bit core class (tag 01) ---
    Alu {
        op: AluOp,
        width: Width,
        variant: ArithVariant,
        rd: Reg,
        ra: Reg,
        rb: Reg,
    },
    AluImm {
        op: AluImmOp,
        width: Width,
        rd: Reg,
        ra: Reg,
        imm: i16,
    },
    ShiftImm {
        kind: ShiftImmKind,
        width: Width,
        rd: Reg,
        ra: Reg,
        shift: u8,
    },
    BitOp {
        op: BitOpKind,
        width: Width,
        rd: Reg,
        ra: Reg,
    },
    Cmp {
        op: CmpOp,
        width: Width,
        ra: Reg,
        rb: Reg,
    },
    Csel {
        cond: Cond,
        rd: Reg,
        ra: Reg,
        rb: Reg,
    },
    Movi16 {
        rd: Reg,
        hw: u8,
        keep: bool,
        imm16: u16,
    },
    BextU {
        rd: Reg,
        ra: Reg,
        lsb: u8,
        width: Width,
    },
    BextS {
        rd: Reg,
        ra: Reg,
        lsb: u8,
        width: Width,
    },
    Bins {
        rd: Reg,
        ra: Reg,
        lsb: u8,
        width: Width,
    },
    RdFlags { rd: Reg },
    WrFlags { ra: Reg },
    SetCc { rd: Reg, cond: Cond },

    // Bit-addressable memory & capability operations (32-bit)
    LdBitU {
        rt: Reg,
        base: Reg,
        width: Width,
        bit_off: i8,
    },
    LdBitS {
        rt: Reg,
        base: Reg,
        width: Width,
        bit_off: i8,
    },
    StBit {
        rt: Reg,
        base: Reg,
        width: Width,
        bit_off: i8,
    },
    LdBitUX {
        rt: Reg,
        base: Reg,
        idx: Reg,
        width: Width,
        scale_log2: u8,
    },
    LdBitSX {
        rt: Reg,
        base: Reg,
        idx: Reg,
        width: Width,
        scale_log2: u8,
    },
    StBitX {
        rt: Reg,
        base: Reg,
        idx: Reg,
        width: Width,
        scale_log2: u8,
    },
    LdCap { rt: Reg, base: Reg, bit_off: i8 },
    StCap { rt: Reg, base: Reg, bit_off: i8 },
    CapOff { rd: Reg, base: Reg, idx: Reg },
    CapOffI { rd: Reg, base: Reg, bit_off: i8 },
    CapSlice { rd: Reg, base: Reg, len_bits: Reg },
    CapPerms { rd: Reg, base: Reg, perms_reg: Reg },
    CapQuery { kind: CapQueryKind, rd: Reg, base: Reg },
    StackAlloc { rd: Reg, bits_reg: Reg },
    HeapAlloc { rd: Reg, bits_reg: Reg },
    HeapFree { cap: Reg },

    // Control flow & system (32-bit)
    BranchM { offset_bytes: i32 },
    BranchCondM { cond: Cond, offset_bytes: i32 },
    CallM { offset_bytes: i32 },
    CallR { target: Reg },
    Br { target: Reg },
    TailM { offset_bytes: i32 },
    Enter { frame_bytes: u16, saved_regs: u8 },
    Leave { frame_bytes: u16, saved_regs: u8 },
    HostCall { id: u16, flags: u8 },
    Trap { code: u16 },
    Cbz { rt: Reg, offset_bytes: i32 },
    Cbnz { rt: Reg, offset_bytes: i32 },
    AdrM { rd: Reg, offset_bytes: i32 },

    // --- 48-bit class (tag 10) ---
    BranchL { offset_bytes: i32 },
    BranchCondL { cond: Cond, offset_bytes: i32 },
    CallL { offset_bytes: i32 },
    TailL { offset_bytes: i32 },
    Movi32 { rd: Reg, sext: bool, imm32: u32 },
    AdrL { rd: Reg, offset_bytes: i32 },
    LdBitL { rt: Reg, base: Reg, width: Width, bit_off: i32 },
    StBitL { rt: Reg, base: Reg, width: Width, bit_off: i32 },

    // --- 64-bit class (tag 11) ---
    Movi48 { rd: Reg, sext: bool, imm48: u64 },
    AdrpX { rd: Reg, offset_bytes: i64 },
    BitSliceCopy { dst_cap: Reg, src_cap: Reg, bits_reg: Reg },
    CapModeSet { unchecked: bool },
}

impl Instruction {
    pub const fn parcel_width(&self) -> ParcelWidth {
        match self {
            Self::Nop
            | Self::Ret
            | Self::Halt
            | Self::TrapS { .. }
            | Self::MovS { .. }
            | Self::LdiS { .. }
            | Self::AddS { .. }
            | Self::SubS { .. }
            | Self::AddiS { .. }
            | Self::CmpS { .. }
            | Self::AndS { .. }
            | Self::OrrS { .. }
            | Self::EorS { .. }
            | Self::BranchS { .. }
            | Self::BranchCondS { .. }
            | Self::PushS { .. }
            | Self::PopS { .. } => ParcelWidth::W16,

            Self::BranchL { .. }
            | Self::BranchCondL { .. }
            | Self::CallL { .. }
            | Self::TailL { .. }
            | Self::Movi32 { .. }
            | Self::AdrL { .. }
            | Self::LdBitL { .. }
            | Self::StBitL { .. } => ParcelWidth::W48,

            Self::Movi48 { .. }
            | Self::AdrpX { .. }
            | Self::BitSliceCopy { .. }
            | Self::CapModeSet { .. } => ParcelWidth::W64,

            _ => ParcelWidth::W32,
        }
    }

    pub const fn byte_len(&self) -> usize {
        self.parcel_width().byte_len()
    }

    pub const fn is_terminator(&self) -> bool {
        matches!(
            self,
            Self::Ret
                | Self::Halt
                | Self::BranchS { .. }
                | Self::BranchM { .. }
                | Self::BranchL { .. }
                | Self::Br { .. }
                | Self::TailM { .. }
                | Self::TailL { .. }
                | Self::TrapS { .. }
                | Self::Trap { .. }
        )
    }
}

impl std::fmt::Display for Instruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nop => write!(f, "nop"),
            Self::Ret => write!(f, "ret"),
            Self::Halt => write!(f, "halt"),
            Self::TrapS { code } => write!(f, "trap.s #{code}"),
            Self::MovS { rd, rs } => write!(f, "mov.s {rd}, {rs}"),
            Self::LdiS { rd, imm } => write!(f, "ldi.s {rd}, #{imm}"),
            Self::AddS { rd, rs } => write!(f, "add.s {rd}, {rs}"),
            Self::SubS { rd, rs } => write!(f, "sub.s {rd}, {rs}"),
            Self::AddiS { rd, imm } => write!(f, "addi.s {rd}, #{imm}"),
            Self::CmpS { ra, rb } => write!(f, "cmp.s {ra}, {rb}"),
            Self::AndS { rd, rs } => write!(f, "and.s {rd}, {rs}"),
            Self::OrrS { rd, rs } => write!(f, "orr.s {rd}, {rs}"),
            Self::EorS { rd, rs } => write!(f, "eor.s {rd}, {rs}"),
            Self::BranchS { offset_bytes } => write!(f, "b.s {offset_bytes:+}"),
            Self::BranchCondS { cond, offset_bytes } => {
                write!(f, "b.{}.s {offset_bytes:+}", cond.name())
            }
            Self::PushS { rs } => write!(f, "push.s {rs}"),
            Self::PopS { rd } => write!(f, "pop.s {rd}"),

            Self::Alu { op, width, variant, rd, ra, rb } => {
                let mnem = match op {
                    AluOp::Add => "add",
                    AluOp::Sub => "sub",
                    AluOp::Adc => "adc",
                    AluOp::Sbc => "sbc",
                    AluOp::Mul => "mul",
                    AluOp::Udiv => "udiv",
                    AluOp::Sdiv => "sdiv",
                    AluOp::Urem => "urem",
                    AluOp::Srem => "srem",
                    AluOp::And => "and",
                    AluOp::Orr => "orr",
                    AluOp::Eor => "eor",
                    AluOp::Shl => "shl",
                    AluOp::Shr => "shr",
                    AluOp::Sar => "sar",
                    AluOp::Rol => "rol",
                    AluOp::Ror => "ror",
                };
                write!(f, "{mnem}.{width}.{} {rd}, {ra}, {rb}", variant.suffix())
            }
            Self::AluImm { op, width, rd, ra, imm } => match op {
                AluImmOp::Addi => write!(f, "addi.{width} {rd}, {ra}, #{imm}"),
                AluImmOp::Subi => write!(f, "subi.{width} {rd}, {ra}, #{imm}"),
                AluImmOp::Andi => write!(f, "andi.{width} {rd}, {ra}, #{imm}"),
                AluImmOp::Orri => write!(f, "orri.{width} {rd}, {ra}, #{imm}"),
                AluImmOp::Eori => write!(f, "eori.{width} {rd}, {ra}, #{imm}"),
                AluImmOp::Cmpi => write!(f, "cmpi.{width} {ra}, #{imm}"),
            },
            Self::ShiftImm { kind, width, rd, ra, shift } => {
                let mnem = match kind {
                    ShiftImmKind::Shl => "shli",
                    ShiftImmKind::Shr => "shri",
                    ShiftImmKind::Sar => "sari",
                };
                write!(f, "{mnem}.{width} {rd}, {ra}, #{shift}")
            }
            Self::BitOp { op, width, rd, ra } => {
                write!(f, "{}.{width} {rd}, {ra}", op.mnemonic())
            }
            Self::Cmp { op, width, ra, rb } => write!(f, "{}.{width} {ra}, {rb}", op.mnemonic()),
            Self::Csel { cond, rd, ra, rb } => write!(f, "csel.{} {rd}, {ra}, {rb}", cond.name()),
            Self::Movi16 { rd, hw, keep, imm16 } => {
                let m = if *keep { "movk" } else { "movz" };
                write!(f, "{m} {rd}, #{imm16:#x}, lsl #{}", (*hw as u16) * 16)
            }
            Self::BextU { rd, ra, lsb, width } => write!(f, "bextu.{width} {rd}, {ra}, #{lsb}"),
            Self::BextS { rd, ra, lsb, width } => write!(f, "bexts.{width} {rd}, {ra}, #{lsb}"),
            Self::Bins { rd, ra, lsb, width } => write!(f, "bins.{width} {rd}, {ra}, #{lsb}"),
            Self::RdFlags { rd } => write!(f, "rdflags {rd}"),
            Self::WrFlags { ra } => write!(f, "wrflags {ra}"),
            Self::SetCc { rd, cond } => write!(f, "setcc.{} {rd}", cond.name()),

            Self::LdBitU { rt, base, width, bit_off } => {
                write!(f, "ldbit.u.{width} {rt}, [{base}, #{bit_off}]")
            }
            Self::LdBitS { rt, base, width, bit_off } => {
                write!(f, "ldbit.s.{width} {rt}, [{base}, #{bit_off}]")
            }
            Self::StBit { rt, base, width, bit_off } => {
                write!(f, "stbit.{width} {rt}, [{base}, #{bit_off}]")
            }
            Self::LdBitUX { rt, base, idx, width, scale_log2 } => {
                write!(f, "ldbit.ux.{width} {rt}, [{base}, {idx}, <<#{scale_log2}]")
            }
            Self::LdBitSX { rt, base, idx, width, scale_log2 } => {
                write!(f, "ldbit.sx.{width} {rt}, [{base}, {idx}, <<#{scale_log2}]")
            }
            Self::StBitX { rt, base, idx, width, scale_log2 } => {
                write!(f, "stbit.x.{width} {rt}, [{base}, {idx}, <<#{scale_log2}]")
            }
            Self::LdCap { rt, base, bit_off } => write!(f, "ldcap {rt}, [{base}, #{bit_off}]"),
            Self::StCap { rt, base, bit_off } => write!(f, "stcap {rt}, [{base}, #{bit_off}]"),
            Self::CapOff { rd, base, idx } => write!(f, "cap.off {rd}, {base}, {idx}"),
            Self::CapOffI { rd, base, bit_off } => write!(f, "cap.offi {rd}, {base}, #{bit_off}"),
            Self::CapSlice { rd, base, len_bits } => write!(f, "cap.slice {rd}, {base}, {len_bits}"),
            Self::CapPerms { rd, base, perms_reg } => {
                write!(f, "cap.perms {rd}, {base}, {perms_reg}")
            }
            Self::CapQuery { kind, rd, base } => write!(f, "cap.{} {rd}, {base}", kind.name()),
            Self::StackAlloc { rd, bits_reg } => write!(f, "stack.alloc {rd}, {bits_reg}"),
            Self::HeapAlloc { rd, bits_reg } => write!(f, "heap.alloc {rd}, {bits_reg}"),
            Self::HeapFree { cap } => write!(f, "heap.free {cap}"),

            Self::BranchM { offset_bytes } => write!(f, "b.m {offset_bytes:+}"),
            Self::BranchCondM { cond, offset_bytes } => {
                write!(f, "b.{}.m {offset_bytes:+}", cond.name())
            }
            Self::CallM { offset_bytes } => write!(f, "call.m {offset_bytes:+}"),
            Self::CallR { target } => write!(f, "callr {target}"),
            Self::Br { target } => write!(f, "br {target}"),
            Self::TailM { offset_bytes } => write!(f, "tail.m {offset_bytes:+}"),
            Self::Enter { frame_bytes, saved_regs } => {
                write!(f, "enter #{frame_bytes}, #{saved_regs}")
            }
            Self::Leave { frame_bytes, saved_regs } => {
                write!(f, "leave #{frame_bytes}, #{saved_regs}")
            }
            Self::HostCall { id, flags } => write!(f, "hostcall #{id}, #{flags}"),
            Self::Trap { code } => write!(f, "trap #{code}"),
            Self::Cbz { rt, offset_bytes } => write!(f, "cbz {rt}, {offset_bytes:+}"),
            Self::Cbnz { rt, offset_bytes } => write!(f, "cbnz {rt}, {offset_bytes:+}"),
            Self::AdrM { rd, offset_bytes } => write!(f, "adr.m {rd}, {offset_bytes:+}"),

            Self::BranchL { offset_bytes } => write!(f, "b.l {offset_bytes:+}"),
            Self::BranchCondL { cond, offset_bytes } => {
                write!(f, "b.{}.l {offset_bytes:+}", cond.name())
            }
            Self::CallL { offset_bytes } => write!(f, "call.l {offset_bytes:+}"),
            Self::TailL { offset_bytes } => write!(f, "tail.l {offset_bytes:+}"),
            Self::Movi32 { rd, sext, imm32 } => {
                if *sext {
                    write!(f, "movi32.s {rd}, #{}", *imm32 as i32)
                } else {
                    write!(f, "movi32 {rd}, #{imm32:#x}")
                }
            }
            Self::AdrL { rd, offset_bytes } => write!(f, "adr.l {rd}, {offset_bytes:+}"),
            Self::LdBitL { rt, base, width, bit_off } => {
                write!(f, "ldbit.l.{width} {rt}, [{base}, #{bit_off}]")
            }
            Self::StBitL { rt, base, width, bit_off } => {
                write!(f, "stbit.l.{width} {rt}, [{base}, #{bit_off}]")
            }

            Self::Movi48 { rd, sext, imm48 } => {
                if *sext {
                    write!(f, "movi48.s {rd}, #{imm48:#x}")
                } else {
                    write!(f, "movi48 {rd}, #{imm48:#x}")
                }
            }
            Self::AdrpX { rd, offset_bytes } => write!(f, "adrp.x {rd}, {offset_bytes:+}"),
            Self::BitSliceCopy { dst_cap, src_cap, bits_reg } => {
                write!(f, "bitslice.copy {dst_cap}, {src_cap}, {bits_reg}")
            }
            Self::CapModeSet { unchecked } => {
                write!(f, "capmode {}", if *unchecked { "unchecked" } else { "safe" })
            }
        }
    }
}
