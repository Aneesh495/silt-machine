//! Silt-1 ISA foundational types, width arithmetic, encoding, decoding, and specification tables.

pub mod arith;
pub mod decode;
pub mod encode;
pub mod instr;
pub mod spec;

pub use arith::{eval_alu, eval_bitfield, eval_cmp, eval_cond, eval_unary, AluResult, Flags, TrapReason};
pub use decode::{decode, dump_annotated, scan_boundaries, BitFieldSpan, DecodedUnit};
pub use encode::{encode, encode_raw_fields, EncodedInstr};
pub use instr::{BranchForm, Instruction};
pub use spec::{opcode_spec_table, verify_spec_table, OpcodeSpec};

pub const ISA_NAME: &str = "Silt-1";
pub const ISA_VERSION_MAJOR: u16 = 1;
pub const ISA_VERSION_MINOR: u16 = 0;

pub const REGISTER_COUNT: usize = 32;
pub const REG_FP: u8 = 28;
pub const REG_LR: u8 = 29;
pub const REG_SP: u8 = 30;
pub const REG_ZR: u8 = 31;

/// Architectural register index 0..=31.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reg(pub u8);

impl Reg {
    pub const FP: Self = Self(REG_FP);
    pub const LR: Self = Self(REG_LR);
    pub const SP: Self = Self(REG_SP);
    pub const ZR: Self = Self(REG_ZR);

    #[inline]
    pub const fn new(idx: u8) -> Result<Self, IsaError> {
        if idx < 32 {
            Ok(Self(idx))
        } else {
            Err(IsaError::InvalidRegister(idx))
        }
    }

    #[inline]
    pub const fn index(self) -> u8 {
        self.0
    }

    pub fn parse_name(s: &str) -> Option<Self> {
        let lower = s.trim().to_ascii_lowercase();
        match lower.as_str() {
            "fp" => return Some(Self::FP),
            "lr" => return Some(Self::LR),
            "sp" => return Some(Self::SP),
            "zr" | "xzr" => return Some(Self::ZR),
            _ => {}
        }
        if let Some(num_str) = lower.strip_prefix('r') {
            if let Ok(idx) = num_str.parse::<u8>() {
                if idx < 32 {
                    return Some(Self(idx));
                }
            }
        }
        None
    }
}

impl std::fmt::Display for Reg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            REG_FP => write!(f, "fp"),
            REG_LR => write!(f, "lr"),
            REG_SP => write!(f, "sp"),
            REG_ZR => write!(f, "zr"),
            n => write!(f, "r{n}"),
        }
    }
}

/// Bit width in 1..=64, encoded on the wire as `width - 1` (0..=63).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Width(u8);

impl Width {
    pub const W1: Self = Self(1);
    pub const W8: Self = Self(8);
    pub const W16: Self = Self(16);
    pub const W32: Self = Self(32);
    pub const W64: Self = Self(64);

    #[inline]
    pub const fn new(bits: u8) -> Result<Self, IsaError> {
        if bits >= 1 && bits <= 64 {
            Ok(Self(bits))
        } else {
            Err(IsaError::InvalidWidth(bits))
        }
    }

    #[inline]
    pub const fn from_m1(m1: u8) -> Result<Self, IsaError> {
        if m1 < 64 {
            Ok(Self(m1 + 1))
        } else {
            Err(IsaError::InvalidWidth(m1.saturating_add(1)))
        }
    }

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn m1(self) -> u8 {
        self.0 - 1
    }

    #[inline]
    pub const fn mask(self) -> u64 {
        if self.0 == 64 {
            u64::MAX
        } else {
            (1u64 << self.0) - 1
        }
    }
}

impl std::fmt::Display for Width {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "w{}", self.0)
    }
}

/// Instruction parcel width encoded by bits [1:0] of parcel 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ParcelWidth {
    W16 = 0,
    W32 = 1,
    W48 = 2,
    W64 = 3,
}

impl ParcelWidth {
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag & 0b11 {
            0 => Some(Self::W16),
            1 => Some(Self::W32),
            2 => Some(Self::W48),
            3 => Some(Self::W64),
            _ => None,
        }
    }

    pub const fn byte_len(self) -> usize {
        match self {
            Self::W16 => 2,
            Self::W32 => 4,
            Self::W48 => 6,
            Self::W64 => 8,
        }
    }

    pub const fn bit_len(self) -> usize {
        self.byte_len() * 8
    }
}

/// Arithmetic overflow and flag-update semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ArithVariant {
    Wrap = 0,
    SatU = 1,
    SatS = 2,
    TrapU = 3,
    TrapS = 4,
    FlagsWrap = 5,
}

impl ArithVariant {
    pub const fn from_u8(v: u8) -> Result<Self, IsaError> {
        match v {
            0 => Ok(Self::Wrap),
            1 => Ok(Self::SatU),
            2 => Ok(Self::SatS),
            3 => Ok(Self::TrapU),
            4 => Ok(Self::TrapS),
            5 => Ok(Self::FlagsWrap),
            _ => Err(IsaError::ReservedEncoding("reserved arithmetic variant")),
        }
    }

    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Wrap => "wrap",
            Self::SatU => "satu",
            Self::SatS => "sats",
            Self::TrapU => "trapu",
            Self::TrapS => "traps",
            Self::FlagsWrap => "flags",
        }
    }

    pub fn parse_suffix(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "wrap" => Some(Self::Wrap),
            "satu" => Some(Self::SatU),
            "sats" => Some(Self::SatS),
            "trapu" => Some(Self::TrapU),
            "traps" => Some(Self::TrapS),
            "flags" => Some(Self::FlagsWrap),
            _ => None,
        }
    }
}

/// 4-bit condition codes matching standard N/Z/C/V predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Cond {
    Eq = 0,  // Z == 1
    Ne = 1,  // Z == 0
    Cs = 2,  // C == 1 (HS: unsigned >=)
    Cc = 3,  // C == 0 (LO: unsigned <)
    Mi = 4,  // N == 1
    Pl = 5,  // N == 0
    Vs = 6,  // V == 1
    Vc = 7,  // V == 0
    Hi = 8,  // C == 1 && Z == 0 (unsigned >)
    Ls = 9,  // !(C == 1 && Z == 0) (unsigned <=)
    Ge = 10, // N == V (signed >=)
    Lt = 11, // N != V (signed <)
    Gt = 12, // Z == 0 && N == V (signed >)
    Le = 13, // !(Z == 0 && N == V) (signed <=)
    Al = 14, // always
    Nv = 15, // never (reserved/false predicate)
}

impl Cond {
    pub const fn from_u8(v: u8) -> Result<Self, IsaError> {
        match v & 0xF {
            0 => Ok(Self::Eq),
            1 => Ok(Self::Ne),
            2 => Ok(Self::Cs),
            3 => Ok(Self::Cc),
            4 => Ok(Self::Mi),
            5 => Ok(Self::Pl),
            6 => Ok(Self::Vs),
            7 => Ok(Self::Vc),
            8 => Ok(Self::Hi),
            9 => Ok(Self::Ls),
            10 => Ok(Self::Ge),
            11 => Ok(Self::Lt),
            12 => Ok(Self::Gt),
            13 => Ok(Self::Le),
            14 => Ok(Self::Al),
            15 => Ok(Self::Nv),
            _ => unreachable!(),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Cs => "hs",
            Self::Cc => "lo",
            Self::Mi => "mi",
            Self::Pl => "pl",
            Self::Vs => "vs",
            Self::Vc => "vc",
            Self::Hi => "hi",
            Self::Ls => "ls",
            Self::Ge => "ge",
            Self::Lt => "lt",
            Self::Gt => "gt",
            Self::Le => "le",
            Self::Al => "al",
            Self::Nv => "nv",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "eq" => Some(Self::Eq),
            "ne" => Some(Self::Ne),
            "cs" | "hs" => Some(Self::Cs),
            "cc" | "lo" => Some(Self::Cc),
            "mi" => Some(Self::Mi),
            "pl" => Some(Self::Pl),
            "vs" => Some(Self::Vs),
            "vc" => Some(Self::Vc),
            "hi" => Some(Self::Hi),
            "ls" => Some(Self::Ls),
            "ge" => Some(Self::Ge),
            "lt" => Some(Self::Lt),
            "gt" => Some(Self::Gt),
            "le" => Some(Self::Le),
            "al" => Some(Self::Al),
            "nv" => Some(Self::Nv),
            _ => None,
        }
    }
}

/// Unary bit-manipulation sub-operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BitOpKind {
    Not = 0,
    NegWrap = 1,
    NegSatS = 2,
    NegTrapS = 3,
    Clz = 4,
    Ctz = 5,
    Popcnt = 6,
    Bitrev = 7,
    Bswap = 8,
    Zext = 9,
    Sext = 10,
}

impl BitOpKind {
    pub const fn from_u8(v: u8) -> Result<Self, IsaError> {
        match v {
            0 => Ok(Self::Not),
            1 => Ok(Self::NegWrap),
            2 => Ok(Self::NegSatS),
            3 => Ok(Self::NegTrapS),
            4 => Ok(Self::Clz),
            5 => Ok(Self::Ctz),
            6 => Ok(Self::Popcnt),
            7 => Ok(Self::Bitrev),
            8 => Ok(Self::Bswap),
            9 => Ok(Self::Zext),
            10 => Ok(Self::Sext),
            _ => Err(IsaError::ReservedEncoding("reserved bitop subop")),
        }
    }

    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Not => "not",
            Self::NegWrap => "neg.wrap",
            Self::NegSatS => "neg.sats",
            Self::NegTrapS => "neg.traps",
            Self::Clz => "clz",
            Self::Ctz => "ctz",
            Self::Popcnt => "popcnt",
            Self::Bitrev => "bitrev",
            Self::Bswap => "bswap",
            Self::Zext => "zext",
            Self::Sext => "sext",
        }
    }
}

/// Comparison sub-operations (updates FLAGS without storing a GPR).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CmpOp {
    Cmp = 0,
    Tst = 1,
    Cmn = 2,
}

impl CmpOp {
    pub const fn from_u8(v: u8) -> Result<Self, IsaError> {
        match v {
            0 => Ok(Self::Cmp),
            1 => Ok(Self::Tst),
            2 => Ok(Self::Cmn),
            _ => Err(IsaError::ReservedEncoding("reserved cmp subop")),
        }
    }

    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Cmp => "cmp",
            Self::Tst => "tst",
            Self::Cmn => "cmn",
        }
    }
}

/// Capability query sub-operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CapQueryKind {
    Offset = 0,
    Base = 1,
    Len = 2,
    Perms = 3,
    Region = 4,
    IsValid = 5,
}

impl CapQueryKind {
    pub const fn from_u8(v: u8) -> Result<Self, IsaError> {
        match v {
            0 => Ok(Self::Offset),
            1 => Ok(Self::Base),
            2 => Ok(Self::Len),
            3 => Ok(Self::Perms),
            4 => Ok(Self::Region),
            5 => Ok(Self::IsValid),
            _ => Err(IsaError::ReservedEncoding("reserved cap.query subop")),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Offset => "offset",
            Self::Base => "base",
            Self::Len => "len",
            Self::Perms => "perms",
            Self::Region => "region",
            Self::IsValid => "valid",
        }
    }
}

/// Well-known capability-checked hostcall identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum HostCallId {
    Exit = 0,
    Write = 1,
    Read = 2,
    Open = 3,
    Close = 4,
    ClockNs = 5,
    ArgCount = 6,
    ArgRead = 7,
    DebugEmit = 8,
}

impl HostCallId {
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0 => Some(Self::Exit),
            1 => Some(Self::Write),
            2 => Some(Self::Read),
            3 => Some(Self::Open),
            4 => Some(Self::Close),
            5 => Some(Self::ClockNs),
            6 => Some(Self::ArgCount),
            7 => Some(Self::ArgRead),
            8 => Some(Self::DebugEmit),
            _ => None,
        }
    }
}

/// Errors produced during encoding, decoding, or static ISA validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsaError {
    Truncated { needed_bytes: usize, actual_bytes: usize },
    InvalidRegister(u8),
    InvalidWidth(u8),
    ImmediateOutOfRange { field: &'static str, value: i128, min: i128, max: i128 },
    MisalignedOffset { field: &'static str, offset_bytes: i64 },
    ReservedEncoding(&'static str),
    OverlappingBitFields { field_a: &'static str, field_b: &'static str },
    InvalidBitRange { hi: u8, lo: u8, max_bit: u8 },
}

impl std::fmt::Display for IsaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { needed_bytes, actual_bytes } => {
                write!(f, "truncated instruction: need {needed_bytes} bytes, got {actual_bytes}")
            }
            Self::InvalidRegister(r) => write!(f, "invalid register index r{r}"),
            Self::InvalidWidth(w) => write!(f, "invalid bit width {w} (must be 1..=64)"),
            Self::ImmediateOutOfRange { field, value, min, max } => {
                write!(f, "immediate {field}={value} out of range [{min}, {max}]")
            }
            Self::MisalignedOffset { field, offset_bytes } => {
                write!(f, "offset {field}={offset_bytes} is not 2-byte parcel aligned")
            }
            Self::ReservedEncoding(msg) => write!(f, "reserved encoding: {msg}"),
            Self::OverlappingBitFields { field_a, field_b } => {
                write!(f, "overlapping bit fields: {field_a} and {field_b}")
            }
            Self::InvalidBitRange { hi, lo, max_bit } => {
                write!(f, "invalid bit range [{hi}:{lo}] for {max_bit}-bit instruction")
            }
        }
    }
}

impl std::error::Error for IsaError {}

/// Width-typed mask for bit widths 1..=64.
#[inline]
pub const fn width_mask(width: u8) -> Option<u64> {
    if width == 0 || width > 64 {
        None
    } else if width == 64 {
        Some(u64::MAX)
    } else {
        Some((1u64 << width) - 1)
    }
}

/// Sign-extends the lowest `width` bits (1..=64) to 64 bits.
#[inline]
pub const fn sign_extend(val: u64, width: u8) -> Option<i64> {
    let Some(mask) = width_mask(width) else {
        return None;
    };
    let masked = val & mask;
    if width == 64 {
        Some(masked as i64)
    } else {
        let sign_bit = 1u64 << (width - 1);
        if (masked & sign_bit) != 0 {
            Some((masked | !mask) as i64)
        } else {
            Some(masked as i64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn width_and_reg_basics() {
        assert_eq!(Reg::parse_name("fp"), Some(Reg::FP));
        assert_eq!(Reg::parse_name("r12"), Some(Reg(12)));
        assert_eq!(Reg::parse_name("r32"), None);
        assert_eq!(Width::new(1).unwrap().mask(), 1);
        assert_eq!(Width::new(7).unwrap().mask(), 0x7F);
        assert_eq!(Width::new(64).unwrap().mask(), u64::MAX);
        assert_eq!(sign_extend(0b10000, 5), Some(-16));
    }
}
