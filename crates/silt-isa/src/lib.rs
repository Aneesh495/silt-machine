//! Silt-1 ISA foundational constants, width semantics, and parcel encoding primitives.

pub const ISA_NAME: &str = "Silt-1";
pub const ISA_VERSION_MAJOR: u16 = 1;
pub const ISA_VERSION_MINOR: u16 = 0;

pub const REGISTER_COUNT: usize = 32;
pub const REG_FP: u8 = 28;
pub const REG_LR: u8 = 29;
pub const REG_SP: u8 = 30;
pub const REG_ZR: u8 = 31;

/// Instruction byte widths encoded by bits [1:0] of parcel 0.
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
    fn width_masks_and_sign_extension() {
        assert_eq!(width_mask(0), None);
        assert_eq!(width_mask(65), None);
        assert_eq!(width_mask(1), Some(1));
        assert_eq!(width_mask(5), Some(0b11111));
        assert_eq!(width_mask(64), Some(u64::MAX));

        assert_eq!(sign_extend(0b1, 1), Some(-1));
        assert_eq!(sign_extend(0b0, 1), Some(0));
        assert_eq!(sign_extend(0b10000, 5), Some(-16));
        assert_eq!(sign_extend(0b01111, 5), Some(15));
        assert_eq!(sign_extend(u64::MAX, 64), Some(-1));
    }
}
