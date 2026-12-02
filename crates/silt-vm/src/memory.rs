//! Bit-addressable capability memory model with isolated regions, liveness generations, and cross-byte access.

use silt_isa::{sign_extend, TrapReason, Width};
use std::collections::BTreeMap;

pub const PERM_READ: u8 = 1 << 0;
pub const PERM_WRITE: u8 = 1 << 1;
pub const PERM_EXEC: u8 = 1 << 2;
pub const PERM_CAP: u8 = 1 << 3;

pub const REGION_TEXT: u32 = 0;
pub const REGION_RODATA: u32 = 1;
pub const REGION_DATA: u32 = 2;
pub const REGION_STACK: u32 = 3;

pub const DEFAULT_STACK_BYTES: usize = 256 * 1024;
pub const MAX_HEAP_ALLOC_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegionKind {
    Text,
    Rodata,
    Data,
    Stack,
    Heap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BitCap {
    pub region: u32,
    pub bit_offset: u64,
    pub base_bit: u64,
    pub len_bits: u64,
    pub perms: u8,
    pub gen: u32,
}

impl BitCap {
    pub fn contains_span(&self, disp_bits: i64, width_bits: u64) -> Option<u64> {
        let eff = (self.bit_offset as i128).checked_add(disp_bits as i128)?;
        if eff < 0 {
            return None;
        }
        let eff_u = eff as u128;
        let end_u = eff_u.checked_add(width_bits as u128)?;
        let base_u = self.base_bit as u128;
        let limit_u = base_u.checked_add(self.len_bits as u128)?;
        if eff_u >= base_u && end_u <= limit_u {
            u64::try_from(eff_u).ok()
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegValue {
    Bits(u64),
    Cap(BitCap),
}

impl Default for RegValue {
    fn default() -> Self {
        Self::Bits(0)
    }
}

impl RegValue {
    #[inline]
    pub fn as_bits(self) -> u64 {
        match self {
            Self::Bits(v) => v,
            Self::Cap(c) => c.bit_offset,
        }
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        matches!(self, Self::Bits(0))
    }

    #[inline]
    pub fn as_cap(self) -> Result<BitCap, TrapReason> {
        match self {
            Self::Cap(c) => Ok(c),
            Self::Bits(_) => Err(TrapReason::CapabilityForgery),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Region {
    pub id: u32,
    pub kind: RegionKind,
    pub bytes: Vec<u8>,
    pub bit_len: u64,
    pub perms: u8,
    pub gen: u32,
    pub alive: bool,
    pub cap_slots: BTreeMap<u64, BitCap>,
}

#[derive(Debug, Clone)]
pub struct StackFrameRecord {
    pub sub_regions: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitWriteEvent {
    pub region: u32,
    pub bit_offset: u64,
    pub width_bits: u8,
    pub value: u64,
}

#[derive(Debug, Clone)]
pub struct BitMemory {
    pub regions: Vec<Region>,
    pub text_vbase: u64,
    pub rodata_vbase: u64,
    pub data_vbase: u64,
    pub bss_vbase: u64,
    pub unchecked_mode: bool,
    pub allow_unchecked: bool,
    pub stack_frames: Vec<StackFrameRecord>,
    pub heap_bytes_live: usize,
    pub last_write: Option<BitWriteEvent>,
}

fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

impl BitMemory {
    pub fn new(
        text: Vec<u8>,
        rodata: Vec<u8>,
        data: Vec<u8>,
        bss_bytes: u64,
        allow_unchecked: bool,
    ) -> Self {
        let rodata_vbase = align_up(text.len() as u64, 4096);
        let data_vbase = align_up(rodata_vbase + (rodata.len() as u64), 4096);
        let bss_vbase = align_up(data_vbase + (data.len() as u64), 4096);

        let mut static_bytes = data;
        let data_pad = (bss_vbase - data_vbase) as usize;
        if static_bytes.len() < data_pad {
            static_bytes.resize(data_pad, 0);
        }
        static_bytes.resize(data_pad + (bss_bytes as usize), 0);

        let text_bits = (text.len() as u64) * 8;
        let rodata_bits = (rodata.len() as u64) * 8;
        let static_bits = (static_bytes.len() as u64) * 8;
        let stack_bytes = vec![0u8; DEFAULT_STACK_BYTES];
        let stack_bits = (DEFAULT_STACK_BYTES as u64) * 8;

        let regions = vec![
            Region {
                id: REGION_TEXT,
                kind: RegionKind::Text,
                bytes: text,
                bit_len: text_bits,
                perms: PERM_READ | PERM_EXEC,
                gen: 1,
                alive: true,
                cap_slots: BTreeMap::new(),
            },
            Region {
                id: REGION_RODATA,
                kind: RegionKind::Rodata,
                bytes: rodata,
                bit_len: rodata_bits,
                perms: PERM_READ,
                gen: 1,
                alive: true,
                cap_slots: BTreeMap::new(),
            },
            Region {
                id: REGION_DATA,
                kind: RegionKind::Data,
                bytes: static_bytes,
                bit_len: static_bits,
                perms: PERM_READ | PERM_WRITE | PERM_CAP,
                gen: 1,
                alive: true,
                cap_slots: BTreeMap::new(),
            },
            Region {
                id: REGION_STACK,
                kind: RegionKind::Stack,
                bytes: stack_bytes,
                bit_len: stack_bits,
                perms: PERM_READ | PERM_WRITE | PERM_CAP,
                gen: 1,
                alive: true,
                cap_slots: BTreeMap::new(),
            },
        ];

        Self {
            regions,
            text_vbase: 0,
            rodata_vbase,
            data_vbase,
            bss_vbase,
            unchecked_mode: false,
            allow_unchecked,
            stack_frames: vec![StackFrameRecord { sub_regions: Vec::new() }],
            heap_bytes_live: 0,
            last_write: None,
        }
    }

    pub fn initial_stack_cap(&self) -> BitCap {
        let stack = &self.regions[REGION_STACK as usize];
        BitCap {
            region: REGION_STACK,
            bit_offset: stack.bit_len,
            base_bit: 0,
            len_bits: stack.bit_len,
            perms: stack.perms,
            gen: stack.gen,
        }
    }

    /// Resolves a linked virtual byte address (`pc + delta`) into a bounded capability.
    pub fn cap_from_vaddr(&self, vaddr: i64) -> Result<BitCap, TrapReason> {
        if vaddr < 0 {
            return Err(TrapReason::OutOfBounds);
        }
        let va = vaddr as u64;
        let text_len = self.regions[REGION_TEXT as usize].bytes.len() as u64;
        let ro_len = self.regions[REGION_RODATA as usize].bytes.len() as u64;
        let data_len = self.regions[REGION_DATA as usize].bytes.len() as u64;

        if va < text_len {
            let r = &self.regions[REGION_TEXT as usize];
            return Ok(BitCap {
                region: REGION_TEXT,
                bit_offset: va * 8,
                base_bit: 0,
                len_bits: r.bit_len,
                perms: r.perms,
                gen: r.gen,
            });
        }
        if va >= self.rodata_vbase && va < self.rodata_vbase + ro_len {
            let r = &self.regions[REGION_RODATA as usize];
            return Ok(BitCap {
                region: REGION_RODATA,
                bit_offset: (va - self.rodata_vbase) * 8,
                base_bit: 0,
                len_bits: r.bit_len,
                perms: r.perms,
                gen: r.gen,
            });
        }
        if va >= self.data_vbase && va < self.data_vbase + data_len {
            let r = &self.regions[REGION_DATA as usize];
            return Ok(BitCap {
                region: REGION_DATA,
                bit_offset: (va - self.data_vbase) * 8,
                base_bit: 0,
                len_bits: r.bit_len,
                perms: r.perms,
                gen: r.gen,
            });
        }
        Err(TrapReason::OutOfBounds)
    }

    pub fn validate_cap(&self, cap: BitCap, req_perms: u8) -> Result<&Region, TrapReason> {
        let reg = self
            .regions
            .get(cap.region as usize)
            .ok_or(TrapReason::DanglingCapability)?;
        if !reg.alive || reg.gen != cap.gen {
            return Err(TrapReason::DanglingCapability);
        }
        if (cap.perms & req_perms) != req_perms || (reg.perms & req_perms) != req_perms {
            return Err(TrapReason::PermissionDenied);
        }
        Ok(reg)
    }

    pub fn read_bits(&self, cap: BitCap, disp_bits: i64, width: Width, signed: bool) -> Result<u64, TrapReason> {
        let reg = self.validate_cap(cap, PERM_READ)?;
        let w = width.bits();
        let eff = cap.contains_span(disp_bits, w as u64).ok_or(TrapReason::OutOfBounds)?;
        let end = eff.checked_add(w as u64).ok_or(TrapReason::OutOfBounds)?;
        if end > reg.bit_len {
            return Err(TrapReason::OutOfBounds);
        }
        let val = read_bits_le(&reg.bytes, eff as usize, w);
        if signed {
            Ok(sign_extend(val, w).unwrap() as u64)
        } else {
            Ok(val)
        }
    }

    pub fn write_bits(&mut self, cap: BitCap, disp_bits: i64, width: Width, value: u64) -> Result<(), TrapReason> {
        let w = width.bits();
        let eff = cap.contains_span(disp_bits, w as u64).ok_or(TrapReason::OutOfBounds)?;
        let end = eff.checked_add(w as u64).ok_or(TrapReason::OutOfBounds)?;

        {
            let reg = self.validate_cap(cap, PERM_WRITE)?;
            if end > reg.bit_len {
                return Err(TrapReason::OutOfBounds);
            }
        }
        let reg = &mut self.regions[cap.region as usize];
        write_bits_le(&mut reg.bytes, eff as usize, w, value & width.mask());

        // Clear any capability tag whose 64-bit slot overlaps [eff, end)
        let first_slot = eff & !63;
        let last_slot = (end.saturating_sub(1)) & !63;
        let mut s = first_slot;
        while s <= last_slot {
            reg.cap_slots.remove(&s);
            s = s.saturating_add(64);
        }

        self.last_write = Some(BitWriteEvent {
            region: cap.region,
            bit_offset: eff,
            width_bits: w,
            value: value & width.mask(),
        });
        Ok(())
    }

    pub fn read_cap(&self, cap: BitCap, disp_bits: i64) -> Result<BitCap, TrapReason> {
        let reg = self.validate_cap(cap, PERM_READ | PERM_CAP)?;
        let eff = cap.contains_span(disp_bits, 64).ok_or(TrapReason::OutOfBounds)?;
        if (eff & 63) != 0 {
            return Err(TrapReason::UnalignedAccess);
        }
        if eff + 64 > reg.bit_len {
            return Err(TrapReason::OutOfBounds);
        }
        reg.cap_slots.get(&eff).copied().ok_or(TrapReason::CapabilityForgery)
    }

    pub fn write_cap(&mut self, cap: BitCap, disp_bits: i64, stored: BitCap) -> Result<(), TrapReason> {
        let eff = cap.contains_span(disp_bits, 64).ok_or(TrapReason::OutOfBounds)?;
        if (eff & 63) != 0 {
            return Err(TrapReason::UnalignedAccess);
        }
        {
            let reg = self.validate_cap(cap, PERM_WRITE | PERM_CAP)?;
            if eff + 64 > reg.bit_len {
                return Err(TrapReason::OutOfBounds);
            }
        }
        let reg = &mut self.regions[cap.region as usize];
        write_bits_le(&mut reg.bytes, eff as usize, 64, stored.bit_offset);
        reg.cap_slots.insert(eff, stored);
        self.last_write = Some(BitWriteEvent {
            region: cap.region,
            bit_offset: eff,
            width_bits: 64,
            value: stored.bit_offset,
        });
        Ok(())
    }

    pub fn write_reg_slot(&mut self, cap: BitCap, disp_bits: i64, val: RegValue) -> Result<(), TrapReason> {
        match val {
            RegValue::Bits(v) => self.write_bits(cap, disp_bits, Width::W64, v),
            RegValue::Cap(c) => {
                // Ensure bit offset is 64-bit aligned for cap slots
                let eff = cap.contains_span(disp_bits, 64).ok_or(TrapReason::OutOfBounds)?;
                if (eff & 63) != 0 {
                    return Err(TrapReason::UnalignedAccess);
                }
                self.write_cap(cap, disp_bits, c)
            }
        }
    }

    pub fn read_reg_slot(&self, cap: BitCap, disp_bits: i64) -> Result<RegValue, TrapReason> {
        let reg = self.validate_cap(cap, PERM_READ)?;
        let eff = cap.contains_span(disp_bits, 64).ok_or(TrapReason::OutOfBounds)?;
        if (eff & 63) == 0 {
            if let Some(&c) = reg.cap_slots.get(&eff) {
                return Ok(RegValue::Cap(c));
            }
        }
        let v = self.read_bits(cap, disp_bits, Width::W64, false)?;
        Ok(RegValue::Bits(v))
    }

    pub fn alloc_stack_bits(&mut self, bits: u64) -> Result<BitCap, TrapReason> {
        let byte_len = ((bits.saturating_add(7)) / 8) as usize;
        if byte_len > MAX_HEAP_ALLOC_BYTES {
            return Err(TrapReason::OutOfBounds);
        }
        let id = self.regions.len() as u32;
        self.regions.push(Region {
            id,
            kind: RegionKind::Stack,
            bytes: vec![0u8; byte_len],
            bit_len: bits,
            perms: PERM_READ | PERM_WRITE | PERM_CAP,
            gen: 1,
            alive: true,
            cap_slots: BTreeMap::new(),
        });
        if let Some(frame) = self.stack_frames.last_mut() {
            frame.sub_regions.push(id);
        }
        Ok(BitCap {
            region: id,
            bit_offset: 0,
            base_bit: 0,
            len_bits: bits,
            perms: PERM_READ | PERM_WRITE | PERM_CAP,
            gen: 1,
        })
    }

    pub fn alloc_heap_bits(&mut self, bits: u64) -> Result<BitCap, TrapReason> {
        let byte_len = ((bits.saturating_add(7)) / 8) as usize;
        if self.heap_bytes_live.saturating_add(byte_len) > MAX_HEAP_ALLOC_BYTES {
            return Err(TrapReason::OutOfBounds);
        }
        self.heap_bytes_live += byte_len;
        let id = self.regions.len() as u32;
        self.regions.push(Region {
            id,
            kind: RegionKind::Heap,
            bytes: vec![0u8; byte_len],
            bit_len: bits,
            perms: PERM_READ | PERM_WRITE | PERM_CAP,
            gen: 1,
            alive: true,
            cap_slots: BTreeMap::new(),
        });
        Ok(BitCap {
            region: id,
            bit_offset: 0,
            base_bit: 0,
            len_bits: bits,
            perms: PERM_READ | PERM_WRITE | PERM_CAP,
            gen: 1,
        })
    }

    pub fn free_heap_cap(&mut self, cap: BitCap) -> Result<(), TrapReason> {
        let reg = self.regions.get_mut(cap.region as usize).ok_or(TrapReason::DanglingCapability)?;
        if reg.kind != RegionKind::Heap || !reg.alive || reg.gen != cap.gen || cap.bit_offset != cap.base_bit {
            return Err(TrapReason::DanglingCapability);
        }
        reg.alive = false;
        reg.gen = reg.gen.wrapping_add(1);
        self.heap_bytes_live = self.heap_bytes_live.saturating_sub(reg.bytes.len());
        reg.bytes.clear();
        reg.cap_slots.clear();
        Ok(())
    }

    pub fn push_frame(&mut self) {
        self.stack_frames.push(StackFrameRecord { sub_regions: Vec::new() });
    }

    pub fn pop_frame(&mut self) {
        if self.stack_frames.len() > 1 {
            if let Some(frame) = self.stack_frames.pop() {
                for id in frame.sub_regions {
                    if let Some(reg) = self.regions.get_mut(id as usize) {
                        reg.alive = false;
                        reg.gen = reg.gen.wrapping_add(1);
                        reg.bytes.clear();
                        reg.cap_slots.clear();
                    }
                }
            }
        }
    }

    pub fn copy_bits(&mut self, dst: BitCap, src: BitCap, nbits: u64) -> Result<(), TrapReason> {
        // Validate full bounds before mutating anything
        {
            let sreg = self.validate_cap(src, PERM_READ)?;
            let soff = src.contains_span(0, nbits).ok_or(TrapReason::OutOfBounds)?;
            if soff + nbits > sreg.bit_len {
                return Err(TrapReason::OutOfBounds);
            }
        }
        {
            let dreg = self.validate_cap(dst, PERM_WRITE)?;
            let doff = dst.contains_span(0, nbits).ok_or(TrapReason::OutOfBounds)?;
            if doff + nbits > dreg.bit_len {
                return Err(TrapReason::OutOfBounds);
            }
        }

        // Snapshot source bits first so overlapping intra-region copies behave like memmove
        let mut tmp = Vec::with_capacity(((nbits + 63) / 64) as usize);
        let mut done = 0u64;
        while done < nbits {
            let chunk = ((nbits - done).min(64)) as u8;
            let w = Width::new(chunk).unwrap();
            let v = self.read_bits(src, done as i64, w, false)?;
            tmp.push((chunk, v));
            done += chunk as u64;
        }
        let mut wpos = 0i64;
        for (chunk, val) in tmp {
            let w = Width::new(chunk).unwrap();
            self.write_bits(dst, wpos, w, val)?;
            wpos += chunk as i64;
        }
        Ok(())
    }
}

/// Little-bit-endian unaligned cross-byte extraction of `width` bits (1..=64) at `bit_off`.
#[inline]
pub fn read_bits_le(bytes: &[u8], bit_off: usize, width: u8) -> u64 {
    let mut acc = 0u64;
    let mut rem = width as usize;
    let mut cur_bit = bit_off;
    let mut dst_shift = 0usize;

    while rem > 0 {
        let byte_idx = cur_bit >> 3;
        let bit_in_byte = cur_bit & 7;
        let avail = 8 - bit_in_byte;
        let take = rem.min(avail);
        let mask = ((1u16 << take) - 1) as u8;
        let part = ((bytes[byte_idx] >> bit_in_byte) & mask) as u64;
        acc |= part << dst_shift;
        cur_bit += take;
        dst_shift += take;
        rem -= take;
    }
    acc
}

/// Little-bit-endian unaligned cross-byte insertion of `width` bits (1..=64) at `bit_off`.
#[inline]
pub fn write_bits_le(bytes: &mut [u8], bit_off: usize, width: u8, value: u64) {
    let mut rem = width as usize;
    let mut cur_bit = bit_off;
    let mut src_shift = 0usize;

    while rem > 0 {
        let byte_idx = cur_bit >> 3;
        let bit_in_byte = cur_bit & 7;
        let avail = 8 - bit_in_byte;
        let put = rem.min(avail);
        let mask = (((1u16 << put) - 1) as u8) << bit_in_byte;
        let part = (((value >> src_shift) & ((1u64 << put) - 1)) as u8) << bit_in_byte;
        bytes[byte_idx] = (bytes[byte_idx] & !mask) | part;
        cur_bit += put;
        src_shift += put;
        rem -= put;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_cross_byte_bit_offsets_and_widths() {
        let mut buf = vec![0u8; 32];
        for off in 0..32usize {
            for w in 1..=64u8 {
                buf.fill(0xA5);
                let pattern = 0xDEAD_BEEF_CAFE_BABEu64 & Width::new(w).unwrap().mask();
                write_bits_le(&mut buf, off, w, pattern);
                let got = read_bits_le(&buf, off, w);
                assert_eq!(got, pattern, "mismatch at off={off}, w={w}");
            }
        }
    }
}
