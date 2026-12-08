//! Silt Object (.slto) and Executable (.sltx) binary serialization and parsing.

use crate::hash::{crc32, sha256};
use silt_isa::{ISA_VERSION_MAJOR, ISA_VERSION_MINOR};

pub const MAGIC_SLTO: &[u8; 4] = b"SLTO";
pub const MAGIC_SLTX: &[u8; 4] = b"SLTX";
pub const FORMAT_VERSION_MAJOR: u16 = 1;
pub const FORMAT_VERSION_MINOR: u16 = 0;

pub const FEATURE_SAFE_CAP: u32 = 1 << 0;
pub const FEATURE_ALLOW_UNCHECKED: u32 = 1 << 1;
pub const KNOWN_FEATURES_MASK: u32 = FEATURE_SAFE_CAP | FEATURE_ALLOW_UNCHECKED;

/// Largest .bss an executable may declare (1 GiB). The VMs allocate .bss
/// eagerly, so a larger, corrupt, or hostile size is rejected up front
/// instead of aborting the process when it is allocated.
pub const MAX_BSS_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SectionKind {
    Text = 0,
    Rodata = 1,
    Data = 2,
    Bss = 3,
    Extern = 4,
}

impl SectionKind {
    pub fn from_u8(v: u8) -> Result<Self, ObjError> {
        match v {
            0 => Ok(Self::Text),
            1 => Ok(Self::Rodata),
            2 => Ok(Self::Data),
            3 => Ok(Self::Bss),
            4 => Ok(Self::Extern),
            _ => Err(ObjError::Malformed(format!("unknown section kind {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SymBinding {
    Local = 0,
    Global = 1,
    Extern = 2,
}

impl SymBinding {
    pub fn from_u8(v: u8) -> Result<Self, ObjError> {
        match v {
            0 => Ok(Self::Local),
            1 => Ok(Self::Global),
            2 => Ok(Self::Extern),
            _ => Err(ObjError::Malformed(format!("unknown symbol binding {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RelocKind {
    PcRel16 = 0,   // B.S (10-bit parcel), BCC.S (6-bit parcel)
    PcRel32M = 1,  // B.M / CALL.M / TAIL.M (24-bit), BCC.M (20-bit), CBZ/CBNZ/ADR.M (19-bit)
    PcRel48L = 2,  // B.L / BCC.L / CALL.L / TAIL.L / ADR.L (32-bit parcel)
    Abs32 = 3,     // Movi32 imm32 or 32-bit data slot
    Abs64 = 4,     // 64-bit data slot
}

impl RelocKind {
    pub fn from_u8(v: u8) -> Result<Self, ObjError> {
        match v {
            0 => Ok(Self::PcRel16),
            1 => Ok(Self::PcRel32M),
            2 => Ok(Self::PcRel48L),
            3 => Ok(Self::Abs32),
            4 => Ok(Self::Abs64),
            _ => Err(ObjError::Malformed(format!("unknown reloc kind {v}"))),
        }
    }

    pub const fn patch_byte_len(self) -> usize {
        match self {
            Self::PcRel16 => 2,
            Self::PcRel32M => 4,
            Self::PcRel48L => 6,
            Self::Abs32 => 4,
            Self::Abs64 => 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub section: SectionKind,
    pub offset: u64,
    pub binding: SymBinding,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relocation {
    pub section: SectionKind,
    pub offset: u64,
    pub kind: RelocKind,
    pub symbol: String,
    pub addend: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMapEntry {
    pub code_offset: u32,
    pub file: String,
    pub line: u32,
    pub col: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiltObject {
    pub module_name: String,
    pub features: u32,
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
    pub bss_bytes: u64,
    pub symbols: Vec<Symbol>,
    pub relocs: Vec<Relocation>,
    pub srcmap: Vec<SourceMapEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiltExecutable {
    pub features: u32,
    pub entry_offset: u64,
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
    pub bss_bytes: u64,
    pub symbols: Vec<Symbol>,
    pub srcmap: Vec<SourceMapEntry>,
    pub payload_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjError {
    Truncated,
    BadMagic([u8; 4]),
    VersionMismatch { major: u16, minor: u16 },
    UnsupportedFeatures(u32),
    ChecksumMismatch { expected: u32, actual: u32 },
    DigestMismatch,
    Malformed(String),
    DuplicateSymbol(String),
    UnresolvedSymbol(String),
    RelocOutOfRange { symbol: String, offset: i64, kind: RelocKind },
    RelocMisaligned { symbol: String, offset: u64 },
    RelocOverlapping { offset_a: u64, offset_b: u64 },
    InteriorTarget { source_pc: usize, target_pc: i64 },
    OutOfCodeBounds { source_pc: usize, target_pc: i64 },
    IsaError(String),
}

impl std::fmt::Display for ObjError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated binary object/executable"),
            Self::BadMagic(m) => write!(f, "bad magic bytes: {m:?}"),
            Self::VersionMismatch { major, minor } => {
                write!(f, "version mismatch: {major}.{minor}")
            }
            Self::UnsupportedFeatures(bits) => {
                write!(f, "unsupported feature flags: 0x{bits:08x}")
            }
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "CRC32 mismatch: expected 0x{expected:08x}, got 0x{actual:08x}")
            }
            Self::DigestMismatch => write!(f, "SHA-256 payload digest mismatch"),
            Self::Malformed(msg) => write!(f, "malformed binary: {msg}"),
            Self::DuplicateSymbol(s) => write!(f, "duplicate global symbol `{s}`"),
            Self::UnresolvedSymbol(s) => write!(f, "unresolved symbol `{s}`"),
            Self::RelocOutOfRange { symbol, offset, kind } => {
                write!(f, "relocation {kind:?} for `{symbol}` out of range (value={offset})")
            }
            Self::RelocMisaligned { symbol, offset } => {
                write!(f, "relocation for `{symbol}` targets misaligned offset {offset}")
            }
            Self::RelocOverlapping { offset_a, offset_b } => {
                write!(f, "overlapping relocation patch fields at {offset_a} and {offset_b}")
            }
            Self::InteriorTarget { source_pc, target_pc } => {
                write!(f, "branch at 0x{source_pc:x} targets instruction interior 0x{target_pc:x}")
            }
            Self::OutOfCodeBounds { source_pc, target_pc } => {
                write!(f, "branch at 0x{source_pc:x} targets out-of-bounds offset {target_pc}")
            }
            Self::IsaError(s) => write!(f, "ISA verification error: {s}"),
        }
    }
}

impl std::error::Error for ObjError {}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        let b = s.as_bytes();
        self.u16(b.len() as u16);
        self.buf.extend_from_slice(b);
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ObjError> {
        if self.pos.checked_add(n).is_none_or(|end| end > self.buf.len()) {
            return Err(ObjError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ObjError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ObjError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, ObjError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, ObjError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Result<i64, ObjError> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, ObjError> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
    fn str(&mut self) -> Result<String, ObjError> {
        let len = self.u16()? as usize;
        let b = self.take(len)?;
        String::from_utf8(b.to_vec()).map_err(|_| ObjError::Malformed("invalid UTF-8 string".into()))
    }
}

impl SiltObject {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut p = Writer::new();
        p.str(&self.module_name);
        p.u32(self.features);
        p.bytes(&self.text);
        p.bytes(&self.rodata);
        p.bytes(&self.data);
        p.u64(self.bss_bytes);
        p.u32(self.symbols.len() as u32);
        for s in &self.symbols {
            p.str(&s.name);
            p.u8(s.section as u8);
            p.u64(s.offset);
            p.u8(s.binding as u8);
            p.u64(s.size);
        }
        p.u32(self.relocs.len() as u32);
        for r in &self.relocs {
            p.u8(r.section as u8);
            p.u64(r.offset);
            p.u8(r.kind as u8);
            p.str(&r.symbol);
            p.i64(r.addend);
        }
        p.u32(self.srcmap.len() as u32);
        for sm in &self.srcmap {
            p.u32(sm.code_offset);
            p.str(&sm.file);
            p.u32(sm.line);
            p.u32(sm.col);
        }

        let crc = crc32(&p.buf);
        let mut out = Writer::new();
        out.buf.extend_from_slice(MAGIC_SLTO);
        out.u16(FORMAT_VERSION_MAJOR);
        out.u16(FORMAT_VERSION_MINOR);
        out.u16(ISA_VERSION_MAJOR);
        out.u16(ISA_VERSION_MINOR);
        out.u32(crc);
        out.u32(p.buf.len() as u32);
        out.buf.extend_from_slice(&p.buf);
        out.buf
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ObjError> {
        let mut hdr = Reader::new(raw);
        let magic: [u8; 4] = hdr.take(4)?.try_into().unwrap();
        if &magic != MAGIC_SLTO {
            return Err(ObjError::BadMagic(magic));
        }
        let fmt_maj = hdr.u16()?;
        let fmt_min = hdr.u16()?;
        if fmt_maj != FORMAT_VERSION_MAJOR || fmt_min != FORMAT_VERSION_MINOR {
            return Err(ObjError::VersionMismatch { major: fmt_maj, minor: fmt_min });
        }
        let isa_maj = hdr.u16()?;
        let isa_min = hdr.u16()?;
        if isa_maj != ISA_VERSION_MAJOR || isa_min != ISA_VERSION_MINOR {
            return Err(ObjError::VersionMismatch { major: isa_maj, minor: isa_min });
        }
        let expected_crc = hdr.u32()?;
        let payload_len = hdr.u32()? as usize;
        let payload = hdr.take(payload_len)?;
        if hdr.pos != raw.len() {
            return Err(ObjError::Malformed("trailing bytes after SLTO payload".into()));
        }
        let actual_crc = crc32(payload);
        if actual_crc != expected_crc {
            return Err(ObjError::ChecksumMismatch { expected: expected_crc, actual: actual_crc });
        }

        let mut r = Reader::new(payload);
        let module_name = r.str()?;
        let features = r.u32()?;
        if (features & !KNOWN_FEATURES_MASK) != 0 {
            return Err(ObjError::UnsupportedFeatures(features));
        }
        let text = r.bytes()?;
        let rodata = r.bytes()?;
        let data = r.bytes()?;
        let bss_bytes = r.u64()?;
        let sym_count = r.u32()? as usize;
        let mut symbols = Vec::with_capacity(sym_count.min(1024));
        for _ in 0..sym_count {
            symbols.push(Symbol {
                name: r.str()?,
                section: SectionKind::from_u8(r.u8()?)?,
                offset: r.u64()?,
                binding: SymBinding::from_u8(r.u8()?)?,
                size: r.u64()?,
            });
        }
        let reloc_count = r.u32()? as usize;
        let mut relocs = Vec::with_capacity(reloc_count.min(1024));
        for _ in 0..reloc_count {
            relocs.push(Relocation {
                section: SectionKind::from_u8(r.u8()?)?,
                offset: r.u64()?,
                kind: RelocKind::from_u8(r.u8()?)?,
                symbol: r.str()?,
                addend: r.i64()?,
            });
        }
        let sm_count = r.u32()? as usize;
        let mut srcmap = Vec::with_capacity(sm_count.min(1024));
        for _ in 0..sm_count {
            srcmap.push(SourceMapEntry {
                code_offset: r.u32()?,
                file: r.str()?,
                line: r.u32()?,
                col: r.u32()?,
            });
        }
        if r.pos != payload.len() {
            return Err(ObjError::Malformed("unconsumed bytes in SLTO payload".into()));
        }
        Ok(Self {
            module_name,
            features,
            text,
            rodata,
            data,
            bss_bytes,
            symbols,
            relocs,
            srcmap,
        })
    }
}

impl SiltExecutable {
    pub fn compute_digest(text: &[u8], rodata: &[u8], data: &[u8], bss_bytes: u64, entry_offset: u64, features: u32) -> [u8; 32] {
        let mut buf = Vec::with_capacity(text.len() + rodata.len() + data.len() + 24);
        buf.extend_from_slice(&features.to_le_bytes());
        buf.extend_from_slice(&entry_offset.to_le_bytes());
        buf.extend_from_slice(&bss_bytes.to_le_bytes());
        buf.extend_from_slice(&(text.len() as u64).to_le_bytes());
        buf.extend_from_slice(text);
        buf.extend_from_slice(&(rodata.len() as u64).to_le_bytes());
        buf.extend_from_slice(rodata);
        buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
        buf.extend_from_slice(data);
        sha256(&buf)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut p = Writer::new();
        p.u32(self.features);
        p.u64(self.entry_offset);
        p.bytes(&self.text);
        p.bytes(&self.rodata);
        p.bytes(&self.data);
        p.u64(self.bss_bytes);
        p.u32(self.symbols.len() as u32);
        for s in &self.symbols {
            p.str(&s.name);
            p.u8(s.section as u8);
            p.u64(s.offset);
            p.u8(s.binding as u8);
            p.u64(s.size);
        }
        p.u32(self.srcmap.len() as u32);
        for sm in &self.srcmap {
            p.u32(sm.code_offset);
            p.str(&sm.file);
            p.u32(sm.line);
            p.u32(sm.col);
        }
        p.buf.extend_from_slice(&self.payload_sha256);

        let crc = crc32(&p.buf);
        let mut out = Writer::new();
        out.buf.extend_from_slice(MAGIC_SLTX);
        out.u16(FORMAT_VERSION_MAJOR);
        out.u16(FORMAT_VERSION_MINOR);
        out.u16(ISA_VERSION_MAJOR);
        out.u16(ISA_VERSION_MINOR);
        out.u32(crc);
        out.u32(p.buf.len() as u32);
        out.buf.extend_from_slice(&p.buf);
        out.buf
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ObjError> {
        let mut hdr = Reader::new(raw);
        let magic: [u8; 4] = hdr.take(4)?.try_into().unwrap();
        if &magic != MAGIC_SLTX {
            return Err(ObjError::BadMagic(magic));
        }
        let fmt_maj = hdr.u16()?;
        let fmt_min = hdr.u16()?;
        if fmt_maj != FORMAT_VERSION_MAJOR || fmt_min != FORMAT_VERSION_MINOR {
            return Err(ObjError::VersionMismatch { major: fmt_maj, minor: fmt_min });
        }
        let isa_maj = hdr.u16()?;
        let isa_min = hdr.u16()?;
        if isa_maj != ISA_VERSION_MAJOR || isa_min != ISA_VERSION_MINOR {
            return Err(ObjError::VersionMismatch { major: isa_maj, minor: isa_min });
        }
        let expected_crc = hdr.u32()?;
        let payload_len = hdr.u32()? as usize;
        let payload = hdr.take(payload_len)?;
        if hdr.pos != raw.len() {
            return Err(ObjError::Malformed("trailing bytes after SLTX payload".into()));
        }
        let actual_crc = crc32(payload);
        if actual_crc != expected_crc {
            return Err(ObjError::ChecksumMismatch { expected: expected_crc, actual: actual_crc });
        }

        let mut r = Reader::new(payload);
        let features = r.u32()?;
        if (features & !KNOWN_FEATURES_MASK) != 0 {
            return Err(ObjError::UnsupportedFeatures(features));
        }
        let entry_offset = r.u64()?;
        let text = r.bytes()?;
        let rodata = r.bytes()?;
        let data = r.bytes()?;
        let bss_bytes = r.u64()?;
        let sym_count = r.u32()? as usize;
        let mut symbols = Vec::with_capacity(sym_count.min(1024));
        for _ in 0..sym_count {
            symbols.push(Symbol {
                name: r.str()?,
                section: SectionKind::from_u8(r.u8()?)?,
                offset: r.u64()?,
                binding: SymBinding::from_u8(r.u8()?)?,
                size: r.u64()?,
            });
        }
        let sm_count = r.u32()? as usize;
        let mut srcmap = Vec::with_capacity(sm_count.min(1024));
        for _ in 0..sm_count {
            srcmap.push(SourceMapEntry {
                code_offset: r.u32()?,
                file: r.str()?,
                line: r.u32()?,
                col: r.u32()?,
            });
        }
        let digest: [u8; 32] = r.take(32)?.try_into().unwrap();
        if r.pos != payload.len() {
            return Err(ObjError::Malformed("unconsumed bytes in SLTX payload".into()));
        }
        let computed = Self::compute_digest(&text, &rodata, &data, bss_bytes, entry_offset, features);
        if computed != digest {
            return Err(ObjError::DigestMismatch);
        }
        Ok(Self {
            features,
            entry_offset,
            text,
            rodata,
            data,
            bss_bytes,
            symbols,
            srcmap,
            payload_sha256: digest,
        })
    }
}
