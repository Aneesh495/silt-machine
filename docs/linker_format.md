# Silt Object, Executable, and Linker Format

All Silt object files (`.slto`) and linked executables (`.sltx`) use deterministic, little-endian binary serialization protected by CRC32 framing and (for `.sltx`) a cryptographic SHA-256 payload digest. Zero external compression or serialization dependencies are required.

## 1. Container Header Layout (20 Bytes)

Both container formats share an identical 20-byte fixed header verified by [crates/silt-obj/src/format.rs](../crates/silt-obj/src/format.rs):

| Byte Range | Field Type | Name | Expected Value / Check |
|---|---|---|---|
| `0x00..0x04` | `[u8; 4]` | `magic` | `"SLTO"` (`0x53 0x4C 0x54 0x4F`) or `"SLTX"` (`0x53 0x4C 0x54 0x58`) |
| `0x04..0x06` | `u16` | `format_major` | `1` (must equal `FORMAT_VERSION_MAJOR`) |
| `0x06..0x08` | `u16` | `format_minor` | `0` (must equal `FORMAT_VERSION_MINOR`) |
| `0x08..0x0A` | `u16` | `isa_major` | `1` (must equal `ISA_VERSION_MAJOR`) |
| `0x0A..0x0C` | `u16` | `isa_minor` | `0` (must equal `ISA_VERSION_MINOR`) |
| `0x0C..0x10` | `u32` | `crc32` | IEEE CRC32 over exact `payload_len` bytes following the header |
| `0x10..0x14` | `u32` | `payload_len` | Byte count after header; file length must equal `20 + payload_len` |

Any trailing bytes after `20 + payload_len`, truncated payload, unknown `magic`, version mismatch, or CRC32 mismatch fails parsing with `ObjError`.

## 2. Feature Flags (`features: u32`)

| Bit | Constant | Value | Meaning |
|---|---|---|---|
| `0` | `FEATURE_SAFE_CAP` | `0x0000_0001` | Enforces strict capability provenance and bounds checking |
| `1` | `FEATURE_ALLOW_UNCHECKED` | `0x0000_0002` | Permits `capmode #1` transition; rejected if unset |
| `2..31` | Reserved | `0` | Any non-zero unknown bit fails `from_bytes` with `ObjError::UnsupportedFeatures` |

When linking multiple `.slto` inputs in [crates/silt-obj/src/linker.rs](../crates/silt-obj/src/linker.rs), output `features` starts at `FEATURE_SAFE_CAP` and ORs `FEATURE_ALLOW_UNCHECKED` if any object requests it.

## 3. Section Kinds, Symbol Bindings, and Serialization Order

### 3.1 Section Kind Tags (`SectionKind: u8`)

| Code | Section | Contents and Permissions |
|---|---|---|
| `0` | `.text` | Mixed 16/32/48/64-bit Silt-1 instruction parcels (RX only) |
| `1` | `.rodata` | Read-only constants, strings, and `.bits` packed data (R only) |
| `2` | `.data` | Initialized read-write mutable globals (RW only) |
| `3` | `.bss` | Zero-initialized read-write reservation sized by `bss_bytes: u64`, at most `MAX_BSS_BYTES` (1 GiB) after linking; the linker, verifier, and both VMs reject larger sizes |
| `4` | `Extern` | Unbound imported symbol placeholder (allowed only in `.slto`) |

### 3.2 Symbol Record Table

Strings encode as `(len: u16, utf8_bytes)`. Byte buffers encode as `(len: u32, raw_bytes)`.

Each `Symbol` entry encodes:
1. `name: str`
2. `section: u8` (`0..=4`)
3. `offset: u64` (byte offset relative to section base)
4. `binding: u8` (`0=Local`, `1=Global`, `2=Extern`)
5. `size: u64`

Each `SourceMapEntry` encodes `(code_offset: u32, file: str, line: u32, col: u32)`.

### 3.3 Payload Layout: `.slto` vs `.sltx`

**`.slto` Payload Order**:
`module_name (str)` -> `features (u32)` -> `text (bytes)` -> `rodata (bytes)` -> `data (bytes)` -> `bss_bytes (u64)` -> `symbols (count u32 + entries)` -> `relocs (count u32 + entries)` -> `srcmap (count u32 + entries)`.

**`.sltx` Payload Order**:
`features (u32)` -> `entry_offset (u64)` -> `text (bytes)` -> `rodata (bytes)` -> `data (bytes)` -> `bss_bytes (u64)` -> `symbols (count u32 + entries)` -> `srcmap (count u32 + entries)` -> `payload_sha256 ([u8; 32])`.

The 32-byte trailing SHA-256 digest is computed by `SiltExecutable::compute_digest` over:
`features (u32 le)` || `entry_offset (u64 le)` || `bss_bytes (u64 le)` || `text.len() (u64 le)` || `text` || `rodata.len() (u64 le)` || `rodata` || `data.len() (u64 le)` || `data`.

## 4. Relocation Model and Linker Pipeline

Each `Relocation` entry encodes `(section: u8, offset: u64, kind: u8, symbol: str, addend: i64)`. Relocation kinds (`RelocKind`):

| Code | Variant | Patch Width | Target Semantics and Constraints |
|---|---|---|---|
| `0` | `PcRel16` | `2` bytes | Patches `b.s` (10-bit parcel) or `bcc.s` (6-bit parcel) signed offset `((target + addend) - pc) / 2` |
| `1` | `PcRel32M` | `4` bytes | Patches `b.m`/`call.m`/`tail.m` (24-bit), `bcc.m` (20-bit), `cbz`/`cbnz` (19-bit) parcel offset, or `adr.m` 19-bit signed byte delta |
| `2` | `PcRel48L` | `6` bytes | Patches `b.l`/`bcc.l`/`call.l`/`tail.l` 32-bit parcel offset, or `adr.l` 32-bit signed byte delta |
| `3` | `Abs32` | `4` bytes | Patches `movi32` immediate (`u32`) or a 32-bit slot in `.rodata`/`.data` |
| `4` | `Abs64` | `8` bytes | Patches a 64-bit slot in `.rodata`/`.data` |

### 4.1 Multi-Pass Linking Guarantees

1. **Concatenation Alignment**: Per-module `.text` is 2-byte aligned; `.rodata`, `.data`, and `.bss` are 16-byte aligned.
2. **Global Section Virtual Addresses**: Unified virtual addressing aligns `.rodata`, `.data`, and `.bss` at 4096-byte page boundaries (`text_vbase = 0`).
3. **Symbol Resolution**: Local symbols resolve only within their defining module; duplicate `Global` definitions across modules fail with `ObjError::DuplicateSymbol`; unresolved names fail with `ObjError::UnresolvedSymbol`.
4. **Overlap Detection**: Relocations within `.text`, `.rodata`, or `.data` must occupy disjoint byte intervals; overlaps fail with `ObjError::RelocOverlapping`.
5. **Interior-Target Prevention**: Every text-to-text PC-relative relocation target must match a scanned instruction start boundary from `scan_boundaries(&text)`. Landing inside a multi-parcel instruction fails with `ObjError::InteriorTarget`.
6. **Range Validation**: Signed immediate fields outside their encoded bit width fail deterministically with `ObjError::RelocOutOfRange`.

## 5. Static Verifier Contract (`verify_executable`)

Before execution or lowering, [crates/silt-obj/src/verifier.rs](../crates/silt-obj/src/verifier.rs) checks:
- `.text` is non-empty and cleanly scans end-to-end into instruction boundaries.
- `entry_offset` lies within `.text` and matches an instruction start boundary.
- `capmode #1` (`unchecked: true`) appears only if `FEATURE_ALLOW_UNCHECKED` is set.
- Every direct static branch (`BranchS`, `BranchCondS`, `BranchM`, `BranchCondM`, `CallM`, `TailM`, `Cbz`, `Cbnz`, `BranchL`, `BranchCondL`, `CallL`, `TailL`) targets a valid boundary inside `.text`.
- Every symbol offset lies within its declared section size bound.

See [diagrams/02_linker_reloc.svg](diagrams/02_linker_reloc.svg).
