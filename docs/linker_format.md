# Silt Object, Executable, and Linker Format

## Container Headers

Both `.slto` (relocatable object) and `.sltx` (linked executable) begin with a 20-byte fixed header:
- `[0..4]`: Magic (`"SLTO"` or `"SLTX"`)
- `[4..6]`: Format version `major` (1)
- `[6..8]`: Format version `minor` (0)
- `[8..10]`: ISA version `major` (1)
- `[10..12]`: ISA version `minor` (0)
- `[12..16]`: CRC32 over payload bytes
- `[16..20]`: Payload length in bytes

## Sections and Linking Layout

1. `.text`: little-endian 16-bit parcel instruction stream.
2. `.rodata`: read-only constants and `.bits`-packed bitfields, placed at 4096-byte virtual alignment after `.text`.
3. `.data`: initialized read-write data, placed at 4096-byte virtual alignment after `.rodata`.
4. `.bss`: zero-initialized size reservation (`bss_bytes`).

Note: Virtual offsets unify section addressing for `adr.m`/`adr.l` symbol computation, while the capability VM maintains isolated region descriptors (`CONST`, `STATIC`, `STACK`, `HEAP`) with strict bounds and generation checks.

## Relocations and Relaxation

- `PcRel16`, `PcRel32M`, `PcRel48L`: PC-relative signed offsets checked for instruction alignment, boundary membership, and range.
- `Abs32`, `Abs64`: 32-bit and 64-bit symbol slots.
- Overlapping relocation patch ranges, unresolved externals, duplicate globals, and instruction-interior targets fail linking deterministically.

See [diagrams/02_linker_reloc.svg](diagrams/02_linker_reloc.svg).
