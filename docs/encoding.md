# Silt-1 Binary Encoding and Bit-Interval Reference

## Parcel Layout

Silt-1 streams consist of 16-bit little-endian parcels (`p0`, `p1`, `p2`, `p3`). The lowest two bits `p0[1:0]` encode parcel count minus one:

- `00`: 16-bit compact instruction (2 bytes)
- `01`: 32-bit standard instruction (4 bytes)
- `10`: 48-bit long instruction (6 bytes)
- `11`: 64-bit extended instruction (8 bytes)

## Bit-Field Families

1. **Compact 16-bit (`00`)**: `op4 = p0[5:2]`. Supports `nop`, `ret`, `halt`, `trap.s`, `mov.s`, `ldi.s`, `add.s`, `sub.s`, `addi.s`, `cmp.s`, `and.s`, `orr.s`, `eor.s`, `b.s`, `bcc.s`, `push.s`, `pop.s`. All 32 architectural registers `r0..r31` are directly addressable via 5-bit fields `[10:6]` and `[15:11]`.
2. **ALU 32-bit (`01`, `op6 = 0x00..=0x0F`)**: `[31:29]=variant`, `[28:23]=w_m1`, `[22:18]=rb`, `[17:13]=ra`, `[12:8]=rd`.
3. **Bitfield 32-bit (`01`, `op6 = 0x1C..=0x1E`)**: `[31:30]=0`, `[29:24]=w_m1`, `[23:18]=lsb`, `[17:13]=ra`, `[12:8]=rd`.
4. **Bit-Memory 32-bit (`01`, `op6 = 0x20..=0x25`)**: `ldbit.u`, `ldbit.s`, `stbit` use signed 8-bit bit displacement `[31:24]`; indexed variants `ldbit.ux`, `ldbit.sx`, `stbit.x` use register index `[22:18]` scaled by `2^scale_log2` bits (`scale_log2` in `0..=6`).
5. **Long 48-bit (`10`, `op6 = 0x00..=0x07`)**: 32-bit signed parcel offsets for branches/calls/addresses, 32-bit immediate moves, and 21-bit signed bit-offset memory operations.
6. **Extended 64-bit (`11`, `op6 = 0x00..=0x03`)**: 48-bit immediate/page-offset loads, bit-slice memory copy, and capability mode transition.

## Annotated Dump Format

`silt disasm --bits` prints each instruction's virtual offset, relative byte offset, little-endian hex bytes, canonical mnemonic, and `[hi:lo]=field=hex` interval breakdown. See [diagrams/01_encoding_layout.svg](diagrams/01_encoding_layout.svg).
