# Walkthrough 01: Cross-Byte Bit-Addressed Telemetry Frame Parser

Source files:
- Program: [examples/01_cross_byte_parser.silt](../../examples/01_cross_byte_parser.silt)
- Disassembly / Encoding: [crates/silt-isa/src/encode.rs](../../crates/silt-isa/src/encode.rs)
- Bit Memory Semantics: [crates/silt-vm/src/memory.rs](../../crates/silt-vm/src/memory.rs)
- Diagram: [Bit Memory & Capability Model](../diagrams/03_bit_memory_cap.svg)

## Packet Bit Layout

Standard byte-aligned parsers require manual masking and shifting across byte boundaries to decode packed telemetry headers. In Silt, `parse_frame` operates directly on a 32-bit telemetry header starting at arbitrary bit offset `start_bit = 3` (spanning bytes 0 through 4):

```text
Bit Offset (relative to cap_base):
  [0..3)   u3   version / tag
  [3..16)  s13  signed sensor delta (crosses bytes 0, 1, 2)
  [16..21) u5   channel id (crosses bytes 2, 3)
  [21..32) u11  payload checksum (crosses bytes 3, 4)
```

## Execution Trace

1. `_start` takes the base capability of `.data` buffer `frame_bytes` via `adr.l r16, frame_bytes`.
2. `cap.off r18, r16, r17` shifts the capability cursor by `r17 = 3` bits while preserving provenance (`region_id`, `gen`, `[base_bit .. base_bit + len_bits)`).
3. Four sub-word, cross-byte loads read the header natively in 4 instructions:
   - `ldbit.u.w3 r2, [r18, #0]`
   - `ldbit.s.w13 r3, [r18, #3]` (automatically sign-extends bit 12 across bits `[13..64)`)
   - `ldbit.u.w5 r4, [r18, #16]`
   - `ldbit.u.w11 r5, [r18, #21]`
4. Returning to `_start`, values are validated identically across `ReferenceVm`, `OptimizedVm`, and `silt native` (`a64`), printing `CROSS_BYTE_PARSER_OK`.

## Verification

```bash
make build
target/release/silt assemble examples/01_cross_byte_parser.silt -o /tmp/ex01.sltx
target/release/silt run --engine ref /tmp/ex01.sltx
target/release/silt run --engine opt /tmp/ex01.sltx
```
