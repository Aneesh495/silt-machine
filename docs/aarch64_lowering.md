# Silt Direct AArch64 Lowering

## Register Mapping and AAPCS64 Compliance

Silt registers map directly to AArch64 hardware registers without an interpreter dispatch loop:
- `r0..r15` -> `x0..x15` (caller-saved arguments/temporaries)
- `r16..r24` -> `x19..x27` (callee-saved)
- `r25..r27` -> spilled slots in `SiltNativeCtx` (`[x28, #0..24]`)
- `r28 (fp)` -> `x29`, `r29 (lr)` -> `x30`, `r30 (sp)` -> `sp` (16-byte aligned), `r31 (zr)` -> `xzr`
- `x16, x17` -> lowering scratch registers; `x28` -> `SiltNativeCtx*` base pointer; `x18` is untouched (platform-reserved).

## Native Bit-Memory and Capability Guards

Every capability handle carries a `0x5A` tag in bits `[63:56]` pointing to a 48-byte `SiltCapDesc`:
`host_base | bit_offset | base_bit | len_bits | perms | expected_gen | region_hdr_ptr`.
Inline A64 guard sequences verify the `0x5A` tag, region liveness generation, permission bit (`R` or `W`), and overflow-safe `[base_bit, base_bit + len_bits)` bounds before computing byte offsets and extracting/inserting unaligned bit slices across byte boundaries.

See [diagrams/06_aarch64_lowering.svg](diagrams/06_aarch64_lowering.svg).
