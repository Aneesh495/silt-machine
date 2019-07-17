# Silt Direct AArch64 Lowering

## Register Mapping and AAPCS64 Compliance

Silt registers map to AArch64 hardware registers without an interpreter dispatch loop (`crates/silt-a64/src/lower.rs`):
- `r0..r7`, `r9..r15` -> `x0..x7`, `x9..x15` (caller-saved arguments/temporaries)
- `r8`, `r25..r27` -> spilled cleanly into `SiltNativeCtx` (`CTX_SPILL_R8 = 176`, `CTX_SPILL_R25..27 = 0..16`)
- `r16..r24` -> `x19..x27` (callee-saved, pushed/popped by `enter`/`leave`)
- `r28 (fp)` -> `x29`, `r29 (lr)` -> `x30`, `r30 (sp)` -> `sp` (16-byte aligned), `r31 (zr)` -> `xzr`
- `x8`, `x16`, `x17` -> dedicated non-aliasing hardware scratch registers (zero Silt GPR collision)
- `x28` -> `SiltNativeCtx*` base pointer (`184` bytes total); `x18` is left untouched (Darwin platform-reserved).

All Silt instructions lowered via inline runtime helper calls (`ldbit`, `stbit`, `ldcap`, `stcap`, `heap.alloc`, `heap.free`, `stack.alloc`, `bitslice.copy`, `cap.off`, `cap.slice`, `cap.perms`, `adr`, `hostcall`, `br`) preserve `x30` (`LR`) and scratch registers around `bl` so leaf functions without `enter`/`leave` execute safely.

## Width-Exact Rotation and Overflow Arithmetic

- 64-bit `rol`/`ror` lowers directly to A64 `RORV` (`64 - amt` for `rol`).
- Sub-64-bit rotations (`W < 64`) reduce shift count modulo `W` and splice `((a >> rot) | (a << (W - rot))) & mask(W)` rather than hardware 64-bit `RORV`, matching FIPS 180-4 SHA-256 and odd widths (`W=5`, `W=13`).
- Trapping multiplication and division overflow uses `UMULH` / `SMULH` checks plus conditional trap branches (`h_trap`).

## Native Bit-Memory and Capability Guards

Every capability handle carries a `0x5A` tag in bits `[63:56]` pointing to a 48-byte `SiltCapDesc`:
`host_base | bit_offset | base_bit | len_bits | perms | expected_gen | region_hdr_ptr`.
Inline A64 guard sequences verify the `0x5A` tag, region liveness generation (including linked `frame_hdr` nodes torn down on `leave`), permission mask, and overflow-safe `[base_bit, base_bit + len_bits)` bounds before computing byte offsets and extracting/inserting unaligned bit slices across byte boundaries.

See [diagrams/06_aarch64_lowering.svg](diagrams/06_aarch64_lowering.svg).
