# Silt Direct AArch64 Lowering

The native backend in [crates/silt-a64](../crates/silt-a64/src/lib.rs) translates Silt-1 executables directly to AArch64 machine code with zero interpreter dispatch overhead, dual ABI targets (`LinuxElf64` for standalone Linux binaries/relocatables and `DarwinCAbi` for Apple Silicon JIT execution), and inline capability provenance verification.

## 1. Register Mapping and AAPCS64 Compliance

All 32 architectural Silt registers map cleanly to AAPCS64 without register allocation stalls ([crates/silt-a64/src/lower.rs](../crates/silt-a64/src/lower.rs)):

| Silt Register | AArch64 Location | Role / Preservation |
|---|---|---|
| `r0..r7` | `x0..x7` | Arguments, return value, caller-saved |
| `r8` | Spilled at `SiltNativeCtx + 176` (`CTX_SPILL_R8`) | Caller-saved (freed `x8` as scratch #3) |
| `r9..r15` | `x9..x15` | Temporaries, caller-saved |
| `r16..r24` | `x19..x27` | Callee-saved hardware GPRs |
| `r25..r27` | Spilled at `SiltNativeCtx + 0, +8, +16` | Callee-saved via `enter`/`leave` context spill |
| `fp` (`r28`) | `x29` | Frame pointer |
| `lr` (`r29`) | `x30` | Link register (preserved across inline helper `bl`s) |
| `sp` (`r30`) | `sp` | 16-byte aligned AAPCS64 stack pointer |
| `zr` (`r31`) | `xzr` | Hardware zero register |

Dedicated non-Silt AArch64 registers:
- `x8`, `x16`, `x17`: three non-aliasing hardware scratch registers (zero collision with any Silt GPR `r0..r31`, including helper-call sequences and ternary capability checks).
- `x18`: untouched platform register (required by Darwin AAPCS64).
- `x28`: base pointer to the 184-byte `SiltNativeCtx` struct.

### 1.1 Leaf-Safe Inline Helper Calls

Whenever lowering emits a `bl` to a runtime helper (`h_ldbit`, `h_stbit`, `h_ldcap`, `h_stcap`, `h_heap_alloc`, `h_heap_free`, `h_stack_alloc`, `h_bscopy`, `h_cap_off`, `h_cap_slice`, `h_cap_perms`, `h_adr_rel`, `h_hostcall`, or `h_resolve_pc`), the emitter pushes `(x8, x30)` around the call (`stp x8, x30, [sp, #-16]!` ... `ldp x8, x30, [sp], #16`). For `ldcap`, `(x2, x3)` are also preserved across `h_ldcap` so caller temporaries survive capability reads inside leaf functions lacking an `enter`/`leave` frame.

## 2. Width-Exact Arithmetic, Rotations, and Overflow Checks

- **Masking**: Operands for any width `W` in `1..=64` are masked with `((1u64 << W) - 1)` before evaluation.
- **Rotations (`rol`, `ror`)**: 64-bit rotates lower directly to hardware `RORV` (`neg` + `rorv` for `rol`). Sub-64-bit rotates (`W < 64`) reduce the shift count modulo `W` and splice `((a >> rot) | (a << (W - rot))) & mask(W)`, matching software semantics across odd widths (`W=5`, `W=13`) and 32-bit SHA-256 (`W=32`).
- **Saturating and Trapping Variants**: `satu` and `sats` clamp against `[0, 2^W - 1]` or `[-2^(W-1), 2^(W-1) - 1]`; `trapu` and `traps` check widened carries, `UMULH`/`SMULH`, and signed bounds, branching to `h_trap` with exact `TrapReason` codes on overflow or division by zero.

## 3. Native Capability Descriptors (`SiltCapDesc`)

Capability values in hardware registers encode a `0x5A` provenance tag in bits `[63:56]` with the lower bits pointing to a 48-byte `SiltCapDesc` descriptor:
`host_base | bit_offset | base_bit | len_bits | perms | expected_gen | region_hdr_ptr`.
- Region lifetime headers (`SiltRegionHdr`) track live generations and link `stack.alloc` sub-regions onto per-frame `frame_hdr` lists torn down by `leave`.
- Every `ldbit*` / `stbit*` verifies tag `0x5A`, live generation matching `expected_gen`, required permission bit (`PERM_READ`/`PERM_WRITE`), and overflow-safe `[base_bit, base_bit + len_bits)` bounds before extracting or inserting arbitrary cross-byte LSB-first bit slices.
- `br` and `callr` verify executable region provenance and map Silt `.text` offsets through the emitted native PC lookup table so indirect control flow resolves to the lowered AArch64 address without exposing host pointers.

See [diagrams/06_aarch64_lowering.svg](diagrams/06_aarch64_lowering.svg) and [diagrams/07_elf64_layout.svg](diagrams/07_elf64_layout.svg).
