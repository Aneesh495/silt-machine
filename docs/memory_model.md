# Silt Bit-Addressable Capability Memory Model

## Capability Structure

Every memory reference in Silt's default `Safe` mode requires a `BitCap` descriptor:
- `region: u32`: isolated memory region (`0=TEXT`, `1=RODATA`, `2=DATA/BSS`, `3=STACK`, `>=4=HEAP/STACK_SUB`)
- `bit_offset: u64`: active cursor in bits relative to region start
- `base_bit: u64`: inclusive lower slice bound in bits
- `len_bits: u64`: slice length in bits
- `perms: u8`: permission mask (`R=1`, `W=2`, `X=4`, `CAP=8`)
- `gen: u32`: allocation generation token

## Cross-Byte Little-Bit-Endian Layout

Bit `k` of a region maps to byte index `k / 8` and intra-byte bit position `k % 8` (`0` = LSB). Arbitrary widths `1..=64` may span up to 9 consecutive bytes. Bounds `eff_bit >= base_bit` and `eff_bit + W <= base_bit + len_bits` are checked in 128-bit arithmetic before computing byte offsets.

## Provenance and Temporal Safety

- Raw integers cannot be dereferenced in `Safe` mode (`TrapReason::CapabilityForgery`).
- Writing raw data bits over a 64-bit capability slot via `stbit` clears that slot's capability tag.
- `cap.slice` and `cap.perms` are strictly monotonic attenuations.
- `leave` invalidates all `stack.alloc` sub-regions created in the exiting frame; `heap.free` bumps the region generation and marks the region dead (`TrapReason::DanglingCapability`).

See [diagrams/03_bit_memory_cap.svg](diagrams/03_bit_memory_cap.svg).
