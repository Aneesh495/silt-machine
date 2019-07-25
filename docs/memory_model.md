# Silt Bit-Addressable Capability Memory Model

Silt models all memory as bit-addressed isolated regions accessed exclusively through bounded, permission-checked, generation-tagged capabilities in [crates/silt-vm/src/memory.rs](../crates/silt-vm/src/memory.rs).

## 1. Capability Descriptor (`BitCap`)

Every valid memory handle carries six fields:
- `region: u32`: isolated pool ID (`0=Text`, `1=Rodata`, `2=Data/Bss`, `3=Stack`, `4+=Heap/StackSub`).
- `bit_offset: u64`: current bit cursor relative to the start of the underlying region.
- `base_bit: u64`: inclusive lower bound of this capability slice in bits.
- `len_bits: u64`: permitted bit extent above `base_bit`.
- `perms: u8`: permission bitmask (`PERM_READ=1`, `PERM_WRITE=2`, `PERM_EXEC=4`, `PERM_CAP=8`).
- `gen: u32`: temporal liveness token compared against the backing region header on every dereference.

Pointer arithmetic never creates forged handles: `cap.off` and `cap.offi` adjust only `bit_offset` while preserving `(region, base_bit, len_bits, perms, gen)`. Out-of-bounds cursor calculation does not immediately trap; instead bounds `[eff_bit, eff_bit + W) <= [base_bit, base_bit + len_bits)` are checked in 128-bit arithmetic on actual dereference (`ldbit*`, `stbit*`, `ldcap`, `stcap`, `bitslice.copy`).

## 2. Cross-Byte Little-Bit-Endian Storage Layout

Bit `k` of a region maps directly to host byte `k / 8` and bit `(k % 8)` where `0` is the least-significant bit of that byte.
- A width-`W` access (`W` in `1..=64`) starting at arbitrary bit `k` spans up to `ceil((k % 8 + W) / 8)` bytes (up to `9` consecutive bytes when `W=64` and `k % 8 != 0`).
- Writes preserve every untouched neighbor bit before `k` and at or after `k + W` identically across `ReferenceVm`, `OptimizedVm`, and `silt-a64`.
- `ldbit.u.wW` zero-extends from bit `W-1` to 64 bits; `ldbit.s.wW` sign-extends bit `W-1` into bits `[63:W]`.
- `bitslice.copy dst, src, bits` copies `bits` bits sequentially in forward order when `dst <= src` (or disjoint) and reverse order when `dst > src` within the same region, preserving exact overlap semantics even for odd intra-byte shifts.

## 3. Provenance, Attenuations, and Temporal Safety

- **Zero Forgery**: Reading through a register holding `RegValue::Bits(_)` in `Safe` mode traps with `TrapReason::CapabilityForgery`. Passing raw bytes over a 64-bit capability slot clears that slot's capability provenance (`cap_slots.remove`), while `stcap` at 64-bit aligned offsets records the live capability handle.
- **Unaligned Capability Trap**: `ldcap` and `stcap` require `(bit_offset + disp) % 64 == 0`; any sub-64-bit alignment traps deterministically with `TrapReason::UnalignedAccess`.
- **Monotonic Attenuation**:
  - `cap.slice rd, base, len_bits`: narrows `[base_bit, base_bit + len_bits)` strictly within the parent capability; attempting to expand beyond remaining bounds traps with `TrapReason::OutOfBounds`.
  - `cap.perms rd, base, mask`: clears bits (`new_perms = base.perms & mask`), never re-granting dropped permissions.
- **Temporal Liveness**:
  - `heap.free cap` marks the region dead (`alive = false`) and increments its generation counter; subsequent dereferences through any alias trap with `TrapReason::DanglingCapability`.
  - `leave` sweeps and invalidates every `stack.alloc` sub-region allocated in the exiting frame so escaped stack capabilities cannot dangle into caller memory.

See [diagrams/03_bit_memory_cap.svg](diagrams/03_bit_memory_cap.svg).
