# Walkthrough 05: Bit-Packed Cryptography, Bloom Filters, and B-Tree Leaves

Source files:
- Standard Library Module: [stdlib/crypto_bit.silt](../../stdlib/crypto_bit.silt)
- Example 13 (NIST SHA-256 "abc"): [examples/13_sha256_nist_verify.silt](../../examples/13_sha256_nist_verify.silt)
- Example 14 (Packed B-Tree Index): [examples/14_bitfield_btree_index.silt](../../examples/14_bitfield_btree_index.silt)
- Hardware ARM64 Oracle Test: [crates/silt-a64/tests/native_examples_hw.rs](../../crates/silt-a64/tests/native_examples_hw.rs)

## 1. FIPS 180-4 SHA-256 in Pure Silt-1

`std_sha256_single_block` and `examples/13_sha256_nist_verify.silt` compute full 64-round FIPS 180-4 SHA-256:
- Message padding and 64-entry expansion schedule `W[0..64]` live inside ephemeral `stack.alloc` capability buffers (`2048`-bit and `512`-bit slabs), automatically revoked upon `leave`.
- Round rotations `Sigma0` (`ror 2, 13, 22`), `Sigma1` (`ror 6, 11, 25`), `sigma0` (`ror 7, 18, shr 3`), and `sigma1` (`ror 17, 19, shr 10`) rely on Silt-1 exact 32-bit `ror.w32.wrap`, verified to wrap cleanly modulo 32 on both VMs and lowered AArch64 (`df94f49`).
- Final byte-order formatting uses `bswap.w32` cleanly before writing the 256-bit digest.

## 2. Sub-Byte Bloom Filter & 48-Bit B-Tree Leaf Records

- `std_bloom_*` addresses individual single-bit buckets (`stbit.x.w1` / `ldbit.ux.w1`) inside an arbitrary `m_bits` heap capability vector using SplitMix64 double hashing without byte-masking boilerplate.
- `examples/14_bitfield_btree_index.silt` stores `29`-bit sorted keys adjacent to `19`-bit payload values (`48` bits per entry, `768` bits per 16-entry leaf vs `1024` bits padded `u64` pairs, `25%` memory savings) using `cap.off`, `ldbit.u.w29`, `ldbit.u.w19`, and `ldcap`/`stcap` parent directory capabilities.
