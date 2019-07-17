# Silt Standard Library (`stdlib/`)

All Silt standard library modules are freestanding Silt-1 assembly modules linking cleanly against both `silt-obj` (Stage 0) and `selfhost/` (Stage 3), and executing identically under `ReferenceVm`, `OptimizedVm`, and `silt-a64`.

## Modules

* `stdlib/bitbuf.silt`: arbitrary bit-cursor reader/writer (`std_bb_new`, `std_bb_wrap`, `std_bb_free`, `std_bb_write_bits`, `std_bb_read_bits_u`, `std_bb_read_bits_s`, `std_bb_align_up`, `std_bb_remaining`, `std_bb_seek`, `std_bb_write_uvarint`, `std_bb_read_uvarint`).
* `stdlib/bytebuf.silt`: growable byte buffer (`std_buf_*`) preserving capability-backed backing slices.
* `stdlib/intops.silt`: numeric and hash primitives (`std_int_gcd`, `std_int_isqrt`, `std_int_modpow`, `std_int_clamp_u64`, `std_int_popcnt64`, `std_int_fnv1a64`, `std_int_crc32`).
* `stdlib/utf8.silt`: strict UTF-8 decoder/encoder rejecting overlong encodings and UTF-16 surrogates (`std_utf8_decode_next`, `std_utf8_encode`, `std_utf8_char_count`, `std_utf8_validate`).
* `stdlib/parse.silt`: text parsing, whitespace trimming, and integer formatting (`std_mem_eq`, `std_mem_find_byte`, `std_starts_with`, `std_trim_span`, `std_parse_u64`, `std_parse_i64`, `std_parse_hex_u64`, `std_fmt_u64`, `std_fmt_i64`).
* `stdlib/map.silt`: capability-safe open-addressing hash map with automatic power-of-two rehashing (`std_map_new`, `std_map_free`, `std_map_len`, `std_map_put`, `std_map_get`, `std_map_contains`).
* `stdlib/alloc.silt`: bit-addressed slab allocator returning isolated `cap.slice` handles (`std_arena_new`, `std_arena_free`, `std_arena_reset`, `std_arena_alloc_bits`, `std_arena_alloc_bytes`, `std_arena_used_bits`).
* `stdlib/io.silt`: capability-checked stdout/stderr, formatted integer printing, CLI argv access, and sandboxed file I/O (`std_io_*`).
* `stdlib/crypto_bit.silt`: bit-packed SplitMix64 Bloom filter (`std_bloom_*`), bounded ring buffer (`std_ring_*`), and FIPS 180-4 SHA-256 compression (`std_sha256_single_block`).

## Running the Stdlib Test Suite

```bash
target/release/silt assemble stdlib/*.silt -o target/test_stdlib.sltx
target/release/silt verify target/test_stdlib.sltx
target/release/silt run --engine ref target/test_stdlib.sltx
target/release/silt run --engine opt target/test_stdlib.sltx
```
