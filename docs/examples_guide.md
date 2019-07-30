# Examples Guide (17 End-to-End Silt Programs)

All seventeen examples under [examples/](../examples/01_cross_byte_parser.silt) assemble cleanly with `silt assemble`, pass strict container validation (`silt verify`), run identically on `ReferenceVm` and `OptimizedVm`, and lower to `W^X`-compliant AArch64 ELF64 executables (`silt native`).

| Example | Focus & Bit-Level Technique | Expected Output / Behavior |
|---|---|---|
| [01_cross_byte_parser.silt](../examples/01_cross_byte_parser.silt) | Unaligned `u3 + s13 + u5 + u11` header at bit offset 3 | Prints `CROSS_BYTE_PARSER_OK` |
| [02_bitpack_image_codec.silt](../examples/02_bitpack_image_codec.silt) | 5-bit RGB555 pixel pack/unpack across heap slab + sum check | Prints `BITPACK_IMAGE_CODEC_OK` |
| [03_numeric_kernel.silt](../examples/03_numeric_kernel.silt) | Dot product + fixed-width saturating/wrapping DSP math | Prints `NUMERIC_KERNEL_OK` |
| [04_debugger_target.silt](../examples/04_debugger_target.silt) | Multi-frame bit counter used by `make debugger-demo` | Prints `DEBUGGER_TARGET_OK` |
| [05_cli_tool.silt](../examples/05_cli_tool.silt) | CLI `argc`/`argv` decimal/hex accumulator (`hostcall #3..#4`) | Sums numeric arguments (`CLI_TOOL_SUM=54`) |
| [06_universal_bf_vm.silt](../examples/06_universal_bf_vm.silt) | Universal Brainfuck VM interpreter embedded & run inside Silt | Executes BF program printing `SILT-BF!` |
| [07_minsky_reduction.silt](../examples/07_minsky_reduction.silt) | 3-register Minsky universal counter machine reduction (`11 * 17 = 187`) | Prints `MINSKY_UNIVERSAL_OK` |
| [08_multi_module_lib.silt](../examples/08_multi_module_lib.silt) / [main](../examples/08_multi_module_main.silt) | Multi-module `.slto` object compilation, `.extern` fixups & link | Prints `MULTI_MODULE_OK` |
| [09_c_abi_interop.silt](../examples/09_c_abi_interop.silt) | AAPCS64 native hash + sliced capability write (`hostcall #1`) | Prints `C_ABI_INTEROP_OK`, deterministic hash exit |
| [10_huffman_bitstream.silt](../examples/10_huffman_bitstream.silt) | Variable-length prefix Huffman bit writer/reader (`-21.43%` density) | Prints `HUFFMAN_BITSTREAM_OK` |
| [11_varint_leb128_codec.silt](../examples/11_varint_leb128_codec.silt) | ZigZag + LEB128 varint bit-packed roundtrip over negative/positive ints | Prints `VARINT_ZIGZAG_OK` |
| [12_allocator_stress.silt](../examples/12_allocator_stress.silt) | Heap allocation/free capability provenance stress & generation churn | Prints `ALLOCATOR_STRESS_OK` |
| [13_sha256_nist_verify.silt](../examples/13_sha256_nist_verify.silt) | Full 64-round FIPS 180-4 SHA-256("abc") in pure Silt-1 (`ror.w32`, `stack.alloc`) | Prints `SHA256_NIST_ABC_OK` |
| [14_bitfield_btree_index.silt](../examples/14_bitfield_btree_index.silt) | 48-bit sorted B-Tree leaf (`u29` key + `u19` val, 25% denser than 64-bit) + `ldcap`/`stcap` | Prints `BITFIELD_BTREE_OK` |
| [15_elf64_inspector.silt](../examples/15_elf64_inspector.silt) | Clean-room ELF64 W^X & `SLTX` container header verifier in Silt assembly | Prints `ELF64_INSPECTOR_OK` |
| [16_lz77_bit_compressor.silt](../examples/16_lz77_bit_compressor.silt) | Sliding-window LZ77 variable-width bitstream compressor & decompressor | Prints `LZ77_BITSTREAM_OK` |
| [17_crc32_and_base64_bitstream.silt](../examples/17_crc32_and_base64_bitstream.silt) | IEEE CRC32(`"123456789"`) + RFC 4648 Base64 6-bit bitstream codec (`bextu.w6`, `stack.alloc`) | Prints `CRC32_BASE64_BITSTREAM_OK` |
