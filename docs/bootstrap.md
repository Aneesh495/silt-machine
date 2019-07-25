# Self-Hosting Toolchain and Fixed-Point Bootstrap

## Overview

The Silt self-hosting toolchain lives in `selfhost/` and consists of 11 modular Silt assembly files compiled without any Rust assistance once `stage1.sltx` has been produced:

1. `selfhost/mem_io.silt`: capability-safe `ByteBuf` growth buffer, file read/write via hostcalls `#1..#4`, stdout/stderr helpers, string utilities.
2. `selfhost/crypto.silt`: IEEE CRC32 and FIPS 180-4 SHA-256 over bit-addressed byte streams, verified against NIST vectors.
3. `selfhost/str_util.silt`: character classification, decimal/hex/binary/octal/char-literal integer parsing, register parser, dot-splitter, width/condition/variant parsers.
4. `selfhost/symtab.silt`: capability-safe chunked vector (`sh_vec_*`, storing 64-element heap chunks under a growable capability spine copied via `ldcap`/`stcap` so capability provenance tags are preserved on growth) and module-scoped/global symbol lookup (`sh_symtab_find`).
5. `selfhost/macro.silt`: bounded `.macro` / `.endm`, `.rept` / `.endr`, `\param`, and `\@` hygiene expander (`MAX_MACRO_DEPTH = 32`), tracking both single-quoted and double-quoted strings when stripping `;` / `//` comments.
6. `selfhost/isa_enc.silt`: canonical Silt-1 16/32/48/64-bit word encoders matching `crates/silt-isa`.
7. `selfhost/parser_dir.silt`: line scanner, local/global text and data labels, `.text`/`.rodata`/`.data`/`.bss`, `.global`/`.extern`, `.align`, `.space`, `.bits`, `.u8`..`.u64`, `.ascii`/`.asciz`, `.equ`/`.capmode`.
8. `selfhost/parser_instr.silt`: `@bits(...)` bit-field packer and full Silt-1 mnemonic decoder emitting `TextItem` IR entries.
9. `selfhost/relax.silt`: monotonic iterative branch/call/adr relaxer (Short 16-bit -> Medium 32-bit -> Long 48-bit) with forced-width checks and local vs external relocation generation.
10. `selfhost/linker.silt`: 3-pass multi-module `.sltx` linker, virtual base calculator, relocation patcher, symbol table serializer, SHA-256 payload digest, and CRC32 footer emitter.
11. `selfhost/main.silt`: CLI driver supporting `-o <out.sltx>`, `[--entry <sym>]`, and multi-module input lists.

## Four-Stage Trust Chain

![Bootstrap Stages](diagrams/08_bootstrap_stages.svg)

* **Stage 0**: The Rust crates (`silt-asm` + `silt-obj`) assemble `selfhost/*.silt` into `stage1.sltx`.
* **Stage 1 -> Stage 2**: `stage1.sltx` runs inside `silt-vm` (sandboxed with `--allow-fs .`) and compiles all 11 `selfhost/*.silt` source files into `stage2.sltx`. Note that `stage1` omits source-map entries, whereas `stage0` embeds them, so `stage1 != stage2` structurally.
* **Stage 2 -> Stage 3 (Fixed Point)**: `stage2.sltx` compiles the exact same 11 `selfhost/*.silt` source files into `stage3.sltx`. Both `stage2` and `stage3` emit identical section layouts, opcodes, symbol tables, CRC32 trailers, and SHA-256 payload digests (`stage2 == stage3` bit for bit).
* **Independent C17 Audit**: `c_abi/bootstrap_seed.c` (`bootstrap_seed`) parses and validates every stage's `.sltx` container header, sizes, instruction parcel tags, and CRC32 trailer using zero Rust code.

## Reproducing Locally

```bash
chmod +x scripts/bootstrap_self.sh
make bootstrap-self
```

All generated stage binaries are placed under `target/bootstrap/`:
- `stage1.sltx`: produced by Stage 0 Rust (`silt assemble ... --link`)
- `stage2.sltx`: produced by `silt run --allow-fs . --fuel 200000000 target/bootstrap/stage1.sltx -- selfhost/*.silt -o target/bootstrap/stage2.sltx`
- `stage3.sltx`: produced by running `stage2.sltx` cleanly with identical inputs to generate `target/bootstrap/stage3.sltx`

## Architectural Design Constraints in Self-Hosted Silt

1. **Chunked Capability Vector (`sh_vec_*`)**: Traditional flat `realloc` loops over raw byte arrays destroy stored capability tags when relocating via byte-copy. `symtab.silt` uses a fixed top-level spine holding capabilities to 64-entry heap chunks transferred exclusively via `ldcap`/`stcap`, preserving every bit-region generation tag.
2. **Fuel and Determinism**: Self-compiling the entire 11-module compiler (`~6,300` Silt source lines) requires `~75M..95M` VM steps depending on optimization passes; CI and `bootstrap_self.sh` grant `--fuel 200000000` inside a strictly directory-scoped `--allow-fs .` capability sandbox.
3. **Self-Hosting Language Subset**: All 11 selfhost modules restrict themselves to Silt-1 instructions implemented identically across `ReferenceVm`, `OptimizedVm`, and `silt-a64` (`DarwinCAbi` / `LinuxElf64`), verified across every stage using `sha256sum`/`shasum -a 256` and `c_abi/bootstrap_seed.c`.

## Independent Verification Checklist

- Stage 2 and Stage 3 SHA-256 digests match bit-for-bit (`stage2.sltx == stage3.sltx`).
- `bootstrap_seed` validates `MAGIC_SLTX`, section framing, instruction boundaries, and CRC32 trailers on `stage1.sltx`, `stage2.sltx`, and `stage3.sltx`.
- `stage3.sltx` independently compiles standalone user programs (`stdlib/*.silt`, `13_sha256_nist_verify.silt`, `14_bitfield_btree_index.silt`, `15_elf64_inspector.silt`, `16_lz77_bit_compressor.silt`, and `17_crc32_and_base64_bitstream.silt`) into bit-verified `.sltx` binaries passing `silt verify` and matching Stage 0 VM execution.
