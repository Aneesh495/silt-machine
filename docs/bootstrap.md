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

All generated stage binaries are placed under `target/bootstrap/`.
