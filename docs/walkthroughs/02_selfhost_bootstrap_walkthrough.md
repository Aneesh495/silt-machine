# Walkthrough 02: Staged Self-Hosting Toolchain and Fixed-Point Bootstrap

Source files:
- Bootstrap Driver: [scripts/bootstrap_self.sh](../../scripts/bootstrap_self.sh)
- C17 Seed VM: [c_abi/bootstrap_seed.c](../../c_abi/bootstrap_seed.c)
- Selfhost Core Modules: [selfhost/main.silt](../../selfhost/main.silt), [selfhost/symtab.silt](../../selfhost/symtab.silt), [selfhost/isa_enc.silt](../../selfhost/isa_enc.silt), [selfhost/parser_instr.silt](../../selfhost/parser_instr.silt), [selfhost/relax.silt](../../selfhost/relax.silt), [selfhost/linker.silt](../../selfhost/linker.silt)
- Diagram: [Self-Hosting Bootstrap Stages](../diagrams/08_bootstrap_stages.svg)

## Multi-Module Architecture

The self-hosted Silt assembler/linker consists of 11 modular `.silt` files (~6,750 nonblank/noncomment lines):
1. `mem_io.silt`: Buffered sandboxed file I/O (`hostcall #10..#12`), stdout/stderr helpers, dynamic string builders.
2. `crypto.silt`: Clean-room CRC32 and SHA-256 checksum generators matching `silt-obj`.
3. `str_util.silt`: Tokenization, whitespace/identifier classification, number parsing.
4. `symtab.silt`: Capability-safe two-level paged vector (`sh_vec`) storing 64-element heap chunks via explicit `ldcap` / `stcap` transfers ([ADR-009](../adr/ADR-009.md)), plus label/relocation tables.
5. `macro.silt`: Quote- and character-literal-aware comment stripping and macro expansion.
6. `isa_enc.silt` & `parser_dir.silt` & `parser_instr.silt`: Complete Silt-1 lexer/parser/encoder covering all 16/32/48-bit encodings.
7. `relax.silt` & `linker.silt` & `main.silt`: Iterative branch span relaxation, multi-module section merging, relocation fixups, and deterministic `.sltx` serialization.

## Fixed-Point Convergence Check

Running `make bootstrap-self` executes:
1. Rust toolchain builds `stage1.sltx` (`insns=5761, code=20072B, rodata=1809B`).
2. `stage1.sltx` runs under the VM (`--allow-fs .`) compiling all 11 `selfhost/*.silt` files -> `stage2.sltx`.
3. `stage2.sltx` compiles all 11 `selfhost/*.silt` files -> `stage3.sltx`.
4. SHA-256 verification confirms `stage2.sltx == stage3.sltx` (`74303b65513e0ad864633216b869b9512a3b25e7e868405dfb09c6ac4a88cedf`).
5. Both `stage3.sltx` and C17 `bootstrap_seed` assemble and execute downstream multi-module Silt code cleanly.
