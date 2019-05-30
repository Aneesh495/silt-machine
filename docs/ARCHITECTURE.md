# Silt Architecture (`silt-machine`)

Silt is structured as an eight-crate Rust `std`-only workspace paired with a C17/POSIX native runtime and a self-hosted 11-module Silt toolchain.

## System Map

![End-to-End Pipeline](diagrams/12_end_to_end_pipeline.svg)

## Workspace Crates

| Crate | Purpose | Key Files |
|---|---|---|
| `silt-isa` | Mixed-width binary spec (`Silt-1`), encoder/decoder, boundary scanner, `1..=64`-bit ALU semantics | [crates/silt-isa](../crates/silt-isa/src/lib.rs) |
| `silt-obj` | `.slto` object & `.sltx` executable container serialization, CRC32, SHA-256, static linker | [crates/silt-obj](../crates/silt-obj/src/lib.rs) |
| `silt-asm` | Lexer, parser, hygienic macro expander, iterative branch relaxer, canonical disassembler | [crates/silt-asm](../crates/silt-asm/src/lib.rs) |
| `silt-vm` | Bit-addressed capability memory + dual engines (`ReferenceVm` & `OptimizedVm`) + hostcalls | [crates/silt-vm](../crates/silt-vm/src/lib.rs) |
| `silt-dbg` | Breakpoints, bit-interval memory watchpoints, annotated bitdump, JSONL trace, replay | [crates/silt-dbg](../crates/silt-dbg/src/lib.rs) |
| `silt-a64` | Original AArch64 encoder, direct Silt->A64 lowerer, W^X ELF64 `ET_EXEC` / `ET_REL` writer | [crates/silt-a64](../crates/silt-a64/src/lib.rs) |
| `silt-verify` | SplitMix64 differential engine (`Ref == Opt == Native`), fuzzer, tamper-evident bundle verifier | [crates/silt-verify](../crates/silt-verify/src/lib.rs) |
| `silt-cli` | Unified `silt` binary wrapping assemble, link, run, debug, disasm, verify, native, diff, fuzz | [crates/silt-cli](../crates/silt-cli/src/main.rs) |

## Cross-Cutting Invariants

1. **Parcel & Boundary Integrity**: Every Silt instruction is 16, 32, or 48 bits long (`wtag` in bits `[1:0]`). Control transfer targets must land on valid instruction boundaries identified by a single linear decode sweep.
2. **Bit-Level Capability Safety**: Capabilities never decay into raw scalars via arithmetic; `ldcap`/`stcap` preserve capability provenance explicitly, while arbitrary `stbit` partial writes clear overlapped capability slots ([ADR-002](adr/ADR-002.md)).
3. **Host-Target Symmetry**: Reference VM, Optimized VM, AArch64 native JIT (`c_abi/silt_runtime.c`), and the self-hosted toolchain (`selfhost/*.silt`) share exact bit-order, arithmetic, trap, and ELF/SLTX schemas.

## Visual Diagrams Index

- [01 Encoding Layout](diagrams/01_encoding_layout.svg)
- [02 Linker Relocation](diagrams/02_linker_reloc.svg)
- [03 Bit Memory & Capabilities](diagrams/03_bit_memory_cap.svg)
- [04 Execution Pipeline](diagrams/04_execution_pipeline.svg)
- [05 Debugger Sync](diagrams/05_debugger_sync.svg)
- [06 AArch64 Lowering](diagrams/06_aarch64_lowering.svg)
- [07 ELF64 Layout](diagrams/07_elf64_layout.svg)
- [08 Bootstrap Stages](diagrams/08_bootstrap_stages.svg)
- [09 Bit Packing & Density](diagrams/09_bit_packing_memory_savings.svg)
- [10 Differential Verification](diagrams/10_differential_verification.svg)
- [11 Stdlib Architecture](diagrams/11_stdlib_architecture.svg)
- [12 End-to-End Pipeline](diagrams/12_end_to_end_pipeline.svg)
