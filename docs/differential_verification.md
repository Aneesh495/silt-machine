# Differential Verification & Fuzzing Architecture

![Differential Verification](diagrams/10_differential_verification.svg)

## Three-Tier Verification Strategy

1. **Differential Oracle (`silt diff`)**:
   Implemented in [crates/silt-verify/src/diff.rs](../crates/silt-verify/src/diff.rs). Uses deterministic `SplitMix64` seed generation to verify:
   - Single instructions across all widths (`w1..w64`), wrap/saturating/trapping arithmetic, bit shifts/rotations, compares, and flag masks (`>= 100,000` instructions).
   - Random legal multi-instruction control-flow and memory programs (`>= 10,000` programs) comparing `ReferenceVm` vs `OptimizedVm` stop states, step counts, final PCs, flags, register outputs, and memory side effects.
   - Hardware AArch64 execution (`>= 128` programs) running via `silt-a64` + C17 `silt_runtime.c` `MAP_JIT` directly against `ReferenceVm`.

2. **Mutational & Grammar Fuzzer (`silt fuzz`)**:
   Implemented in [crates/silt-verify/src/fuzz.rs](../crates/silt-verify/src/fuzz.rs). Drives `10,000+` iterations across three fuzzing phases with zero panics allowed:
   - Raw Silt-1 instruction byte decoding, `scan_boundaries`, and canonical disassembly.
   - Bit-flipped `.sltx`, `.slto`, and ELF64 headers checking strict container rejection.
   - Grammar-generated Silt assembly verifying zero parser panics and exact `ReferenceVm == OptimizedVm` behavior on every valid parse.

3. **Tamper-Evident Evidence Bundle (`silt verify-bundle`)**:
   Implemented in [crates/silt-verify/src/evidence.rs](../crates/silt-verify/src/evidence.rs). Checks presence of all required acceptance artifacts, validates every SHA-256 hash inside `MANIFEST.json`, checks `ACCEPTANCE.json` gates, and executes 5 adversarial subprocess negative controls against the compiled `silt` binary:
   - `neg_1_forged_elf_wx_violation`: Mutated `PF_R | PF_W | PF_X` ELF64 segment rejected.
   - `neg_2_unresolved_relocation`: Missing external symbol rejected at assemble/link time.
   - `neg_3_capability_forgery_trap`: Scalar integer dereferenced as capability trapped cleanly.
   - `neg_4_tampered_sltx_checksum`: Corrupted `.sltx` CRC32/SHA-256 rejected.
   - `neg_5_interior_entry_pc_rejected`: Non-boundary instruction entry offset rejected.
