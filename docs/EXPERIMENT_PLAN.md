# Silt Verification & Experiment Plan

## Hypotheses Evaluated

1. **Code Density**: Mixed-width 16/32/48-bit framing reduces instruction stream size versus fixed 32-bit RISC instructions on real Silt workloads without adding byte-level unaligned parsing ambiguity.
2. **Dual-Engine Equivalence**: A small-step spec interpreter (`ReferenceVm`) and predecoded flat-slot VM (`OptimizedVm`) match across >= 100,000 instruction evaluations, >= 10,000 generated multi-instruction traces, and all 12 domain examples + 8 stdlib modules.
3. **Hardware Lowering Parity**: Direct AArch64 code generation via [silt-a64](../crates/silt-a64/src/lower.rs) and C17 runtime (`c_abi/silt_runtime.c`) reproduces exact VM results including flags, trapping overflow, nested `enter`/`leave`, and `DanglingCapability` frame revocation traps.
4. **Self-Hosting Fixed Point**: An 11-module assembler/linker written in Silt converges bit-for-bit (`sha256(stage2) == sha256(stage3)`).

## Measurement Methodology

![Bit Packing & Density](diagrams/09_bit_packing_memory_savings.svg)

Benchmarks are automated via [scripts/run_bench.sh](../scripts/run_bench.sh) (`make bench`), generating `BENCHMARKS.csv` and `BENCHMARKS.json`:
- **Instruction & Code Size**: Extracted via `silt verify` across all benchmarks and compared against fixed 32-bit baseline (`4 * insns`).
- **Process Latency**: 3 warm invocations per workload (`ReferenceVm` and `OptimizedVm` median wall-clock ms).

## Observed Density & Native Execution Results

- `examples/10_huffman_bitstream.silt`: `98` insns = `308 B` vs `392 B` (`-21.43%`), native ARM64 `50.62 us`
- `examples/11_varint_leb128_codec.silt`: `75` insns = `242 B` vs `300 B` (`-19.33%`), native ARM64 `51.08 us`
- `examples/03_numeric_kernel.silt`: `52` insns = `172 B` vs `208 B` (`-17.31%`), native ARM64 `82.36 us`
- `examples/14_bitfield_btree_index.silt`: `105` insns = `370 B` vs `420 B` (`-11.90%` code, `25%` 48-bit node packing), native ARM64 `53.32 us`
- `examples/13_sha256_nist_verify.silt`: `176` insns = `676 B` vs `704 B` (`-3.98%`), native ARM64 `83.86 us`
- `stdlib_full` (9 modules + test suite): `1,670` insns = `5,814 B` vs `6,680 B` (`-12.96%`), native ARM64 `116.86 us`

## Preregistered Honest Non-Wins

Per [ADR-012](adr/ADR-012.md):
1. Short CLI subprocess runs (~2.6 to 3.3 ms total runtime) are bound by OS binary startup overhead rather than VM dispatch, so `OptimizedVm` does not outperform `ReferenceVm` materially on tiny one-shot CLI invocations.
2. Arbitrary bit-unaligned `ldbit`/`stbit` across byte boundaries adds shift/mask latency compared with aligned 64-bit loads when alignment could have been preserved.
3. Local macOS arm64 development executes lowered A64 code natively via Darwin `MAP_JIT` (`silt-a64`), while Linux ELF64 `ET_EXEC` binary execution happens natively on CI `ubuntu-24.04-arm` runners rather than macOS userspace.
