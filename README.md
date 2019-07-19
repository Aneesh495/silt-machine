# Silt (`silt-machine`)

Silt (`silt-machine`) is a bit-addressed systems language, canonical mixed-width binary instruction format (`Silt-1`), dual-engine virtual machine (`ReferenceVm` + `OptimizedVm`), interactive bit-level debugger (`silt-dbg`), original AArch64 ELF64 native compiler and linker with C17 AAPCS64 interoperability (`silt-a64` + `c_abi/`), 8-module standard library, differential/fuzz verification engine (`silt-verify`), and self-hosting staged toolchain (`selfhost/`).

Zero third-party Rust crates are used anywhere in the workspace (`std`-only).

## Highlights

- **Bit-addressed capability memory**: Pointers carry `{region_id, gen, base_bit, len_bits, perms, cursor_bit}` provenance (`ldbit`/`stbit` on `1..=64`-bit widths across arbitrary bit offsets, `cap.off`, monotonically shrinking `cap.slice`/`cap.perms`, and generation-checked stack/heap lifetimes).
- **Silt-1 mixed-width ISA**: Little-endian 16/32/48-bit parcels (`wtag` in bits `[1:0]`), wrap/saturating/trapping overflow arithmetic on widths `1..=64`, monotonic branch relaxation, and O(N) forward instruction boundary validation.
- **Dual VM & bit-level debugger**: `ReferenceVm` (small-step trace interpreter) paired with `OptimizedVm` (predecoded flat-slot threaded loop), plus `silt debug` breakpoints, bit-slice watchpoints, annotated bitdumps, and deterministic replay.
- **Native AArch64 ELF64 & C17 ABI**: Direct ARM64 encoder/lowerer emitting strict `W^X` static `ET_EXEC` and relocatable `ET_REL` ELF64 files validated via `llvm-readelf` / `llvm-objdump` / `llvm-mc`, plus hardware execution via Darwin `MAP_JIT` (`c_abi/silt_runtime.c` under ASan/UBSan) and Linux ARM64 CI.
- **Self-hosting fixed point**: 11-module Silt assembler & linker reaching bitwise fixed point (`stage2.sltx == stage3.sltx`, SHA-256 `74303b65513e0ad864633216b869b9512a3b25e7e868405dfb09c6ac4a88cedf`).
- **Differential & adversarial verification**: `silt diff` (`100,000` insns, `10,000` programs, `128` hardware native runs), `silt fuzz` (`10,000` structure/grammar mutations, `0` panics), and tamper-evident `silt verify-bundle` with 5 real subprocess negative controls.

## Quick Start

```sh
make doctor
make build
make test
make demo
make bootstrap-self
```

### Additional Workflows

- `make debugger-demo`: Interactive walkthrough of breakpoints, bit watchpoints, bitdumps, and deterministic replay.
- `make bench`: Code-density and VM execution benchmarks (`BENCHMARKS.csv` + `BENCHMARKS.json`).
- `make stress`: Allocator churn, low-fuel traps, 100k/10k differential run, and selfhost convergence.
- `make docs`: Validates zero em dashes, diagram SVG integrity, ADRs, walkthroughs, and Markdown links.
- `make acceptance PROFILE=full`: Produces a SHA-256-sealed evidence bundle and runs `silt verify-bundle`.

## Documentation Map

- [Architecture & Workspace Map](docs/ARCHITECTURE.md)
- [Specification & Language Contract](docs/SPECIFICATION.md) & [Contract](docs/CONTRACT.md)
- [Encoding](docs/encoding.md), [Memory Model](docs/memory_model.md), [Execution Semantics](docs/execution_semantics.md), [Linker Format](docs/linker_format.md)
- [AArch64 Lowering](docs/aarch64_lowering.md) & [ABI / ELF64 Layout](docs/abi_and_elf.md)
- [Self-Hosting Bootstrap Guide](docs/bootstrap.md) & [Standard Library](docs/stdlib.md)
- [Differential Verification](docs/differential_verification.md) & [Experiment Plan](docs/EXPERIMENT_PLAN.md)
- [Examples Guide (14 Programs)](docs/examples_guide.md)
- [Architecture Decision Records (ADR-001..012)](docs/adr/README.md)
- Walkthroughs: [Bit Parser](docs/walkthroughs/01_cross_byte_bit_parser.md), [Bootstrap](docs/walkthroughs/02_selfhost_bootstrap_walkthrough.md), [AArch64 & C ABI](docs/walkthroughs/03_aarch64_lowering_and_cabi.md), [Debugger & Watchpoints](docs/walkthroughs/04_debugger_and_watchpoints.md), [Bit-Packed Crypto & Bloom](docs/walkthroughs/05_bit_packed_crypto_and_bloom.md)
- [Build Status & Gate Ledger](docs/BUILD_STATUS.md)
