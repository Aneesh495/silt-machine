# Silt

Silt (`silt-machine`) is a bit-addressed systems language, canonical mixed-width binary instruction format, dual-engine virtual machine, interactive bit-level debugger, AArch64 ELF64 native compiler and linker, and self-hosting toolchain.

## Overview

- **Bit-addressed capability memory**: pointers combine a region identifier, bit offset, permissions, and generation tag. Cross-byte loads and stores operate on arbitrary bit widths (`1..=64`) with bounds checks enforced prior to host pointer calculation.
- **Width-typed operations**: arithmetic, shifts, rotations, bit-field extraction/insertion, and flag updates operate over explicit widths `1..=64` with wrap, unsigned/signed saturating, and unsigned/signed overflow-trapping semantics.
- **Canonical binary encoding**: 16-bit, 32-bit, 48-bit, and 64-bit little-endian parcel instructions with explicit bit-interval dumps, monotonic branch relaxation, and unified text/bit-literal representation.
- **Dual VM and debugger**: transparent small-step reference interpreter paired with an optimized execution engine, plus breakpoints, bit watchpoints, memory bit-dumps, trace export, and deterministic replay.
- **Native AArch64 ELF64 backend**: original A64 instruction and relocation encoder emitting static ELF64 executables and relocatable objects with AAPCS64 C ABI interoperability.
- **Staged self-hosting**: Silt-written assembler, macro expander, linker, and binary emitter bootstrapped from host stage 0 through stage 1, stage 2, and stage 3 to a byte-identical fixed point.

## Quick Start

```sh
make doctor
make build
make test
```

See [docs/CONTRACT.md](docs/CONTRACT.md) and [docs/BUILD_STATUS.md](docs/BUILD_STATUS.md) for current build status and project contracts.
