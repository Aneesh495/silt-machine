# Silt Project Contract and Dependency Policy

## Scope and Identity

Silt (`silt-machine`) is a bit-addressed systems language, canonical binary instruction format, dual-engine virtual machine, AArch64 ELF64 native compiler and linker, interactive bit-level debugger, and self-hosting toolchain.

Core distinguishing properties:
1. Bit-addressed capability memory: memory pointers pair a bounded region descriptor with a bit offset, explicit alignment, permissions, and generation liveness. Cross-byte loads and stores operate on arbitrary widths from 1 to 64 bits with bounds checked prior to host address calculation.
2. Width-parameterized ALU operations: integer arithmetic, shifts, rotations, bit extractions, insertions, and flag updates operate over explicit bit widths `1..=64` with wrap, unsigned/signed saturation, and unsigned/signed overflow trap variants.
3. Canonical mixed-width binary encoding: 16-bit, 32-bit, 48-bit, and 64-bit little-endian parcel instructions with explicit bit-field numbering `[hi:lo]`, monotonic branch/relocation relaxation, and dual text/bit-literal representation.
4. Direct native lowering: AArch64 ELF64 static executable and relocatable object emission using an original A64 instruction encoder and AAPCS64 C ABI interoperability without interpreter dispatch loops.
5. Staged self-hosting bootstrap: host stage 0 builds stage 1 from `selfhost/*.silt`, stage 1 builds stage 2, and stage 2 builds stage 3 to a byte-identical fixed point.

## Dependency Policy

- Host Rust toolchain crates use the Rust standard library (`std`) only, with zero third-party crate dependencies in the core encoder, decoder, assembler, linker, VM, debugger, and A64 backend.
- C17 runtime and seed components (`c_abi/`) use only standard C17 and host libc/POSIX interfaces.
- External host tools (`llvm-readelf`, `llvm-objdump`, `llvm-mc`, `capstone`, `qemu-aarch64`, `dot`) are used strictly for independent oracle verification, diagram rendering, and target execution, never as the defining implementation of Silt's assembler, VM, or object writer.
- Compatible pinned host baseline: Rust >= 1.80 (tested on 1.88.0), C17 compiler (Clang or GCC), GNU Make, Python 3.10+, Graphviz `dot`.

## Versioning and Compatibility Policy

- ISA version `Silt-1` (`major=1, minor=0`) freezes opcode families, parcel length tags, register indices, and bit-field layouts.
- Object format `.slto` (`magic="SLTO"`, version `1.0`) and executable format `.sltx` (`magic="SLTX"`, version `1.0`) embed feature flags, ISA version, and checksums; unknown flags or version mismatches fail verification with nonzero status.
- Any breaking encoding or ABI change increments the major version and preserves versioned fixtures.

## Workspace Crate Layering and Invariants

| Crate | Responsibility | Allowed Internal Dependencies |
|---|---|---|
| `silt-isa` | Canonical 16/32/48/64-bit encoding, decoding, width arithmetic, flags, spec table | None (`std` only) |
| `silt-obj` | `.slto` / `.sltx` binary serialization, IEEE CRC32, FIPS SHA-256, multi-module linker, static verifier | `silt-isa` |
| `silt-asm` | Lexer, `.macro`/`.rept` expander, directive/bit-packer parser, monotonic relaxer, ELF relocations | `silt-isa`, `silt-obj` |
| `silt-vm` | Bit-addressable capability memory, `ReferenceVm`, `OptimizedVm`, sandboxed hostcall dispatcher | `silt-isa`, `silt-obj` |
| `silt-dbg` | Sub-byte bit watchpoints, breakpoints, register/slice inspection, JSONL trace export, replay | `silt-isa`, `silt-obj`, `silt-vm` |
| `silt-a64` | Original AArch64 encoder, leaf-safe lowering, `SiltCapDesc` guards, ELF64 writer, LLVM oracle helpers | `silt-isa`, `silt-obj`, `silt-vm` |
| `silt-verify` | Differential generator/runner (`Ref == Opt == Native`), structured fuzzing, evidence bundle audit | `silt-isa`, `silt-obj`, `silt-asm`, `silt-vm`, `silt-a64` |
| `silt-cli` | Unified `silt` command-line binary exposing assemble, link, run, native, disasm, debug, verify, diff, fuzz | All internal crates |

## Verification & Acceptance Contract

Every release build enforces:
1. Zero third-party Rust crates in any `Cargo.toml`.
2. Zero host undefined behavior in arithmetic evaluators (`u128`/`i128` widened intermediates).
3. Zero `PT_LOAD` segments permitted to hold writable + executable (`PF_W | PF_X`) permissions simultaneously.
4. Byte-identical self-hosting fixed point (`stage2.sltx == stage3.sltx`) audited independently by `c_abi/bootstrap_seed.c`.
5. Independent `silt verify-bundle <EVIDENCE_DIR>` validation checking every SHA-256 entry in `MANIFEST.json` and running 5 destructive negative controls (W^X ELF rejection, unresolved symbol rejection, forged integer dereference trap, CRC32 tampering detection, and instruction-interior entry PC rejection).
