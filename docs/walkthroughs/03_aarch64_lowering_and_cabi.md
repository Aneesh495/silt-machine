# Walkthrough 03: Direct AArch64 Lowering, ELF64 Emission, and C17 AAPCS64 Interop

Source files:
- A64 Encoder: [crates/silt-a64/src/a64_enc.rs](../../crates/silt-a64/src/a64_enc.rs)
- IR Lowerer: [crates/silt-a64/src/lower.rs](../../crates/silt-a64/src/lower.rs)
- ELF64 Builder & Verifier: [crates/silt-a64/src/elf64.rs](../../crates/silt-a64/src/elf64.rs)
- C17 Bridge & Runtime: [c_abi/silt_runtime.h](../../c_abi/silt_runtime.h), [c_abi/silt_runtime.c](../../c_abi/silt_runtime.c)
- Hardware Oracle Test Suite: [crates/silt-a64/tests/a64_oracle_and_cabi.rs](../../crates/silt-a64/tests/a64_oracle_and_cabi.rs)
- Diagrams: [AArch64 Lowering](../diagrams/06_aarch64_lowering.svg), [ELF64 Layout](../diagrams/07_elf64_layout.svg)

## How Silt Maps to Native AArch64

1. **Register & Frame Mapping**: Silt general registers `r0..r24` map cleanly to AArch64 GPRs, while `r25..r27` spill/reload smoothly through frame slots and runtime state (`enter #0, #12` verified cleanly by hardware tests).
2. **Saturating / Trap Arithmetic**: Signed/unsigned trapping overflow (`add.s64.traps`, `mul.w64.trapu`) lowers via 64-bit `SMULH`/`UMULH`, `SUB`/`CSINV`, and conditional trap branches matching [arith.rs](../../crates/silt-isa/src/arith.rs).
3. **Bit-Level Memory & Temporal Capabilities**: `stack.alloc` chains a linked generation header (`frame_hdr`) popped/invalidated by `leave`, so returning a pointer to a popped frame triggers a native trap matching `ReferenceVm`'s `DanglingCapability`. `cap.off`, `cap.slice`, and `bitslice.copy` preserve full bit-bounds checking.
4. **Indirect Dispatch**: `br rd` and `callr rd` look up `(silt_pc, a64_off)` in an emitted sorted table to reject mid-instruction jumps cleanly.

## Oracle & Runtime Verification

- **Encoding Oracle**: `oracle_verify_a64_encodings_with_llvm_mc` cross-checks lowered machine words against `/opt/homebrew/opt/llvm/bin/llvm-mc`.
- **Container Oracle**: `inspect_emitted_elf64_with_llvm_readelf_and_objdump` checks static `ET_EXEC` and relocatable `ET_REL` outputs with `llvm-readelf` and `llvm-objdump`, enforcing strict `W^X` PT_LOAD separation ([ADR-006](../adr/ADR-006.md)).
- **Hardware Execution (Darwin & Linux ARM64)**: On Apple Silicon, `silt_runtime.c` compiles with `-fsanitize=address,undefined` and runs bidirectional Silt <-> C17 AAPCS64 callbacks via `MAP_JIT`, asserting exact parity with `ReferenceVm`. On Linux ARM64, `.github/workflows/ci.yml` executes the generated static ELF64 executables directly under the Linux kernel.
