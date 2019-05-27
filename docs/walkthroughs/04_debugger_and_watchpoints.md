# Walkthrough 04: Interactive Bit-Level Debugging, Watchpoints, and Deterministic Replay

Source files:
- Debugger Implementation: [crates/silt-dbg/src/debugger.rs](../../crates/silt-dbg/src/debugger.rs)
- CLI Integration: [crates/silt-cli/src/main.rs](../../crates/silt-cli/src/main.rs)
- Demo Script: [scripts/debugger_demo.sh](../../scripts/debugger_demo.sh)
- Target Program: [examples/04_debugger_target.silt](../../examples/04_debugger_target.silt)
- Diagram: [Debugger Sync](../diagrams/05_debugger_sync.svg)

## Key Capabilities Demonstrated

Unlike byte-only debuggers, `silt-dbg` understands mixed-width parcel framing and sub-byte bit memory directly:
1. **Symbol & Address Breakpoints (`b mutate_bits`, `b 0x10`)**: Resolves symbol table entries from `.sltx` debug sections directly to canonical instruction boundaries.
2. **Bit-Slice Memory Watchpoints (`w 4 11 11`)**: Monitors arbitrary unaligned bit intervals `[start_bit .. start_bit + len_bits)` inside heap/stack/data capability regions (`R4`), pausing immediately on `stbit.w11 r3, [r16, #11]` when bits `[11..22)` overlap any write.
3. **Annotated Bit-Stream Dump (`bitdump`)**: Prints exact little-endian parcel bytes alongside decoded width tag `wtag`, `op6`/`op4`, operands, and bitfield slices.
4. **Live Bit Inspector (`bits 4 0 24`) & Registers (`regs`)**: Shows capability provenance (`cap(R4:+0[0..+64])`, generation, permissions) alongside binary MSB..LSB, unsigned `u24`, and signed `s24` interpretations.
5. **Trace Export (`trace`) & Deterministic Replay (`replay 4`)**: Re-executes cleanly from cycle 0 under `ReferenceVm` to recover exact register/flag/PC state at any prior step.

## Running the Walkthrough

```bash
make debugger-demo
```
