# Bit-Level Debugging, Watchpoints, and Deterministic Replay Guide

The interactive and scriptable Silt debugger ([crates/silt-dbg](../crates/silt-dbg/src/lib.rs)) wraps `ReferenceVm` with single-step tracing, symbol/PC breakpoints, sub-byte bit-interval watchpoints, register/capability formatting, and deterministic trace replay.

## 1. Launching `silt dbg`

```bash
silt dbg build/app.sltx --script debug_commands.txt
```

Running without `--script` enters interactive REPL mode at stdin/stdout. Passing `--fuel <N>` bounds maximum execution steps, and `--allow-fs <DIR>` grants capability-scoped filesystem access during debug runs.

## 2. Command Reference

| Command | Aliases | Arguments | Behavior |
|---|---|---|---|
| `step` | `s` | none | Execute 1 Silt-1 instruction; stops immediately on traps or matching bit watchpoints |
| `continue` | `c` | none | Execute until halt, trap, breakpoint, or overlapping watchpoint write |
| `break` | `b` | `<0xADDR \| symbol>` | Set breakpoint on an instruction start boundary or `.text` symbol name |
| `watch` | `w` | `<region> <start_bit> <len_bits>` | Monitor writes to `[start_bit .. start_bit + len_bits)` inside capability `region` |
| `regs` | `r` | none | Print `PC`, `STEPS`, `FUEL`, `FLAGS=[N Z C V]`, and all 32 GPRs (`Bits` or `cap(...)`) |
| `bits` | none | `<region> <start_bit> <len_bits>` | Dump raw LSB-first bits formatted MSB..LSB plus unsigned `uW` and signed `sW` decode |
| `bt` | none | none | Print resolved call stack with symbol names and `file:line:col` source-map coordinates |
| `dis` | none | none | Show disassembled instruction window around `PC` with `=>` and `*` breakpoint markers |
| `bitdump` | none | none | Dump annotated `[hi:lo]=field=hex` interval breakdown for `.text` |
| `trace` | none | none | Emit JSONL step trace (`step`, `pc`, `instr`, `flags`, `r0_7`) |
| `replay` | none | `<step>` | Deterministically re-execute from reset to `<step>` and print snapshot |
| `quit` | `q` | none | Exit debugger session |

## 3. Sub-Byte Watchpoint Overlap Model

Traditional hardware watchpoints operate on aligned 4- or 8-byte words. Because Silt instructions such as `stbit.w3`, `stbit.w11`, and `bitslice.copy` mutate arbitrary unaligned bit intervals, `Watchpoint::overlaps(region, bit_off, width_bits)` checks half-open bit-interval intersection:

`bit_off < self.start_bit + self.len_bits && self.start_bit < bit_off + width_bits`

Any overlapping store pauses execution with `StopReason::Watchpoint { region, bit_offset }` regardless of host byte boundaries, while stores to disjoint bits inside the exact same byte proceed uninterrupted.

## 4. Inspecting Capability Regions and Region IDs

Architectural memory pools map to deterministic base IDs:
- `0`: `.text` (`Text`, RX)
- `1`: `.rodata` (`Rodata`, R)
- `2`: `.data` + `.bss` (`Data`, RW)
- `3`: main stack (`Stack`, RW)
- `4+`: dynamically allocated `heap.alloc` slabs (`Heap`, RW)

Running `regs` shows every register holding a live capability as `cap(R<id>:+<bit_offset>[<base>..+<len>])`, allowing immediate inspection via `bits <id> <bit_offset> <width>`.

See also [walkthroughs/04_debugger_and_watchpoints.md](walkthroughs/04_debugger_and_watchpoints.md) and [diagrams/05_debugger_sync.svg](diagrams/05_debugger_sync.svg).
