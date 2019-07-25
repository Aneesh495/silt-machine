# Silt Execution Semantics and Dual-VM Architecture

Silt separates architectural specification from execution strategy by running every verified `.sltx` binary on two independent engines in [crates/silt-vm](../crates/silt-vm/src/lib.rs): `ReferenceVm` and `OptimizedVm`. Both engines operate bit-for-bit on `BitMemory` and must agree on final register values, flags, stdout, debug events, step counts, and exact `StopReason` traps.

## 1. Initial Architectural State

When `from_executable(exe, policy, args, stdin, fuel)` constructs a VM instance:
- `.text` is scanned once with `scan_boundaries(&exe.text)` to verify instruction alignment integrity; invalid encoding returns `TrapReason::ReservedOpcode`.
- `BitMemory` initializes isolated capability regions:
  - `REGION_TEXT` (id `0`): immutable executable code bytes (`PERM_EXEC | PERM_READ`).
  - `REGION_RODATA` (id `1`): immutable read-only `.rodata` (`PERM_READ`).
  - `REGION_DATA` (id `2`): mutable `.data` concatenated with zero-filled `.bss` (`PERM_READ | PERM_WRITE`).
  - `REGION_STACK` (id `3`): downward-growing stack (`PERM_READ | PERM_WRITE`), with `sp` and `fp` initialized to top-of-stack capabilities.
  - `Heap`: dynamically allocated bit-sized regions tracked by `(region_id, generation)` capability handles.
- General-purpose registers `r0..r27` initialize to `RegValue::Bits(0)`; `fp` (`r28`) and `sp` (`r30`) hold initial stack capabilities; `lr` (`r29`) initializes to `RegValue::Bits(u64::MAX)` (sentinel top-level return); `zr` (`r31`) always yields `0`.
- `PC` starts at `exe.entry_offset` (`Opt` resolves `entry_offset` to `entry_slot`); flags `NZCV` start cleared (`0`).

## 2. Small-Step Transition Cycle (`ReferenceVm::step`)

Every call to `step()` advances architectural state by zero or one instruction:

1. **Fuel Gate**: If `fuel == 0`, return `Ok(Some(StopReason::Trap(TrapReason::FuelExhausted)))`.
2. **Code Bounds and Boundary Check**: Cast `pc` to `pc_usize`. If `pc_usize >= mem.text.len()` or `!code_boundaries.contains(&pc_usize)`, return `Ok(Some(StopReason::Trap(TrapReason::InvalidInstructionPointer)))`. Ordering bounds before boundary lookup ensures PC fall-off past `.text` yields `InvalidInstructionPointer` even at non-instruction ends.
3. **Instruction Fetch and Decode**: Decode one instruction `(instr, len)` at `&mem.text[pc_usize..]` and compute `next_pc = pc + (len as u64)`. Consume `1` unit of fuel and increment `steps += 1`.
4. **Trace Hook**: If `record_trace` is enabled (under `max_trace_entries`), push `(step, pc, instr.to_string(), flags, r0..r7)` into `trace`.
5. **Semantics Execution**: Dispatch `instr` against registers, `flags`, `mem`, and `host`:
   - Width-typed ALU instructions mask both inputs to `(1u64 << width) - 1` (or `u64::MAX` for `w64`), compute exact widened `u128`/`i128` results in [crates/silt-isa/src/arith.rs](../crates/silt-isa/src/arith.rs), and apply `Wrap`, `FlagsWrap`, `SatU`, `SatS`, `TrapU`, or `TrapS`. Division or remainder by `0` always yields `TrapReason::DivisionByZero`; shifts/rotates `>= width` always yield `TrapReason::InvalidShiftAmount`.
   - `BitOp`: Unary masks/counts/reverses operate on `[W-1:0]`; `bswap` requires `W` to be a multiple of `8`, otherwise trapping with `TrapReason::InvalidBswapWidth`.
   - `Ret`: Reads `lr`. If `lr == RegValue::Bits(u64::MAX)`, halts cleanly with `StopReason::Halted(r0 as i64)`. Otherwise validates capability or raw code offset via `validate_code_target`, pops the call shadow stack, and jumps.
   - `BranchCondS`/`M`/`L` evaluate `eval_cond(cond, flags)`; `cbz`/`cbnz` compare masked `rt == 0` / `!= 0`.
   - `Enter`/`Leave`: Push `(fp, lr)` and callee-saved `r16..` slots on the stack capability (`(2 + saved_regs) * 8` bytes plus aligned `frame_bytes`), updating `fp` and restoring in exact reverse order on `leave`.
   - `LdBit*`/`StBit*` and `LdBit*X`/`StBit*X`: Extract signed bit offsets from capabilities (`base.bit_offset + disp` or `base.bit_offset + (idx << scale_log2)`), check provenance and generation in safe mode (`!allow_unchecked`), check `[offset, offset + width) <= region.bit_len`, verify `PERM_READ` / `PERM_WRITE`, and read/write bit slices spanning arbitrary byte boundaries in LSB-first order.
   - `LdCap`/`StCap`: Require 64-bit bit alignment (`(bit_offset % 64) == 0`) or trap `TrapReason::UnalignedAccess`; store/load shadowed capability tags alongside 64-bit payloads.
   - `BitSliceCopy`: Performs overlap-safe (forward/reverse) arbitrary bit-slice copy of `bits_reg` bits from `src_cap` to `dst_cap` (`0` bits succeeds without transfer if valid).
   - `HostCall`: Enforces `HostPolicy` capability gates (`exit`, `write`, `read`, `open`, `close`, `clock_ns`, `argc`, `argv`, `debug_emit`). On `HostCallId::Exit`, halts with `StopReason::Halted(r0 as i64)`.

## 3. Equivalence with `OptimizedVm`

[crates/silt-vm/src/fast_vm.rs](../crates/silt-vm/src/fast_vm.rs) eliminates per-step byte decoding and `HashSet` boundary lookup by building two dense tables during initialization:
- `slots: Vec<FastOp>`: Stores pre-decoded `(pc, next_pc, instr, resolved_target_slot)` indexed by instruction slot `ip`. Direct relative branches jump directly to `target_slot` in `O(1)` without re-adding offsets or consulting hashes.
- `pc_to_slot: Vec<u32>`: Maps every byte offset in `.text` either to its slot index or `u32::MAX` (interior/invalid), enabling `O(1)` validation for indirect `br`, `callr`, and `ret` targets.
- Fall-off Accounting: When linear execution increments `ip == slots.len()`, `OptimizedVm` sets `final_pc = self.pc_to_slot.len() as u64` (`exe.text.len()`), and its next step check sees `ip >= slots.len()`, immediately producing `TrapReason::InvalidInstructionPointer` with matching `steps`, `fuel`, and `final_pc` to `ReferenceVm`.

Differential verification (`silt diff`) executes thousands of generated mixed-width instruction streams across both VMs and native ARM64 (`silt-a64`) to guarantee zero observable semantic divergence. See [diagrams/04_execution_pipeline.svg](diagrams/04_execution_pipeline.svg).
