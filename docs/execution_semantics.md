# Silt Execution Semantics and Dual-VM Architecture

## Small-Step Transition Rules

Each step of `ReferenceVm` fetches `PC`, checks `fuel > 0`, validates `PC` against the scanned instruction start boundary set, decodes the canonical parcel instruction, decrements `fuel`, and applies the formal transition:
- Arithmetic instructions mask inputs to width `W`, evaluate in 128-bit precision, and apply `wrap`, `flags`, `satu`, `sats`, `trapu`, or `traps`.
- Direct PC-relative branches validate boundary alignment; indirect `br` and `callr` validate executable region permissions and instruction boundary membership.
- `hostcall #id` transfers control to capability-checked host services (`exit`, `write`, `read`, `open`, `close`, `clock_ns`, `argc`, `argv`, `debug_emit`).

## Reference vs Optimized Execution

- `ReferenceVm` re-decodes raw instruction bytes on every step and records optional instruction traces.
- `OptimizedVm` pre-decodes `.text` once into a dense slot table with pre-resolved direct branch slot indices and an $O(1)$ `pc_to_slot` boundary table for indirect targets, preserving identical architectural state, traps, and fuel consumption.

See [diagrams/04_execution_pipeline.svg](diagrams/04_execution_pipeline.svg).
