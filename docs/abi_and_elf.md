# AArch64 ELF64 Container and AAPCS64 ABI

## Static Executable Layout (`ET_EXEC`)

- `e_machine = EM_AARCH64 (183)`, `ELFCLASS64`, `ELFDATA2LSB`
- Virtual base: `0x00400000`, `p_align = 0x10000` (64 KiB alignment compatible with 4K, 16K, and 64K Linux kernels)
- `PT_LOAD #0 (PF_R | PF_X)`: ELF header, program headers, `.text`, `.rodata`
- `PT_LOAD #1 (PF_R | PF_W)`: `.data`, `.bss`, runtime capability pool, heap metadata, and heap arena
- No segment has both `PF_W` and `PF_X` (strict W^X enforcement).

## Relocatable Objects (`ET_REL`)

Relocatable `.o` output emits `.text`, `.rodata`, `.data`, `.bss`, `.symtab` (local symbols preceding globals with `sh_info` set), `.strtab`, `.shstrtab`, and `.rela.text` using `R_AARCH64_CALL26` (283), `R_AARCH64_JUMP26` (282), `R_AARCH64_ADR_PREL_PG_HI21` (275), `R_AARCH64_ADD_ABS_LO12_NC` (277), and `R_AARCH64_ABS64` (257).

## C17 Interoperability

`c_abi/silt_runtime.h` and `c_abi/silt_runtime.c` expose `silt_exec_a64_blob`, `silt_exec_a64_blob_ext`, `silt_cap_read_ptr`, `silt_cap_write_ptr`, and `silt_make_cap`, validating capability handles from C17 and executing lowered A64 code under AAPCS64 callee-saved register preservation (`c_abi/bench_native.c` drives repeated in-process timings).

### `SiltNativeCtx` Memory Layout (`184` Bytes)

| Offset | Field | Purpose |
|---|---|---|
| `0..24` | `spill_r25..r27` | Spill slots for Silt registers `r25..r27` |
| `24..40` | `cap_cur`, `cap_end` | Bump arena for 48-byte `SiltCapDesc` allocations |
| `40..56` | `heap_cur`, `heap_end` | Linear bit-memory heap arena |
| `56..72` | `argc`, `argv` | Bridged CLI arguments |
| `72..120` | section ptr/bit_len pairs | Base host pointers and bit capacities for `.rodata`, `.data`, `.text` |
| `120..136` | `host_cb`, `trap_cb` | Native hostcall and `setjmp`-based trap callbacks |
| `136..160` | `static_hdr_gen`, `heap_meta_cur`, `entry_sp` | Liveness generation root and clean `halt` stack unwind pointer |
| `160..176` | `frame_hdr`, `c_ext_cb` | Active `stack.alloc` frame-revocation header chain and external C callback |
| `176..184` | `spill_r8` | Spill slot freeing hardware `x8` as dedicated non-aliasing scratch #3 |

See [diagrams/07_elf64_layout.svg](diagrams/07_elf64_layout.svg).
