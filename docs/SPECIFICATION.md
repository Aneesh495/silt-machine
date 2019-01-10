# Silt-1 Language and Binary Specification

Version: `Silt-1` (`major=1, minor=0`)

## 1. Architectural State

A Silt machine state consists of:
- `PC`: 64-bit byte offset within an executable code region, constrained to valid instruction boundaries.
- `R[0..32]`: 32 general-purpose registers. Each holds either a 64-bit integer value (`Bits(u64)`) or a bit-addressable capability (`Cap(BitCap)`).
  - `r0..r7`: argument and return registers (caller-saved)
  - `r8..r15`: temporary registers (caller-saved)
  - `r16..r27`: callee-saved registers
  - `r28 (fp)`: frame pointer
  - `r29 (lr)`: link register
  - `r30 (sp)`: stack capability pointer
  - `r31 (zr)`: architectural zero register (reads return `0`, writes are discarded)
- `FLAGS`: 4-bit status register `(N, Z, C, V)`.
- `MODE`: capability enforcement mode (`Safe` by default; `Unchecked` only when explicitly toggled and permitted by module flags).
- `MEM`: region table mapping `RegionId` to `{ kind, byte_storage, bit_len, perms, generation, alive }`.
- `FUEL`: remaining deterministic execution steps (`u64`).

## 2. Canonical Instruction Stream and Parcel Encoding

Every Silt-1 instruction is a sequence of 1, 2, 3, or 4 little-endian 16-bit parcels (16, 32, 48, or 64 bits total), aligned to 2-byte boundaries. Bits `[1:0]` of Parcel 0 uniquely determine instruction byte length:

| `bits[1:0]` | Width | Parcels | Bytes |
|---|---|---|---|
| `00` | W16 | 1 | 2 |
| `01` | W32 | 2 | 4 |
| `10` | W48 | 3 | 6 |
| `11` | W64 | 4 | 8 |

Bit numbering is LSB=0 to MSB=N-1 in little-endian parcel order. Reserved bits must be zero; any non-zero reserved bit or reserved opcode decodes to `IsaError::ReservedEncoding`.

### 2.1 Dual Text and Bit-Literal Representation

Silt assembly accepts both mnemonic syntax (`add.w32.wrap r1, r2, r3`) and explicit bit-field literal syntax (`@bits(32, [1:0]=1, [7:2]=0, [12:8]=1, [17:13]=2, [22:18]=3, [28:23]=31, [31:29]=0)`). Overlapping bit intervals or out-of-range fields fail assembly immediately.

## 3. Width-Typed Arithmetic and Flags

Every 32-bit ALU instruction specifies a bit width `W` in `1..=64` encoded as `w_m1 = W - 1` (`0..=63`). Operands are masked to `mask(W) = (1 << W) - 1` (or `u64::MAX` for `W=64`) prior to evaluation:
- `wrap`: result masked to `W` bits, `FLAGS` unchanged.
- `flags`: result masked to `W` bits, `FLAGS` updated (`N` = bit `W-1`, `Z` = `(res == 0)`, `C` = unsigned carry / no-borrow, `V` = signed `W`-bit overflow).
- `satu`: unsigned saturation to `[0, 2^W - 1]`.
- `sats`: signed saturation to `[-2^(W-1), 2^(W-1) - 1]`.
- `trapu`: traps with `UnsignedOverflow` if unsigned result exceeds `[0, 2^W - 1]`.
- `traps`: traps with `SignedOverflow` if signed result exceeds `[-2^(W-1), 2^(W-1) - 1]`.

All reference calculations promote to 128-bit (`u128`/`i128`) integers so host undefined behavior cannot leak into Silt semantics.

## 4. Bit-Addressable Capability Memory Model

A Silt pointer capability (`BitCap`) consists of:
- `region: u32`: region identifier (`CONST`, `STATIC`, `STACK`, `HEAP`, `IO`)
- `bit_offset: u64`: current cursor in bits from region base
- `base_bit: u64`: slice lower bound in bits
- `len_bits: u64`: slice length in bits
- `perms: u8`: bitmask `R (1) | W (2) | X (4) | CAP (8)`
- `gen: u32`: allocation generation token

### 4.1 Cross-Byte Bit Ordering and Bounds Rules

Memory bits are addressed in little-bit-endian order: bit `k` of a region resides at byte `k / 8`, bit position `k % 8` (where bit 0 is the LSB of byte 0). A bit load or store of width `W` at capability cursor `off + disp` verifies BEFORE any host pointer arithmetic:
1. Region is alive and `cap.gen == region.gen` (else `DanglingCapability`).
2. Required permission (`R` or `W`) is set (else `PermissionDenied`).
3. Cursor `eff_off = off + disp` satisfies `eff_off >= cap.base_bit` and `eff_off + W <= cap.base_bit + cap.len_bits` with overflow-safe 128-bit addition (else `OutOfBounds`).

## 5. Control Flow, Branch Relaxation, and Hostcalls

- Direct PC-relative branches encode parcel offsets (`offset_bytes / 2`). Odd byte offsets fail encoding (`MisalignedOffset`).
- Relaxable branches (`b`, `bcc`, `call`, `tail`, `adr`) widen monotonically (`W16 -> W32 -> W48`) when target distances exceed short/medium ranges. Since widths never shrink, relaxation terminates in at most `N` widening steps.
- Indirect jumps (`br`, `callr`) validate that the target lies on a scanned instruction start boundary within an executable region (`InvalidJumpTarget` otherwise).
- `hostcall #id` mediates OS interaction (`exit`, `write`, `read`, `open`, `close`, `clock_ns`, `argc`, `argv`, `debug_emit`) with capability-checked buffers.
