# Silt-1 Binary Encoding and Bit-Interval Reference

Silt-1 uses a canonical, variable-width, little-endian mixed-parcel encoding. Every instruction occupies `1` to `4` contiguous 16-bit parcels (`2`, `4`, `6`, or `8` bytes) with zero modal decoding state and unique bidirectional encoding (`decode(encode(i)) == i`).

## 1. Parcel Header and Width Tagging

The first 16-bit parcel `p0` stored in little-endian byte order carries the instruction length tag in its two least-significant bits `p0[1:0]`:

| `p0[1:0]` (`wtag`) | Parcel Count | Instruction Width | Opcode Field Bits | Addressable GPR Width |
|---|---|---|---|---|
| `00` | `1` parcel | 16-bit (2 bytes) | `op4 = p0[5:2]` (`0x0..=0xF`) | 5-bit (`r0..r31`) |
| `01` | `2` parcels | 32-bit (4 bytes) | `op6 = w[7:2]` (`0x00..=0x3F`) | 5-bit (`r0..r31`) |
| `10` | `3` parcels | 48-bit (6 bytes) | `op6 = w[7:2]` (`0x00..=0x3F`) | 5-bit (`r0..r31`) |
| `11` | `4` parcels | 64-bit (8 bytes) | `op6 = w[7:2]` (`0x00..=0x3F`) | 5-bit (`r0..r31`) |

All unused or reserved bits within any instruction encoding MUST be zero; non-zero reserved bits cause `decode()` to return `IsaError::ReservedEncoding` and the verifier to reject the binary.

## 2. Architectural Register Indices

| Index | Canonical Name | Alias / Role | Calling Convention |
|---|---|---|---|
| `0..=7` | `r0..r7` | Arguments / Return (`r0..r1`) | Caller-saved |
| `8..=15` | `r8..r15` | Temporaries | Caller-saved |
| `16..=27` | `r16..r27` | General Saved | Callee-saved |
| `28` | `fp` | Frame Pointer (`r28`) | Callee-saved |
| `29` | `lr` | Link Register (`r29`) | Preserved across calls via `enter`/`leave` |
| `30` | `sp` | Stack Capability Register (`r30`) | Callee-preserved capability cursor |
| `31` | `zr` | Zero Register (`r31`, alias `xzr`) | Reads `0`; writes discarded |

## 3. Width Field (`w_m1`) and Condition Codes (`cond`)

Every width-parameterized instruction encodes `w_m1 = width_bits - 1` as a 6-bit unsigned integer (`0..=63`), representing any operand width from `w1` (1 bit) up to `w64` (64 bits). Arbitrary intermediate widths such as `w5`, `w12`, `w23`, or `w52` are valid without alignment padding.

Condition predicates occupy 4 bits (`cond`):

| Code | Mnemonic | Flag Predicate | Signed / Unsigned Meaning |
|---|---|---|---|
| `0x0` | `eq` | `Z == 1` | Equal |
| `0x1` | `ne` | `Z == 0` | Not equal |
| `0x2` | `hs` (`cs`) | `C == 1` | Unsigned higher or same (`>=`) |
| `0x3` | `lo` (`cc`) | `C == 0` | Unsigned lower (`<`) |
| `0x4` | `mi` | `N == 1` | Negative / minus |
| `0x5` | `pl` | `N == 0` | Non-negative / plus |
| `0x6` | `vs` | `V == 1` | Signed overflow |
| `0x7` | `vc` | `V == 0` | No signed overflow |
| `0x8` | `hi` | `C == 1 && Z == 0` | Unsigned strictly higher (`>`) |
| `0x9` | `ls` | `!(C == 1 && Z == 0)` | Unsigned lower or same (`<=`) |
| `0xA` | `ge` | `N == V` | Signed greater or equal (`>=`) |
| `0xB` | `lt` | `N != V` | Signed strictly less (`<`) |
| `0xC` | `gt` | `Z == 0 && N == V` | Signed strictly greater (`>`) |
| `0xD` | `le` | `Z == 1 || N != V` | Signed less or equal (`<=`) |
| `0xE` | `al` | `true` | Always |
| `0xF` | `nv` | `false` | Never |

## 4. Compact 16-Bit Family (`wtag = 00`)

Parcel layout bits `[15:0]`: `[15:6]` holds opcode-specific fields, `[5:2]=op4`, `[1:0]=00`.

| `op4` | Mnemonic | `[15:11]` | `[10:6]` | Notes |
|---|---|---|---|---|
| `0x0` | `nop` | `0` | `0` | Reserved bits `p0[15:6]` must equal `0` |
| `0x1` | `ret` | `0` | `0` | Reserved bits `p0[15:6]` must equal `0` |
| `0x2` | `halt` | `0` | `0` | Reserved bits `p0[15:6]` must equal `0` |
| `0x3` | `trap.s #code10` | `code10[9:5]` | `code10[4:0]` | 10-bit immediate trap code |
| `0x4` | `mov.s rd, rs` | `rs` | `rd` | Preserves capability provenance tags |
| `0x5` | `ldi.s rd, #imm5` | `imm5` (signed) | `rd` | Sign-extends 5-bit immediate to 64 bits |
| `0x6` | `add.s rd, rs` | `rs` | `rd` | 64-bit wrapping `rd = rd + rs` |
| `0x7` | `sub.s rd, rs` | `rs` | `rd` | 64-bit wrapping `rd = rd - rs` |
| `0x8` | `addi.s rd, #imm5` | `imm5` (signed) | `rd` | 64-bit wrapping `rd = rd + sext(imm5)` |
| `0x9` | `cmp.s ra, rb` | `rb` | `ra` | Compares 64-bit `ra - rb` and writes `NZCV` |
| `0xA` | `and.s rd, rs` | `rs` | `rd` | 64-bit `rd = rd & rs` |
| `0xB` | `orr.s rd, rs` | `rs` | `rd` | 64-bit `rd = rd \| rs` |
| `0xC` | `eor.s rd, rs` | `rs` | `rd` | 64-bit `rd = rd ^ rs` |
| `0xD` | `b.s label` | `poff10` (`[15:6]`) | (part of `poff10`) | PC-relative byte delta `sext(poff10) * 2` (`-1024..+1022`) |
| `0xE` | `bcc.s label` | `poff6` (`[15:10]`) | `cond` (`[9:6]`) | Conditional byte delta `sext(poff6) * 2` (`-64..+62`) |
| `0xF` | `push.s` / `pop.s` | `[15]=dir, [14:11]=0` | `r` (`[10:6]`) | `dir=0`: push 64-bit register; `dir=1`: pop into `r` |

## 5. Standard 32-Bit Family (`wtag = 01`)

All standard instructions place `[7:2]=op6` and `[1:0]=01`.

### 5.1 Three-Register Width-Typed ALU (`op6 = 0x00..=0x0F`)

Bit fields: `[31:29]=variant` (3b), `[28:23]=w_m1` (6b), `[22:18]=rb` (5b), `[17:13]=ra` (5b), `[12:8]=rd` (5b).

- Opcodes: `0x00=add`, `0x01=sub`, `0x02=adc`, `0x03=sbc`, `0x04=mul`, `0x05=udiv`, `0x06=sdiv`, `0x07=urem`, `0x08=srem`, `0x09=and`, `0x0A=orr`, `0x0B=eor`, `0x0C=shl`, `0x0D=shr`, `0x0E=sar`.
- Variants (`[31:29]`): `0=wrap`, `1=satu`, `2=sats`, `3=trapu`, `4=traps`, `5=flags` (`6..7` reserved).
- Rotate (`op6 = 0x0F`): `[31:29]=0` encodes `rol`, `[31:29]=1` encodes `ror` (variants `2..7` reserved), with width-modulo rotation over `[W-1:0]`.

### 5.2 Immediate ALU, Shifts, BitOps, Compare, Csel, Movi, and Bitfield (`op6 = 0x10..=0x1F`)

- `0x10..=0x15` (`addi`, `subi`, `andi`, `orri`, `eori`, `cmpi`): `[31:24]=imm8`, `[23:18]=w_m1`, `[17:13]=ra`, `[12:8]=rd`. Signed `imm8` for `addi`/`subi`/`cmpi`; zero-extended `imm8` for logical variants; `cmpi` requires `rd == zr (31)`.
- `0x16..=0x17` (`shli`, `shri`, `sari`): `[31]=0`, `[30]=arith`, `[29:24]=shift6`, `[23:18]=w_m1`, `[17:13]=ra`, `[12:8]=rd`. Requires `arith == 0` when `op6 == 0x16`.
- `0x18` (`bitop`): `[31:28]=0`, `[27:24]=subop` (`0=not`, `1=neg.wrap`, `2=neg.sats`, `3=neg.traps`, `4=clz`, `5=ctz`, `6=popcnt`, `7=bitrev`, `8=bswap`, `9=zext`, `10=sext`), `[23:18]=w_m1`, `[17:13]=ra`, `[12:8]=rd`.
- `0x19` (`cmp`/`tst`/`cmn`): `[31:29]=0`, `[28:23]=w_m1`, `[22:18]=rb`, `[17:13]=ra`, `[12:8]=cmpop` (`0=cmp`, `1=tst`, `2=cmn`).
- `0x1A` (`csel`): `[31:27]=0`, `[26:23]=cond`, `[22:18]=rb`, `[17:13]=ra`, `[12:8]=rd`.
- `0x1B` (`movi`/`movk`): `[31:16]=imm16`, `[15]=keep`, `[14:13]=hw`, `[12:8]=rd`.
- `0x1C..=0x1E` (`bextu`, `bexts`, `bins`): `[31:30]=0`, `[29:24]=w_m1`, `[23:18]=lsb`, `[17:13]=ra`, `[12:8]=rd`.
- `0x1F` (`rdflags`/`wrflags`/`setcc`): `[31:22]=0`, `[21:18]=cond`, `[17:13]=reg`, `[12:8]=subop` (`0=rdflags`, `1=wrflags`, `2=setcc`).

### 5.3 Bit-Addressed Memory, Capabilities, Control, and System (`op6 = 0x20..=0x3C`)

- `0x20..=0x22` (`ldbit.u`, `ldbit.s`, `stbit`): `[31:24]=bit_off8` (signed), `[23:18]=w_m1`, `[17:13]=base`, `[12:8]=rt`.
- `0x23..=0x25` (`ldbit.ux`, `ldbit.sx`, `stbit.x`): `[31:29]=scale_log2` (`0..=6`), `[28:23]=w_m1`, `[22:18]=idx`, `[17:13]=base`, `[12:8]=rt`.
- `0x26..=0x27` (`ldcap`, `stcap`): `[31:24]=bit_off8`, `[23:18]=0`, `[17:13]=base`, `[12:8]=rt`.
- `0x28` (`cap.off`), `0x2A` (`cap.slice`), `0x2B` (`cap.perms`): `[31:23]=0`, `[22:18]=rs2`, `[17:13]=base`, `[12:8]=rd`.
- `0x29` (`cap.offi`): `[31:24]=bit_off8`, `[23:18]=0`, `[17:13]=base`, `[12:8]=rd`.
- `0x2C` (`cap.{offset,base,len,perms,region,valid}`): `[31:22]=0`, `[21:18]=kind` (`0=offset`, `1=base`, `2=len`, `3=perms`, `4=region`, `5=is_valid`), `[17:13]=base`, `[12:8]=rd`.
- `0x2D` (`stack.alloc`), `0x2E` (`heap.alloc`): `[31:18]=0`, `[17:13]=bits_reg`, `[12:8]=rd`.
- `0x2F` (`heap.free`): `[31:13]=0`, `[12:8]=cap`.
- `0x30` (`b.m`), `0x32` (`call.m`), `0x35` (`tail.m`): `[31:8]=poff24` (`sext(poff24) * 2`).
- `0x31` (`bcc.m`): `[31:12]=poff20`, `[11:8]=cond`.
- `0x33` (`callr`), `0x34` (`br`): `[31:13]=0`, `[12:8]=target`.
- `0x36` (`enter`), `0x37` (`leave`): `[31:24]=saved_regs` (`0..=12`), `[23:8]=frame_bytes`.
- `0x38` (`hostcall`): `[31:24]=flags`, `[23:8]=id16`.
- `0x39` (`trap`): `[31:24]=0`, `[23:8]=code16`.
- `0x3A` (`cbz`), `0x3B` (`cbnz`): `[31:13]=poff19`, `[12:8]=rt`.
- `0x3C` (`adr.m`): `[31:13]=byte_off19` (signed), `[12:8]=rd`.
- `0x3D..=0x3F`: Reserved.

## 6. Long 48-Bit (`wtag = 10`) and Extended 64-Bit (`wtag = 11`) Families

| Parcel | `op6` | Mnemonic | Primary Bit Fields |
|---|---|---|---|
| 48-bit (`10`) | `0x00` | `b.l label` | `[47:16]=poff32` (`[15:8]=0`) |
| 48-bit (`10`) | `0x01` | `bcc.l label` | `[47:16]=poff32`, `[15:12]=0`, `[11:8]=cond` |
| 48-bit (`10`) | `0x02` | `call.l label` | `[47:16]=poff32` (`[15:8]=0`) |
| 48-bit (`10`) | `0x03` | `tail.l label` | `[47:16]=poff32` (`[15:8]=0`) |
| 48-bit (`10`) | `0x04` | `movi32` / `movi32.s` | `[47:16]=imm32`, `[15:14]=0`, `[13]=sext`, `[12:8]=rd` |
| 48-bit (`10`) | `0x05` | `adr.l rd, label` | `[47:16]=byte_off32`, `[15:13]=0`, `[12:8]=rd` |
| 48-bit (`10`) | `0x06..=0x07` | `ldbit.l.wN` / `stbit.l.wN` | `[47:27]=bit_off21` (signed), `[26:21]=w_m1`, `[20:16]=base`, `[15:13]=0`, `[12:8]=rt` |
| 64-bit (`11`) | `0x00` | `movi48` / `movi48.s` | `[63:16]=imm48`, `[15:14]=0`, `[13]=sext`, `[12:8]=rd` |
| 64-bit (`11`) | `0x01` | `adrp.x rd, label` | `[63:16]=byte_off48`, `[15:13]=0`, `[12:8]=rd` |
| 64-bit (`11`) | `0x02` | `bitslice.copy dst, src, bits` | `[63:23]=0`, `[22:18]=bits_reg`, `[17:13]=src_cap`, `[12:8]=dst_cap` |
| 64-bit (`11`) | `0x03` | `capmode safe` / `capmode unchecked` | `[63:9]=0`, `[8]=unchecked` |

## 7. Annotated Disassembly (`silt disasm --bits`)

Running `silt disasm --bits <file.sltx>` emits one line per instruction containing its virtual byte offset, hex-encoded little-endian bytes, canonical formatted mnemonic, and explicit `[hi:lo]=field=hex` interval spans matching `BitFieldSpan` in [crates/silt-isa/src/decode.rs](../crates/silt-isa/src/decode.rs). See also [diagrams/01_encoding_layout.svg](diagrams/01_encoding_layout.svg).
