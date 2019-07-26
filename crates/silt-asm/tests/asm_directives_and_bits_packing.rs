//! Comprehensive assembler directive, raw @bits packing, bitfield layout, macro expansion,
//! and multi-pass branch/address relaxation tests.

use silt_asm::{assemble_and_link_single, assemble_source};
use silt_isa::{decode, scan_boundaries, Instruction, Width};
use silt_obj::{verify_executable, SectionKind, SymBinding};

#[test]
fn data_directives_and_bits_packing_align_and_serialize_cleanly() {
    let src = r#"
.global _start
.rodata
.align 4
tag_bits:
    .bits 3, 5
    .bits 5, 21
    .bits 8, 0xA5
    .bits 16, 0x1234
.align 8
mixed_ints:
    .u8 0x11, 0x22
    .u16 0x3344
    .u32 0x55667788
    .u64 0x0102030405060708
msg:
    .asciz "AB"

.data
buf:
    .zero 8

.text
_start:
    adr.m r10, tag_bits
    ldbit.u.w3 r1, [r10, #0]
    ldbit.u.w5 r2, [r10, #3]
    ldbit.u.w8 r3, [r10, #8]
    ldbit.u.w16 r4, [r10, #16]
    halt
"#;
    let exe = assemble_and_link_single("dirs", "dirs.silt", src, "_start").expect("assemble directives");
    verify_executable(&exe).expect("verify");

    // Verify `.bits 3:5, 5:21, 8:0xA5, 16:0x1234` packed LSB-first:
    // low byte: (21 << 3) | 5 = 168 + 5 = 0xAD
    // byte 1:   0xA5
    // bytes 2..4: 0x34, 0x12 (LE u16)
    assert_eq!(&exe.rodata[0..4], &[0xAD, 0xA5, 0x34, 0x12]);

    // `.align 8` pads offset 4..8 with zeros, then mixed_ints + "AB\0"
    assert_eq!(&exe.rodata[4..8], &[0, 0, 0, 0]);
    let expect_tail: &[u8] = &[
        0x11, 0x22, // .u8
        0x44, 0x33, // .u16
        0x88, 0x77, 0x66, 0x55, // .u32
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // .u64
        b'A', b'B', 0, // .asciz "AB"
    ];
    assert_eq!(&exe.rodata[8..8 + expect_tail.len()], expect_tail);
    assert_eq!(exe.data.len(), 8);
    assert!(exe.data.iter().all(|&b| b == 0));
}

#[test]
fn raw_bits_packing_directive_matches_canonical_instructions() {
    // Emit `ldi.s r2, #7` via @bits.w16 and verify clean boundary scan & decode
    // ldi.s: wtag=00 [1:0], op4=5 [5:2], rd=2 [10:6], imm5=7 [15:11]
    let src = r#"
.global _start
.text
_start:
    @bits(16, [1:0]=0, [5:2]=5, [10:6]=2, [15:11]=7)
    add.w64.wrap r0, r2, r2
    halt
"#;
    let exe = assemble_and_link_single("rawbits", "rb.silt", src, "_start").expect("assemble @bits");
    let bounds = scan_boundaries(&exe.text).expect("scan boundaries");
    assert_eq!(bounds.len(), 3);
    let (first, len0) = decode(&exe.text[bounds[0]..]).unwrap();
    assert_eq!(len0, 2);
    assert!(matches!(first, Instruction::LdiS { rd, imm: 7 } if rd.index() == 2));
    let (second, _) = decode(&exe.text[bounds[1]..]).unwrap();
    assert!(matches!(second, Instruction::Alu { width, .. } if width == Width::W64));
}

#[test]
fn multi_pass_branch_relaxation_widens_s_to_m_and_l_automatically() {
    // Emit `b`, `b.eq`, targeting a label past 16-bit branch range (> 1024 bytes)
    let mut src = String::from(".global _start\n.text\n_start:\n  mov.s r1, zr\n  cmp.s r1, zr\n  b.eq far_target\n  b far_target\n  trap #1\n");
    for _ in 0..320 {
        src.push_str("  add.w64.wrap r3, r3, r4\n");
    }
    src.push_str("far_target:\n  ldi.s r0, #9\n  halt\n");

    let exe = assemble_and_link_single("relax_far", "relax_far.silt", &src, "_start").expect("assemble relaxed");
    let report = verify_executable(&exe).expect("verify relaxed");
    assert_eq!(report.instruction_count, 327);

    let (cond_b, _) = decode(&exe.text[4..]).expect("decode cond branch");
    assert!(
        matches!(cond_b, Instruction::BranchCondM { .. } | Instruction::BranchCondL { .. }),
        "expected widened b.eq.m or b.eq.l, got {cond_b:?}"
    );
}

#[test]
fn macro_expansion_and_symbol_visibility_roundtrip() {
    let src = r#"
.macro SET_PAIR reg_a, reg_b, val_a, val_b
    movi \reg_a, #\val_a
    movi \reg_b, #\val_b
.endm

.macro PACK_W11 dst, hi_r, lo_r
    shli.w32 \dst, \hi_r, #6
    orr.w32.wrap \dst, \dst, \lo_r
.endm

.global _start
.global exported_fn
.extern ext_fn

.text
_start:
    SET_PAIR r4, r5, 19, 37
    call.m exported_fn
    halt

exported_fn:
    PACK_W11 r0, r4, r5
    ret

local_helper:
    nop
    ret
"#;
    let assembled = assemble_source("macro_mod", "macro.silt", src).expect("assemble macros");
    let bindings: Vec<(&str, SymBinding, SectionKind)> = assembled
        .object
        .symbols
        .iter()
        .map(|s| (s.name.as_str(), s.binding, s.section))
        .collect();
    assert!(bindings.contains(&("_start", SymBinding::Global, SectionKind::Text)));
    assert!(bindings.contains(&("exported_fn", SymBinding::Global, SectionKind::Text)));
    assert!(bindings.contains(&("ext_fn", SymBinding::Extern, SectionKind::Extern)));
    assert!(bindings.contains(&("local_helper", SymBinding::Local, SectionKind::Text)));

    let exe = silt_obj::link_objects(&[assembled.object], "_start").expect("link");
    let bounds = scan_boundaries(&exe.text).unwrap();
    // SET_PAIR (2) + call.m + halt + PACK_W11 (2) + ret + nop + ret = 9
    assert_eq!(bounds.len(), 9);
}
