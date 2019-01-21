use silt_asm::{assemble_and_link_single, assemble_source, disassemble_executable, format_listing};
use silt_obj::{link_objects, verify_executable};

#[test]
fn test_assemble_disassemble_roundtrip_canonical() {
    let src = r#"
.global _start
.text
_start:
    movi r1, #100
    movi r2, #23
    add.w32.wrap r0, r1, r2
    cmpi.w32 r0, #123
    b.eq ok
    trap #1
ok:
    bextu.w5 r3, r0, #2
    halt
.rodata
hdr:
    .bits 5, 0b10110
    .bits 11, 0x3A5
"#;

    let exe1 = assemble_and_link_single("rt", "rt.silt", src, "_start").unwrap();
    verify_executable(&exe1).unwrap();

    let dis = disassemble_executable(&exe1).unwrap();
    let exe2 = assemble_and_link_single("rt2", "rt_dis.silt", &dis, "_start").unwrap();
    assert_eq!(exe1.text, exe2.text);
    assert_eq!(exe1.rodata, exe2.rodata);
    assert_eq!(exe1.entry_offset, exe2.entry_offset);
}

#[test]
fn test_branch_relaxation_widens_across_large_gap() {
    let mut src = String::from(".global _start\n.text\n_start:\n    b far_target\n");
    for _ in 0..600 {
        src.push_str("    nop\n");
    }
    src.push_str("far_target:\n    halt\n");

    let asm = assemble_source("relax", "relax.silt", &src).unwrap();
    // 600 NOPs = 1200 bytes > 1022 byte limit of b.s, so `b` must widen to 4-byte `b.m`
    assert_eq!(asm.listing[0].bytes.len(), 4);
    let listing_txt = format_listing(&asm.listing);
    assert!(listing_txt.contains("b.m"));
}

#[test]
fn test_macros_and_hygiene_and_bounded_recursion() {
    let good = r#"
.macro emit_sum dst, a, b
    movi \dst, #\a
    addi.w32 \dst, \dst, #\b
    b L_done\@
L_done\@:
    nop
.endm

.global _start
.text
_start:
    emit_sum r1, 10, 5
    emit_sum r2, 20, 7
    add.w32.wrap r0, r1, r2
    halt
"#;
    let exe = assemble_and_link_single("mac", "mac.silt", good, "_start").unwrap();
    assert!(!exe.text.is_empty());

    let recursive = r#"
.macro loop_forever
    loop_forever
.endm
.text
_start:
    loop_forever
"#;
    assert!(assemble_source("rec", "rec.silt", recursive).is_err());
}

#[test]
fn test_multi_module_linking_and_raw_bits_equivalence() {
    let m1 = r#"
.global _start
.extern helper_fn
.text
_start:
    call helper_fn
    halt
"#;
    let m2 = r#"
.global helper_fn
.text
helper_fn:
    @bits(16, [1:0]=0, [5:2]=5, [10:6]=0, [15:11]=9)
    ret
"#;
    let o1 = assemble_source("m1", "m1.silt", m1).unwrap().object;
    let o2 = assemble_source("m2", "m2.silt", m2).unwrap().object;
    let exe = link_objects(&[o1, o2], "_start").unwrap();
    let rep = verify_executable(&exe).unwrap();
    assert_eq!(rep.instruction_count, 4);
}
