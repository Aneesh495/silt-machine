//! Assembler & linker diagnostic tests: line/col error messages, duplicate symbols,
//! macro depth/hygiene, data directives (.bits, .alignbits, .space, .ascii), and invalid operands.

use silt_asm::{assemble_and_link_single, assemble_source};

#[test]
fn diagnostics_include_line_numbers_on_errors() {
    let bad_op = ".global _start\n.text\n_start:\n  movi r0, #1\n  unknown_mnemonic r0, r1\n";
    let err = assemble_and_link_single("diag", "diag.silt", bad_op, "_start").unwrap_err();
    assert!(
        err.contains("diag.silt:5:"),
        "expected line 5 diagnostic, got: {err}"
    );

    let bad_imm = ".global _start\n.text\n_start:\n  addi.w32 r0, r1, #999\n";
    let err2 = assemble_and_link_single("diag2", "imm.silt", bad_imm, "_start").unwrap_err();
    assert!(
        err2.contains("out of range") || err2.contains("imm.silt:4:"),
        "expected range diagnostic, got: {err2}"
    );
}

#[test]
fn rejects_duplicate_labels_and_unclosed_macros() {
    let dup = ".global _start\n.text\n_start:\n  nop\nfoo:\n  nop\nfoo:\n  halt\n";
    let err = assemble_source("dup", "dup.silt", dup).unwrap_err().to_string();
    assert!(err.contains("duplicate") || err.contains("foo"), "got: {err}");

    let unclosed = ".macro broken a\n  nop\n_start:\n  halt\n";
    let err2 = assemble_source("mac", "mac.silt", unclosed).unwrap_err().to_string();
    assert!(err2.contains("unterminated") || err2.contains(".endm"), "got: {err2}");
}

#[test]
fn supports_bit_directives_ascii_escaped_quotes_and_bss() {
    let src = r#"
.global _start
.rodata
banner:
    .ascii "hi \"silt\"\n"
    .bits 3, 5
    .bits 5, 19
    .alignbits 8
.data
vals:
    .u16 0x1234
    .u32 0xdeadbeef
.bss
scratch:
    .space 32
.text
_start:
    adr r0, banner
    adr r1, vals
    adr r2, scratch
    halt
"#;
    let exe = assemble_and_link_single("dir_test", "dir.silt", src, "_start").expect("assemble");
    assert_eq!(exe.rodata.len(), 11); // "hi \"silt\"\n" = 10 + 1 packed byte (3+5 bits)
    assert_eq!(&exe.rodata[..10], b"hi \"silt\"\n");
    assert_eq!(exe.rodata[10], (19 << 3) | 5);
    assert_eq!(exe.data.len(), 6);
    assert_eq!(exe.bss_bytes, 32);
}

#[test]
fn handles_forward_and_backward_branches_and_rejects_duplicate_dot_labels() {
    let ok_src = r#"
.global _start
.text
helper_a:
    movi r0, #1
    b .L_a
.L_a:
    ret
helper_b:
    movi r0, #2
    b .L_b
.L_b:
    ret
_start:
    call helper_a
    call helper_b
    halt
"#;
    let exe = assemble_and_link_single("dotlbl", "dotlbl.silt", ok_src, "_start")
        .expect("forward/backward local branch labels assemble cleanly");
    assert!(!exe.text.is_empty());

    let dup_src = ".global _start\n.text\n_start:\n.L1:\n  nop\n.L1:\n  halt\n";
    let err = assemble_source("dup_dot", "dup_dot.silt", dup_src).unwrap_err().to_string();
    assert!(err.contains("duplicate") && err.contains(".L1"), "got: {err}");
}

#[test]
fn rejects_negative_or_oversized_space_and_bad_align() {
    let prog = |dirs: &str, sec: &str| {
        format!(".global _start\n{sec}\nmsg: .ascii \"AB\"\n{dirs}\nend: .u8 7\n.text\n_start:\n  halt\n")
    };
    // Before this check, ".space -1" in .rodata wrapped around and silently
    // dropped the preceding "B", and in .bss it produced a 2^64-1 byte section.
    for (dirs, want) in [
        (".space -1", "between 0 and"),
        (".zero -4096", "between 0 and"),
        (".space 1073741825", "between 0 and"),
        (".align 3", "power of two"),
        (".align -8", "power of two"),
        (".align 8192", "power of two"),
    ] {
        for sec in [".rodata", ".data"] {
            let err = assemble_and_link_single("sp", "sp.silt", &prog(dirs, sec), "_start").unwrap_err();
            assert!(err.contains("sp.silt:4:") && err.contains(want), "{sec} {dirs}: got {err}");
        }
    }
    let bss = |dirs: &str| format!(".global _start\n.bss\nbuf: .space 5\n{dirs}\n.text\n_start:\n  halt\n");
    for (dirs, want) in [(".space -1", "between 0 and"), (".align 3", "power of two")] {
        let err = assemble_and_link_single("bss", "bss.silt", &bss(dirs), "_start").unwrap_err();
        assert!(err.contains("bss.silt:4:") && err.contains(want), "bss {dirs}: got {err}");
    }

    // Valid forms keep working: .space 0 adds nothing, .align 0 and 1 are no-ops.
    for (dirs, rodata) in [
        (".space 0", &[b'A', b'B', 7][..]),
        (".space 2", &[b'A', b'B', 0, 0, 7][..]),
        (".align 0", &[b'A', b'B', 7][..]),
        (".align 1", &[b'A', b'B', 7][..]),
        (".align 4", &[b'A', b'B', 0, 0, 7][..]),
        (".align 4096", &[b'A', b'B'][..]),
    ] {
        let exe = assemble_and_link_single("ok", "ok.silt", &prog(dirs, ".rodata"), "_start").expect(dirs);
        assert_eq!(&exe.rodata[..rodata.len()], rodata, "{dirs}");
    }
    let exe = assemble_and_link_single("bss", "bss.silt", &bss(".align 4"), "_start").expect("bss align");
    assert_eq!(exe.bss_bytes, 8);
}
