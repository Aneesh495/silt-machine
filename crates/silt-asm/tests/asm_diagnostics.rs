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

#[test]
fn rejects_data_values_that_do_not_fit_their_directive() {
    let prog = |dirs: &str| format!(".global _start\n.rodata\nhead: .u8 1\n{dirs}\n.text\n_start:\n  halt\n");
    // Before this check, values were truncated with `as` casts: ".u8 300" emitted 0x2c,
    // ".bits 4, 100" kept the low nibble, and ".alignbits 2^40" aborted on allocation.
    for (dirs, want) in [
        (".u8 300", "does not fit in 8 bits"),
        (".u8 -129", "does not fit in 8 bits"),
        (".u8 1, 2, 256", "does not fit in 8 bits"),
        (".bytes 256", "does not fit in 8 bits"),
        (".u16 65536", "does not fit in 16 bits"),
        (".u16 -32769", "does not fit in 16 bits"),
        (".u32 0x100000000", "does not fit in 32 bits"),
        (".u64 0x10000000000000000", "does not fit in 64 bits"),
        (".u64 -9223372036854775809", "does not fit in 64 bits"),
        (".bits 4, 16", "does not fit in 4 bits"),
        (".bits 4, -9", "does not fit in 4 bits"),
        (".bits 1, 2", "does not fit in 1 bits"),
        (".alignbits -1", "between 0 and 32768"),
        (".alignbits 1099511627776", "between 0 and 32768"),
    ] {
        let err = assemble_and_link_single("rg", "rg.silt", &prog(dirs), "_start").unwrap_err();
        assert!(err.contains("rg.silt:4:") && err.contains(want), "{dirs}: got {err}");
    }

    // Boundary values in both the signed and unsigned ranges still assemble.
    for (dirs, bytes) in [
        (".u8 255, -128", vec![0xff, 0x80]),
        (".u16 65535, -32768", vec![0xff, 0xff, 0x00, 0x80]),
        (".u32 0xFFFFFFFF, -2147483648", vec![0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0x80]),
        (".u64 0xFFFFFFFFFFFFFFFF", vec![0xff; 8]),
        (".u64 -9223372036854775808", vec![0, 0, 0, 0, 0, 0, 0, 0x80]),
        (".bits 4, 15\n.bits 4, -8", vec![0x8f]),
        (".bits 3, 1\n.alignbits 32768\n.u8 9", { let mut v = vec![1u8]; v.resize(4096, 0); v.push(9); v }),
    ] {
        let exe = assemble_and_link_single("ok", "ok.silt", &prog(dirs), "_start").expect(dirs);
        assert_eq!(&exe.rodata[1..1 + bytes.len()], &bytes[..], "{dirs}");
    }
}

#[test]
fn rejects_instruction_immediates_that_would_be_truncated() {
    let prog = |line: &str| format!(".global _start\n.text\n_start:\n  {line}\n  halt\n");
    // Before this check the parser cast immediates with `as`, so these assembled to
    // different values (e.g. "trap 70000" became "trap #4464", "movi32 r1, 0x100000000"
    // became "movi32 r1, #0x0", "shli.w64 r1, r2, 300" became a shift by 44).
    for (line, want) in [
        ("trap 70000", "trap code 70000"),
        ("trap -1", "trap code -1"),
        ("movz r1, 70000", "movz/movk imm16 70000"),
        ("movk r1, -1", "movz/movk imm16 -1"),
        ("movi32 r1, 0x100000000", "does not fit in 32 bits"),
        ("movi48 r1, 0x2000000000000", "does not fit in 48 bits"),
        ("enter 70000, 1", "frame size 70000"),
        ("leave 16, 300", "saved register count 300"),
        ("hostcall 70000", "hostcall id 70000"),
        ("hostcall 1, 300", "hostcall flags 300"),
        ("addi.w64 r1, r2, 40000", "ALU immediate 40000"),
        ("shli.w64 r1, r2, 300", "shift amount 300"),
        ("bextu.w8 r1, r2, 300", "bitfield lsb 300"),
    ] {
        let err = assemble_and_link_single("imm", "imm.silt", &prog(line), "_start").unwrap_err();
        assert!(err.contains("imm.silt:4:") && err.contains(want), "{line}: got {err}");
    }

    // In-range values, including the signed spellings, still assemble.
    for line in [
        "trap 65535",
        "movz r1, 65535",
        "movi32 r1, 0xFFFFFFFF",
        "movi32.s r1, -2147483648",
        "movi48 r1, 0xFFFFFFFFFFFF",
        "movi48.s r1, -1",
        "hostcall 1, 255",
        "addi.w64 r1, r2, -128",
        "shli.w64 r1, r2, 63",
    ] {
        assemble_and_link_single("ok", "ok.silt", &prog(line), "_start").expect(line);
    }
}

#[test]
fn lexer_errors_report_the_real_source_line() {
    // Lines are lexed one at a time after macro expansion; before this fix every
    // lexer error (bad literal, bad escape, unterminated string) said line 1.
    for (line, want) in [
        ("  movi r1, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "invalid integer literal"),
        ("  movi r1, 0x", "invalid integer literal"),
        ("  movi r1, '\\q'", "unknown char escape"),
        ("msg: .ascii \"\\xZZ\"", "invalid \\xHH escape"),
        ("msg: .ascii \"abc", "unterminated string literal"),
    ] {
        let src = format!(".global _start\n.text\n_start:\n  nop\n\n{line}\n  halt\n");
        let err = assemble_and_link_single("lex", "lex.silt", &src, "_start").unwrap_err();
        assert!(err.contains("lex.silt:6:") && err.contains(want), "{line}: got {err}");
    }

    // Errors inside a macro body point at the line in the macro definition.
    let src = ".global _start\n.macro bad\n  movi r1, 0b\n.endm\n.text\n_start:\n  nop\n  bad\n  halt\n";
    let err = assemble_and_link_single("lexm", "lexm.silt", src, "_start").unwrap_err();
    assert!(err.contains("lexm.silt:3:") && err.contains("invalid integer literal"), "macro: got {err}");
}
