//! Golden transcript and multi-watchpoint replay tests for the Silt debugger.

use silt_asm::assemble_and_link_single;
use silt_dbg::Debugger;
use silt_vm::HostPolicy;

#[test]
fn golden_script_transcript_and_multi_step_replay_consistency() {
    let src = r#"
.global _start
.global acc_loop
.text
acc_loop:
    enter #0, #2
    mov.s r16, r0
    mov.s r17, zr
.loop:
    cbz r16, .done
    stbit.x.w5 r16, [r1, r16, <<#3]
    add.w64.wrap r17, r17, r16
    subi.w64 r16, r16, #1
    b .loop
.done:
    mov.s r0, r17
    leave #0, #2
    ret
_start:
    movi r0, #128
    heap.alloc r1, r0
    movi r0, #3
    call acc_loop
    heap.free r1
    halt
"#;
    let exe = assemble_and_link_single("dbg_golden", "dbg_golden.silt", src, "_start").unwrap();
    let mut dbg = Debugger::new(exe, HostPolicy::default(), vec![], vec![], 50_000).unwrap();

    let out = dbg.run_script(&[
        "help",
        "b acc_loop",
        "c",
        "w 4 16 5", // watch bits [16..21) written when r16 == 2 (offset = 2 << 3 = 16)
        "c",
        "bits 4 16 8",
        "regs",
        "bt",
        "dis",
        "bitdump",
        "c",
        "trace",
        "replay 3",
        "q",
    ]);

    assert!(out.contains("Commands:"));
    assert!(out.contains("Breakpoint set at"));
    assert!(out.contains("Watchpoint #1 set on region 4 bits [16..21)"));
    assert!(out.contains("Stop: Watchpoint { region: 4, bit_offset: 16 }"));
    assert!(out.contains("u8 = 2 (0x2)"));
    assert!(out.contains("#0") && out.contains("acc_loop"));
    assert!(out.contains("wtag="));
    assert!(out.contains("\"step\":1"));
    assert!(out.contains("Replayed to step 3"));
    assert!(out.contains("Debugger exited."));
}
