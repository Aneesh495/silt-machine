//! End-to-end tests for silt-dbg: symbol/address breakpoints, bit watchpoints, trace replay,
//! error handling on invalid commands, and source map formatting.

use silt_asm::assemble_and_link_single;
use silt_dbg::Debugger;
use silt_isa::TrapReason;
use silt_vm::HostPolicy;

#[test]
fn debugger_handles_watchpoint_across_byte_boundary_and_errors() {
    let src = r#"
.global _start
.global helper
.text
helper:
    enter #0, #1
    movi r2, #0x2B
    stbit.w7 r2, [r0, #5]
    leave #0, #1
    ret
_start:
    movi r0, #32
    heap.alloc r16, r0
    mov.s r0, r16
    call helper
    heap.free r16
    movi r0, #0
    halt
"#;
    let exe = assemble_and_link_single("dbg_edge", "dbg_edge.silt", src, "_start").unwrap();
    let mut dbg = Debugger::new(exe, HostPolicy::default(), vec![], vec![], 10_000).unwrap();

    // Verify clear diagnostic responses for invalid inputs
    let (bad_b, quit1) = dbg.exec_command("b missing_sym");
    assert!(!quit1 && bad_b.contains("Error:"));
    let (bad_w, _) = dbg.exec_command("w not_an_int 0 8");
    assert!(bad_w.contains("invalid region_id"));

    // Step until after heap.alloc r16, then watch R4 bits [6..12) intersecting [5..12)
    dbg.run_script(&["s", "s", "w 4 6 6"]);
    let (cont_out, _) = dbg.exec_command("c");
    assert!(
        cont_out.contains("Watchpoint"),
        "expected cross-byte watchpoint hit on bits [5..12) overlapping [6..12), got:\n{cont_out}"
    );
    let (bits_out, _) = dbg.exec_command("bits 4 5 7");
    assert!(bits_out.contains("u7 = 43 (0x2b)"), "got:\n{bits_out}");

    // Deterministic replay at step 1
    let (rep_out, _) = dbg.exec_command("replay 1");
    assert!(rep_out.contains("Replayed to step 1"), "got:\n{rep_out}");
    let (_, quit2) = dbg.exec_command("q");
    assert!(quit2);
}

#[test]
fn debugger_captures_vm_trap_reason() {
    let src = ".global _start\n.text\n_start:\n  movi r1, #1234\n  ldbit.u.w8 r0, [r1, #0]\n  halt\n";
    let exe = assemble_and_link_single("dbg_trap", "dbg_trap.silt", src, "_start").unwrap();
    let mut dbg = Debugger::new(exe, HostPolicy::default(), vec![], vec![], 10_000).unwrap();
    let out = dbg.run_script(&["c", "bt", "q"]);
    assert!(
        out.contains(&format!("{:?}", TrapReason::CapabilityForgery)),
        "expected CapabilityForgery in debugger output:\n{out}"
    );
}
