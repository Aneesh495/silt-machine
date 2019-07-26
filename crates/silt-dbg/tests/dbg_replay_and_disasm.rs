//! Debugger time-travel replay, cross-byte bit watchpoint detection, trace export,
//! callstack unwinding, and bit-interval formatting tests.

use silt_asm::assemble_and_link_single;
use silt_dbg::{Debugger, Watchpoint};
use silt_vm::{HostPolicy, StopReason, DEFAULT_FUEL};

fn sample_nested_prog() -> &'static str {
    r#"
.global _start
.text
inner_worker:
    movi r1, #19
    stbit.w5 r1, [r10, #11]
    movi r2, #3
    stbit.w4 r2, [r10, #20]
    add.w32.wrap r0, r1, r2
    ret

outer_caller:
    enter #0, #0
    call.m inner_worker
    addi.w64 r0, r0, #10
    leave #0, #0
    ret

_start:
    movi r11, #64
    heap.alloc r10, r11
    stbit.w64 zr, [r10, #0]
    call.m outer_caller
    heap.free r10
    halt
"#
}

#[test]
fn watchpoint_overlap_algebra_catches_partial_byte_and_multi_byte_writes() {
    let wp = Watchpoint { id: 1, region: 4, start_bit: 13, len_bits: 5 }; // covers [13..18)
    // Wrong region never hits
    assert!(!wp.overlaps(3, 13, 5));
    // Adjacent right and left intervals do not overlap half-open [13..18)
    assert!(!wp.overlaps(4, 8, 5)); // [8..13)
    assert!(!wp.overlaps(4, 18, 8)); // [18..26)
    // Single-bit overlaps at start and end edges
    assert!(wp.overlaps(4, 10, 4)); // [10..14) touches bit 13
    assert!(wp.overlaps(4, 17, 1)); // [17..18) touches bit 17
    // Wider 64-bit write enclosing [13..18)
    assert!(wp.overlaps(4, 0, 64));
}

#[test]
fn debugger_replay_matches_live_trace_and_inspects_nested_backtrace_and_bits() {
    let exe = assemble_and_link_single("dbg_test", "dbg_test.silt", sample_nested_prog(), "_start")
        .expect("assemble dbg target");
    let mut dbg = Debugger::new(exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL)
        .expect("init debugger");

    // Step until heap allocation completes (`heap.alloc` sets r10 = region 4)
    let mut alloc_region = None;
    for _ in 0..8 {
        match dbg.step() {
            StopReason::StepPaused => {
                if let silt_vm::RegValue::Cap(c) = dbg.vm.regs[10] {
                    alloc_region = Some(c.region);
                    break;
                }
            }
            other => panic!("unexpected stop during prologue: {other:?}"),
        }
    }
    let reg_id = alloc_region.expect("heap capability in r10");

    // Add breakpoint on `inner_worker` first, continue to it, then arm watchpoint [11..16)
    let inner_pc = dbg.add_breakpoint_sym("inner_worker").expect("sym bp");
    assert!(dbg.breakpoints.contains(&inner_pc));

    // Continue -> stops on breakpoint at inner_worker
    let stop1 = dbg.continue_exec();
    assert_eq!(stop1, StopReason::Breakpoint(inner_pc));
    let wp_id = dbg.add_watchpoint(reg_id, 11, 5);
    assert_eq!(wp_id, 1);
    let bt = dbg.format_backtrace();
    assert!(bt.contains("in inner_worker"), "missing inner_worker in:\n{bt}");
    assert!(bt.contains("in outer_caller"), "missing outer_caller in:\n{bt}");
    assert!(bt.contains("in _start"), "missing _start in:\n{bt}");

    // Continue -> hits watchpoint after stbit.w5 r1, [r10, #11]
    let stop2 = dbg.continue_exec();
    assert_eq!(stop2, StopReason::Watchpoint { region: reg_id, bit_offset: 11 });

    // Format watched bit slice as binary and unsigned/signed values
    let bits_view = dbg.format_bit_slice(reg_id, 11, 5).expect("format_bit_slice");
    assert!(bits_view.contains("u5 = 19"), "unexpected bits output:\n{bits_view}");
    assert!(bits_view.contains("s5 = -13"), "unexpected signed view:\n{bits_view}");

    // Finish execution cleanly -> halted with (19 + 3 + 10) = 32
    let stop3 = dbg.continue_exec();
    assert_eq!(stop3, StopReason::Halted(32));

    // Verify deterministic trace export and step-for-step replay across earlier steps
    let trace_jsonl = dbg.export_trace_jsonl();
    assert!(!trace_jsonl.is_empty());
    let live_count = dbg.vm.trace.len();
    assert!(live_count >= 10);
    for check_step in [1usize, 4, live_count / 2, live_count] {
        let replayed = dbg.replay_from_start(check_step as u64).expect("replay step");
        let original = &dbg.vm.trace[check_step - 1];
        assert_eq!(replayed.step, original.step);
        assert_eq!(replayed.pc, original.pc);
        assert_eq!(replayed.instr, original.instr);
        assert_eq!(replayed.flags, original.flags);
        assert_eq!(replayed.regs_low, original.regs_low);
    }
}

#[test]
fn debugger_script_interface_handles_regs_dis_bitdump_and_errors_cleanly() {
    let exe = assemble_and_link_single("dbg_cli", "dbg_cli.silt", sample_nested_prog(), "_start")
        .expect("assemble");
    let mut dbg = Debugger::new(exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL).unwrap();

    let out = dbg.run_script(&[
        "# script comment skipped",
        "b inner_worker",
        "c",
        "regs",
        "bt",
        "dis",
        "bitdump",
        "bits 99 0 8",
        "replay 2",
        "q",
    ]);
    assert!(out.contains("Breakpoint set"));
    assert!(out.contains("Stop: Breakpoint("));
    assert!(out.contains("STEPS="));
    assert!(out.contains("in inner_worker"));
    assert!(out.contains("=> "));
    assert!(out.contains("[1:0]="));
    assert!(out.contains("unknown region 99"));
    assert!(out.contains("Replayed to step 2:"));
}
