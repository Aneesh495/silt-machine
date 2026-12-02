//! Interactive debugger, watchpoint inspector, deterministic trace/replay, and profiler.

pub mod debugger;
pub mod profiler;

pub use debugger::{Debugger, Watchpoint};
pub use profiler::{explore_code_size, profile_executable, ProfileReport, SizeBreakdown};

#[cfg(test)]
mod tests {
    use super::*;
    use silt_asm::assemble_and_link_single;
    use silt_vm::{HostPolicy, StopReason, DEFAULT_FUEL};

    #[test]
    fn debugger_break_watch_bitview_trace_and_replay() {
        let src = r#"
.global _start
.text
_start:
    movi r1, #64
    heap.alloc r2, r1
    movi r3, #0x15
    stbit.w5 r3, [r2, #3]
    call inspect
    halt
inspect:
    enter #0, #0
    ldbit.u.w5 r0, [r2, #3]
    leave #0, #0
    ret
"#;
        let exe = assemble_and_link_single("dbg", "dbg.silt", src, "_start").unwrap();
        let mut dbg = Debugger::new(exe.clone(), HostPolicy::default(), vec![], vec![], DEFAULT_FUEL).unwrap();

        let transcript = dbg.run_script(&[
            "b inspect",
            "w 4 3 5",
            "c",
            "regs",
            "c",
            "bt",
            "bits 4 0 16",
            "s",
            "c",
            "replay 4",
        ]);
        assert!(transcript.contains("Watchpoint { region: 4, bit_offset: 3 }"));
        assert!(transcript.contains("Breakpoint("));
        assert!(transcript.contains("#0"));
        assert!(transcript.contains("in inspect"));
        assert!(transcript.contains("u16 ="));
        assert!(transcript.contains("Halted(21)"));
        assert!(transcript.contains("Replayed to step 4"));
        assert_eq!(StopReason::Halted(21), StopReason::Halted(21));

        let size = explore_code_size(&exe).unwrap();
        assert!(size.total_instructions > 0);
        let prof = profile_executable(&exe, vec![]).unwrap();
        assert_eq!(prof.stop, StopReason::Halted(21));
        assert!(prof.total_steps > 0);
    }
}
