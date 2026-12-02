use silt_asm::assemble_and_link_single;
use silt_isa::TrapReason;
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason, DEFAULT_FUEL};

fn run_both(src: &str, fuel: u64) -> (silt_vm::VmOutcome, silt_vm::VmOutcome) {
    let exe = assemble_and_link_single("test", "test.silt", src, "_start").unwrap();
    let mut r_vm =
        ReferenceVm::from_executable(&exe, HostPolicy::default(), vec!["prog".into()], vec![], fuel)
            .unwrap();
    r_vm.record_trace = true;
    let mut o_vm =
        OptimizedVm::from_executable(&exe, HostPolicy::default(), vec!["prog".into()], vec![], fuel)
            .unwrap();
    let ro = r_vm.run();
    let oo = o_vm.run();
    assert_eq!(ro.stop, oo.stop, "stop mismatch: ref={:?}, opt={:?}", ro.stop, oo.stop);
    assert_eq!(ro.steps, oo.steps, "step count mismatch");
    assert_eq!(ro.flags, oo.flags, "flags mismatch");
    assert_eq!(ro.stdout, oo.stdout, "stdout mismatch");
    assert_eq!(ro.debug_events, oo.debug_events, "debug events mismatch");
    assert_eq!(ro.regs[0].as_bits(), oo.regs[0].as_bits(), "r0 mismatch");
    (ro, oo)
}

#[test]
fn test_cross_byte_bit_parser_and_recursion_equivalence() {
    let src = r#"
.global _start
.text
_start:
    adr r1, bitstream
    ; Read 5-bit header at bit 0 -> 0b10110 (22)
    ldbit.u.w5 r2, [r1, #0]
    ; Read 13-bit signed payload at bit 5 (crosses bytes 0, 1, 2!) -> -123
    ldbit.s.w13 r3, [r1, #5]
    ; Read 11-bit unsigned length at bit 18 -> 777
    ldbit.u.w11 r4, [r1, #18]
    ; Test recursive factorial(6) = 720
    movi r0, #6
    call fact
    ; Combine results: r0 = 720 + 22 + (-123) + 777 = 1396
    add.w32.wrap r0, r0, r2
    add.w32.wrap r0, r0, r3
    add.w32.wrap r0, r0, r4
    halt

fact:
    enter #16, #1
    mov.s r16, r0
    cmpi.w32 r16, #1
    b.le .base
    subi.w32 r0, r16, #1
    call fact
    mul.w32.traps r0, r0, r16
    leave #16, #1
    ret
.base:
    movi r0, #1
    leave #16, #1
    ret

.rodata
bitstream:
    .bits 5, 22
    .bits 13, -123
    .bits 11, 777
    .alignbits 8
"#;
    let (ro, _) = run_both(src, DEFAULT_FUEL);
    assert_eq!(ro.stop, StopReason::Halted(1396));
    assert!(!ro.trace.is_empty());
}

#[test]
fn test_trap_semantics_bounds_dangling_forgery_perms_fuel() {
    // 1. Out-of-bounds bit read on sliced capability
    let oob_src = r#"
.global _start
.text
_start:
    movi r1, #16
    heap.alloc r2, r1
    ldbit.u.w17 r0, [r2, #0]
    halt
"#;
    let (ro, _) = run_both(oob_src, DEFAULT_FUEL);
    assert_eq!(ro.stop, StopReason::Trap(TrapReason::OutOfBounds));

    // 2. Dangling stack capability after leave
    let dangling_stack = r#"
.global _start
.text
_start:
    call make_dangling
    ldbit.u.w8 r0, [r0, #0]
    halt
make_dangling:
    enter #0, #0
    movi r1, #32
    stack.alloc r0, r1
    movi r2, #42
    stbit.w8 r2, [r0, #0]
    leave #0, #0
    ret
"#;
    let (ro, _) = run_both(dangling_stack, DEFAULT_FUEL);
    assert_eq!(ro.stop, StopReason::Trap(TrapReason::DanglingCapability));

    // 3. Dangling heap capability after heap.free
    let dangling_heap = r#"
.global _start
.text
_start:
    movi r1, #32
    heap.alloc r2, r1
    heap.free r2
    ldbit.u.w8 r0, [r2, #0]
    halt
"#;
    let (ro, _) = run_both(dangling_heap, DEFAULT_FUEL);
    assert_eq!(ro.stop, StopReason::Trap(TrapReason::DanglingCapability));

    // 4. Capability forgery from raw integer
    let forgery = r#"
.global _start
.text
_start:
    movi r1, #0x1000
    ldbit.u.w8 r0, [r1, #0]
    halt
"#;
    let (ro, _) = run_both(forgery, DEFAULT_FUEL);
    assert_eq!(ro.stop, StopReason::Trap(TrapReason::CapabilityForgery));

    // 5. Permission attenuation (remove write perm, then attempt stbit)
    let perm_denied = r#"
.global _start
.text
_start:
    movi r1, #32
    heap.alloc r2, r1
    movi r3, #1 ; PERM_READ only
    cap.perms r2, r2, r3
    movi r4, #99
    stbit.w8 r4, [r2, #0]
    halt
"#;
    let (ro, _) = run_both(perm_denied, DEFAULT_FUEL);
    assert_eq!(ro.stop, StopReason::Trap(TrapReason::PermissionDenied));

    // 6. Fuel exhaustion
    let inf_loop = r#"
.global _start
.text
_start:
    nop
    b _start
"#;
    let (ro, _) = run_both(inf_loop, 25);
    assert_eq!(ro.stop, StopReason::Trap(TrapReason::FuelExhausted));
}

#[test]
fn test_hostcall_stdout_and_args_and_cap_slot_clearing() {
    let src = r#"
.global _start
.text
_start:
    ; Write greeting via hostcall #1 (write)
    movi r0, #1
    adr r1, msg
    movi r2, #5
    hostcall #1

    ; Check cap_slot overwrite clears capability tag
    movi r1, #128
    heap.alloc r2, r1
    stcap r2, [r2, #0]
    ldcap r3, [r2, #0]
    cap.valid r4, r3
    ; Overwrite bit 0 of that slot with plain bits -> tag must clear!
    movi r5, #1
    stbit.w1 r5, [r2, #0]
    ldcap r6, [r2, #0]
    halt
.rodata
msg:
    .ascii "silt!"
"#;
    let (ro, _) = run_both(src, DEFAULT_FUEL);
    assert_eq!(ro.stdout, b"silt!");
    assert_eq!(ro.stop, StopReason::Trap(TrapReason::CapabilityForgery));
}
