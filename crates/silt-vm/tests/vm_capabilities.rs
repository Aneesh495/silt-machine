//! Exhaustive capability provenance, monotonic shrinking, overlapping bit-copy,
//! temporal frame revocation, and permission enforcement contract tests.

use silt_asm::assemble_and_link_single;
use silt_isa::TrapReason;
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason};

fn run_both(src: &str) -> (StopReason, StopReason, Vec<u8>) {
    let exe = assemble_and_link_single("cap_test", "cap_test.silt", src, "_start")
        .expect("assemble cap_test");
    let mut rvm = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 500_000)
        .expect("init ref");
    let mut ovm = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 500_000)
        .expect("init opt");
    let ro = rvm.run();
    let oo = ovm.run();
    assert_eq!(ro.stdout, oo.stdout, "stdout mismatch");
    (ro.stop, oo.stop, ro.stdout)
}

#[test]
fn overlapping_bitslice_copy_forward_and_backward_equivalence() {
    // Tests both src < dst (forward overlap) and dst < src (backward overlap) at odd bit offsets
    let src = r#"
.global _start
.text
_start:
    movi r0, #128
    heap.alloc r16, r0
    ; Fill bits [0..24) with pattern 0xA55A3C
    movz r1, #0x5A3C
    movk r1, #0x00A5, lsl #16
    stbit.w24 r1, [r16, #0]

    ; Case 1: dst = +5 bits > src = +0 bits, len = 24 bits
    movi r2, #5
    cap.off r17, r16, r2
    movi r3, #24
    bitslice.copy r17, r16, r3
    ldbit.u.w24 r4, [r17, #0]
    cmp.w32 r4, r1
    b.ne .fail

    ; Restore pattern at offset 16, copy backward to offset 9 (dst < src overlap)
    movi r2, #16
    cap.off r18, r16, r2
    stbit.w24 r1, [r18, #0]
    movi r2, #9
    cap.off r19, r16, r2
    bitslice.copy r19, r18, r3
    ldbit.u.w24 r5, [r19, #0]
    cmp.w32 r5, r1
    b.ne .fail

    heap.free r16
    movi r0, #77
    halt
.fail:
    movi r0, #1
    halt
"#;
    let (rs, os, _) = run_both(src);
    assert_eq!(rs, StopReason::Halted(77));
    assert_eq!(os, StopReason::Halted(77));
}

#[test]
fn monotonic_capability_perms_and_slice_enforcement() {
    // 1) Read-only cap rejects stbit
    let ro_trap = r#"
.global _start
.text
_start:
    movi r0, #64
    heap.alloc r16, r0
    movi r1, #1 ; READ only (PERM_R = 1)
    cap.perms r17, r16, r1
    ; Query perms via 2-op form
    cap.perms r2, r17
    cmpi.w64 r2, #1
    b.ne .bad_q
    movi r3, #42
    stbit.w8 r3, [r17, #0]
    halt
.bad_q:
    movi r0, #99
    halt
"#;
    let (rs, os, _) = run_both(ro_trap);
    assert_eq!(rs, StopReason::Trap(TrapReason::PermissionDenied));
    assert_eq!(os, StopReason::Trap(TrapReason::PermissionDenied));

    // 2) Cannot re-grant removed WRITE permission monotonically
    let widen_perm = r#"
.global _start
.text
_start:
    movi r0, #64
    heap.alloc r16, r0
    movi r1, #1 ; READ only
    cap.perms r17, r16, r1
    movi r1, #3 ; Attempt READ|WRITE
    cap.perms r18, r17, r1
    movi r3, #42
    stbit.w8 r3, [r18, #0]
    halt
"#;
    let (rs2, os2, _) = run_both(widen_perm);
    assert_eq!(rs2, StopReason::Trap(TrapReason::PermissionDenied));
    assert_eq!(os2, StopReason::Trap(TrapReason::PermissionDenied));

    // 3) cap.slice cannot widen past trimmed length
    let slice_oob = r#"
.global _start
.text
_start:
    movi r0, #64
    heap.alloc r16, r0
    movi r1, #16
    cap.slice r17, r16, r1
    ldbit.u.w16 r2, [r17, #0]
    ldbit.u.w1 r3, [r17, #16]
    halt
"#;
    let (rs3, os3, _) = run_both(slice_oob);
    assert_eq!(rs3, StopReason::Trap(TrapReason::OutOfBounds));
    assert_eq!(os3, StopReason::Trap(TrapReason::OutOfBounds));
}

#[test]
fn capability_slot_invalidation_on_partial_scalar_overwrite() {
    let src = r#"
.global _start
.text
_start:
    movi r0, #256
    heap.alloc r16, r0
    movi r0, #32
    heap.alloc r17, r0
    movi r1, #0x55
    stbit.w8 r1, [r17, #0]

    ; Store capability r17 at bit offset 0 of r16
    stcap r17, [r16, #0]
    ; Valid load first
    ldcap r18, [r16, #0]
    ldbit.u.w8 r2, [r18, #0]
    cmpi.w32 r2, #0x55
    b.ne .bad

    ; Overwrite bit 3 of slot 0 with raw scalar bit -> invalidates capability provenance!
    movi r3, #1
    stbit.w1 r3, [r16, #3]
    ldcap r19, [r16, #0]
    ; r19 is now raw Bits(u64), NOT a valid capability -> cbz/ldbit must trap on deref
    ldbit.u.w8 r4, [r19, #0]
    halt
.bad:
    movi r0, #1
    halt
"#;
    let (rs, os, _) = run_both(src);
    assert_eq!(rs, StopReason::Trap(TrapReason::CapabilityForgery));
    assert_eq!(os, StopReason::Trap(TrapReason::CapabilityForgery));
}

#[test]
fn stack_alloc_revoked_on_leave_and_cbz_cap_semantics() {
    let src = r#"
.global _start
.text
make_frame_ptr:
    enter #0, #1
    movi r1, #64
    stack.alloc r0, r1
    cbz r0, .is_zero
    movi r2, #19
    stbit.w8 r2, [r0, #0]
    leave #0, #1
    ret
.is_zero:
    mov.s r0, zr
    leave #0, #1
    ret
_start:
    call make_frame_ptr
    ; Dereferencing returned stack.alloc cap must trap DanglingCapability
    ldbit.u.w8 r2, [r0, #0]
    halt
"#;
    let (rs, os, _) = run_both(src);
    assert_eq!(rs, StopReason::Trap(TrapReason::DanglingCapability));
    assert_eq!(os, StopReason::Trap(TrapReason::DanglingCapability));
}
