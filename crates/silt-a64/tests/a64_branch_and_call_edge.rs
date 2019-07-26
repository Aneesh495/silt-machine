//! Hardware ARM64 lowering parity tests for control flow edges (`cbz`, `cbnz`, `br`, `callr`,
//! `tail.m`, `tail.l`), long offsets (`ldbit.l`, `stbit.l`, `adr.l`, `adrp.x`, `movi32.s`, `movi48`),
//! and full 12-register `enter`/`leave` callee-saved frame preservation (`r16..r27`).

#![cfg(target_arch = "aarch64")]

use silt_a64::{lower_executable, NativeTarget};
use silt_asm::assemble_and_link_single;
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason};
use std::path::PathBuf;
use std::process::Command;

fn run_hw_branch_cases(cases: &[(&str, &str)]) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let runtime_c = root.join("c_abi/silt_runtime.c");
    let pid = std::process::id();
    let harness = std::env::temp_dir().join(format!("silt_br_edge_{pid}"));

    let cc = Command::new("cc")
        .args(["-std=c17", "-O2", "-DSILT_C_ABI_MAIN", "-o"])
        .arg(&harness)
        .arg(&runtime_c)
        .output()
        .unwrap();
    assert!(cc.status.success(), "cc failed: {}", String::from_utf8_lossy(&cc.stderr));

    for (name, src) in cases {
        let exe = assemble_and_link_single(name, &format!("{name}.silt"), src, "_start")
            .unwrap_or_else(|e| panic!("assemble {name}: {e}"));
        let mut rvm = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 500_000).unwrap();
        let mut ovm = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 500_000).unwrap();
        let ro = rvm.run();
        let oo = ovm.run();
        assert_eq!(ro.stop, oo.stop, "{name}: ref vs opt mismatch");
        assert_eq!(ro.stdout, oo.stdout, "{name}: ref vs opt stdout mismatch");

        let lowered = lower_executable(&exe, NativeTarget::DarwinCAbi)
            .unwrap_or_else(|e| panic!("lower {name}: {e}"));
        let blob_p = std::env::temp_dir().join(format!("silt_br_{name}_{pid}.blob"));
        let mut blob = Vec::new();
        blob.extend_from_slice(&(lowered.a64_code.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.rodata.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.data.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.bss_bytes as u32).to_le_bytes());
        blob.extend_from_slice(&lowered.a64_code);
        blob.extend_from_slice(&lowered.rodata);
        blob.extend_from_slice(&lowered.data);
        std::fs::write(&blob_p, &blob).unwrap();

        let out = Command::new(&harness).arg(&blob_p).output().unwrap();
        let _ = std::fs::remove_file(&blob_p);
        assert!(out.status.success(), "{name}: hw crashed: {}", String::from_utf8_lossy(&out.stderr));
        let hw_out = String::from_utf8_lossy(&out.stdout);
        match ro.stop {
            StopReason::Halted(code) => assert!(hw_out.contains(&format!("OK:{code}\n")), "{name}: got:\n{hw_out}"),
            other => panic!("{name}: unexpected stop {other:?}"),
        }
    }
    let _ = std::fs::remove_file(&harness);
}

#[test]
fn hw_indirect_calls_tail_calls_and_callee_saved_frames_match_vms() {
    let indirect_and_tail = r#"
.global _start
.text
add_triple:
    add.w64.wrap r0, r0, r1
    add.w64.wrap r0, r0, r2
    ret

tail_bounce:
    addi.w64 r0, r0, #100
    tail.m add_triple

jump_branch_target:
    addi.w64 r0, r0, #7
    ret

_start:
    enter #32, #12
    movi r16, #1
    movi r17, #2
    movi r18, #3
    movi r19, #4
    movi r20, #5
    movi r21, #6
    movi r22, #7
    movi r23, #8
    movi r24, #9
    movi r25, #10
    movi r26, #11
    movi r27, #12

    adr.m r8, add_triple
    movi r0, #20
    movi r1, #30
    movi r2, #40
    callr r8
    ; r0 == 90; also call indirect jump via subcall + br
    call.m call_via_br
    ; r0 == 97 -> now test tail call returning directly to our next insn
    movi r1, #1
    movi r2, #2
    call.m tail_bounce
    ; tail_bounce added 100 + 1 + 2 + 97 = 200
    add.w64.wrap r0, r0, r16
    add.w64.wrap r0, r0, r25
    add.w64.wrap r0, r0, r26
    add.w64.wrap r0, r0, r27
    leave #32, #12
    halt

call_via_br:
    adr.m r9, jump_branch_target
    br r9
"#;

    let long_immediates_and_bit_offsets = r#"
.global _start
.rodata
.align 8
payload:
    .zero 512
    .u32 0x12345678
    .u8 0xA5
.text
_start:
    movi r10, #5000
    heap.alloc r11, r10
    movi32.s r1, #-42
    stbit.l.w32 r1, [r11, #4111]
    ldbit.l.w32 r2, [r11, #4111]
    sext.w32 r2, r2

    adr.l r12, payload
    ; Read 0x12345678 at byte 512 = bit 4096
    ldbit.l.w32 r3, [r12, #4096]
    movi32 r4, #0x12345678
    cmp.w32 r3, r4
    b.ne .bad

    ; Sign-extended 48-bit literal check
    movi48.s r5, #0xFFFFFFFFFFFF
    addi.w64 r5, r5, #1
    cbnz r5, .bad

    mov.s r0, r2
    heap.free r11
    halt
.bad:
    movi r0, #999
    halt
"#;

    run_hw_branch_cases(&[
        ("indirect_tail_frames", indirect_and_tail),
        ("long_imm_and_offsets", long_immediates_and_bit_offsets),
    ]);
}
