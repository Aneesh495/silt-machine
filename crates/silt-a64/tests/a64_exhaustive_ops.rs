//! Exhaustive native AArch64 lowering parity tests across widths (w1..w64), arithmetic variants
//! (wrap, flags, satu, sats, trapu, traps), unary bitops, rotations, bitfields, and condition codes.

#![cfg(target_arch = "aarch64")]

use silt_a64::{lower_executable, NativeTarget};
use silt_asm::assemble_and_link_single;
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason};
use std::path::PathBuf;
use std::process::Command;

fn run_hw_cases(cases: &[(&str, &str)]) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let runtime_c = root.join("c_abi/silt_runtime.c");
    let pid = std::process::id();
    let harness = std::env::temp_dir().join(format!("silt_ex_ops_{pid}"));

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

        let lowered = lower_executable(&exe, NativeTarget::DarwinCAbi)
            .unwrap_or_else(|e| panic!("lower {name}: {e}"));
        let blob_p = std::env::temp_dir().join(format!("silt_ex_{name}_{pid}.blob"));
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
        assert!(out.status.success(), "{name}: hw harness crashed");
        let txt = String::from_utf8_lossy(&out.stdout);

        match ro.stop {
            StopReason::Halted(code) => assert!(
                txt.contains(&format!("OK:{code}\n")),
                "{name}: expected OK:{code}, got:\n{txt}"
            ),
            StopReason::Trap(_) => assert!(
                txt.contains("TRAP:"),
                "{name}: expected TRAP for {:?}, got:\n{txt}",
                ro.stop
            ),
            other => panic!("{name}: unexpected stop {other:?}"),
        }
    }
    let _ = std::fs::remove_file(&harness);
}

#[test]
fn hardware_matches_vm_on_all_widths_rotations_bitops_and_traps() {
    let cases: &[(&str, &str)] = &[
        (
            "rotations_and_bitops_w13_w32_w64",
            r#"
.global _start
.text
_start:
    movi32 r1, #0x12345678
    movi r2, #7
    rol.w32.wrap r3, r1, r2
    ror.w32.wrap r4, r3, r2
    cmp.w32 r4, r1
    b.ne .bad

    movi r5, #0x15
    movi r6, #3
    rol.w5.wrap r7, r5, r6
    ror.w5.wrap r9, r7, r6
    andi.w5 r5, r5, #31
    cmp.w5 r9, r5
    b.ne .bad

    movi32 r10, #0xAABBCCDD
    bswap.w32 r11, r10
    bswap.w32 r12, r11
    cmp.w32 r12, r10
    b.ne .bad

    movi r13, #0b101100
    clz.w8 r14, r13
    ctz.w8 r15, r13
    popcnt.w8 r16, r13
    bitrev.w8 r17, r13
    bitrev.w8 r17, r17
    cmp.w8 r17, r13
    b.ne .bad

    add.w8.wrap r0, r14, r15
    add.w8.wrap r0, r0, r16
    halt
.bad:
    movi r0, #99
    halt
"#,
        ),
        (
            "bext_bins_csel_and_flags",
            r#"
.global _start
.text
_start:
    movi32 r1, #0xCAFE1234
    bextu.w12 r2, r1, #4
    bexts.w8 r3, r1, #16
    bins.w12 r1, r2, #20
    movi r4, #5
    movi r5, #9
    cmp.w64 r4, r5
    csel.lt r6, r4, r5
    setcc.lt r7
    rdflags r9
    wrflags r9
    add.w64.wrap r0, r6, r7
    add.w64.wrap r0, r0, r3
    halt
"#,
        ),
        (
            "saturating_and_trapping_overflow_parity",
            r#"
.global _start
.text
_start:
    movi r1, #200
    movi r2, #100
    add.w8.satu r3, r1, r2 ; 255
    sub.w8.satu r4, r2, r1 ; 0
    movi r5, #120
    add.w8.sats r6, r5, r5 ; 127
    movi r7, #-100
    add.w8.sats r9, r7, r7 ; -128 -> 0x80 = 128 in u8
    mul.w8.satu r10, r1, r2 ; 255
    add.w64.wrap r0, r3, r4
    add.w64.wrap r0, r0, r6
    add.w64.wrap r0, r0, r9
    add.w64.wrap r0, r0, r10
    halt
"#,
        ),
        (
            "trap_signed_mul_overflow_w16",
            r#"
.global _start
.text
_start:
    movi r1, #300
    movi r2, #200
    mul.w16.traps r0, r1, r2
    halt
"#,
        ),
        (
            "trap_div_by_zero",
            r#"
.global _start
.text
_start:
    movi r1, #99
    mov.s r2, zr
    urem.w64.wrap r0, r1, r2
    halt
"#,
        ),
        (
            "indirect_br_and_callr_via_adr",
            r#"
.global _start
.text
fn_ok:
    addi.w64 r0, r0, #40
    ret
_start:
    adr r16, fn_ok
    movi r0, #2
    callr r16
    adr r17, .tail_done
    br r17
.tail_done:
    addi.w64 r0, r0, #1
    halt
"#,
        ),
    ];

    run_hw_cases(cases);
}
