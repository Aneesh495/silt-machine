//! Sandboxed hostcall policy tests: deterministic clock, fs enablement/traversal blocking,
//! output buffer byte quota limits, zero-length slices, and argv boundary reads.

use silt_asm::assemble_and_link_single;
use silt_isa::TrapReason;
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason};
use std::path::PathBuf;

#[test]
fn sandbox_denies_filesystem_by_default_and_blocks_dotdot_escape() {
    let src = r#"
.global _start
.rodata
p_escape: .ascii "../Cargo.toml"
.text
_start:
    adr r1, p_escape
    mov.s r0, r1
    movi r1, #13
    mov.s r2, zr
    hostcall #3 ; open file
    halt
"#;
    let exe = assemble_and_link_single("sb", "sb.silt", src, "_start").unwrap();

    // 1. Default policy denies FS open with HostCallDenied
    let mut r_def = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 10_000).unwrap();
    let mut o_def = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 10_000).unwrap();
    assert_eq!(r_def.run().stop, StopReason::Trap(TrapReason::HostCallDenied(3)));
    assert_eq!(o_def.run().stop, StopReason::Trap(TrapReason::HostCallDenied(3)));

    // 2. Even with allow_fs inside sandbox dir, `..` traversal is rejected cleanly
    let td = std::env::temp_dir().join(format!("silt_sb_dir_{}", std::process::id()));
    std::fs::create_dir_all(&td).unwrap();
    let pol = HostPolicy {
        allow_fs: true,
        allowed_dir: Some(td.clone()),
        deterministic_clock: true,
        max_output_bytes: 1024 * 1024,
    };
    let mut r_fs = ReferenceVm::from_executable(&exe, pol.clone(), vec![], vec![], 10_000).unwrap();
    let mut o_fs = OptimizedVm::from_executable(&exe, pol, vec![], vec![], 10_000).unwrap();
    let ro = r_fs.run().stop;
    let oo = o_fs.run().stop;
    assert_eq!(ro, oo);
    assert!(matches!(ro, StopReason::Trap(TrapReason::HostCallDenied(3)) | StopReason::Trap(TrapReason::HostCallFailed(_))));
    let _ = std::fs::remove_dir_all(&td);
}

#[test]
fn deterministic_clock_and_read_write_roundtrip_inside_sandbox() {
    let td = std::env::temp_dir().join(format!("silt_sb_ok_{}", std::process::id()));
    std::fs::create_dir_all(&td).unwrap();

    let src = r#"
.global _start
.rodata
fname:   .ascii "probe.txt"
payload: .ascii "HELLO_SILT_FS"
.text
_start:
    ; Clock calls must advance monotonically & match between Ref and Opt
    hostcall #8
    mov.s r16, r0
    hostcall #8
    cmp.w64 r0, r16
    b.lo .fail

    ; Open/create probe.txt (flags=3 -> write|create)
    adr r0, fname
    movi r1, #9
    movi r2, #3
    hostcall #3
    mov.s r17, r0 ; fd

    mov.s r0, r17
    adr r1, payload
    movi r2, #13
    hostcall #1 ; write
    mov.s r0, r17
    hostcall #4 ; close

    ; Reopen read (flags=0) and verify bytes
    adr r0, fname
    movi r1, #9
    mov.s r2, zr
    hostcall #3
    mov.s r18, r0
    movi r0, #128
    heap.alloc r19, r0
    mov.s r0, r18
    mov.s r1, r19
    movi r2, #13
    hostcall #2 ; read
    cmpi.w64 r0, #13
    b.ne .fail
    ldbit.u.w8 r3, [r19, #0]
    cmpi.w32 r3, #'H'
    b.ne .fail
    mov.s r0, r18
    hostcall #4
    heap.free r19

    mov.s r0, zr
    halt
.fail:
    movi r0, #1
    halt
"#;
    let exe = assemble_and_link_single("fs_ok", "fs_ok.silt", src, "_start").unwrap();
    let pol = HostPolicy {
        allow_fs: true,
        allowed_dir: Some(td.clone()),
        deterministic_clock: true,
        max_output_bytes: 1024 * 1024,
    };
    let mut rvm = ReferenceVm::from_executable(&exe, pol.clone(), vec![], vec![], 100_000).unwrap();
    let mut ovm = OptimizedVm::from_executable(&exe, pol, vec![], vec![], 100_000).unwrap();
    let ro = rvm.run();
    let oo = ovm.run();
    assert_eq!(ro.stop, StopReason::Halted(0));
    assert_eq!(oo.stop, StopReason::Halted(0));
    assert_eq!(std::fs::read(td.join("probe.txt")).unwrap(), b"HELLO_SILT_FS");
    let _ = std::fs::remove_dir_all(&td);
    let _ = PathBuf::from(".");
}

#[test]
fn output_quota_caps_runaway_stdout_deterministically() {
    let src = r#"
.global _start
.rodata
msg: .ascii "AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDD"
.text
_start:
    movi r0, #1
    adr r1, msg
    movi r2, #32
    hostcall #1
    movi r0, #0
    halt
"#;
    let exe = assemble_and_link_single("quota", "quota.silt", src, "_start").unwrap();
    let pol = HostPolicy {
        allow_fs: false,
        allowed_dir: None,
        deterministic_clock: true,
        max_output_bytes: 16,
    };
    let mut rvm = ReferenceVm::from_executable(&exe, pol.clone(), vec![], vec![], 10_000).unwrap();
    let mut ovm = OptimizedVm::from_executable(&exe, pol, vec![], vec![], 10_000).unwrap();
    let ro = rvm.run();
    let oo = ovm.run();
    assert_eq!(ro.stop, oo.stop);
    assert!(matches!(ro.stop, StopReason::Trap(TrapReason::HostCallFailed(_))));
}

#[test]
fn vms_refuse_oversized_bss_instead_of_aborting() {
    let src = ".global _start\n.bss\nbuf: .space 16\n.text\n_start:\n  movi r0, #0\n  halt\n";
    let mut exe = assemble_and_link_single("bss", "bss.silt", src, "_start").expect("assemble");
    // Before the check, u64::MAX panicked with "capacity overflow" and
    // 16 GiB aborted the process on allocation failure.
    for bss in [silt_obj::MAX_BSS_BYTES + 1, 16 << 30, u64::MAX] {
        exe.bss_bytes = bss;
        let r = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 1000);
        assert!(matches!(r, Err(TrapReason::OutOfBounds)), "ref bss={bss}");
        let o = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 1000);
        assert!(matches!(o, Err(TrapReason::OutOfBounds)), "opt bss={bss}");
    }
}
