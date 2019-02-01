use silt_a64::a64_enc::{A64Assembler, X0, X1, X2, X29_FP, X30_LR, XZR_SP};
use silt_a64::{
    compile_to_elf64_exec, compile_to_elf64_reloc, lower_executable, verify_elf64_bytes,
    NativeTarget,
};
use silt_asm::assemble_and_link_single;
use silt_vm::{HostPolicy, ReferenceVm, StopReason, DEFAULT_FUEL};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn llvm_tool(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from("/opt/homebrew/opt/llvm/bin").join(name);
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

fn temp_path(name: &str) -> PathBuf {
    let pid = std::process::id();
    std::env::temp_dir().join(format!("silt_test_{pid}_{name}"))
}

#[test]
fn oracle_verify_a64_encodings_with_llvm_mc() {
    let Some(llvm_mc) = llvm_tool("llvm-mc") else {
        return;
    };

    let mut asm = A64Assembler::new();
    asm.add_reg(X0, X1, X2);
    asm.sub_reg(X0, X1, X2);
    asm.adds_reg(X0, X1, X2);
    asm.subs_reg(X0, X1, X2);
    asm.mul_reg(X0, X1, X2);
    asm.udiv_reg(X0, X1, X2);
    asm.sdiv_reg(X0, X1, X2);
    asm.and_reg(X0, X1, X2);
    asm.orr_reg(X0, X1, X2);
    asm.eor_reg(X0, X1, X2);
    asm.lslv(X0, X1, X2);
    asm.lsrv(X0, X1, X2);
    asm.asrv(X0, X1, X2);
    asm.rorv(X0, X1, X2);
    asm.clz(X0, X1);
    asm.rbit(X0, X1);
    asm.rev64(X0, X1);
    asm.ubfx(X0, X1, 5, 13);
    asm.sbfx(X0, X1, 5, 13);
    asm.bfi(X0, X1, 5, 13);
    asm.movz(X0, 0x1234, 1);
    asm.movk(X0, 0xABCD, 2);
    asm.stp_pre(X29_FP, X30_LR, XZR_SP, -16);
    asm.ldp_post(X29_FP, X30_LR, XZR_SP, 16);
    asm.svc(0);
    asm.ret(X30_LR);

    let mc_input = "\
add x0, x1, x2
sub x0, x1, x2
adds x0, x1, x2
subs x0, x1, x2
mul x0, x1, x2
udiv x0, x1, x2
sdiv x0, x1, x2
and x0, x1, x2
orr x0, x1, x2
eor x0, x1, x2
lsl x0, x1, x2
lsr x0, x1, x2
asr x0, x1, x2
ror x0, x1, x2
clz x0, x1
rbit x0, x1
rev x0, x1
ubfx x0, x1, #5, #13
sbfx x0, x1, #5, #13
bfi x0, x1, #5, #13
movz x0, #0x1234, lsl #16
movk x0, #0xabcd, lsl #32
stp x29, x30, [sp, #-16]!
ldp x29, x30, [sp], #16
svc #0
ret
";
    let mut child = Command::new(llvm_mc)
        .args(["-triple=aarch64-linux-gnu", "--show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(mc_input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut oracle_words = Vec::new();
    for line in stdout.lines() {
        if let Some(pos) = line.find("encoding: [") {
            let inner = &line[pos + 11..];
            if let Some(end) = inner.find(']') {
                let bytes: Vec<u8> = inner[..end]
                    .split(',')
                    .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
                    .collect();
                oracle_words.extend_from_slice(&bytes);
            }
        }
    }
    assert_eq!(asm.code, oracle_words, "A64 encoder differs from llvm-mc oracle");
}

#[test]
fn inspect_emitted_elf64_with_llvm_readelf_and_objdump() {
    let src = r#"
.global _start
.text
_start:
    adr r1, msg
    movi r0, #1
    movi r2, #4
    hostcall #1
    movi r0, #42
    halt
.rodata
msg:
    .ascii "silt"
"#;
    let exe = assemble_and_link_single("elf", "elf.silt", src, "_start").unwrap();
    let elf_exec = compile_to_elf64_exec(&exe).unwrap();
    verify_elf64_bytes(&elf_exec).unwrap();
    let elf_rel = compile_to_elf64_reloc(&exe).unwrap();
    verify_elf64_bytes(&elf_rel).unwrap();

    let exec_p = temp_path("test_exec.elf");
    let rel_p = temp_path("test_rel.o");
    std::fs::write(&exec_p, &elf_exec).unwrap();
    std::fs::write(&rel_p, &elf_rel).unwrap();

    if let Some(readelf) = llvm_tool("llvm-readelf") {
        let out = Command::new(&readelf).args(["-a"]).arg(&exec_p).output().unwrap();
        assert!(out.status.success(), "llvm-readelf failed on ET_EXEC: {}", String::from_utf8_lossy(&out.stderr));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("AArch64"));
        assert!(txt.contains("LOAD"));

        let out_r = Command::new(&readelf).args(["-a"]).arg(&rel_p).output().unwrap();
        assert!(out_r.status.success(), "llvm-readelf failed on ET_REL: {}", String::from_utf8_lossy(&out_r.stderr));
        let txt_r = String::from_utf8_lossy(&out_r.stdout);
        assert!(txt_r.contains("R_AARCH64_CALL26"));
    }

    if let Some(objdump) = llvm_tool("llvm-objdump") {
        let out = Command::new(&objdump).args(["-d"]).arg(&exec_p).output().unwrap();
        assert!(out.status.success(), "llvm-objdump failed on ET_EXEC");
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("svc\t#0"));
    }

    let _ = std::fs::remove_file(&exec_p);
    let _ = std::fs::remove_file(&rel_p);
}

#[cfg(target_arch = "aarch64")]
#[test]
fn execute_lowered_a64_on_hardware_via_c17_abi_and_compare_to_vm() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let runtime_c = manifest_dir.join("../../c_abi/silt_runtime.c");
    let harness_bin = temp_path("cabi_harness");

    let cc_out = Command::new("cc")
        .args(["-std=c17", "-O2", "-DSILT_C_ABI_MAIN", "-o"])
        .arg(&harness_bin)
        .arg(&runtime_c)
        .output()
        .unwrap();
    assert!(
        cc_out.status.success(),
        "C17 runtime compile failed: {}",
        String::from_utf8_lossy(&cc_out.stderr)
    );

    let cases = [
        (
            "cross_byte_and_fact",
            r#"
.global _start
.text
_start:
    adr r1, bits_data
    ldbit.u.w5 r2, [r1, #0]
    ldbit.s.w13 r3, [r1, #5]
    movi r0, #7
    call fact
    add.w32.wrap r0, r0, r2
    add.w32.wrap r0, r0, r3
    halt
fact:
    enter #16, #1
    mov.s r16, r0
    cmpi.w32 r16, #1
    b.le .done
    subi.w32 r0, r16, #1
    call fact
    mul.w32.wrap r0, r0, r16
    leave #16, #1
    ret
.done:
    movi r0, #1
    leave #16, #1
    ret
.rodata
bits_data:
    .bits 5, 19
    .bits 13, -45
    .alignbits 8
"#,
        ),
        (
            "heap_stbit_and_hostcall_stdout",
            r#"
.global _start
.text
_start:
    movi r1, #64
    heap.alloc r2, r1
    movi r3, #0x3A5
    stbit.w11 r3, [r2, #5]
    ldbit.u.w11 r4, [r2, #5]
    adr r1, hello
    movi r0, #1
    movi r2, #5
    hostcall #1
    mov.s r0, r4
    halt
.rodata
hello:
    .ascii "SILT!"
"#,
        ),
        (
            "trap_oob_guard",
            r#"
.global _start
.text
_start:
    movi r1, #16
    heap.alloc r2, r1
    ldbit.u.w17 r0, [r2, #0]
    halt
"#,
        ),
        (
            "trap_dangling_heap_guard",
            r#"
.global _start
.text
_start:
    movi r1, #32
    heap.alloc r2, r1
    heap.free r2
    ldbit.u.w8 r0, [r2, #0]
    halt
"#,
        ),
    ];

    for (idx, (name, src)) in cases.iter().enumerate() {
        let exe = assemble_and_link_single(name, "case.silt", src, "_start").unwrap();
        let mut vm =
            ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL)
                .unwrap();
        let vm_out = vm.run();

        let lowered = lower_executable(&exe, NativeTarget::DarwinCAbi).unwrap();
        let blob_path = temp_path(&format!("case_{idx}.bin"));
        let mut blob = Vec::new();
        blob.extend_from_slice(&(lowered.a64_code.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.rodata.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.data.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.bss_bytes as u32).to_le_bytes());
        blob.extend_from_slice(&lowered.a64_code);
        blob.extend_from_slice(&lowered.rodata);
        blob.extend_from_slice(&lowered.data);
        std::fs::write(&blob_path, &blob).unwrap();

        let run_out = Command::new(&harness_bin).arg(&blob_path).output().unwrap();
        assert!(run_out.status.success(), "native harness crashed on {name}");
        let stdout_txt = String::from_utf8_lossy(&run_out.stdout);

        match vm_out.stop {
            StopReason::Halted(code) => {
                assert!(
                    stdout_txt.contains(&format!("OK:{code}\n")),
                    "case {name}: VM halted {code}, native stdout:\n{stdout_txt}"
                );
                if !vm_out.stdout.is_empty() {
                    let expected_s = String::from_utf8_lossy(&vm_out.stdout);
                    assert!(stdout_txt.contains(&format!("STDOUT:{expected_s}")));
                }
            }
            StopReason::Trap(_) => {
                assert!(
                    stdout_txt.contains("TRAP:"),
                    "case {name}: VM trapped {:?}, native stdout:\n{stdout_txt}",
                    vm_out.stop
                );
            }
            other => panic!("unexpected VM stop {other:?}"),
        }
        let _ = std::fs::remove_file(&blob_path);
    }

    let _ = std::fs::remove_file(&harness_bin);
}
