//! End-to-end CLI binary integration tests covering assemble, link, run, disasm, verify,
//! native (ELF64 & Darwin blob), debug, diff, and error exit codes.

use std::path::PathBuf;
use std::process::Command;

fn silt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_silt"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn cli_full_workflow_assemble_link_run_verify_native_disasm_debug() {
    let bin = silt_bin();
    let root = repo_root();
    let td = std::env::temp_dir().join(format!("silt_cli_e2e_{}", std::process::id()));
    std::fs::create_dir_all(&td).unwrap();

    // 1. Assemble + link multi-module example 08
    let obj_lib = td.join("lib.slto");
    let obj_main = td.join("main.slto");
    let linked = td.join("linked.sltx");
    assert!(Command::new(&bin)
        .args(["assemble", root.join("examples/08_multi_module_lib.silt").to_str().unwrap(), "--obj", "-o", obj_lib.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&bin)
        .args(["assemble", root.join("examples/08_multi_module_main.silt").to_str().unwrap(), "--obj", "-o", obj_main.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&bin)
        .args(["link", obj_lib.to_str().unwrap(), obj_main.to_str().unwrap(), "-o", linked.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // 2. Verify & run on both ref and opt engines
    assert!(Command::new(&bin).args(["verify", linked.to_str().unwrap()]).status().unwrap().success());
    let run_ref = Command::new(&bin).args(["run", "--engine", "ref", linked.to_str().unwrap()]).output().unwrap();
    let run_opt = Command::new(&bin).args(["run", "--engine", "opt", linked.to_str().unwrap()]).output().unwrap();
    assert!(run_ref.status.success() && run_opt.status.success());
    assert_eq!(run_ref.stdout, run_opt.stdout);
    assert_eq!(String::from_utf8_lossy(&run_ref.stdout), "MULTI_MODULE_OK\n");

    // 3. Disasm
    let dis = Command::new(&bin).args(["disasm", linked.to_str().unwrap()]).output().unwrap();
    assert!(dis.status.success());
    assert!(String::from_utf8_lossy(&dis.stdout).contains(".text"));

    // 4. Native ELF64 static + reloc + darwin-blob + verify
    let elf_exec = td.join("linked.elf");
    let elf_rel = td.join("linked.rel.o");
    let blob = td.join("linked.blob");
    assert!(Command::new(&bin).args(["native", linked.to_str().unwrap(), "-o", elf_exec.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new(&bin).args(["verify", elf_exec.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new(&bin).args(["native", linked.to_str().unwrap(), "--reloc", "-o", elf_rel.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new(&bin).args(["native", linked.to_str().unwrap(), "--darwin-blob", "-o", blob.to_str().unwrap()]).status().unwrap().success());
    assert!(std::fs::metadata(&blob).unwrap().len() > 16);

    // 5. Debug script
    let dbg_script = td.join("dbg.txt");
    std::fs::write(&dbg_script, "b _start\nc\ns\nregs\nq\n").unwrap();
    let dbg_out = Command::new(&bin)
        .args(["debug", linked.to_str().unwrap(), "--script", dbg_script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(dbg_out.status.success());
    assert!(String::from_utf8_lossy(&dbg_out.stdout).contains("Breakpoint"));

    // 6. Small differential check via CLI
    let diff_out = Command::new(&bin)
        .args(["diff", "--instructions", "1000", "--programs", "100", "--native", "8"])
        .output()
        .unwrap();
    assert!(diff_out.status.success());
    assert!(String::from_utf8_lossy(&diff_out.stdout).contains("mismatches=0"));

    // 7. Reject missing file / bad args loudly
    assert!(!Command::new(&bin).args(["verify", td.join("missing.sltx").to_str().unwrap()]).status().unwrap().success());

    let _ = std::fs::remove_dir_all(&td);
}
