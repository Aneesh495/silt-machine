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

#[test]
fn cli_runs_ex17_crc32_base64_and_fuzz_subcommand_cleanly() {
    let bin = silt_bin();
    let root = repo_root();
    let td = std::env::temp_dir().join(format!("silt_cli_ex17_{}", std::process::id()));
    std::fs::create_dir_all(&td).unwrap();

    let ex17_sltx = td.join("ex17.sltx");
    let asm = Command::new(&bin)
        .args([
            "assemble",
            root.join("examples/17_crc32_and_base64_bitstream.silt").to_str().unwrap(),
            "-o",
            ex17_sltx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(asm.status.success(), "asm failed: {}", String::from_utf8_lossy(&asm.stderr));

    // Disasm with --bits renders full [hi:lo] breakdown
    let dis_bits = Command::new(&bin)
        .args(["disasm", "--bits", ex17_sltx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(dis_bits.status.success());
    let dis_str = String::from_utf8_lossy(&dis_bits.stdout);
    assert!(dis_str.contains("[1:0]=wtag="));
    assert!(dis_str.contains("bextu.w6"));

    // Reference and Optimized engines produce identical banner output
    for eng in ["ref", "opt"] {
        let out = Command::new(&bin)
            .args(["run", "--engine", eng, ex17_sltx.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success(), "run {eng} failed");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "CRC32_BASE64_BITSTREAM_OK\n");
    }

    // Mutating the payload fails strict `silt verify`
    let mut raw = std::fs::read(&ex17_sltx).unwrap();
    let idx = raw.len() - 5;
    raw[idx] ^= 0xFF;
    let bad_sltx = td.join("ex17_bad.sltx");
    std::fs::write(&bad_sltx, &raw).unwrap();
    let bad_v = Command::new(&bin).args(["verify", bad_sltx.to_str().unwrap()]).output().unwrap();
    assert!(!bad_v.status.success());

    // Bounded fuzz subcommand completes with zero panics/failures
    let fuzz = Command::new(&bin)
        .args(["fuzz", "--iterations", "500"])
        .output()
        .unwrap();
    assert!(fuzz.status.success(), "fuzz failed: {}", String::from_utf8_lossy(&fuzz.stderr));
    let fuzz_out = String::from_utf8_lossy(&fuzz.stdout);
    assert!(fuzz_out.contains("panics=0") && fuzz_out.contains("failures=0"));

    let _ = std::fs::remove_dir_all(&td);
}

#[cfg(unix)]
#[test]
fn package_rejects_an_invalid_explicit_binary_before_compiling() {
    let output = Command::new("bash")
        .arg(repo_root().join("scripts/test_package_release.sh"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn native_rejects_conflicting_artifact_formats_without_overwriting_output() {
    let td = std::env::temp_dir().join(format!("silt_cli_conflicting_formats_{}", std::process::id()));
    std::fs::create_dir_all(&td).unwrap();
    let dest = td.join("artifact");
    let sentinel = b"existing release artifact";
    std::fs::write(&dest, sentinel).unwrap();
    let example = repo_root().join("examples/01_cross_byte_parser.silt");
    let actual = Command::new(silt_bin())
        .arg("native").arg(&example)
        .args(["--reloc", "--darwin-blob", "-o"]).arg(&dest)
        .output().unwrap();
    let contents = std::fs::read(&dest).unwrap();
    std::fs::remove_dir_all(td).unwrap();
    assert!(!actual.status.success(), "conflicting formats were accepted");
    assert!(String::from_utf8_lossy(&actual.stderr).contains("--reloc and --darwin-blob are mutually exclusive"));
    assert_eq!(contents, sentinel);
}
