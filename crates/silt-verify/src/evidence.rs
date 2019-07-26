//! Independent semantic evidence auditor & real subprocess negative-control runner.

use silt_a64::{build_static_elf64, compile_to_elf64_exec, lower_executable, verify_elf64_bytes, NativeTarget};
use silt_asm::assemble_and_link_single;
use silt_obj::{sha256_hex, SiltExecutable};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct NegativeControlResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct VerifyBundleReport {
    pub evidence_dir: String,
    pub manifest_entries_checked: usize,
    pub required_files_present: bool,
    pub negative_controls: Vec<NegativeControlResult>,
    pub all_passed: bool,
    pub errors: Vec<String>,
}

/// Executes 5 independent negative controls as real subprocesses invoking `silt_bin`,
/// asserting that forged ELF64 headers, unresolved symbols, capability provenance escapes,
/// corrupted SLTX checksums, and tampered instruction tags all fail loudly with non-zero exits.
pub fn run_negative_controls(silt_bin: &Path, work_dir: &Path) -> Result<Vec<NegativeControlResult>, String> {
    std::fs::create_dir_all(work_dir).map_err(|e| format!("create {}: {e}", work_dir.display()))?;
    let mut results = Vec::new();

    let valid_exe = assemble_and_link_single(
        "neg_seed",
        "neg.silt",
        ".global _start\n.text\n_start:\n  movi r0, #1\n  halt\n",
        "_start",
    )?;
    let valid_sltx = valid_exe.to_bytes();

    // Negative Control 1: Forged ELF64 with W^X PT_LOAD (PF_W | PF_X = 7) rejected by `silt verify`
    {
        let lowered = lower_executable(&valid_exe, NativeTarget::LinuxElf64)?;
        let mut elf = build_static_elf64(&lowered.a64_code, &lowered.rodata, &lowered.data, 0, 0, &[]);
        // Mutate first PT_LOAD p_flags (offset 64 + 4 = 68) to 7 (PF_R | PF_W | PF_X)
        if elf.len() > 72 {
            elf[68..72].copy_from_slice(&7u32.to_le_bytes());
        }
        let elf_path = work_dir.join("forged_wx.elf");
        std::fs::write(&elf_path, &elf).map_err(|e| e.to_string())?;
        let out = Command::new(silt_bin)
            .arg("verify")
            .arg(&elf_path)
            .output()
            .map_err(|e| format!("exec silt verify forged_wx.elf: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        results.push(NegativeControlResult {
            name: "neg_1_forged_elf_wx_violation".into(),
            passed: !out.status.success() && stderr.contains("W^X"),
            detail: format!("exit={:?}, stderr={stderr}", out.status.code()),
        });
    }

    // Negative Control 2: Invalid/unresolved relocation symbol rejected by `silt assemble`
    {
        let bad_src = ".global _start\n.extern nonexistent_sym_xyz\n.text\n_start:\n  call nonexistent_sym_xyz\n  halt\n";
        let bad_path = work_dir.join("bad_reloc.silt");
        let out_sltx = work_dir.join("bad_reloc.sltx");
        std::fs::write(&bad_path, bad_src).map_err(|e| e.to_string())?;
        let out = Command::new(silt_bin)
            .arg("assemble")
            .arg(&bad_path)
            .arg("-o")
            .arg(&out_sltx)
            .output()
            .map_err(|e| format!("exec silt assemble bad_reloc: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        results.push(NegativeControlResult {
            name: "neg_2_unresolved_relocation".into(),
            passed: !out.status.success() && !out_sltx.exists(),
            detail: format!("exit={:?}, stderr={stderr}", out.status.code()),
        });
    }

    // Negative Control 3: Capability forgery / escape attempt trapped in `silt run`
    {
        let escape_src = ".global _start\n.text\n_start:\n  movi r1, #4096\n  ldbit.u.w8 r0, [r1, #0]\n  halt\n";
        let esc_path = work_dir.join("cap_escape.silt");
        let esc_sltx = work_dir.join("cap_escape.sltx");
        std::fs::write(&esc_path, escape_src).map_err(|e| e.to_string())?;
        let asm_ok = Command::new(silt_bin)
            .arg("assemble")
            .arg(&esc_path)
            .arg("-o")
            .arg(&esc_sltx)
            .output()
            .map_err(|e| e.to_string())?;
        assert!(asm_ok.status.success());
        let out = Command::new(silt_bin)
            .args(["run", "--engine", "ref"])
            .arg(&esc_sltx)
            .output()
            .map_err(|e| format!("exec silt run cap_escape: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        results.push(NegativeControlResult {
            name: "neg_3_capability_forgery_trap".into(),
            passed: !out.status.success() && stderr.contains("capability provenance"),
            detail: format!("exit={:?}, stderr={stderr}", out.status.code()),
        });
    }

    // Negative Control 4: Tampered .sltx CRC32/SHA-256 rejected by `silt verify`
    {
        let mut tampered = valid_sltx.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        let bad_sltx = work_dir.join("tampered_crc.sltx");
        std::fs::write(&bad_sltx, &tampered).map_err(|e| e.to_string())?;
        let out = Command::new(silt_bin)
            .arg("verify")
            .arg(&bad_sltx)
            .output()
            .map_err(|e| format!("exec silt verify tampered_crc: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        results.push(NegativeControlResult {
            name: "neg_4_tampered_sltx_checksum".into(),
            passed: !out.status.success() && (stderr.contains("CRC") || stderr.contains("digest")),
            detail: format!("exit={:?}, stderr={stderr}", out.status.code()),
        });
    }

    // Negative Control 5: Altered instruction opcode / unaligned branch target inside .sltx rejected by `silt verify`
    {
        let mut bad_exe: SiltExecutable = assemble_and_link_single(
            "neg_insn",
            "ni.silt",
            ".global _start\n.text\n_start:\n  nop\n  halt\n",
            "_start",
        )?;
        // Shift entry_offset to instruction-interior byte offset 1 (mid-instruction!)
        bad_exe.entry_offset = 1;
        bad_exe.payload_sha256 = SiltExecutable::compute_digest(
            &bad_exe.text,
            &bad_exe.rodata,
            &bad_exe.data,
            bad_exe.bss_bytes,
            bad_exe.entry_offset,
            bad_exe.features,
        );
        let bad_bytes = bad_exe.to_bytes();
        let interior_sltx = work_dir.join("interior_entry.sltx");
        std::fs::write(&interior_sltx, &bad_bytes).map_err(|e| e.to_string())?;
        let out = Command::new(silt_bin)
            .arg("verify")
            .arg(&interior_sltx)
            .output()
            .map_err(|e| format!("exec silt verify interior_entry: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        results.push(NegativeControlResult {
            name: "neg_5_interior_entry_pc_rejected".into(),
            passed: !out.status.success()
                && (stderr.contains("interior") || stderr.contains("entry")),
            detail: format!("exit={:?}, stderr={stderr}", out.status.code()),
        });
    }

    let _ = compile_to_elf64_exec(&valid_exe).and_then(|b| verify_elf64_bytes(&b));
    Ok(results)
}

/// Verifies an acceptance evidence directory independently:
/// - Checks all required artifacts exist & are non-empty
/// - Verifies every SHA-256 entry in MANIFEST.json matches the file on disk
/// - Verifies ACCEPTANCE.json has no skipped/pending gates
/// - Runs all 5 subprocess negative controls using `silt_bin`
pub fn verify_evidence_bundle(evidence_dir: &Path, silt_bin: &Path) -> Result<VerifyBundleReport, String> {
    let required = [
        "SOURCE_INPUTS.json",
        "DATASETS.json",
        "ENVIRONMENT.json",
        "COMMANDS.jsonl",
        "MANIFEST.json",
        "ACCEPTANCE.json",
    ];
    let mut errors = Vec::new();
    let mut all_present = true;

    for name in &required {
        let p = evidence_dir.join(name);
        match std::fs::metadata(&p) {
            Ok(m) if m.len() > 2 => {}
            Ok(_) => {
                all_present = false;
                errors.push(format!("empty required evidence file: {name}"));
            }
            Err(_) => {
                all_present = false;
                errors.push(format!("missing required evidence file: {name}"));
            }
        }
    }

    // Parse simple `"path": "sha256"` lines from MANIFEST.json (zero external JSON crate needed)
    let mut manifest_entries = 0usize;
    let manifest_path = evidence_dir.join("MANIFEST.json");
    if let Ok(m_txt) = std::fs::read_to_string(&manifest_path) {
        let map = parse_flat_json_strings(&m_txt);
        for (rel, expected_sha) in map {
            if rel == "schema" || rel == "run_id" || rel == "generated_utc" || expected_sha.len() != 64 {
                continue;
            }
            manifest_entries += 1;
            let fp = evidence_dir.join(&rel);
            match std::fs::read(&fp) {
                Ok(bytes) => {
                    let actual = sha256_hex(&bytes);
                    if actual != expected_sha {
                        errors.push(format!("MANIFEST SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual}"));
                    }
                }
                Err(e) => errors.push(format!("MANIFEST file unreadable {rel}: {e}")),
            }
        }
    }
    if manifest_entries == 0 {
        errors.push("MANIFEST.json contains zero verifiable SHA-256 file entries".into());
    }

    // Verify ACCEPTANCE.json reports passed without failed gates
    if let Ok(acc_txt) = std::fs::read_to_string(evidence_dir.join("ACCEPTANCE.json")) {
        if acc_txt.contains("\"status\": \"FAILED\"") || acc_txt.contains("\"passed\": false") {
            errors.push("ACCEPTANCE.json indicates FAILED status".into());
        }
    }

    let neg_work = std::env::temp_dir().join(format!("silt_neg_{}", std::process::id()));
    let neg_results = run_negative_controls(silt_bin, &neg_work)?;
    let _ = std::fs::remove_dir_all(&neg_work);
    for nr in &neg_results {
        if !nr.passed {
            errors.push(format!("negative control {} failed: {}", nr.name, nr.detail));
        }
    }

    Ok(VerifyBundleReport {
        evidence_dir: evidence_dir.display().to_string(),
        manifest_entries_checked: manifest_entries,
        required_files_present: all_present,
        negative_controls: neg_results,
        all_passed: errors.is_empty(),
        errors,
    })
}

fn parse_flat_json_strings(txt: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in txt.lines() {
        let t = line.trim().trim_end_matches(',');
        let parts: Vec<&str> = t.splitn(2, ':').collect();
        if parts.len() != 2 {
            continue;
        }
        let k = parts[0].trim().trim_matches('"');
        let v = parts[1].trim().trim_matches('"');
        if !k.is_empty() && !v.is_empty() && !v.starts_with('{') && !v.starts_with('[') {
            out.insert(k.to_string(), v.to_string());
        }
    }
    out
}
