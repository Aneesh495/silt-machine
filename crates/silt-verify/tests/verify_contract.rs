use silt_verify::{run_differential_suite, run_fuzz_campaign, DiffConfig, FuzzConfig};
use std::path::PathBuf;

#[test]
fn differential_smoke_insns_progs_and_native() {
    let rep = run_differential_suite(&DiffConfig {
        seed: 0x1234_5678,
        instructions: 2_000,
        programs: 200,
        native_checks: 16,
    });
    assert!(rep.mismatches.is_empty(), "mismatches: {:?}", rep.mismatches);
    assert_eq!(rep.instructions_checked, 2_000);
    assert_eq!(rep.programs_checked, 200);
    if cfg!(target_arch = "aarch64") {
        assert_eq!(rep.native_programs_checked, 16);
    }
}

#[test]
fn fuzz_smoke_campaign_zero_panics() {
    let dir = std::env::temp_dir().join(format!("silt_fuzz_test_{}", std::process::id()));
    let rep = run_fuzz_campaign(&FuzzConfig {
        seed: 0xABCD_EF01,
        iterations: 500,
        artifact_dir: dir.clone(),
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(rep.panic_count, 0);
    assert!(rep.failures.is_empty());
    assert!(rep.container_rejections > 400);
}

#[test]
fn verify_bundle_rejects_tampered_manifest() {
    let tmp = std::env::temp_dir().join(format!("silt_bundle_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    for f in ["SOURCE_INPUTS.json", "DATASETS.json", "ENVIRONMENT.json", "COMMANDS.jsonl", "ACCEPTANCE.json"] {
        std::fs::write(tmp.join(f), "{ \"ok\": true }\n").unwrap();
    }
    std::fs::write(
        tmp.join("MANIFEST.json"),
        "{\n  \"SOURCE_INPUTS.json\": \"0000000000000000000000000000000000000000000000000000000000000000\"\n}\n",
    )
    .unwrap();

    // Note: pass any binary or rely on target/release/silt if built; test manifest mismatch detection here
    let silt_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/release/silt");
    if silt_bin.exists() {
        let rep = silt_verify::verify_evidence_bundle(&tmp, &silt_bin).unwrap();
        assert!(!rep.all_passed);
        assert!(rep.errors.iter().any(|e| e.contains("SHA-256 mismatch")));
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
