//! Extended stress & differential tests in silt-verify validating negative controls,
//! determinism across identical PRNG seeds, and zero panics across container corruptions.

use silt_verify::{run_differential_suite, run_fuzz_campaign, DiffConfig, FuzzConfig};

#[test]
fn differential_prng_seed_is_strictly_deterministic() {
    let cfg = DiffConfig {
        seed: 0x1234_5678_9ABC_DEF0,
        instructions: 5_000,
        programs: 500,
        native_checks: 32,
    };
    let r1 = run_differential_suite(&cfg);
    let r2 = run_differential_suite(&cfg);
    assert!(r1.mismatches.is_empty(), "mismatches: {:?}", r1.mismatches);
    assert_eq!(r1.instructions_checked, r2.instructions_checked);
    assert_eq!(r1.programs_checked, r2.programs_checked);
    assert_eq!(r1.native_programs_checked, r2.native_programs_checked);
}

#[test]
fn fuzz_campaign_discovers_diverse_opcodes_without_panics() {
    let dir = std::env::temp_dir().join(format!("silt_verify_stress_{}", std::process::id()));
    let cfg = FuzzConfig {
        seed: 0xCAFE_BABE_0000_0001,
        iterations: 1_500,
        artifact_dir: dir.clone(),
    };
    let rep = run_fuzz_campaign(&cfg).expect("run_fuzz_campaign");
    assert_eq!(rep.panic_count, 0);
    assert!(rep.failures.is_empty(), "failures: {:?}", rep.failures);
    assert!(rep.decode_corpus_hits > 100);
    assert!(rep.container_rejections > 500);
    let _ = std::fs::remove_dir_all(&dir);
}
