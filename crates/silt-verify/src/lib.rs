//! Differential oracle suite, coverage-guided/mutation fuzzer, and semantic evidence verifier.

pub mod diff;
pub mod evidence;
pub mod fuzz;

pub use diff::{run_differential_suite, DiffConfig, DiffReport};
pub use evidence::{run_negative_controls, verify_evidence_bundle, NegativeControlResult, VerifyBundleReport};
pub use fuzz::{run_fuzz_campaign, FuzzConfig, FuzzReport};

/// Simple deterministic SplitMix64 PRNG with zero external dependencies.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn range(&mut self, n: u64) -> u64 {
        if n <= 1 {
            0
        } else {
            self.next_u64() % n
        }
    }
}
