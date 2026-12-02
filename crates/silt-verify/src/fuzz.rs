//! Mutation and grammar-guided fuzzer across Silt-1 decoder, assembler, .sltx verifier, and ELF64 verifier.

use crate::SplitMix64;
use silt_a64::verify_elf64_bytes;
use silt_asm::{assemble_and_link_single, disassemble_bits};
use silt_isa::decode;
use silt_isa::decode::scan_boundaries;
use silt_obj::{verify_executable_bytes, verify_object, SiltObject};
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct FuzzConfig {
    pub seed: u64,
    pub iterations: usize,
    pub artifact_dir: PathBuf,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            seed: 0xF022_5170_2026_1202,
            iterations: 10_000,
            artifact_dir: PathBuf::from("fuzz_artifacts"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FuzzReport {
    pub iterations: usize,
    pub decode_corpus_hits: usize,
    pub asm_valid_programs: usize,
    pub container_rejections: usize,
    pub panic_count: usize,
    pub retained_seeds: usize,
    pub failures: Vec<String>,
}

fn mutate_bytes(rng: &mut SplitMix64, seed: &[u8]) -> Vec<u8> {
    let mut out = seed.to_vec();
    if out.is_empty() {
        out.push((rng.next_u64() & 0xff) as u8);
        return out;
    }
    let ops = 1 + (rng.range(4) as usize);
    for _ in 0..ops {
        match rng.range(4) {
            0 => {
                let i = rng.range(out.len() as u64) as usize;
                out[i] ^= 1u8 << (rng.range(8) as u8);
            }
            1 => {
                let i = rng.range(out.len() as u64) as usize;
                out[i] = (rng.next_u64() & 0xff) as u8;
            }
            2 if out.len() < 512 => {
                let i = rng.range((out.len() + 1) as u64) as usize;
                out.insert(i, (rng.next_u64() & 0xff) as u8);
            }
            _ => {
                if out.len() > 2 {
                    let i = rng.range(out.len() as u64) as usize;
                    out.remove(i);
                }
            }
        }
    }
    out
}

fn mutate_asm_source(rng: &mut SplitMix64) -> String {
    let mnems = [
        "nop", "halt", "mov.s", "ldi.s", "add.w32.wrap", "sub.w13.satu",
        "ldbit.u.w11", "stbit.w7", "heap.alloc", "cmp.w64", "b.eq", "cbz",
        ".bits", ".u8", ".macro", ".rept", "@bits(16,[1:0]=0,[5:2]=1)",
    ];
    let mut s = String::new();
    if rng.range(3) != 0 {
        s.push_str(".global _start\n.text\n_start:\n");
    }
    let lines = 1 + (rng.range(10) as usize);
    for l in 0..lines {
        let m = mnems[rng.range(mnems.len() as u64) as usize];
        let r0 = rng.range(32);
        let r1 = rng.range(32);
        let r2 = rng.range(32);
        let imm = (rng.next_u64() as i64 % 512) - 256;
        match rng.range(5) {
            0 => s.push_str(&format!("  {m} r{r0}, r{r1}, r{r2}\n")),
            1 => s.push_str(&format!("  {m} r{r0}, #{imm}\n")),
            2 => s.push_str(&format!("  {m} r{r0}, [r{r1}, #{imm}]\n")),
            3 => s.push_str(&format!("L_{l}: {m}\n")),
            _ => s.push_str(&format!("  {m} bad_tok_%{l} ???\n")),
        }
    }
    s
}

/// Runs panic-free mutation & grammar fuzzing across decoder, assembler, container verifiers, and VM equivalence.
pub fn run_fuzz_campaign(cfg: &FuzzConfig) -> Result<FuzzReport, String> {
    let mut rng = SplitMix64::new(cfg.seed);
    std::fs::create_dir_all(cfg.artifact_dir.join("corpus"))
        .map_err(|e| format!("create {}: {e}", cfg.artifact_dir.display()))?;
    std::fs::create_dir_all(cfg.artifact_dir.join("crashes"))
        .map_err(|e| format!("create crashes dir: {e}"))?;

    let valid_seed = assemble_and_link_single(
        "fuzz_seed",
        "seed.silt",
        ".global _start\n.text\n_start:\n  movi r0, #7\n  halt\n",
        "_start",
    )?;
    let valid_sltx = valid_seed.to_bytes();
    let valid_elf = silt_a64::compile_to_elf64_exec(&valid_seed)?;

    let mut byte_corpus: Vec<Vec<u8>> = vec![valid_seed.text.clone(), vec![0x00, 0x00], vec![0x08, 0x00]];
    let sltx_corpus: Vec<Vec<u8>> = vec![valid_sltx.clone()];
    let elf_corpus: Vec<Vec<u8>> = vec![valid_elf.clone()];
    let mut seen_opcodes: BTreeSet<String> = BTreeSet::new();

    let mut asm_valid = 0usize;
    let mut container_rejections = 0usize;
    let mut panic_count = 0usize;
    let mut retained_seeds = 0usize;
    let mut failures = Vec::new();

    for it in 0..cfg.iterations {
        // Phase A: Raw Silt-1 instruction byte decoding & boundary scanner
        let raw_idx = rng.range(byte_corpus.len() as u64) as usize;
        let mutated_insns = mutate_bytes(&mut rng, &byte_corpus[raw_idx]);
        let res_dec = std::panic::catch_unwind(|| {
            let _ = scan_boundaries(&mutated_insns);
            let _ = disassemble_bits(&mutated_insns, 0);
            decode(&mutated_insns)
                .ok()
                .map(|(ins, _)| ins.to_string().split_whitespace().next().unwrap_or("op").to_string())
        });
        match res_dec {
            Ok(Some(mnem)) => {
                if seen_opcodes.insert(mnem.clone()) {
                    byte_corpus.push(mutated_insns.clone());
                    let seed_path = cfg.artifact_dir.join("corpus").join(format!("insn_{it}_{mnem}.bin"));
                    let _ = std::fs::write(&seed_path, &mutated_insns);
                    retained_seeds += 1;
                }
            }
            Ok(None) => {}
            Err(_) => {
                panic_count += 1;
                save_crash(&cfg.artifact_dir, &format!("panic_dec_{it}.bin"), &mutated_insns);
                failures.push(format!("panic during instruction decode at iter {it}"));
            }
        }

        // Phase B: Mutated .sltx / .slto / ELF64 containers
        let si = rng.range(sltx_corpus.len() as u64) as usize;
        let m_sltx = mutate_bytes(&mut rng, &sltx_corpus[si]);
        let res_obj = std::panic::catch_unwind(|| {
            let e = verify_executable_bytes(&m_sltx).is_err();
            let o = match SiltObject::from_bytes(&m_sltx) {
                Ok(obj) => verify_object(&obj).is_err(),
                Err(_) => true,
            };
            e && o
        });
        match res_obj {
            Ok(rejected) => {
                if rejected {
                    container_rejections += 1;
                }
            }
            Err(_) => {
                panic_count += 1;
                save_crash(&cfg.artifact_dir, &format!("panic_sltx_{it}.bin"), &m_sltx);
                failures.push(format!("panic during sltx verify at iter {it}"));
            }
        }

        let ei = rng.range(elf_corpus.len() as u64) as usize;
        let m_elf = mutate_bytes(&mut rng, &elf_corpus[ei]);
        let res_elf = std::panic::catch_unwind(|| verify_elf64_bytes(&m_elf).is_err());
        match res_elf {
            Ok(rejected) => {
                if rejected {
                    container_rejections += 1;
                }
            }
            Err(_) => {
                panic_count += 1;
                save_crash(&cfg.artifact_dir, &format!("panic_elf_{it}.bin"), &m_elf);
                failures.push(format!("panic during elf64 verify at iter {it}"));
            }
        }

        // Phase C: Grammar-fuzzed assembly programs + VM equivalence check on every valid parse
        if it % 4 == 0 {
            let src = mutate_asm_source(&mut rng);
            let res_asm = std::panic::catch_unwind(|| assemble_and_link_single("fuzz", "fuzz.silt", &src, "_start"));
            match res_asm {
                Ok(Ok(exe)) => {
                    asm_valid += 1;
                    let mut rvm = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 5_000)
                        .map_err(|e| e.to_string())?;
                    let mut ovm = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 5_000)
                        .map_err(|e| e.to_string())?;
                    let ro = rvm.run();
                    let oo = ovm.run();
                    if ro.stop != oo.stop || ro.steps != oo.steps {
                        save_crash(&cfg.artifact_dir, &format!("vm_diff_{it}.silt"), src.as_bytes());
                        failures.push(format!("fuzz VM equivalence mismatch at iter {it}"));
                    }
                }
                Ok(Err(_)) => {}
                Err(_) => {
                    panic_count += 1;
                    save_crash(&cfg.artifact_dir, &format!("panic_asm_{it}.silt"), src.as_bytes());
                    failures.push(format!("panic during assembler at iter {it}"));
                }
            }
        }
    }

    Ok(FuzzReport {
        iterations: cfg.iterations,
        decode_corpus_hits: seen_opcodes.len(),
        asm_valid_programs: asm_valid,
        container_rejections,
        panic_count,
        retained_seeds,
        failures,
    })
}

fn save_crash(dir: &Path, name: &str, data: &[u8]) {
    let _ = std::fs::write(dir.join("crashes").join(name), data);
}
