//! Independent differential instruction and legal program equivalence suite:
//! - >= 100,000 random instruction / operand checks across encoding, RefVm, OptVm, and hardware A64
//! - >= 10,000 random legal multi-instruction Silt programs across RefVm and OptVm (and native stratified subset)

use crate::SplitMix64;
use silt_a64::{lower_executable, NativeTarget};
use silt_asm::assemble_and_link_single;
use silt_isa::arith::AluOp;
use silt_isa::instr::{AluImmOp, Instruction, ShiftImmKind};
use silt_isa::{decode, encode, ArithVariant, BitOpKind, CmpOp, Cond, Reg, Width};
use silt_obj::{
    link_objects, SectionKind, SiltExecutable, SiltObject, SymBinding, Symbol, FEATURE_SAFE_CAP,
};
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason, DEFAULT_FUEL};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct DiffConfig {
    pub seed: u64,
    pub instructions: usize,
    pub programs: usize,
    pub native_checks: usize,
}

impl Default for DiffConfig {
    fn default() -> Self {
        Self {
            seed: 0x517_D1FF_2026_1202,
            instructions: 100_000,
            programs: 10_000,
            native_checks: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiffReport {
    pub instructions_checked: usize,
    pub programs_checked: usize,
    pub native_programs_checked: usize,
    pub native_available: bool,
    pub mismatches: Vec<String>,
}

fn build_single_insn_exec(insns: &[Instruction]) -> Result<SiltExecutable, String> {
    let mut text = Vec::new();
    for insn in insns {
        let enc = encode(insn).map_err(|e| format!("encode {insn}: {e}"))?;
        text.extend_from_slice(enc.as_slice());
    }
    let obj = SiltObject {
        module_name: "diff".into(),
        features: FEATURE_SAFE_CAP,
        text,
        rodata: Vec::new(),
        data: Vec::new(),
        bss_bytes: 0,
        symbols: vec![Symbol {
            name: "_start".into(),
            section: SectionKind::Text,
            offset: 0,
            binding: SymBinding::Global,
            size: 0,
        }],
        relocs: Vec::new(),
        srcmap: Vec::new(),
    };
    link_objects(&[obj], "_start").map_err(|e| e.to_string())
}

fn gen_single_test_program(rng: &mut SplitMix64, idx: usize) -> Vec<Instruction> {
    let widths = [1u8, 2, 3, 5, 7, 8, 12, 13, 16, 24, 32, 48, 63, 64];
    let w = Width::new(widths[rng.range(widths.len() as u64) as usize]).unwrap();
    let v1 = rng.next_u64() & 0xffff;
    let v2 = rng.next_u64() & 0xffff;
    let rd = Reg(0);
    let ra = Reg(1);
    let rb = Reg(2);

    let variants = [
        ArithVariant::Wrap,
        ArithVariant::SatU,
        ArithVariant::SatS,
        ArithVariant::TrapU,
        ArithVariant::TrapS,
        ArithVariant::FlagsWrap,
    ];
    let var = variants[rng.range(variants.len() as u64) as usize];

    let core_insn = match idx % 10 {
        0 => Instruction::Alu {
            op: AluOp::Add,
            width: w,
            variant: var,
            rd,
            ra,
            rb,
        },
        1 => Instruction::Alu {
            op: AluOp::Sub,
            width: w,
            variant: var,
            rd,
            ra,
            rb,
        },
        2 => {
            let mvar = match var {
                ArithVariant::FlagsWrap => ArithVariant::Wrap,
                other => other,
            };
            Instruction::Alu {
                op: AluOp::Mul,
                width: w,
                variant: mvar,
                rd,
                ra,
                rb,
            }
        }
        3 => {
            let ops = [
                AluOp::And,
                AluOp::Orr,
                AluOp::Eor,
                AluOp::Shl,
                AluOp::Shr,
                AluOp::Sar,
                AluOp::Rol,
                AluOp::Ror,
            ];
            Instruction::Alu {
                op: ops[rng.range(ops.len() as u64) as usize],
                width: w,
                variant: ArithVariant::Wrap,
                rd,
                ra,
                rb,
            }
        }
        4 => {
            let (op, imm) = match rng.range(5) {
                0 => (AluImmOp::Addi, ((rng.next_u64() % 256) as i8) as i16),
                1 => (AluImmOp::Subi, ((rng.next_u64() % 256) as i8) as i16),
                2 => (AluImmOp::Andi, (rng.next_u64() % 256) as i16),
                3 => (AluImmOp::Orri, (rng.next_u64() % 256) as i16),
                _ => (AluImmOp::Eori, (rng.next_u64() % 256) as i16),
            };
            Instruction::AluImm { op, width: w, rd, ra, imm }
        }
        5 => {
            let sh = (rng.next_u64() % (w.bits() as u64)) as u8;
            let sk = match rng.range(3) {
                0 => ShiftImmKind::Shl,
                1 => ShiftImmKind::Shr,
                _ => ShiftImmKind::Sar,
            };
            Instruction::ShiftImm {
                kind: sk,
                width: w,
                rd,
                ra,
                shift: sh,
            }
        }
        6 => {
            let mut op = [
                BitOpKind::Not,
                BitOpKind::NegWrap,
                BitOpKind::Clz,
                BitOpKind::Ctz,
                BitOpKind::Popcnt,
                BitOpKind::Bitrev,
                BitOpKind::Bswap,
                BitOpKind::Sext,
                BitOpKind::Zext,
            ][rng.range(9) as usize];
            if op == BitOpKind::Bswap && w.bits() % 8 != 0 {
                op = BitOpKind::Not;
            }
            Instruction::BitOp { op, width: w, rd, ra }
        }
        7 => {
            let lsb = (rng.next_u64() % 32) as u8;
            let bw = Width::new(((rng.next_u64() % 16) + 1) as u8).unwrap();
            match rng.range(3) {
                0 => Instruction::BextU { rd, ra, lsb, width: bw },
                1 => Instruction::BextS { rd, ra, lsb, width: bw },
                _ => Instruction::Bins { rd, ra, lsb, width: bw },
            }
        }
        8 => Instruction::Csel {
            cond: [Cond::Eq, Cond::Ne, Cond::Lt, Cond::Ge, Cond::Hi, Cond::Ls][rng.range(6) as usize],
            rd,
            ra,
            rb,
        },
        _ => Instruction::SetCc {
            rd,
            cond: [Cond::Eq, Cond::Ne, Cond::Mi, Cond::Cs, Cond::Vs][rng.range(5) as usize],
        },
    };

    vec![
        Instruction::Movi16 { rd: ra, hw: 0, keep: false, imm16: v1 as u16 },
        Instruction::Movi16 { rd: rb, hw: 0, keep: false, imm16: v2 as u16 },
        Instruction::Cmp { op: CmpOp::Cmp, width: w, ra, rb },
        core_insn,
        Instruction::Halt,
    ]
}

fn run_vm_pair(exe: &silt_obj::SiltExecutable, fuel: u64) -> Result<(), String> {
    let mut r = ReferenceVm::from_executable(exe, HostPolicy::default(), vec![], vec![], fuel)
        .map_err(|e| e.to_string())?;
    let mut o = OptimizedVm::from_executable(exe, HostPolicy::default(), vec![], vec![], fuel)
        .map_err(|e| e.to_string())?;
    let ro = r.run();
    let oo = o.run();
    if ro.stop != oo.stop || ro.steps != oo.steps || ro.stdout != oo.stdout || r.flags != o.flags {
        return Err(format!(
            "VM mismatch: ref=({:?}, steps={}, flags={:?}) opt=({:?}, steps={}, flags={:?})",
            ro.stop, ro.steps, r.flags, oo.stop, oo.steps, o.flags
        ));
    }
    for reg in 0..32 {
        if r.regs[reg].as_bits() != o.regs[reg].as_bits() {
            return Err(format!(
                "reg r{reg} mismatch: ref=0x{:x} opt=0x{:x}",
                r.regs[reg].as_bits(),
                o.regs[reg].as_bits()
            ));
        }
    }
    Ok(())
}

fn gen_legal_program_src(rng: &mut SplitMix64, prog_id: usize) -> String {
    let mut s = String::from(".global _start\n.text\n_start:\n");
    // Initialize registers r0..r7 and a small heap bit buffer in r16
    s.push_str("    movi r8, #128\n    heap.alloc r16, r8\n");
    for r in 0..8 {
        let imm = rng.range(250);
        s.push_str(&format!("    movi r{r}, #{imm}\n"));
    }
    let body_ops = 10 + (rng.range(16) as usize);
    for step in 0..body_ops {
        let rd = rng.range(8);
        let ra = rng.range(8);
        let rb = rng.range(8);
        let w = [3u8, 5, 8, 12, 16, 24, 32, 64][rng.range(8) as usize];
        match rng.range(7) {
            0 => s.push_str(&format!("    add.w{w}.wrap r{rd}, r{ra}, r{rb}\n")),
            1 => s.push_str(&format!("    sub.w{w}.satu r{rd}, r{ra}, r{rb}\n")),
            2 => s.push_str(&format!("    add.w{w}.sats r{rd}, r{ra}, r{rb}\n")),
            3 => s.push_str(&format!("    eor.w{w}.wrap r{rd}, r{ra}, r{rb}\n")),
            4 => {
                let off = rng.range(64);
                let mw = [3u8, 5, 7, 11, 13, 16][rng.range(6) as usize];
                s.push_str(&format!("    stbit.w{mw} r{ra}, [r16, #{off}]\n"));
                s.push_str(&format!("    ldbit.u.w{mw} r{rd}, [r16, #{off}]\n"));
            }
            5 => {
                let sh = rng.range(w as u64);
                s.push_str(&format!("    shli.w{w} r{rd}, r{ra}, #{sh}\n"));
            }
            _ => {
                // Bounded forward branch skipping 1 instruction
                s.push_str(&format!("    cmp.w{w} r{ra}, r{rb}\n"));
                s.push_str(&format!("    b.lt .skip_{prog_id}_{step}\n"));
                s.push_str(&format!("    addi.w64 r{rd}, r{rd}, #3\n"));
                s.push_str(&format!(".skip_{prog_id}_{step}:\n"));
            }
        }
    }
    // Bounded counted loop
    s.push_str(&format!("    movi r9, #{}\n.lp_{prog_id}:\n    cbz r9, .done_{prog_id}\n", 2 + rng.range(5)));
    s.push_str("    add.w64.wrap r0, r0, r9\n    subi.w64 r9, r9, #1\n");
    s.push_str(&format!("    b .lp_{prog_id}\n.done_{prog_id}:\n"));
    s.push_str("    ldbit.u.w16 r1, [r16, #7]\n    add.w64.wrap r0, r0, r1\n    heap.free r16\n    halt\n");
    s
}

fn compile_c_abi_harness() -> Option<PathBuf> {
    if !cfg!(target_arch = "aarch64") {
        return None;
    }
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let runtime_c = PathBuf::from(manifest_dir).join("../../c_abi/silt_runtime.c");
    if !runtime_c.exists() {
        return None;
    }
    let bin = std::env::temp_dir().join(format!("silt_diff_a64_{}", std::process::id()));
    let out = Command::new("cc")
        .args(["-std=c17", "-O2", "-DSILT_C_ABI_MAIN"])
        .arg(&runtime_c)
        .arg("-o")
        .arg(&bin)
        .output()
        .ok()?;
    if out.status.success() {
        Some(bin)
    } else {
        None
    }
}

/// Runs differential testing across encode/decode, ReferenceVm vs OptimizedVm, and native A64.
pub fn run_differential_suite(cfg: &DiffConfig) -> DiffReport {
    let mut rng = SplitMix64::new(cfg.seed);
    let mut mismatches = Vec::new();
    let mut insns_checked = 0usize;

    // 1. >= cfg.instructions instruction/operand comparisons
    for idx in 0..cfg.instructions {
        let prog = gen_single_test_program(&mut rng, idx);
        let core = prog[3];
        match encode(&core) {
            Ok(enc) => match decode(enc.as_slice()) {
                Ok((dec, dn)) if dn == enc.bytes.len() && dec == core => {}
                Ok((dec, dn)) => {
                    mismatches.push(format!(
                        "insn #{idx} encode/decode mismatch: {core} -> len {}/{dn}, {dec}",
                        enc.bytes.len()
                    ));
                    break;
                }
                Err(e) => {
                    mismatches.push(format!("insn #{idx} decode err: {e}"));
                    break;
                }
            },
            Err(e) => {
                mismatches.push(format!("insn #{idx} encode err: {e}"));
                break;
            }
        }

        // Execute full VM equivalence for the instruction + operands every iteration
        match build_single_insn_exec(&prog) {
            Ok(exe) => {
                if let Err(e) = run_vm_pair(&exe, 10_000) {
                    mismatches.push(format!("insn #{idx} ({core}): {e}"));
                    break;
                }
            }
            Err(e) => {
                mismatches.push(format!("insn #{idx} link err: {e}"));
                break;
            }
        }
        insns_checked += 1;
    }

    // 2. >= cfg.programs whole-program differential checks (+ stratified hardware A64 checks)
    let harness = compile_c_abi_harness();
    let mut progs_checked = 0usize;
    let mut native_checked = 0usize;
    let native_stride = (cfg.programs / cfg.native_checks.max(1)).max(1);

    for pid in 0..cfg.programs {
        let src = gen_legal_program_src(&mut rng, pid);
        let exe = match assemble_and_link_single(&format!("p{pid}"), "diff.silt", &src, "_start") {
            Ok(e) => e,
            Err(e) => {
                mismatches.push(format!("program #{pid} asm error: {e}"));
                break;
            }
        };
        if let Err(e) = run_vm_pair(&exe, DEFAULT_FUEL) {
            mismatches.push(format!("program #{pid}: {e}"));
            break;
        }

        if let Some(ref hbin) = harness {
            if native_checked < cfg.native_checks && pid % native_stride == 0 {
                let lowered = match lower_executable(&exe, NativeTarget::DarwinCAbi) {
                    Ok(l) => l,
                    Err(e) => {
                        mismatches.push(format!("program #{pid} native lower error: {e}"));
                        break;
                    }
                };
                let mut vm = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL).unwrap();
                let vm_out = vm.run();

                let blob_path = std::env::temp_dir().join(format!("silt_diff_blob_{}_{pid}.bin", std::process::id()));
                let mut f = std::fs::File::create(&blob_path).unwrap();
                let _ = f.write_all(&(lowered.a64_code.len() as u32).to_le_bytes());
                let _ = f.write_all(&(lowered.rodata.len() as u32).to_le_bytes());
                let _ = f.write_all(&(lowered.data.len() as u32).to_le_bytes());
                let _ = f.write_all(&(lowered.bss_bytes as u32).to_le_bytes());
                let _ = f.write_all(&lowered.a64_code);
                let _ = f.write_all(&lowered.rodata);
                let _ = f.write_all(&lowered.data);
                drop(f);

                let out = Command::new(hbin).arg(&blob_path).output().unwrap();
                let _ = std::fs::remove_file(&blob_path);
                let txt = String::from_utf8_lossy(&out.stdout);
                match vm_out.stop {
                    StopReason::Halted(code) => {
                        if !out.status.success() || !txt.contains(&format!("OK:{code}\n")) {
                            mismatches.push(format!("program #{pid} native mismatch: VM={code}, native={txt:?}"));
                            break;
                        }
                    }
                    StopReason::Trap(_) => {
                        if !txt.contains("TRAP:") {
                            mismatches.push(format!("program #{pid} trap mismatch: VM={:?}, native={txt:?}", vm_out.stop));
                            break;
                        }
                    }
                    other => {
                        mismatches.push(format!("program #{pid} unexpected VM stop {other:?}"));
                        break;
                    }
                }
                native_checked += 1;
            }
        }
        progs_checked += 1;
    }

    if let Some(ref hbin) = harness {
        let _ = std::fs::remove_file(hbin);
    }

    DiffReport {
        instructions_checked: insns_checked,
        programs_checked: progs_checked,
        native_programs_checked: native_checked,
        native_available: harness.is_some(),
        mismatches,
    }
}
