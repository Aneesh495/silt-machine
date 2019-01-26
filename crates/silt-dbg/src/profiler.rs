//! Execution profiler and code-size explorer for Silt executables.

use silt_isa::{decode, Instruction, ParcelWidth};
use silt_obj::SiltExecutable;
use silt_vm::memory::REGION_TEXT;
use silt_vm::{HostPolicy, ReferenceVm, StopReason, DEFAULT_FUEL};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct SizeBreakdown {
    pub total_instructions: usize,
    pub w16_count: usize,
    pub w32_count: usize,
    pub w48_count: usize,
    pub w64_count: usize,
    pub silt_text_bytes: usize,
    pub fixed32_baseline_bytes: usize,
    pub savings_bytes: isize,
    pub savings_pct: f64,
    pub rodata_bytes: usize,
    pub data_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct ProfileReport {
    pub stop: StopReason,
    pub total_steps: u64,
    pub hot_pcs: Vec<(u64, u64, String)>,
    pub family_counts: BTreeMap<String, u64>,
}

pub fn explore_code_size(exe: &SiltExecutable) -> Result<SizeBreakdown, String> {
    let mut pc = 0usize;
    let mut w16 = 0usize;
    let mut w32 = 0usize;
    let mut w48 = 0usize;
    let mut w64 = 0usize;

    while pc < exe.text.len() {
        let (instr, len) = decode(&exe.text[pc..]).map_err(|e| e.to_string())?;
        match instr.parcel_width() {
            ParcelWidth::W16 => w16 += 1,
            ParcelWidth::W32 => w32 += 1,
            ParcelWidth::W48 => w48 += 1,
            ParcelWidth::W64 => w64 += 1,
        }
        pc += len;
    }

    let total_instructions = w16 + w32 + w48 + w64;
    let fixed32_baseline_bytes = total_instructions * 4;
    let silt_text_bytes = exe.text.len();
    let savings_bytes = (fixed32_baseline_bytes as isize) - (silt_text_bytes as isize);
    let savings_pct = if fixed32_baseline_bytes > 0 {
        (savings_bytes as f64) * 100.0 / (fixed32_baseline_bytes as f64)
    } else {
        0.0
    };

    Ok(SizeBreakdown {
        total_instructions,
        w16_count: w16,
        w32_count: w32,
        w48_count: w48,
        w64_count: w64,
        silt_text_bytes,
        fixed32_baseline_bytes,
        savings_bytes,
        savings_pct,
        rodata_bytes: exe.rodata.len(),
        data_bytes: exe.data.len(),
    })
}

pub fn profile_executable(exe: &SiltExecutable, args: Vec<String>) -> Result<ProfileReport, String> {
    let mut vm = ReferenceVm::from_executable(exe, HostPolicy::default(), args, Vec::new(), DEFAULT_FUEL)
        .map_err(|e| e.to_string())?;
    let mut pc_counts: BTreeMap<u64, u64> = BTreeMap::new();
    let mut family_counts: BTreeMap<String, u64> = BTreeMap::new();

    let stop = loop {
        let cur_pc = vm.pc;
        let code = &vm.mem.regions[REGION_TEXT as usize].bytes;
        let instr_opt = if (cur_pc as usize) < code.len() {
            decode(&code[cur_pc as usize..]).ok().map(|(i, _)| i)
        } else {
            None
        };
        match vm.step_one() {
            Ok(Some(reason)) => {
                if let Some(instr) = instr_opt {
                    *pc_counts.entry(cur_pc).or_insert(0) += 1;
                    *family_counts.entry(classify_family(&instr).to_string()).or_insert(0) += 1;
                }
                break reason;
            }
            Ok(None) => {
                if let Some(instr) = instr_opt {
                    *pc_counts.entry(cur_pc).or_insert(0) += 1;
                    *family_counts.entry(classify_family(&instr).to_string()).or_insert(0) += 1;
                }
            }
            Err(t) => break StopReason::Trap(t),
        }
    };

    let mut hot: Vec<(u64, u64, String)> = pc_counts
        .into_iter()
        .map(|(pc, cnt)| {
            let mnem = decode(&exe.text[pc as usize..])
                .map(|(i, _)| i.to_string())
                .unwrap_or_else(|_| "?".into());
            (pc, cnt, mnem)
        })
        .collect();
    hot.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    hot.truncate(16);

    Ok(ProfileReport {
        stop,
        total_steps: vm.steps,
        hot_pcs: hot,
        family_counts,
    })
}

fn classify_family(instr: &Instruction) -> &'static str {
    match instr {
        Instruction::LdBitU { .. }
        | Instruction::LdBitS { .. }
        | Instruction::StBit { .. }
        | Instruction::LdBitUX { .. }
        | Instruction::LdBitSX { .. }
        | Instruction::StBitX { .. }
        | Instruction::LdBitL { .. }
        | Instruction::StBitL { .. }
        | Instruction::BitSliceCopy { .. } => "bitmem",
        Instruction::LdCap { .. }
        | Instruction::StCap { .. }
        | Instruction::CapOff { .. }
        | Instruction::CapOffI { .. }
        | Instruction::CapSlice { .. }
        | Instruction::CapPerms { .. }
        | Instruction::CapQuery { .. }
        | Instruction::StackAlloc { .. }
        | Instruction::HeapAlloc { .. }
        | Instruction::HeapFree { .. }
        | Instruction::CapModeSet { .. } => "capability",
        Instruction::BranchS { .. }
        | Instruction::BranchCondS { .. }
        | Instruction::BranchM { .. }
        | Instruction::BranchCondM { .. }
        | Instruction::BranchL { .. }
        | Instruction::BranchCondL { .. }
        | Instruction::CallM { .. }
        | Instruction::CallL { .. }
        | Instruction::CallR { .. }
        | Instruction::Br { .. }
        | Instruction::TailM { .. }
        | Instruction::TailL { .. }
        | Instruction::Cbz { .. }
        | Instruction::Cbnz { .. }
        | Instruction::Ret => "control",
        Instruction::HostCall { .. } | Instruction::Trap { .. } | Instruction::TrapS { .. } => "system",
        Instruction::Enter { .. } | Instruction::Leave { .. } | Instruction::PushS { .. } | Instruction::PopS { .. } => "frame",
        _ => "alu_imm",
    }
}
