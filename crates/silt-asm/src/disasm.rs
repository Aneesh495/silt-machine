//! Canonical disassembler emitting round-trippable Silt assembly and bit-annotated dumps.

use silt_isa::{decode, dump_annotated, Instruction, IsaError};
use silt_obj::{SectionKind, SiltExecutable, SymBinding};
use std::collections::{BTreeMap, BTreeSet};

/// Disassembles a `SiltExecutable` into canonical Silt assembly text with synthesized labels.
pub fn disassemble_executable(exe: &SiltExecutable) -> Result<String, IsaError> {
    let mut out = String::new();
    let mut sym_by_text: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut globals = BTreeSet::new();

    for sym in &exe.symbols {
        if sym.binding == SymBinding::Global {
            globals.insert(sym.name.clone());
        }
        if sym.section == SectionKind::Text {
            sym_by_text.entry(sym.offset as usize).or_default().push(sym.name.clone());
        }
    }

    // Collect branch target labels inside .text so jumps disassemble symbolically
    let mut branch_targets = BTreeSet::new();
    let mut pc = 0usize;
    let mut decoded_seq = Vec::new();
    while pc < exe.text.len() {
        let (instr, len) = decode(&exe.text[pc..])?;
        if let Some(delta) = direct_branch_delta(&instr) {
            let tgt = (pc as i64) + delta;
            if tgt >= 0 && (tgt as usize) < exe.text.len() {
                branch_targets.insert(tgt as usize);
            }
        }
        decoded_seq.push((pc, instr));
        pc += len;
    }

    let mut target_names: BTreeMap<usize, String> = BTreeMap::new();
    for (&off, names) in &sym_by_text {
        if let Some(first) = names.first() {
            target_names.insert(off, first.clone());
        }
    }
    for &off in &branch_targets {
        target_names.entry(off).or_insert_with(|| format!("L_{off:04x}"));
    }

    for g in &globals {
        out.push_str(&format!(".global {g}\n"));
    }
    if (exe.features & silt_obj::FEATURE_ALLOW_UNCHECKED) != 0 {
        out.push_str(".capmode unchecked\n");
    }
    out.push_str(".text\n");

    for (off, instr) in decoded_seq {
        if let Some(names) = sym_by_text.get(&off) {
            for n in names {
                out.push_str(&format!("{n}:\n"));
            }
        } else if let Some(lbl) = target_names.get(&off) {
            if !sym_by_text.contains_key(&off) {
                out.push_str(&format!("{lbl}:\n"));
            }
        }
        let line = format_canonical_with_labels(&instr, off, &target_names);
        out.push_str(&format!("    {line}\n"));
    }

    if !exe.rodata.is_empty() {
        out.push_str(".rodata\n");
        emit_data_bytes(&mut out, &exe.rodata);
    }
    if !exe.data.is_empty() {
        out.push_str(".data\n");
        emit_data_bytes(&mut out, &exe.data);
    }
    if exe.bss_bytes > 0 {
        out.push_str(&format!(".bss\n    .zero {}\n", exe.bss_bytes));
    }

    Ok(out)
}

pub fn disassemble_bits(code: &[u8], base_addr: u64) -> Result<String, IsaError> {
    dump_annotated(code, base_addr)
}

fn emit_data_bytes(out: &mut String, bytes: &[u8]) {
    for chunk in bytes.chunks(16) {
        let items: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
        out.push_str(&format!("    .u8 {}\n", items.join(", ")));
    }
}

fn direct_branch_delta(instr: &Instruction) -> Option<i64> {
    match instr {
        Instruction::BranchS { offset_bytes } => Some(*offset_bytes as i64),
        Instruction::BranchCondS { offset_bytes, .. } => Some(*offset_bytes as i64),
        Instruction::BranchM { offset_bytes } => Some(*offset_bytes as i64),
        Instruction::BranchCondM { offset_bytes, .. } => Some(*offset_bytes as i64),
        Instruction::CallM { offset_bytes } => Some(*offset_bytes as i64),
        Instruction::TailM { offset_bytes } => Some(*offset_bytes as i64),
        Instruction::Cbz { offset_bytes, .. } => Some(*offset_bytes as i64),
        Instruction::Cbnz { offset_bytes, .. } => Some(*offset_bytes as i64),
        Instruction::BranchL { offset_bytes } => Some(*offset_bytes as i64),
        Instruction::BranchCondL { offset_bytes, .. } => Some(*offset_bytes as i64),
        Instruction::CallL { offset_bytes } => Some(*offset_bytes as i64),
        Instruction::TailL { offset_bytes } => Some(*offset_bytes as i64),
        _ => None,
    }
}

fn format_canonical_with_labels(
    instr: &Instruction,
    pc: usize,
    labels: &BTreeMap<usize, String>,
) -> String {
    let lookup = |delta: i64| -> Option<&str> {
        let tgt = (pc as i64) + delta;
        if tgt >= 0 {
            labels.get(&(tgt as usize)).map(|s| s.as_str())
        } else {
            None
        }
    };
    match instr {
        Instruction::BranchS { offset_bytes } => {
            lookup(*offset_bytes as i64).map(|l| format!("b.s {l}")).unwrap_or_else(|| instr.to_string())
        }
        Instruction::BranchCondS { cond, offset_bytes } => lookup(*offset_bytes as i64)
            .map(|l| format!("b.{}.s {l}", cond.name()))
            .unwrap_or_else(|| instr.to_string()),
        Instruction::BranchM { offset_bytes } => {
            lookup(*offset_bytes as i64).map(|l| format!("b.m {l}")).unwrap_or_else(|| instr.to_string())
        }
        Instruction::BranchCondM { cond, offset_bytes } => lookup(*offset_bytes as i64)
            .map(|l| format!("b.{}.m {l}", cond.name()))
            .unwrap_or_else(|| instr.to_string()),
        Instruction::CallM { offset_bytes } => {
            lookup(*offset_bytes as i64).map(|l| format!("call.m {l}")).unwrap_or_else(|| instr.to_string())
        }
        Instruction::TailM { offset_bytes } => {
            lookup(*offset_bytes as i64).map(|l| format!("tail.m {l}")).unwrap_or_else(|| instr.to_string())
        }
        Instruction::BranchL { offset_bytes } => {
            lookup(*offset_bytes as i64).map(|l| format!("b.l {l}")).unwrap_or_else(|| instr.to_string())
        }
        Instruction::BranchCondL { cond, offset_bytes } => lookup(*offset_bytes as i64)
            .map(|l| format!("b.{}.l {l}", cond.name()))
            .unwrap_or_else(|| instr.to_string()),
        Instruction::CallL { offset_bytes } => {
            lookup(*offset_bytes as i64).map(|l| format!("call.l {l}")).unwrap_or_else(|| instr.to_string())
        }
        Instruction::TailL { offset_bytes } => {
            lookup(*offset_bytes as i64).map(|l| format!("tail.l {l}")).unwrap_or_else(|| instr.to_string())
        }
        Instruction::Cbz { rt, offset_bytes } => lookup(*offset_bytes as i64)
            .map(|l| format!("cbz {rt}, {l}"))
            .unwrap_or_else(|| instr.to_string()),
        Instruction::Cbnz { rt, offset_bytes } => lookup(*offset_bytes as i64)
            .map(|l| format!("cbnz {rt}, {l}"))
            .unwrap_or_else(|| instr.to_string()),
        _ => instr.to_string(),
    }
}
