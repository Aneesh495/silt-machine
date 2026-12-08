//! Independent static verifier for Silt executables and objects.

use crate::format::{ObjError, SectionKind, SiltExecutable, SiltObject, FEATURE_ALLOW_UNCHECKED, MAX_BSS_BYTES};
use silt_isa::{decode, scan_boundaries, Instruction};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub instruction_count: usize,
    pub code_bytes: usize,
    pub rodata_bytes: usize,
    pub data_bytes: usize,
    pub bss_bytes: u64,
    pub allows_unchecked: bool,
    pub entry_offset: u64,
}

/// Parses and validates a `.sltx` executable stream from raw bytes.
pub fn verify_executable_bytes(raw: &[u8]) -> Result<(SiltExecutable, VerificationReport), ObjError> {
    let exe = SiltExecutable::from_bytes(raw)?;
    let report = verify_executable(&exe)?;
    Ok((exe, report))
}

/// Verifies structural, ISA, branch-target, and capability invariants on a `SiltExecutable`.
pub fn verify_executable(exe: &SiltExecutable) -> Result<VerificationReport, ObjError> {
    if exe.text.is_empty() {
        return Err(ObjError::Malformed("executable has empty .text section".into()));
    }
    if exe.bss_bytes > MAX_BSS_BYTES {
        return Err(ObjError::Malformed(format!(
            ".bss size {} exceeds the {} byte limit",
            exe.bss_bytes, MAX_BSS_BYTES
        )));
    }
    let boundaries = scan_boundaries(&exe.text).map_err(|e| ObjError::IsaError(e.to_string()))?;
    let boundary_set: HashSet<usize> = boundaries.iter().copied().collect();

    if (exe.entry_offset as usize) >= exe.text.len()
        || !boundary_set.contains(&(exe.entry_offset as usize))
    {
        return Err(ObjError::InteriorTarget {
            source_pc: 0,
            target_pc: exe.entry_offset as i64,
        });
    }

    let allows_unchecked = (exe.features & FEATURE_ALLOW_UNCHECKED) != 0;

    for &pc in &boundaries {
        let (instr, _) = decode(&exe.text[pc..]).map_err(|e| ObjError::IsaError(e.to_string()))?;

        // Reject capability escape in strict safe executables
        if let Instruction::CapModeSet { unchecked: true } = instr {
            if !allows_unchecked {
                return Err(ObjError::Malformed(
                    "unchecked capability mode instruction forbidden without FEATURE_ALLOW_UNCHECKED"
                        .into(),
                ));
            }
        }

        // Validate every static PC-relative branch/call target lands on a valid boundary in .text
        let branch_delta: Option<i64> = match instr {
            Instruction::BranchS { offset_bytes } => Some(offset_bytes as i64),
            Instruction::BranchCondS { offset_bytes, .. } => Some(offset_bytes as i64),
            Instruction::BranchM { offset_bytes } => Some(offset_bytes as i64),
            Instruction::BranchCondM { offset_bytes, .. } => Some(offset_bytes as i64),
            Instruction::CallM { offset_bytes } => Some(offset_bytes as i64),
            Instruction::TailM { offset_bytes } => Some(offset_bytes as i64),
            Instruction::Cbz { offset_bytes, .. } => Some(offset_bytes as i64),
            Instruction::Cbnz { offset_bytes, .. } => Some(offset_bytes as i64),
            Instruction::BranchL { offset_bytes } => Some(offset_bytes as i64),
            Instruction::BranchCondL { offset_bytes, .. } => Some(offset_bytes as i64),
            Instruction::CallL { offset_bytes } => Some(offset_bytes as i64),
            Instruction::TailL { offset_bytes } => Some(offset_bytes as i64),
            _ => None,
        };

        if let Some(delta) = branch_delta {
            let target = (pc as i64) + delta;
            if target < 0 || (target as usize) >= exe.text.len() {
                return Err(ObjError::OutOfCodeBounds { source_pc: pc, target_pc: target });
            }
            if !boundary_set.contains(&(target as usize)) {
                return Err(ObjError::InteriorTarget { source_pc: pc, target_pc: target });
            }
        }
    }

    // Verify symbol offsets remain within declared section bounds
    for sym in &exe.symbols {
        let limit = match sym.section {
            SectionKind::Text => exe.text.len() as u64,
            SectionKind::Rodata => exe.rodata.len() as u64,
            SectionKind::Data => exe.data.len() as u64,
            SectionKind::Bss => exe.bss_bytes,
            SectionKind::Extern => u64::MAX,
        };
        if sym.offset > limit {
            return Err(ObjError::Malformed(format!(
                "symbol `{}` offset {} exceeds section limit {}",
                sym.name, sym.offset, limit
            )));
        }
    }

    Ok(VerificationReport {
        instruction_count: boundaries.len(),
        code_bytes: exe.text.len(),
        rodata_bytes: exe.rodata.len(),
        data_bytes: exe.data.len(),
        bss_bytes: exe.bss_bytes,
        allows_unchecked,
        entry_offset: exe.entry_offset,
    })
}

/// Validates a relocatable `.slto` object.
pub fn verify_object(obj: &SiltObject) -> Result<(), ObjError> {
    let boundaries = scan_boundaries(&obj.text).map_err(|e| ObjError::IsaError(e.to_string()))?;
    let boundary_set: HashSet<usize> = boundaries.iter().copied().collect();

    for sym in &obj.symbols {
        if sym.section == SectionKind::Text && !boundary_set.contains(&(sym.offset as usize)) {
            if (sym.offset as usize) != obj.text.len() {
                return Err(ObjError::InteriorTarget {
                    source_pc: 0,
                    target_pc: sym.offset as i64,
                });
            }
        }
    }
    Ok(())
}
