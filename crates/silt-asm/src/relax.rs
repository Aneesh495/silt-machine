//! Monotonic branch relaxation, relocation emission, and listing generation.

use crate::lexer::{AsmError, SourceSpan};
use crate::parser::{sym_binding_for, DataItem, FixedBranchOp, ParsedModule, RelaxKind, TextItem};
use silt_isa::instr::BranchForm;
use silt_isa::{encode, Instruction};
use silt_obj::{
    RelocKind, Relocation, SectionKind, SiltObject, SourceMapEntry, SymBinding, Symbol,
    FEATURE_ALLOW_UNCHECKED, FEATURE_SAFE_CAP,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct ListingLine {
    pub offset: usize,
    pub bytes: Vec<u8>,
    pub text: String,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct AssembledModule {
    pub object: SiltObject,
    pub listing: Vec<ListingLine>,
}

/// Assembles a `ParsedModule` with monotonic branch relaxation into a `SiltObject` + listing.
///
/// Termination guarantee:
/// Each relaxable instruction width transitions strictly monotonically (`W16 -> W32 -> W48`).
/// With `K` relaxable instructions, at most `2 * K` widenings can occur before reaching a fixed
/// point or failing explicitly if a forced narrow branch overflows.
pub fn assemble_parsed(mut module: ParsedModule) -> Result<AssembledModule, AsmError> {
    let extern_set: HashSet<String> = module.externs.iter().cloned().collect();
    let global_set: HashSet<String> = module.globals.iter().cloned().collect();

    // Build data & rodata byte buffers and track symbol offsets/relocs
    let (rodata, mut ro_syms, mut ro_relocs) = pack_data_section(SectionKind::Rodata, &module.rodata, &module.globals);
    let (data, mut rw_syms, mut rw_relocs) = pack_data_section(SectionKind::Data, &module.data, &module.globals);

    // Pre-initialize external/cross-section relaxables to Medium/Long so they never need shrinking.
    let mut local_text_labels: HashSet<String> = HashSet::new();
    for item in &module.text {
        if let TextItem::Label(l) = item {
            local_text_labels.insert(l.clone());
        }
    }

    for item in &mut module.text {
        if let TextItem::RelaxableSym { kind, form, forced_form, target, .. } = item {
            let is_local_text = local_text_labels.contains(target) && !extern_set.contains(target);
            if !is_local_text && !*forced_form {
                *form = match kind {
                    RelaxKind::Branch | RelaxKind::BranchCond(_) => BranchForm::Long,
                    RelaxKind::Call | RelaxKind::Tail | RelaxKind::Adr(_) => BranchForm::Long,
                };
            }
        }
    }

    let max_iters = module.text.len().saturating_mul(2).saturating_add(4);
    let mut label_offsets: HashMap<String, usize> = HashMap::new();

    for iter in 0..=max_iters {
        label_offsets.clear();
        let mut pc = 0usize;
        for item in &module.text {
            match item {
                TextItem::Label(name) => {
                    if label_offsets.insert(name.clone(), pc).is_some() {
                        return Err(AsmError {
                            span: SourceSpan { file: module.module_name.clone(), line: 1, col: 1 },
                            message: format!("duplicate label `{name}`"),
                        });
                    }
                }
                TextItem::FixedInstr { instr, .. } => pc += instr.byte_len(),
                TextItem::RawBytes { bytes, .. } => pc += bytes.len(),
                TextItem::RelaxableSym { kind, form, .. } => pc += relax_byte_len(kind, *form),
                TextItem::FixedBranchSym { .. } => pc += 4,
                TextItem::Movi32Sym { .. } => pc += 6,
            }
        }

        let mut changed = false;
        let mut cur_pc = 0usize;
        for item in &mut module.text {
            match item {
                TextItem::Label(_) => {}
                TextItem::FixedInstr { instr, .. } => cur_pc += instr.byte_len(),
                TextItem::RawBytes { bytes, .. } => cur_pc += bytes.len(),
                TextItem::FixedBranchSym { .. } => cur_pc += 4,
                TextItem::Movi32Sym { .. } => cur_pc += 6,
                TextItem::RelaxableSym { kind, form, forced_form, target, addend, span } => {
                    let len = relax_byte_len(kind, *form);
                    if let Some(&target_off) = label_offsets.get(target) {
                        let delta = (target_off as i64) + *addend - (cur_pc as i64);
                        if !fits_relax(kind, *form, delta) {
                            if *forced_form {
                                return Err(AsmError {
                                    span: span.clone(),
                                    message: format!(
                                        "forced {:?} branch to `{target}` out of range (delta={delta} bytes)",
                                        form
                                    ),
                                });
                            }
                            let next = widen_form(kind, *form).ok_or_else(|| AsmError {
                                span: span.clone(),
                                message: format!("branch to `{target}` exceeds 48-bit range"),
                            })?;
                            *form = next;
                            changed = true;
                        }
                    }
                    cur_pc += len;
                }
            }
        }

        if !changed {
            break;
        }
        if iter == max_iters {
            return Err(AsmError {
                span: SourceSpan { file: module.module_name.clone(), line: 1, col: 1 },
                message: "relaxation failed to converge within iteration bound".into(),
            });
        }
    }

    // Emit final .text bytes, relocs, and listing
    let mut text_bytes = Vec::new();
    let mut text_relocs = Vec::new();
    let mut srcmap = Vec::new();
    let mut listing = Vec::new();

    for item in &module.text {
        let cur_pc = text_bytes.len();
        match item {
            TextItem::Label(_) => {}
            TextItem::FixedInstr { instr, span } => {
                let enc = encode(instr).map_err(|e| AsmError { span: span.clone(), message: e.to_string() })?;
                srcmap.push(SourceMapEntry {
                    code_offset: cur_pc as u32,
                    file: span.file.clone(),
                    line: span.line,
                    col: span.col,
                });
                listing.push(ListingLine {
                    offset: cur_pc,
                    bytes: enc.bytes.clone(),
                    text: instr.to_string(),
                    span: span.clone(),
                });
                text_bytes.extend_from_slice(enc.as_slice());
            }
            TextItem::RawBytes { bytes, span } => {
                srcmap.push(SourceMapEntry {
                    code_offset: cur_pc as u32,
                    file: span.file.clone(),
                    line: span.line,
                    col: span.col,
                });
                listing.push(ListingLine {
                    offset: cur_pc,
                    bytes: bytes.clone(),
                    text: format!("@bits({})", bytes.len() * 8),
                    span: span.clone(),
                });
                text_bytes.extend_from_slice(bytes);
            }
            TextItem::FixedBranchSym { instr_template, target, addend, span } => {
                let is_local = label_offsets.contains_key(target) && !extern_set.contains(target);
                let delta = if is_local {
                    (label_offsets[target] as i64) + *addend - (cur_pc as i64)
                } else {
                    text_relocs.push(Relocation {
                        section: SectionKind::Text,
                        offset: cur_pc as u64,
                        kind: RelocKind::PcRel32M,
                        symbol: target.clone(),
                        addend: *addend,
                    });
                    0
                };
                let instr = match instr_template {
                    FixedBranchOp::Cbz(rt) => Instruction::Cbz { rt: *rt, offset_bytes: delta as i32 },
                    FixedBranchOp::Cbnz(rt) => Instruction::Cbnz { rt: *rt, offset_bytes: delta as i32 },
                };
                let enc = encode(&instr).map_err(|e| AsmError { span: span.clone(), message: e.to_string() })?;
                srcmap.push(SourceMapEntry {
                    code_offset: cur_pc as u32,
                    file: span.file.clone(),
                    line: span.line,
                    col: span.col,
                });
                listing.push(ListingLine {
                    offset: cur_pc,
                    bytes: enc.bytes.clone(),
                    text: instr.to_string(),
                    span: span.clone(),
                });
                text_bytes.extend_from_slice(enc.as_slice());
            }
            TextItem::Movi32Sym { rd, target, span } => {
                let instr = Instruction::Movi32 { rd: *rd, sext: false, imm32: 0 };
                let enc = encode(&instr).map_err(|e| AsmError { span: span.clone(), message: e.to_string() })?;
                text_relocs.push(Relocation {
                    section: SectionKind::Text,
                    offset: (cur_pc + 2) as u64,
                    kind: RelocKind::Abs32,
                    symbol: target.clone(),
                    addend: 0,
                });
                srcmap.push(SourceMapEntry {
                    code_offset: cur_pc as u32,
                    file: span.file.clone(),
                    line: span.line,
                    col: span.col,
                });
                listing.push(ListingLine {
                    offset: cur_pc,
                    bytes: enc.bytes.clone(),
                    text: format!("movi32 {rd}, {target}"),
                    span: span.clone(),
                });
                text_bytes.extend_from_slice(enc.as_slice());
            }
            TextItem::RelaxableSym { kind, form, target, addend, span, .. } => {
                let is_local_text = label_offsets.contains_key(target) && !extern_set.contains(target);
                let delta = if is_local_text {
                    (label_offsets[target] as i64) + *addend - (cur_pc as i64)
                } else {
                    let rkind = match form {
                        BranchForm::Short => RelocKind::PcRel16,
                        BranchForm::Medium => RelocKind::PcRel32M,
                        BranchForm::Long => RelocKind::PcRel48L,
                    };
                    text_relocs.push(Relocation {
                        section: SectionKind::Text,
                        offset: cur_pc as u64,
                        kind: rkind,
                        symbol: target.clone(),
                        addend: *addend,
                    });
                    0
                };
                let instr = make_relax_instr(kind, *form, delta);
                let enc = encode(&instr).map_err(|e| AsmError { span: span.clone(), message: e.to_string() })?;
                srcmap.push(SourceMapEntry {
                    code_offset: cur_pc as u32,
                    file: span.file.clone(),
                    line: span.line,
                    col: span.col,
                });
                listing.push(ListingLine {
                    offset: cur_pc,
                    bytes: enc.bytes.clone(),
                    text: instr.to_string(),
                    span: span.clone(),
                });
                text_bytes.extend_from_slice(enc.as_slice());
            }
        }
    }

    let mut symbols = Vec::new();
    for (name, off) in &label_offsets {
        symbols.push(Symbol {
            name: name.clone(),
            section: SectionKind::Text,
            offset: *off as u64,
            binding: sym_binding_for(name, &module.globals),
            size: 0,
        });
    }
    symbols.append(&mut ro_syms);
    symbols.append(&mut rw_syms);
    for (name, off) in &module.bss_labels {
        symbols.push(Symbol {
            name: name.clone(),
            section: SectionKind::Bss,
            offset: *off,
            binding: sym_binding_for(name, &module.globals),
            size: 0,
        });
    }
    for ext in &module.externs {
        if !label_offsets.contains_key(ext) && !symbols.iter().any(|s| &s.name == ext) {
            symbols.push(Symbol {
                name: ext.clone(),
                section: SectionKind::Extern,
                offset: 0,
                binding: SymBinding::Extern,
                size: 0,
            });
        }
    }
    // Also verify every declared .global actually exists
    let defined: HashSet<&str> = symbols
        .iter()
        .filter(|s| s.binding != SymBinding::Extern)
        .map(|s| s.name.as_str())
        .collect();
    for g in &global_set {
        if !defined.contains(g.as_str()) {
            return Err(AsmError {
                span: SourceSpan { file: module.module_name.clone(), line: 1, col: 1 },
                message: format!(".global symbol `{g}` is not defined"),
            });
        }
    }

    let mut relocs = text_relocs;
    relocs.append(&mut ro_relocs);
    relocs.append(&mut rw_relocs);

    let mut features = FEATURE_SAFE_CAP;
    if module.allow_unchecked {
        features |= FEATURE_ALLOW_UNCHECKED;
    }

    Ok(AssembledModule {
        object: SiltObject {
            module_name: module.module_name,
            features,
            text: text_bytes,
            rodata,
            data,
            bss_bytes: module.bss_bytes,
            symbols,
            relocs,
            srcmap,
        },
        listing,
    })
}

fn pack_data_section(
    sec: SectionKind,
    items: &[DataItem],
    globals: &[String],
) -> (Vec<u8>, Vec<Symbol>, Vec<Relocation>) {
    let mut bytes = Vec::new();
    let mut syms = Vec::new();
    let mut relocs = Vec::new();

    for item in items {
        match item {
            DataItem::Label(name) => syms.push(Symbol {
                name: name.clone(),
                section: sec,
                offset: bytes.len() as u64,
                binding: sym_binding_for(name, globals),
                size: 0,
            }),
            DataItem::Bytes(b) => bytes.extend_from_slice(b),
            DataItem::ZeroBytes(n) => bytes.resize(bytes.len() + *n, 0),
            DataItem::AlignBytes(a) => {
                if *a > 1 {
                    let rem = bytes.len() % *a;
                    if rem != 0 {
                        bytes.resize(bytes.len() + (*a - rem), 0);
                    }
                }
            }
            DataItem::SymAbs64 { symbol, addend } => {
                relocs.push(Relocation {
                    section: sec,
                    offset: bytes.len() as u64,
                    kind: RelocKind::Abs64,
                    symbol: symbol.clone(),
                    addend: *addend,
                });
                bytes.extend_from_slice(&[0u8; 8]);
            }
            DataItem::SymAbs32 { symbol, addend } => {
                relocs.push(Relocation {
                    section: sec,
                    offset: bytes.len() as u64,
                    kind: RelocKind::Abs32,
                    symbol: symbol.clone(),
                    addend: *addend,
                });
                bytes.extend_from_slice(&[0u8; 4]);
            }
        }
    }
    (bytes, syms, relocs)
}

fn relax_byte_len(kind: &RelaxKind, form: BranchForm) -> usize {
    match (kind, form) {
        (RelaxKind::Branch | RelaxKind::BranchCond(_), BranchForm::Short) => 2,
        (_, BranchForm::Medium) | (RelaxKind::Call | RelaxKind::Tail | RelaxKind::Adr(_), BranchForm::Short) => 4,
        (_, BranchForm::Long) => 6,
    }
}

fn fits_relax(kind: &RelaxKind, form: BranchForm, delta: i64) -> bool {
    if matches!(kind, RelaxKind::Adr(_)) {
        return match form {
            BranchForm::Short => false,
            BranchForm::Medium => (-(1 << 18)..=(1 << 18) - 1).contains(&delta),
            BranchForm::Long => (i32::MIN as i64..=i32::MAX as i64).contains(&delta),
        };
    }
    if delta & 1 != 0 {
        return false;
    }
    let parcel = delta >> 1;
    match (kind, form) {
        (RelaxKind::Branch, BranchForm::Short) => (-512..=511).contains(&parcel),
        (RelaxKind::BranchCond(_), BranchForm::Short) => (-32..=31).contains(&parcel),
        (RelaxKind::Branch | RelaxKind::Call | RelaxKind::Tail, BranchForm::Medium) => {
            (-(1 << 23)..=(1 << 23) - 1).contains(&parcel)
        }
        (RelaxKind::BranchCond(_), BranchForm::Medium) => {
            (-(1 << 19)..=(1 << 19) - 1).contains(&parcel)
        }
        (RelaxKind::Adr(_), _) => unreachable!(),
        (RelaxKind::Call | RelaxKind::Tail, BranchForm::Short) => false,
        (_, BranchForm::Long) => (i32::MIN as i64..=i32::MAX as i64).contains(&parcel),
    }
}

fn widen_form(kind: &RelaxKind, form: BranchForm) -> Option<BranchForm> {
    match (kind, form) {
        (_, BranchForm::Short) => Some(BranchForm::Medium),
        (_, BranchForm::Medium) => Some(BranchForm::Long),
        (_, BranchForm::Long) => None,
    }
}

fn make_relax_instr(kind: &RelaxKind, form: BranchForm, delta: i64) -> Instruction {
    match (kind, form) {
        (RelaxKind::Branch, BranchForm::Short) => Instruction::BranchS { offset_bytes: delta as i16 },
        (RelaxKind::Branch, BranchForm::Medium) => Instruction::BranchM { offset_bytes: delta as i32 },
        (RelaxKind::Branch, BranchForm::Long) => Instruction::BranchL { offset_bytes: delta as i32 },
        (RelaxKind::BranchCond(c), BranchForm::Short) => {
            Instruction::BranchCondS { cond: *c, offset_bytes: delta as i16 }
        }
        (RelaxKind::BranchCond(c), BranchForm::Medium) => {
            Instruction::BranchCondM { cond: *c, offset_bytes: delta as i32 }
        }
        (RelaxKind::BranchCond(c), BranchForm::Long) => {
            Instruction::BranchCondL { cond: *c, offset_bytes: delta as i32 }
        }
        (RelaxKind::Call, BranchForm::Long) => Instruction::CallL { offset_bytes: delta as i32 },
        (RelaxKind::Call, _) => Instruction::CallM { offset_bytes: delta as i32 },
        (RelaxKind::Tail, BranchForm::Long) => Instruction::TailL { offset_bytes: delta as i32 },
        (RelaxKind::Tail, _) => Instruction::TailM { offset_bytes: delta as i32 },
        (RelaxKind::Adr(rd), BranchForm::Long) => Instruction::AdrL { rd: *rd, offset_bytes: delta as i32 },
        (RelaxKind::Adr(rd), _) => Instruction::AdrM { rd: *rd, offset_bytes: delta as i32 },
    }
}
