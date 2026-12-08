//! Multi-module Silt linker and relocator.

use crate::format::{
    ObjError, RelocKind, Relocation, SectionKind, SiltExecutable, SiltObject, SourceMapEntry,
    SymBinding, Symbol, FEATURE_ALLOW_UNCHECKED, FEATURE_SAFE_CAP, KNOWN_FEATURES_MASK, MAX_BSS_BYTES,
};
use silt_isa::{decode, encode, scan_boundaries, Instruction};
use std::collections::{BTreeMap, HashSet};

/// Layout base addresses for flat linked virtual offsets within a Silt executable.
/// Regions remain logically isolated in the capability VM; these bases define cross-section offsets
/// for `adr.m` / `adr.l` and static data relocations.
pub const TEXT_BASE: u64 = 0x0000_0000;
pub const RODATA_STRIDE_ALIGN: u64 = 16;

#[derive(Debug, Clone)]
struct ModulePlacement {
    text_base: u64,
    rodata_base: u64,
    data_base: u64,
    bss_base: u64,
}

fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        v
    } else {
        (v + align - 1) & !(align - 1)
    }
}

/// Links one or more `.slto` objects into a verified `SiltExecutable`.
pub fn link_objects(objects: &[SiltObject], entry_symbol: &str) -> Result<SiltExecutable, ObjError> {
    if objects.is_empty() {
        return Err(ObjError::Malformed("cannot link zero objects".into()));
    }

    let mut features = FEATURE_SAFE_CAP;
    let mut text = Vec::new();
    let mut rodata = Vec::new();
    let mut data = Vec::new();
    let mut bss_bytes: u64 = 0;
    let mut placements = Vec::with_capacity(objects.len());

    // Pass 1: concatenate sections with 16-byte alignment between modules.
    for obj in objects {
        if (obj.features & !KNOWN_FEATURES_MASK) != 0 {
            return Err(ObjError::UnsupportedFeatures(obj.features));
        }
        if (obj.features & FEATURE_ALLOW_UNCHECKED) != 0 {
            features |= FEATURE_ALLOW_UNCHECKED;
        }
        while text.len() % 2 != 0 {
            text.push(0);
        }
        let text_base = text.len() as u64;
        text.extend_from_slice(&obj.text);

        while rodata.len() % (RODATA_STRIDE_ALIGN as usize) != 0 {
            rodata.push(0);
        }
        let rodata_base = rodata.len() as u64;
        rodata.extend_from_slice(&obj.rodata);

        while data.len() % 16 != 0 {
            data.push(0);
        }
        let data_base = data.len() as u64;
        data.extend_from_slice(&obj.data);

        bss_bytes = align_up(bss_bytes, 16);
        let bss_base = bss_bytes;
        bss_bytes = bss_bytes
            .checked_add(obj.bss_bytes)
            .ok_or_else(|| ObjError::Malformed("bss size overflow".into()))?;

        placements.push(ModulePlacement { text_base, rodata_base, data_base, bss_base });
    }
    if bss_bytes > MAX_BSS_BYTES {
        return Err(ObjError::Malformed(format!(
            "linked .bss size {bss_bytes} exceeds the {MAX_BSS_BYTES} byte limit"
        )));
    }

    // Section virtual offsets in unified address space:
    // [0 .. text_end) = .text, aligned to 4096 -> .rodata, aligned -> .data, aligned -> .bss
    let text_vbase = TEXT_BASE;
    let rodata_vbase = align_up(text.len() as u64, 4096);
    let data_vbase = align_up(rodata_vbase + (rodata.len() as u64), 4096);
    let bss_vbase = align_up(data_vbase + (data.len() as u64), 4096);

    let mut global_syms: BTreeMap<String, (SectionKind, u64, u64)> = BTreeMap::new();
    let mut all_syms = Vec::new();
    let mut srcmap = Vec::new();

    // Pass 2: collect global symbols & build module local symbol maps.
    let mut local_maps: Vec<BTreeMap<String, (SectionKind, u64)>> = Vec::with_capacity(objects.len());
    for (idx, obj) in objects.iter().enumerate() {
        let p = &placements[idx];
        let mut lmap = BTreeMap::new();

        for sm in &obj.srcmap {
            srcmap.push(SourceMapEntry {
                code_offset: sm.code_offset + (p.text_base as u32),
                file: sm.file.clone(),
                line: sm.line,
                col: sm.col,
            });
        }

        for sym in &obj.symbols {
            if sym.binding == SymBinding::Extern {
                continue;
            }
            let sec_local_off = match sym.section {
                SectionKind::Text => p.text_base + sym.offset,
                SectionKind::Rodata => p.rodata_base + sym.offset,
                SectionKind::Data => p.data_base + sym.offset,
                SectionKind::Bss => p.bss_base + sym.offset,
                SectionKind::Extern => continue,
            };
            lmap.insert(sym.name.clone(), (sym.section, sec_local_off));
            if sym.binding == SymBinding::Global {
                if global_syms.contains_key(&sym.name) {
                    return Err(ObjError::DuplicateSymbol(sym.name.clone()));
                }
                global_syms.insert(sym.name.clone(), (sym.section, sec_local_off, sym.size));
            }
            all_syms.push(Symbol {
                name: sym.name.clone(),
                section: sym.section,
                offset: sec_local_off,
                binding: sym.binding,
                size: sym.size,
            });
        }
        local_maps.push(lmap);
    }

    let text_boundaries: HashSet<usize> = scan_boundaries(&text)
        .map_err(|e| ObjError::IsaError(e.to_string()))?
        .into_iter()
        .collect();

    let vaddr_of = |sec: SectionKind, off: u64| -> u64 {
        match sec {
            SectionKind::Text => text_vbase + off,
            SectionKind::Rodata => rodata_vbase + off,
            SectionKind::Data => data_vbase + off,
            SectionKind::Bss => bss_vbase + off,
            SectionKind::Extern => 0,
        }
    };

    // Pass 3: check relocations for overlaps and patch them.
    let mut patched_ranges: Vec<(SectionKind, u64, u64)> = Vec::new();

    for (idx, obj) in objects.iter().enumerate() {
        let p = &placements[idx];
        let lmap = &local_maps[idx];

        for rel in &obj.relocs {
            let site_sec_off = match rel.section {
                SectionKind::Text => p.text_base + rel.offset,
                SectionKind::Rodata => p.rodata_base + rel.offset,
                SectionKind::Data => p.data_base + rel.offset,
                _ => return Err(ObjError::Malformed("relocation in non-patchable section".into())),
            };
            let patch_len = rel.kind.patch_byte_len() as u64;
            let site_end = site_sec_off + patch_len;

            for &(prev_sec, prev_start, prev_end) in &patched_ranges {
                if prev_sec == rel.section && site_sec_off < prev_end && prev_start < site_end {
                    return Err(ObjError::RelocOverlapping {
                        offset_a: prev_start,
                        offset_b: site_sec_off,
                    });
                }
            }
            patched_ranges.push((rel.section, site_sec_off, site_end));

            let (target_sec, target_off) = if let Some(&(sec, off)) = lmap.get(&rel.symbol) {
                (sec, off)
            } else if let Some(&(sec, off, _)) = global_syms.get(&rel.symbol) {
                (sec, off)
            } else {
                return Err(ObjError::UnresolvedSymbol(rel.symbol.clone()));
            };

            let target_vaddr = (vaddr_of(target_sec, target_off) as i128) + (rel.addend as i128);
            if target_sec == SectionKind::Text {
                if target_vaddr < 0 || (target_vaddr as usize) >= text.len() {
                    return Err(ObjError::OutOfCodeBounds {
                        source_pc: site_sec_off as usize,
                        target_pc: target_vaddr as i64,
                    });
                }
                if !text_boundaries.contains(&(target_vaddr as usize)) {
                    return Err(ObjError::InteriorTarget {
                        source_pc: site_sec_off as usize,
                        target_pc: target_vaddr as i64,
                    });
                }
            }

            let site_vaddr = vaddr_of(rel.section, site_sec_off) as i128;
            let rel_delta = (target_vaddr - site_vaddr) as i64;

            apply_relocation(
                rel,
                site_sec_off as usize,
                rel_delta,
                target_vaddr as u64,
                match rel.section {
                    SectionKind::Text => &mut text,
                    SectionKind::Rodata => &mut rodata,
                    SectionKind::Data => &mut data,
                    _ => unreachable!(),
                },
            )?;
        }
    }

    let &(entry_sec, entry_off, _) = global_syms
        .get(entry_symbol)
        .ok_or_else(|| ObjError::UnresolvedSymbol(entry_symbol.to_string()))?;
    if entry_sec != SectionKind::Text {
        return Err(ObjError::Malformed(format!("entry symbol `{entry_symbol}` is not in .text")));
    }
    if !text_boundaries.contains(&(entry_off as usize)) {
        return Err(ObjError::InteriorTarget { source_pc: 0, target_pc: entry_off as i64 });
    }

    let payload_sha256 =
        SiltExecutable::compute_digest(&text, &rodata, &data, bss_bytes, entry_off, features);

    Ok(SiltExecutable {
        features,
        entry_offset: entry_off,
        text,
        rodata,
        data,
        bss_bytes,
        symbols: all_syms,
        srcmap,
        payload_sha256,
    })
}

fn apply_relocation(
    rel: &Relocation,
    site_off: usize,
    rel_delta: i64,
    abs_val: u64,
    sec_bytes: &mut [u8],
) -> Result<(), ObjError> {
    let need = rel.kind.patch_byte_len();
    if site_off + need > sec_bytes.len() {
        return Err(ObjError::Malformed("relocation patch extends past section end".into()));
    }
    match rel.kind {
        RelocKind::Abs32 => {
            if abs_val > u32::MAX as u64 {
                return Err(ObjError::RelocOutOfRange {
                    symbol: rel.symbol.clone(),
                    offset: abs_val as i64,
                    kind: rel.kind,
                });
            }
            sec_bytes[site_off..site_off + 4].copy_from_slice(&(abs_val as u32).to_le_bytes());
            Ok(())
        }
        RelocKind::Abs64 => {
            sec_bytes[site_off..site_off + 8].copy_from_slice(&abs_val.to_le_bytes());
            Ok(())
        }
        RelocKind::PcRel16 | RelocKind::PcRel32M | RelocKind::PcRel48L => {
            let (instr, ilen) = decode(&sec_bytes[site_off..])
                .map_err(|e| ObjError::IsaError(e.to_string()))?;
            if ilen != need {
                return Err(ObjError::Malformed(format!(
                    "relocation kind {:?} size {need} does not match instruction size {ilen}",
                    rel.kind
                )));
            }
            let patched = match instr {
                Instruction::BranchS { .. } => {
                    let off = i16::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?;
                    Instruction::BranchS { offset_bytes: off }
                }
                Instruction::BranchCondS { cond, .. } => {
                    let off = i16::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?;
                    Instruction::BranchCondS { cond, offset_bytes: off }
                }
                Instruction::BranchM { .. } => Instruction::BranchM {
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::BranchCondM { cond, .. } => Instruction::BranchCondM {
                    cond,
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::CallM { .. } => Instruction::CallM {
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::TailM { .. } => Instruction::TailM {
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::Cbz { rt, .. } => Instruction::Cbz {
                    rt,
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::Cbnz { rt, .. } => Instruction::Cbnz {
                    rt,
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::AdrM { rd, .. } => Instruction::AdrM {
                    rd,
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::BranchL { .. } => Instruction::BranchL {
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::BranchCondL { cond, .. } => Instruction::BranchCondL {
                    cond,
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::CallL { .. } => Instruction::CallL {
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::TailL { .. } => Instruction::TailL {
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                Instruction::AdrL { rd, .. } => Instruction::AdrL {
                    rd,
                    offset_bytes: i32::try_from(rel_delta).map_err(|_| ObjError::RelocOutOfRange {
                        symbol: rel.symbol.clone(),
                        offset: rel_delta,
                        kind: rel.kind,
                    })?,
                },
                other => {
                    return Err(ObjError::Malformed(format!(
                        "relocation {:?} cannot patch instruction `{other}`",
                        rel.kind
                    )));
                }
            };
            let enc = encode(&patched).map_err(|e| match e {
                silt_isa::IsaError::ImmediateOutOfRange { value, .. } => ObjError::RelocOutOfRange {
                    symbol: rel.symbol.clone(),
                    offset: value as i64,
                    kind: rel.kind,
                },
                silt_isa::IsaError::MisalignedOffset { offset_bytes, .. } => {
                    ObjError::RelocMisaligned {
                        symbol: rel.symbol.clone(),
                        offset: offset_bytes as u64,
                    }
                }
                other => ObjError::IsaError(other.to_string()),
            })?;
            sec_bytes[site_off..site_off + ilen].copy_from_slice(enc.as_slice());
            Ok(())
        }
    }
}
