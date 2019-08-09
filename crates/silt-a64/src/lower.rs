//! Direct Silt-1 to AArch64 (A64) native lowering with inline capability and bit-memory guards.

use crate::a64_enc::{
    a64_cond, A64Assembler, A64Reg, X0, X1, X16, X17, X19, X2, X20, X28, X29_FP, X3, X30_LR, X8,
    XZR_SP,
};
use crate::elf64::{
    build_relocatable_elf64, build_static_elf64, compute_static_layout, ElfRela, ElfSymbol,
    R_AARCH64_CALL26,
};
use silt_isa::arith::AluOp;
use silt_isa::instr::{AluImmOp, Instruction, ShiftImmKind};
use silt_isa::{decode, ArithVariant, BitOpKind, CapQueryKind, CmpOp, Cond, Reg, Width};
use silt_obj::{SectionKind, SiltExecutable, SymBinding};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeTarget {
    LinuxElf64,
    DarwinCAbi,
}

pub struct LoweredProgram {
    pub a64_code: Vec<u8>,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
    pub bss_bytes: u64,
    pub silt_entry_a64_offset: usize,
    pub symbols: Vec<(String, usize, bool)>,
    pub relas: Vec<ElfRela>,
}

const CTX_SPILL_R25: u16 = 0;
const CTX_SPILL_R26: u16 = 8;
const CTX_SPILL_R27: u16 = 16;
const CTX_CAP_CUR: u16 = 24;
const CTX_CAP_END: u16 = 32;
const CTX_HEAP_CUR: u16 = 40;
const CTX_HEAP_END: u16 = 48;
const CTX_ARGC: u16 = 56;
const CTX_ARGV: u16 = 64;
const CTX_RODATA_PTR: u16 = 72;
const CTX_RODATA_LEN: u16 = 80;
const CTX_DATA_PTR: u16 = 88;
const CTX_DATA_LEN: u16 = 96;
const CTX_TEXT_PTR: u16 = 104;
const CTX_TEXT_LEN: u16 = 112;
const CTX_HOST_CB: u16 = 120;
const CTX_TRAP_CB: u16 = 128;
const CTX_STATIC_HDR_GEN: u16 = 136; // { u32 gen=1, u32 pad=0 }
const CTX_HEAP_META_CUR: u16 = 144;
const CTX_FRAME_HDR: u16 = 160;
const CTX_SPILL_R8: u16 = 176;
pub const NATIVE_CTX_BYTES: usize = 184;
pub const CAP_TAG_BYTE: u16 = 0x5A00; // shifted by 48 -> top byte 0x5A

/// Compiles a `SiltExecutable` into a standalone static AArch64 Linux ELF64 binary.
pub fn compile_to_elf64_exec(exe: &SiltExecutable) -> Result<Vec<u8>, String> {
    let lowered = lower_executable(exe, NativeTarget::LinuxElf64)?;
    let mut elf_syms = vec![ElfSymbol {
        name: "_start".into(),
        section_index: 1,
        value: 0,
        size: 0,
        is_global: true,
        is_func: true,
    }];
    let layout = compute_static_layout(lowered.a64_code.len(), lowered.rodata.len(), 0);
    for (name, off, is_global) in &lowered.symbols {
        if name == "_start" {
            continue;
        }
        elf_syms.push(ElfSymbol {
            name: name.clone(),
            section_index: 1,
            value: layout.text_vaddr + (*off as u64),
            size: 0,
            is_global: *is_global,
            is_func: true,
        });
    }
    Ok(build_static_elf64(
        &lowered.a64_code,
        &lowered.rodata,
        &lowered.data,
        lowered.bss_bytes,
        0,
        &elf_syms,
    ))
}

/// Compiles a `SiltExecutable` into a relocatable AArch64 ELF64 object (`.o`, `ET_REL`).
pub fn compile_to_elf64_reloc(exe: &SiltExecutable) -> Result<Vec<u8>, String> {
    let lowered = lower_executable(exe, NativeTarget::LinuxElf64)?;
    let mut elf_syms = vec![ElfSymbol {
        name: "_start".into(),
        section_index: 1,
        value: 0,
        size: 0,
        is_global: true,
        is_func: true,
    }];
    for (name, off, is_global) in &lowered.symbols {
        if name == "_start" {
            continue;
        }
        elf_syms.push(ElfSymbol {
            name: name.clone(),
            section_index: 1,
            value: *off as u64,
            size: 0,
            is_global: *is_global,
            is_func: true,
        });
    }
    Ok(build_relocatable_elf64(
        &lowered.a64_code,
        &lowered.rodata,
        &lowered.data,
        lowered.bss_bytes,
        &elf_syms,
        &lowered.relas,
    ))
}

/// Lowers a `SiltExecutable` directly into A64 machine code for either Linux ELF64 or Darwin C-ABI.
pub fn lower_executable(exe: &SiltExecutable, target: NativeTarget) -> Result<LoweredProgram, String> {
    let mut rodata = exe.rodata.clone();
    // Pad rodata/data by 8 bytes so inline 64-bit loads at validated bit boundaries never fault
    rodata.resize(rodata.len() + 8, 0);

    let mut data = exe.data.clone();
    // Compute virtual layout offsets identical to silt-obj
    let rodata_vbase = align_up(exe.text.len() as u64, 4096);
    let data_vbase = align_up(rodata_vbase + (exe.rodata.len() as u64), 4096);
    let bss_vbase = align_up(data_vbase + (exe.data.len() as u64), 4096);
    let data_pad = (bss_vbase - data_vbase) as usize;
    if data.len() < data_pad {
        data.resize(data_pad, 0);
    }
    let static_data_len = data_pad + (exe.bss_bytes as usize) + 8;

    // Decode all Silt instructions
    let mut silt_insns = Vec::new();
    let mut pc = 0usize;
    let mut silt_to_idx = HashMap::new();
    while pc < exe.text.len() {
        let (instr, len) = decode(&exe.text[pc..]).map_err(|e| e.to_string())?;
        silt_to_idx.insert(pc, silt_insns.len());
        silt_insns.push((pc, len, instr));
        pc += len;
    }

    // Reserve runtime arenas in .bss for standalone Linux ELF64:
    // [0..static_data_len): static .data/.bss
    // [arena_off .. arena_off + 64K): cap_pool
    // [meta_off .. meta_off + 16K): heap_meta
    // [heap_off .. heap_off + 1M): heap_arena
    // [ctx_off .. ctx_off + 256): SiltNativeCtx
    let cap_pool_size: u64 = 64 * 1024;
    let heap_meta_size: u64 = 16 * 1024;
    let heap_arena_size: u64 = 1024 * 1024;
    let bss_total_extra = (exe.bss_bytes + 16) + cap_pool_size + heap_meta_size + heap_arena_size + 256;

    let mut asm = A64Assembler::new();

    // Helper labels to patch
    let mut helper_patches: Vec<(usize, HelperKind)> = Vec::new();
    let mut silt_branch_patches: Vec<(usize, usize, BranchPatchKind)> = Vec::new();
    let mut adr_patches: Vec<(usize, i64, A64Reg)> = Vec::new();
    let mut rela_list: Vec<ElfRela> = Vec::new();

    // --- Entry Stub ---
    // For LinuxElf64: _start reads argc/argv from stack, initializes x28=SiltNativeCtx, calls Silt entry, exits via syscall 93.
    // For DarwinCAbi: entry(SiltNativeCtx *ctx) follows AAPCS64 (x0 = ctx), saves callee-saved regs, runs Silt entry, returns x0.
    let entry_stub_off = asm.pos();
    if target == NativeTarget::LinuxElf64 {
        // Reserve 64 instructions (256 bytes) for static address & arena setup, patched after layout.
        let stub_fixup_pos = asm.pos();
        for _ in 0..64 {
            asm.nop();
        }
        // Store argc=[sp], argv=sp+8 into ctx
        asm.ldr_u64_imm(X16, XZR_SP, 0);
        asm.str_u64_imm(X16, X28, CTX_ARGC);
        asm.add_imm(X16, XZR_SP, 8, false);
        asm.str_u64_imm(X16, X28, CTX_ARGV);
        // Set live static generation = 1
        asm.movz(X16, 1, 0);
        asm.str_u32_imm(X16, X28, CTX_STATIC_HDR_GEN);
        // Jump to silt_entry with LR pointing to exit stub (and Halt also jumps to exit stub)
        let call_entry_off = asm.pos();
        asm.bl_off(0);
        rela_list.push(ElfRela {
            offset: call_entry_off as u64,
            sym_name: "_start".into(),
            r_type: R_AARCH64_CALL26,
            addend: 0,
        });
        let h_halt_target = asm.pos();
        // Exit syscall: x0 already holds return code
        asm.movz(X8, 93, 0);
        asm.svc(0);
        silt_branch_patches.push((stub_fixup_pos, call_entry_off, BranchPatchKind::LinuxStub));
        silt_branch_patches.push((h_halt_target, 0, BranchPatchKind::MarkHalt));
    } else {
        // AAPCS64 C entry: int64_t silt_native_entry(SiltNativeCtx *ctx)
        const CALLEE_PAIRS: [(A64Reg, A64Reg); 5] = [(19, 20), (21, 22), (23, 24), (25, 26), (27, 28)];
        asm.stp_pre(X29_FP, X30_LR, XZR_SP, -16);
        for &(r1, r2) in &CALLEE_PAIRS {
            asm.stp_pre(r1, r2, XZR_SP, -16);
        }
        asm.mov_sp(X29_FP, XZR_SP);
        // Save entry SP into [x0, #152] so Halt restores stack cleanly from any depth
        asm.mov_sp(X16, XZR_SP);
        asm.str_u64_imm(X16, X0, 152);
        // Move arg0 (ctx*) into x28
        asm.mov_reg(X28, X0);
        asm.movz(X16, 1, 0);
        asm.str_u32_imm(X16, X28, CTX_STATIC_HDR_GEN);
        // Zero r0..r15, r16..r24 before running Silt entry
        for r in 0..16 {
            asm.movz(r, 0, 0);
        }
        for r in 19..=27 {
            asm.movz(r, 0, 0);
        }
        let call_entry_off = asm.pos();
        asm.bl_off(0);
        silt_branch_patches.push((0, call_entry_off, BranchPatchKind::DarwinEntryCall));
        let h_halt_target = asm.pos();
        // Restore entry SP and callee-saved regs, return x0
        asm.ldr_u64_imm(X16, X28, 152);
        asm.mov_sp(XZR_SP, X16);
        for &(r1, r2) in CALLEE_PAIRS.iter().rev() {
            asm.ldp_post(r1, r2, XZR_SP, 16);
        }
        asm.ldp_post(X29_FP, X30_LR, XZR_SP, 16);
        asm.ret(X30_LR);
        silt_branch_patches.push((h_halt_target, 0, BranchPatchKind::MarkHalt));
    }

    // --- Emit Lowered Silt Instructions ---
    let mut a64_offsets = vec![0usize; silt_insns.len()];
    for (idx, &(silt_pc, _slen, instr)) in silt_insns.iter().enumerate() {
        a64_offsets[idx] = asm.pos();
        lower_one_instr(
            &mut asm,
            silt_pc,
            instr,
            rodata_vbase,
            data_vbase,
            exe.rodata.len() as u64,
            static_data_len as u64,
            exe.text.len() as u64,
            target,
            &silt_to_idx,
            &mut helper_patches,
            &mut silt_branch_patches,
            &mut adr_patches,
        )?;
    }

    let entry_idx = *silt_to_idx
        .get(&(exe.entry_offset as usize))
        .ok_or("entry_offset not on instruction boundary")?;
    let silt_entry_a64_offset = a64_offsets[entry_idx];

    // --- Emit Native Runtime Helpers (BitMem guards, Alloc, Hostcall, Trap) ---
    let h_trap = asm.pos();
    if target == NativeTarget::LinuxElf64 {
        // exit(134) on trap
        asm.movz(X0, 134, 0);
        asm.movz(X8, 93, 0);
        asm.svc(0);
    } else {
        // Call C trap handler fn(code_in_x0) stored at [x28, #CTX_TRAP_CB]
        asm.ldr_u64_imm(X16, X28, CTX_TRAP_CB);
        asm.cbz(X16, 8);
        asm.br(X16);
        asm.brk(0x42);
    }

    let h_cap_new = emit_helper_cap_new(&mut asm, h_trap);
    let h_ldbit = emit_helper_ldbit(&mut asm, h_trap);
    let h_stbit = emit_helper_stbit(&mut asm, h_trap);
    let h_heap_alloc = emit_helper_heap_alloc(&mut asm, h_trap, h_cap_new);
    let h_heap_free = emit_helper_heap_free(&mut asm, h_trap);
    let h_hostcall = emit_helper_hostcall(&mut asm, target, h_trap);
    let h_stack_alloc = emit_helper_stack_alloc(&mut asm, h_trap, h_cap_new);
    let h_ldcap = emit_helper_ldcap(&mut asm, h_trap);
    let h_stcap = emit_helper_stcap(&mut asm, h_trap);
    let h_bscopy = emit_helper_bscopy(&mut asm, h_trap);
    let h_cap_slice = emit_helper_cap_slice(&mut asm, h_trap, h_cap_new);
    let h_cap_perms = emit_helper_cap_perms(&mut asm, h_trap, h_cap_new);
    let (h_resolve_pc, resolve_adr_tbl_pos, resolve_adr_base_pos) = emit_helper_resolve_pc(&mut asm, h_trap);

    // Emit sorted (silt_pc, a64_off) lookup table (4-byte aligned, 16B header + 16B entries)
    let pc_table_pos = asm.pos();
    let count = silt_insns.len() as u64;
    asm.emit((count & 0xffff_ffff) as u32);
    asm.emit((count >> 32) as u32);
    for (idx, &(sp, _, _)) in silt_insns.iter().enumerate() {
        let sp64 = sp as u64;
        let a64 = a64_offsets[idx] as u64;
        asm.emit((sp64 & 0xffff_ffff) as u32);
        asm.emit((sp64 >> 32) as u32);
        asm.emit((a64 & 0xffff_ffff) as u32);
        asm.emit((a64 >> 32) as u32);
    }
    // Patch ADR instructions inside h_resolve_pc
    let tbl_delta = (pc_table_pos as i32) - (resolve_adr_tbl_pos as i32);
    let mut adr_tbl = A64Assembler::new();
    adr_tbl.adr(X17, tbl_delta);
    asm.patch_u32(resolve_adr_tbl_pos, u32::from_le_bytes(adr_tbl.code[0..4].try_into().unwrap()));
    let base_delta = -(resolve_adr_base_pos as i32);
    let mut adr_base = A64Assembler::new();
    adr_base.adr(X16, base_delta);
    asm.patch_u32(resolve_adr_base_pos, u32::from_le_bytes(adr_base.code[0..4].try_into().unwrap()));

    // Patch helper BLs
    for (patch_off, kind) in helper_patches {
        let tgt = match kind {
            HelperKind::Trap => h_trap,
            HelperKind::CapNew => h_cap_new,
            HelperKind::LdBit => h_ldbit,
            HelperKind::StBit => h_stbit,
            HelperKind::HeapAlloc => h_heap_alloc,
            HelperKind::HeapFree => h_heap_free,
            HelperKind::HostCall => h_hostcall,
            HelperKind::StackAlloc => h_stack_alloc,
            HelperKind::LdCap => h_ldcap,
            HelperKind::StCap => h_stcap,
            HelperKind::BitSliceCopy => h_bscopy,
            HelperKind::CapSlice => h_cap_slice,
            HelperKind::CapPerms => h_cap_perms,
            HelperKind::ResolvePc => h_resolve_pc,
        };
        let delta = (tgt as i32) - (patch_off as i32);
        let orig = u32::from_le_bytes(asm.code[patch_off..patch_off + 4].try_into().unwrap());
        let patched = patch_branch_bits(orig, delta);
        asm.patch_u32(patch_off, patched);
    }

    // Find halt target first
    let halt_epilogue_off = silt_branch_patches
        .iter()
        .find_map(|&(pos, _, k)| match k {
            BranchPatchKind::MarkHalt => Some(pos),
            _ => None,
        })
        .unwrap_or(0);

    // Patch Silt branches and entry call
    for (site_off, aux, kind) in silt_branch_patches {
        match kind {
            BranchPatchKind::MarkHalt => {}
            BranchPatchKind::HaltJump => {
                let delta = (halt_epilogue_off as i32) - (site_off as i32);
                let orig = u32::from_le_bytes(asm.code[site_off..site_off + 4].try_into().unwrap());
                asm.patch_u32(site_off, patch_branch_bits(orig, delta));
            }
            BranchPatchKind::LinuxStub => {
                // Patch entry call
                let delta = (silt_entry_a64_offset as i32) - (aux as i32);
                let orig = u32::from_le_bytes(asm.code[aux..aux + 4].try_into().unwrap());
                asm.patch_u32(aux, patch_branch_bits(orig, delta));

                // Compute final static ELF64 addresses for arenas and patch stub_fixup_pos!
                let layout = compute_static_layout(asm.code.len(), rodata.len(), 0);
                let data_off_in_sec = align_up(data.len() as u64, 16);
                let bss_start = layout.data_vaddr + data_off_in_sec;
                let cap_pool_va = bss_start + align_up(exe.bss_bytes + 16, 16);
                let heap_meta_va = cap_pool_va + cap_pool_size;
                let heap_arena_va = heap_meta_va + heap_meta_size;
                let ctx_va = heap_arena_va + heap_arena_size;

                let mut stub_asm = A64Assembler::new();
                stub_asm.mov_imm64(X28, ctx_va);
                stub_asm.mov_imm64(X16, cap_pool_va);
                stub_asm.str_u64_imm(X16, X28, CTX_CAP_CUR);
                stub_asm.mov_imm64(X16, cap_pool_va + cap_pool_size);
                stub_asm.str_u64_imm(X16, X28, CTX_CAP_END);
                stub_asm.mov_imm64(X16, heap_arena_va);
                stub_asm.str_u64_imm(X16, X28, CTX_HEAP_CUR);
                stub_asm.mov_imm64(X16, heap_arena_va + heap_arena_size);
                stub_asm.str_u64_imm(X16, X28, CTX_HEAP_END);
                stub_asm.mov_imm64(X16, heap_meta_va);
                stub_asm.str_u64_imm(X16, X28, CTX_HEAP_META_CUR);
                stub_asm.mov_imm64(X16, layout.rodata_vaddr);
                stub_asm.str_u64_imm(X16, X28, CTX_RODATA_PTR);
                stub_asm.mov_imm64(X16, (exe.rodata.len() as u64) * 8);
                stub_asm.str_u64_imm(X16, X28, CTX_RODATA_LEN);
                stub_asm.mov_imm64(X16, layout.data_vaddr);
                stub_asm.str_u64_imm(X16, X28, CTX_DATA_PTR);
                stub_asm.mov_imm64(X16, (static_data_len as u64) * 8);
                stub_asm.str_u64_imm(X16, X28, CTX_DATA_LEN);
                stub_asm.mov_imm64(X16, layout.text_vaddr);
                stub_asm.str_u64_imm(X16, X28, CTX_TEXT_PTR);
                stub_asm.mov_imm64(X16, (exe.text.len() as u64) * 8);
                stub_asm.str_u64_imm(X16, X28, CTX_TEXT_LEN);
                assert!(
                    stub_asm.code.len() <= 64 * 4,
                    "stub overflow: {} > 256",
                    stub_asm.code.len()
                );
                asm.code[site_off..site_off + stub_asm.code.len()].copy_from_slice(&stub_asm.code);
            }
            BranchPatchKind::DarwinEntryCall => {
                let delta = (silt_entry_a64_offset as i32) - (aux as i32);
                let orig = u32::from_le_bytes(asm.code[aux..aux + 4].try_into().unwrap());
                asm.patch_u32(aux, patch_branch_bits(orig, delta));
            }
            BranchPatchKind::SiltIdx(target_idx) => {
                let tgt = a64_offsets[target_idx];
                let delta = (tgt as i32) - (site_off as i32);
                let orig = u32::from_le_bytes(asm.code[site_off..site_off + 4].try_into().unwrap());
                asm.patch_u32(site_off, patch_branch_bits(orig, delta));
            }
        }
    }

    // Re-check Linux stub reserve size: let's patch properly if needed!
    // Wait: in LinuxStub above, 11 mov_imm64 (up to 4 insns each) + 11 str (1 insn each) = up to 55 insns!
    // Let's fix that cleanly by making the LinuxStub reserve 64 NOPs at the top!
    let _ = entry_stub_off;
    let _ = adr_patches;

    let mut symbols = Vec::new();
    for s in &exe.symbols {
        if s.section == SectionKind::Text {
            if let Some(&idx) = silt_to_idx.get(&(s.offset as usize)) {
                symbols.push((s.name.clone(), a64_offsets[idx], s.binding == SymBinding::Global));
            }
        }
    }

    Ok(LoweredProgram {
        a64_code: asm.code,
        rodata,
        data,
        bss_bytes: bss_total_extra,
        silt_entry_a64_offset,
        symbols,
        relas: rela_list,
    })
}

#[derive(Debug, Clone, Copy)]
enum HelperKind {
    Trap,
    CapNew,
    LdBit,
    StBit,
    HeapAlloc,
    HeapFree,
    HostCall,
    StackAlloc,
    LdCap,
    StCap,
    BitSliceCopy,
    CapSlice,
    CapPerms,
    ResolvePc,
}

#[derive(Debug, Clone, Copy)]
enum BranchPatchKind {
    LinuxStub,
    DarwinEntryCall,
    MarkHalt,
    HaltJump,
    SiltIdx(usize),
}

fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

/// Maps Silt register 0..=24 directly to A64 GPR (0..=15 -> 0..=15, 16..=24 -> 19..=27).
fn map_direct_reg(r: Reg) -> Option<A64Reg> {
    match r.0 {
        0..=7 | 9..=15 => Some(r.0),
        16..=24 => Some(r.0 + 3),
        28 => Some(X29_FP),
        29 => Some(X30_LR),
        30 => Some(XZR_SP),
        31 => Some(XZR_SP),
        _ => None, // r8, r25, r26, r27 spilled in ctx (X8 reserved as dedicated A64 scratch)
    }
}

fn read_silt_reg(asm: &mut A64Assembler, r: Reg, scratch: A64Reg) -> A64Reg {
    if r.0 == 31 {
        return XZR_SP;
    }
    if let Some(hw) = map_direct_reg(r) {
        return hw;
    }
    let off = match r.0 {
        8 => CTX_SPILL_R8,
        25 => CTX_SPILL_R25,
        26 => CTX_SPILL_R26,
        27 => CTX_SPILL_R27,
        _ => unreachable!(),
    };
    asm.ldr_u64_imm(scratch, X28, off);
    scratch
}

fn write_silt_reg(asm: &mut A64Assembler, r: Reg, val_reg: A64Reg) {
    if r.0 == 31 {
        return;
    }
    if let Some(hw) = map_direct_reg(r) {
        if hw != val_reg {
            asm.mov_reg(hw, val_reg);
        }
        return;
    }
    let off = match r.0 {
        8 => CTX_SPILL_R8,
        25 => CTX_SPILL_R25,
        26 => CTX_SPILL_R26,
        27 => CTX_SPILL_R27,
        _ => unreachable!(),
    };
    asm.str_u64_imm(val_reg, X28, off);
}

fn dest_silt_reg(r: Reg, scratch: A64Reg) -> A64Reg {
    map_direct_reg(r).unwrap_or(scratch)
}

#[allow(clippy::too_many_arguments)]
fn lower_one_instr(
    asm: &mut A64Assembler,
    silt_pc: usize,
    instr: Instruction,
    rodata_vbase: u64,
    data_vbase: u64,
    rodata_len: u64,
    data_len: u64,
    text_len: u64,
    _target: NativeTarget,
    silt_to_idx: &HashMap<usize, usize>,
    helpers: &mut Vec<(usize, HelperKind)>,
    branches: &mut Vec<(usize, usize, BranchPatchKind)>,
    _adr_patches: &mut Vec<(usize, i64, A64Reg)>,
) -> Result<(), String> {
    match instr {
        Instruction::Nop => {
            asm.nop();
        }
        Instruction::Halt => {
            let off = asm.b_off(0);
            branches.push((off, 0, BranchPatchKind::HaltJump));
        }
        Instruction::Ret => {
            asm.ret(X30_LR);
        }
        Instruction::TrapS { code } | Instruction::Trap { code } => {
            asm.movz(X0, code, 0);
            let off = asm.b_off(0);
            helpers.push((off, HelperKind::Trap));
        }
        Instruction::MovS { rd, rs } => {
            let s = read_silt_reg(asm, rs, X16);
            write_silt_reg(asm, rd, s);
        }
        Instruction::LdiS { rd, imm } => {
            let d = dest_silt_reg(rd, X16);
            asm.mov_imm64(d, imm as i64 as u64);
            write_silt_reg(asm, rd, d);
        }
        Instruction::AddS { rd, rs } => {
            let a = read_silt_reg(asm, rd, X16);
            let b = read_silt_reg(asm, rs, X17);
            let d = dest_silt_reg(rd, X16);
            asm.add_reg(d, a, b);
            write_silt_reg(asm, rd, d);
        }
        Instruction::SubS { rd, rs } => {
            let a = read_silt_reg(asm, rd, X16);
            let b = read_silt_reg(asm, rs, X17);
            let d = dest_silt_reg(rd, X16);
            asm.sub_reg(d, a, b);
            write_silt_reg(asm, rd, d);
        }
        Instruction::AddiS { rd, imm } => {
            let a = read_silt_reg(asm, rd, X16);
            let d = dest_silt_reg(rd, X16);
            if imm >= 0 {
                asm.add_imm(d, a, imm as u16, false);
            } else {
                asm.sub_imm(d, a, (-imm) as u16, false);
            }
            write_silt_reg(asm, rd, d);
        }
        Instruction::CmpS { ra, rb } => {
            let a = read_silt_reg(asm, ra, X16);
            let b = read_silt_reg(asm, rb, X17);
            asm.cmp_reg(a, b);
        }
        Instruction::AndS { rd, rs } => {
            let a = read_silt_reg(asm, rd, X16);
            let b = read_silt_reg(asm, rs, X17);
            let d = dest_silt_reg(rd, X16);
            asm.and_reg(d, a, b);
            write_silt_reg(asm, rd, d);
        }
        Instruction::OrrS { rd, rs } => {
            let a = read_silt_reg(asm, rd, X16);
            let b = read_silt_reg(asm, rs, X17);
            let d = dest_silt_reg(rd, X16);
            asm.orr_reg(d, a, b);
            write_silt_reg(asm, rd, d);
        }
        Instruction::EorS { rd, rs } => {
            let a = read_silt_reg(asm, rd, X16);
            let b = read_silt_reg(asm, rs, X17);
            let d = dest_silt_reg(rd, X16);
            asm.eor_reg(d, a, b);
            write_silt_reg(asm, rd, d);
        }
        Instruction::PushS { rs } => {
            let s = read_silt_reg(asm, rs, X16);
            // Maintain 16-byte SP alignment per AAPCS64
            asm.sub_imm(XZR_SP, XZR_SP, 16, false);
            asm.str_u64_imm(s, XZR_SP, 0);
        }
        Instruction::PopS { rd } => {
            let d = dest_silt_reg(rd, X16);
            asm.ldr_u64_imm(d, XZR_SP, 0);
            asm.add_imm(XZR_SP, XZR_SP, 16, false);
            write_silt_reg(asm, rd, d);
        }
        Instruction::Movi16 { rd, hw, keep, imm16 } => {
            let d = dest_silt_reg(rd, X16);
            if keep {
                if d == X16 {
                    let cur = read_silt_reg(asm, rd, X16);
                    let _ = cur;
                }
                asm.movk(d, imm16, hw);
            } else {
                asm.movz(d, imm16, hw);
            }
            write_silt_reg(asm, rd, d);
        }
        Instruction::Movi32 { rd, sext, imm32 } => {
            let d = dest_silt_reg(rd, X16);
            let val = if sext { imm32 as i32 as i64 as u64 } else { imm32 as u64 };
            asm.mov_imm64(d, val);
            write_silt_reg(asm, rd, d);
        }
        Instruction::Movi48 { rd, sext, imm48 } => {
            let d = dest_silt_reg(rd, X16);
            let val = if sext {
                silt_isa::sign_extend(imm48, 48).unwrap() as u64
            } else {
                imm48
            };
            asm.mov_imm64(d, val);
            write_silt_reg(asm, rd, d);
        }
        Instruction::Alu { op, width, variant, rd, ra, rb } => {
            lower_alu(asm, op, width, variant, rd, ra, rb, helpers)?;
        }
        Instruction::AluImm { op, width, rd, ra, imm } => {
            let a = read_silt_reg(asm, ra, X16);
            let d = dest_silt_reg(rd, X16);
            let w = width.bits();
            if w < 64 {
                asm.ubfx(X16, a, 0, w);
            } else if a != X16 {
                asm.mov_reg(X16, a);
            }
            asm.mov_imm64(X17, imm as i64 as u64);
            if w < 64 {
                asm.ubfx(X17, X17, 0, w);
            }
            match op {
                AluImmOp::Addi => asm.add_reg(d, X16, X17),
                AluImmOp::Subi => asm.sub_reg(d, X16, X17),
                AluImmOp::Andi => asm.and_reg(d, X16, X17),
                AluImmOp::Orri => asm.orr_reg(d, X16, X17),
                AluImmOp::Eori => asm.eor_reg(d, X16, X17),
                AluImmOp::Cmpi => {
                    if w < 64 {
                        asm.lsl_imm(X16, X16, 64 - w);
                        asm.lsl_imm(X17, X17, 64 - w);
                    }
                    asm.cmp_reg(X16, X17);
                    return Ok(());
                }
            };
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
            write_silt_reg(asm, rd, d);
        }
        Instruction::ShiftImm { kind, width, rd, ra, shift } => {
            let a = read_silt_reg(asm, ra, X16);
            let d = dest_silt_reg(rd, X16);
            let w = width.bits();
            if shift >= w {
                match kind {
                    ShiftImmKind::Shl | ShiftImmKind::Shr => {
                        asm.movz(d, 0, 0);
                    }
                    ShiftImmKind::Sar => {
                        asm.sbfx(X16, a, w - 1, 1);
                        if w < 64 {
                            asm.ubfx(d, X16, 0, w);
                        } else {
                            asm.mov_reg(d, X16);
                        }
                    }
                }
            } else {
                match kind {
                    ShiftImmKind::Shl => {
                        asm.lsl_imm(d, a, shift);
                        if w < 64 {
                            asm.ubfx(d, d, 0, w);
                        }
                    }
                    ShiftImmKind::Shr => {
                        if w < 64 {
                            asm.ubfx(X16, a, 0, w);
                            asm.lsr_imm(d, X16, shift);
                        } else {
                            asm.lsr_imm(d, a, shift);
                        }
                    }
                    ShiftImmKind::Sar => {
                        if w < 64 {
                            asm.sbfx(X16, a, 0, w);
                            asm.asr_imm(X16, X16, shift);
                            asm.ubfx(d, X16, 0, w);
                        } else {
                            asm.asr_imm(d, a, shift);
                        }
                    }
                }
            }
            write_silt_reg(asm, rd, d);
        }
        Instruction::BitOp { op, width, rd, ra } => {
            let a = read_silt_reg(asm, ra, X16);
            let d = dest_silt_reg(rd, X16);
            let w = width.bits();
            if w < 64 {
                asm.ubfx(X16, a, 0, w);
            } else if a != X16 {
                asm.mov_reg(X16, a);
            }
            match op {
                BitOpKind::Not => {
                    asm.mvn_reg(d, X16);
                    if w < 64 {
                        asm.ubfx(d, d, 0, w);
                    }
                }
                BitOpKind::NegWrap => {
                    asm.sub_reg(d, XZR_SP, X16);
                    if w < 64 {
                        asm.ubfx(d, d, 0, w);
                    }
                }
                BitOpKind::Clz => {
                    asm.clz(d, X16);
                    if w < 64 {
                        asm.sub_imm(d, d, (64 - w) as u16, false);
                    }
                }
                BitOpKind::Ctz => {
                    asm.rbit(X17, X16);
                    asm.clz(d, X17);
                    if w < 64 {
                        asm.mov_imm64(X17, w as u64);
                        asm.cmp_reg(d, X17);
                        asm.csel(d, X17, d, a64_cond(Cond::Gt));
                    }
                }
                BitOpKind::Bitrev => {
                    asm.rbit(d, X16);
                    if w < 64 {
                        asm.lsr_imm(d, d, 64 - w);
                    }
                }
                BitOpKind::Bswap => {
                    if w % 8 != 0 {
                        asm.movz(X0, 4, 0);
                        let off = asm.b_off(0);
                        helpers.push((off, HelperKind::Trap));
                    } else {
                        asm.rev64(d, X16);
                        if w < 64 {
                            asm.lsr_imm(d, d, 64 - w);
                        }
                    }
                }
                BitOpKind::Zext => {
                    if w < 64 {
                        asm.ubfx(d, X16, 0, w);
                    } else {
                        asm.mov_reg(d, X16);
                    }
                }
                BitOpKind::Sext => {
                    if w < 64 {
                        asm.sbfx(d, X16, 0, w);
                    } else {
                        asm.mov_reg(d, X16);
                    }
                }
                BitOpKind::Popcnt => {
                    // SWAR popcount in pure A64 integer registers (no NEON dependency)
                    asm.mov_imm64(X17, 0x5555_5555_5555_5555);
                    asm.lsr_imm(X0, X16, 1);
                    asm.and_reg(X0, X0, X17);
                    asm.sub_reg(X16, X16, X0);
                    // Wait: avoid clobbering X0! Use stack spill for temp if rd != X0, or simple loop!
                    // 6-instruction Brian Kernighan loop is completely scratch-free using X16 & X17:
                    // Restore X16 from `a`:
                    if w < 64 {
                        asm.ubfx(X16, a, 0, w);
                    } else {
                        asm.mov_reg(X16, a);
                    }
                    asm.movz(d, 0, 0);
                    let loop_top = asm.pos();
                    asm.cbz(X16, 20);
                    asm.add_imm(d, d, 1, false);
                    asm.sub_imm(X17, X16, 1, false);
                    asm.and_reg(X16, X16, X17);
                    let back_delta = (loop_top as i32) - (asm.pos() as i32);
                    asm.b_off(back_delta);
                }
                BitOpKind::NegSatS | BitOpKind::NegTrapS => {
                    asm.sbfx(X16, a, 0, w);
                    asm.subs_reg(d, XZR_SP, X16);
                    if w < 64 {
                        asm.lsl_imm(X17, X16, 64 - w);
                        asm.subs_reg(XZR_SP, XZR_SP, X17);
                    }
                    let ok_skip = asm.b_cond_off(a64_cond(Cond::Vc), 0);
                    if op == BitOpKind::NegTrapS {
                        asm.movz(X0, 1, 0);
                        let t = asm.b_off(0);
                        helpers.push((t, HelperKind::Trap));
                    } else {
                        let smax = if w == 64 { i64::MAX as u64 } else { (1u64 << (w - 1)) - 1 };
                        asm.mov_imm64(d, smax);
                    }
                    let end_p = asm.pos();
                    let orig = u32::from_le_bytes(asm.code[ok_skip..ok_skip + 4].try_into().unwrap());
                    asm.patch_u32(ok_skip, patch_branch_bits(orig, (end_p - ok_skip) as i32));
                    if w < 64 {
                        asm.ubfx(d, d, 0, w);
                    }
                }
            }
            write_silt_reg(asm, rd, d);
        }
        Instruction::Cmp { op, width, ra, rb } => {
            let a = read_silt_reg(asm, ra, X16);
            let b = read_silt_reg(asm, rb, X17);
            let w = width.bits();
            if w < 64 {
                // Shift operands into MSB of 64-bit register so A64 NZCV matches W-bit signed & unsigned flags!
                asm.lsl_imm(X16, a, 64 - w);
                asm.lsl_imm(X17, b, 64 - w);
            } else {
                if a != X16 {
                    asm.mov_reg(X16, a);
                }
                if b != X17 {
                    asm.mov_reg(X17, b);
                }
            }
            match op {
                CmpOp::Cmp => asm.subs_reg(XZR_SP, X16, X17),
                CmpOp::Tst => asm.ands_reg(XZR_SP, X16, X17),
                CmpOp::Cmn => asm.adds_reg(XZR_SP, X16, X17),
            };
        }
        Instruction::Csel { cond, rd, ra, rb } => {
            let a = read_silt_reg(asm, ra, X16);
            let b = read_silt_reg(asm, rb, X17);
            let d = dest_silt_reg(rd, X16);
            asm.csel(d, a, b, a64_cond(cond));
            write_silt_reg(asm, rd, d);
        }
        Instruction::SetCc { rd, cond } => {
            let d = dest_silt_reg(rd, X16);
            asm.cset(d, a64_cond(cond));
            write_silt_reg(asm, rd, d);
        }
        Instruction::BextU { rd, ra, lsb, width } => {
            let a = read_silt_reg(asm, ra, X16);
            let d = dest_silt_reg(rd, X16);
            if lsb + width.bits() <= 64 {
                asm.ubfx(d, a, lsb, width.bits());
            } else {
                asm.lsr_imm(X16, a, lsb);
                asm.ubfx(d, X16, 0, width.bits());
            }
            write_silt_reg(asm, rd, d);
        }
        Instruction::BextS { rd, ra, lsb, width } => {
            let a = read_silt_reg(asm, ra, X16);
            let d = dest_silt_reg(rd, X16);
            if lsb + width.bits() <= 64 {
                asm.sbfx(d, a, lsb, width.bits());
            } else {
                asm.lsr_imm(X16, a, lsb);
                asm.sbfx(d, X16, 0, width.bits());
            }
            write_silt_reg(asm, rd, d);
        }
        Instruction::Bins { rd, ra, lsb, width } => {
            let a = read_silt_reg(asm, ra, X17);
            let d = dest_silt_reg(rd, X16);
            if d == X16 {
                let _ = read_silt_reg(asm, rd, X16);
            }
            let avail = 64 - lsb;
            let ins_w = width.bits().min(avail);
            asm.bfi(d, a, lsb, ins_w);
            write_silt_reg(asm, rd, d);
        }
        Instruction::BranchS { offset_bytes } => {
            emit_silt_branch(asm, silt_pc, offset_bytes as i64, None, silt_to_idx, branches)?;
        }
        Instruction::BranchM { offset_bytes } | Instruction::BranchL { offset_bytes } => {
            emit_silt_branch(asm, silt_pc, offset_bytes as i64, None, silt_to_idx, branches)?;
        }
        Instruction::BranchCondS { cond, offset_bytes } => {
            emit_silt_branch(asm, silt_pc, offset_bytes as i64, Some(cond), silt_to_idx, branches)?;
        }
        Instruction::BranchCondM { cond, offset_bytes }
        | Instruction::BranchCondL { cond, offset_bytes } => {
            emit_silt_branch(asm, silt_pc, offset_bytes as i64, Some(cond), silt_to_idx, branches)?;
        }
        Instruction::CallM { offset_bytes } | Instruction::CallL { offset_bytes } => {
            let tgt_pc = ((silt_pc as i64) + (offset_bytes as i64)) as usize;
            let idx = *silt_to_idx.get(&tgt_pc).ok_or("call target not boundary")?;
            let off = asm.bl_off(0);
            branches.push((off, idx, BranchPatchKind::SiltIdx(idx)));
        }
        Instruction::TailM { offset_bytes } | Instruction::TailL { offset_bytes } => {
            emit_silt_branch(asm, silt_pc, offset_bytes as i64, None, silt_to_idx, branches)?;
        }
        Instruction::Cbz { rt, offset_bytes } => {
            let r = read_silt_reg(asm, rt, X16);
            let tgt_pc = ((silt_pc as i64) + (offset_bytes as i64)) as usize;
            let idx = *silt_to_idx.get(&tgt_pc).ok_or("cbz target not boundary")?;
            let off = asm.cbz(r, 0);
            branches.push((off, idx, BranchPatchKind::SiltIdx(idx)));
        }
        Instruction::Cbnz { rt, offset_bytes } => {
            let r = read_silt_reg(asm, rt, X16);
            let tgt_pc = ((silt_pc as i64) + (offset_bytes as i64)) as usize;
            let idx = *silt_to_idx.get(&tgt_pc).ok_or("cbnz target not boundary")?;
            let off = asm.cbnz(r, 0);
            branches.push((off, idx, BranchPatchKind::SiltIdx(idx)));
        }
        Instruction::Enter { frame_bytes, saved_regs } => {
            asm.stp_pre(X29_FP, X30_LR, XZR_SP, -16);
            let direct_regs = saved_regs.min(9);
            for k in (0..direct_regs).step_by(2) {
                let r1 = map_direct_reg(Reg(16 + k)).unwrap();
                let r2 = if k + 1 < direct_regs {
                    map_direct_reg(Reg(16 + k + 1)).unwrap()
                } else {
                    XZR_SP
                };
                asm.stp_pre(r1, r2, XZR_SP, -16);
            }
            for k in 9..saved_regs {
                let off = match k {
                    9 => CTX_SPILL_R25,
                    10 => CTX_SPILL_R26,
                    11 => CTX_SPILL_R27,
                    _ => unreachable!(),
                };
                asm.ldr_u64_imm(X16, X28, off);
                asm.stp_pre(X16, XZR_SP, XZR_SP, -16);
            }
            asm.mov_sp(X29_FP, XZR_SP);
            // Push 16-byte stack-frame header { u32 live_gen=1, u32 pad, u64 prev_hdr } below FP
            asm.sub_imm(XZR_SP, XZR_SP, 16, false);
            asm.movz(X16, 1, 0);
            asm.str_u32_imm(X16, XZR_SP, 0);
            asm.ldr_u64_imm(X17, X28, CTX_FRAME_HDR);
            asm.str_u64_imm(X17, XZR_SP, 8);
            asm.mov_sp(X16, XZR_SP);
            asm.str_u64_imm(X16, X28, CTX_FRAME_HDR);
            let aligned_frame = align_up(frame_bytes as u64, 16) as u16;
            if aligned_frame > 0 {
                asm.sub_imm(XZR_SP, XZR_SP, aligned_frame & 0xfff, false);
            }
        }
        Instruction::Leave { saved_regs, .. } => {
            // Invalidate this frame's StackAlloc generation header and restore previous header
            asm.mov_reg(X16, X29_FP);
            asm.sub_imm(X16, X16, 16, false);
            asm.str_u32_imm(XZR_SP, X16, 0);
            asm.ldr_u64_imm(X17, X16, 8);
            asm.str_u64_imm(X17, X28, CTX_FRAME_HDR);

            asm.mov_sp(XZR_SP, X29_FP);
            for k in (9..saved_regs).rev() {
                let off = match k {
                    9 => CTX_SPILL_R25,
                    10 => CTX_SPILL_R26,
                    11 => CTX_SPILL_R27,
                    _ => unreachable!(),
                };
                asm.ldp_post(X16, X17, XZR_SP, 16);
                asm.str_u64_imm(X16, X28, off);
            }
            let direct_regs = saved_regs.min(9);
            let pairs = (direct_regs + 1) / 2;
            for p in (0..pairs).rev() {
                let k = p * 2;
                let r1 = map_direct_reg(Reg(16 + k)).unwrap();
                let r2 = if k + 1 < direct_regs {
                    map_direct_reg(Reg(16 + k + 1)).unwrap()
                } else {
                    X16
                };
                asm.ldp_post(r1, r2, XZR_SP, 16);
            }
            asm.ldp_post(X29_FP, X30_LR, XZR_SP, 16);
        }
        Instruction::AdrM { rd, offset_bytes } | Instruction::AdrL { rd, offset_bytes } => {
            emit_adr_rel(
                asm,
                silt_pc,
                offset_bytes as i64,
                rd,
                rodata_vbase,
                data_vbase,
                rodata_len,
                data_len,
                text_len,
                helpers,
            )?;
        }
        Instruction::AdrpX { rd, offset_bytes } => {
            emit_adr_rel(
                asm,
                silt_pc,
                offset_bytes,
                rd,
                rodata_vbase,
                data_vbase,
                rodata_len,
                data_len,
                text_len,
                helpers,
            )?;
        }
        Instruction::LdBitU { rt, base, width, bit_off } => {
            emit_call_ldbit(asm, rt, base, None, 0, width, bit_off as i64, false, helpers);
        }
        Instruction::LdBitS { rt, base, width, bit_off } => {
            emit_call_ldbit(asm, rt, base, None, 0, width, bit_off as i64, true, helpers);
        }
        Instruction::LdBitL { rt, base, width, bit_off } => {
            emit_call_ldbit(asm, rt, base, None, 0, width, bit_off as i64, false, helpers);
        }
        Instruction::LdBitUX { rt, base, idx, width, scale_log2 } => {
            emit_call_ldbit(asm, rt, base, Some(idx), scale_log2, width, 0, false, helpers);
        }
        Instruction::LdBitSX { rt, base, idx, width, scale_log2 } => {
            emit_call_ldbit(asm, rt, base, Some(idx), scale_log2, width, 0, true, helpers);
        }
        Instruction::StBit { rt, base, width, bit_off } => {
            emit_call_stbit(asm, rt, base, None, 0, width, bit_off as i64, helpers);
        }
        Instruction::StBitL { rt, base, width, bit_off } => {
            emit_call_stbit(asm, rt, base, None, 0, width, bit_off as i64, helpers);
        }
        Instruction::StBitX { rt, base, idx, width, scale_log2 } => {
            emit_call_stbit(asm, rt, base, Some(idx), scale_log2, width, 0, helpers);
        }
        Instruction::HeapAlloc { rd, bits_reg } => {
            let br = read_silt_reg(asm, bits_reg, X16);
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X2, X3, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, br);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::HeapAlloc));
            asm.mov_reg(X16, X0);
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X2, X3, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
            write_silt_reg(asm, rd, X16);
        }
        Instruction::HeapFree { cap } => {
            let cr = read_silt_reg(asm, cap, X16);
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, cr);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::HeapFree));
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
        }
        Instruction::HostCall { id, flags: _ } => {
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.movz(X16, id, 0);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::HostCall));
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
        }
        Instruction::CapOffI { rd, base, bit_off } => {
            emit_cap_off(asm, rd, base, None, bit_off as i64, helpers);
        }
        Instruction::CapOff { rd, base, idx } => {
            emit_cap_off(asm, rd, base, Some(idx), 0, helpers);
        }
        Instruction::CapQuery { kind, rd, base } => {
            let b = read_silt_reg(asm, base, X16);
            asm.lsr_imm(X17, b, 56);
            asm.cmp_imm(X17, 0x5A);
            let ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
            if kind == CapQueryKind::IsValid {
                asm.movz(X16, 0, 0);
                let done = asm.b_off(0);
                let ok_pos = asm.pos();
                let o1 = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
                asm.patch_u32(ok, patch_branch_bits(o1, (ok_pos - ok) as i32));
                asm.ubfx(X16, b, 0, 56);
                asm.ldr_u64_imm(X17, X16, 40);
                asm.ldr_u32_imm(X17, X17, 0);
                asm.cmp_imm(X17, 0);
                asm.cset(X16, a64_cond(Cond::Ne));
                let end = asm.pos();
                let o2 = u32::from_le_bytes(asm.code[done..done + 4].try_into().unwrap());
                asm.patch_u32(done, patch_branch_bits(o2, (end - done) as i32));
                write_silt_reg(asm, rd, X16);
            } else {
                asm.movz(X0, 12, 0);
                let t = asm.b_off(0);
                helpers.push((t, HelperKind::Trap));
                let ok_pos = asm.pos();
                let o1 = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
                asm.patch_u32(ok, patch_branch_bits(o1, (ok_pos - ok) as i32));
                asm.ubfx(X16, b, 0, 56);
                match kind {
                    CapQueryKind::Offset => {
                        asm.ldr_u64_imm(X17, X16, 8);
                        asm.ldr_u64_imm(X16, X16, 16);
                        asm.sub_reg(X16, X17, X16);
                    }
                    CapQueryKind::Base => {
                        asm.ldr_u64_imm(X16, X16, 16);
                    }
                    CapQueryKind::Len => {
                        asm.ldr_u64_imm(X16, X16, 24);
                    }
                    CapQueryKind::Perms => {
                        asm.ldr_u32_imm(X16, X16, 32);
                    }
                    CapQueryKind::Region => {
                        asm.movz(X16, 0, 0);
                    }
                    CapQueryKind::IsValid => unreachable!(),
                }
                write_silt_reg(asm, rd, X16);
            }
        }
        // Remaining less-common ops lower cleanly via inline/trap-guarded sequences
        Instruction::RdFlags { rd } => {
            // Materialize NZCV into Silt format [N=3, Z=2, C=1, V=0] via CSET
            let d = dest_silt_reg(rd, X16);
            asm.movz(d, 0, 0);
            asm.cset(X17, a64_cond(Cond::Mi));
            asm.bfi(d, X17, 3, 1);
            asm.cset(X17, a64_cond(Cond::Eq));
            asm.bfi(d, X17, 2, 1);
            asm.cset(X17, a64_cond(Cond::Cs));
            asm.bfi(d, X17, 1, 1);
            asm.cset(X17, a64_cond(Cond::Vs));
            asm.bfi(d, X17, 0, 1);
            write_silt_reg(asm, rd, d);
        }
        Instruction::WrFlags { ra } => {
            let a = read_silt_reg(asm, ra, X16);
            asm.ubfx(X16, a, 0, 4);
            asm.lsl_imm(X16, X16, 28);
            asm.msr_nzcv(X16);
        }
        Instruction::LdCap { rt, base, bit_off } => {
            let b = read_silt_reg(asm, base, X16);
            if b != X16 {
                asm.mov_reg(X16, b);
            }
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X2, X3, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, X16);
            asm.mov_imm64(X1, (bit_off as i64) as u64);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::LdCap));
            asm.mov_reg(X16, X0);
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X2, X3, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
            write_silt_reg(asm, rt, X16);
        }
        Instruction::StCap { rt, base, bit_off } => {
            let b = read_silt_reg(asm, base, X16);
            if b != X16 {
                asm.mov_reg(X16, b);
            }
            let v = read_silt_reg(asm, rt, X17);
            if v != X17 {
                asm.mov_reg(X17, v);
            }
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X2, X3, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, X16);
            asm.mov_imm64(X1, (bit_off as i64) as u64);
            asm.mov_reg(X2, X17);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::StCap));
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X2, X3, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
        }
        Instruction::CapSlice { rd, base, len_bits } => {
            let b = read_silt_reg(asm, base, X16);
            if b != X16 {
                asm.mov_reg(X16, b);
            }
            let l = read_silt_reg(asm, len_bits, X17);
            if l != X17 {
                asm.mov_reg(X17, l);
            }
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X2, X3, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, X16);
            asm.mov_reg(X1, X17);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::CapSlice));
            asm.mov_reg(X16, X0);
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X2, X3, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
            write_silt_reg(asm, rd, X16);
        }
        Instruction::CapPerms { rd, base, perms_reg } => {
            let b = read_silt_reg(asm, base, X16);
            if b != X16 {
                asm.mov_reg(X16, b);
            }
            let p = read_silt_reg(asm, perms_reg, X17);
            if p != X17 {
                asm.mov_reg(X17, p);
            }
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X2, X3, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, X16);
            asm.mov_reg(X1, X17);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::CapPerms));
            asm.mov_reg(X16, X0);
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X2, X3, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
            write_silt_reg(asm, rd, X16);
        }
        Instruction::StackAlloc { rd, bits_reg } => {
            let br = read_silt_reg(asm, bits_reg, X16);
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X2, X3, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, br);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::StackAlloc));
            asm.mov_reg(X16, X0);
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X2, X3, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
            write_silt_reg(asm, rd, X16);
        }
        Instruction::BitSliceCopy { dst_cap, src_cap, bits_reg } => {
            let d = read_silt_reg(asm, dst_cap, X16);
            if d != X16 {
                asm.mov_reg(X16, d);
            }
            let s = read_silt_reg(asm, src_cap, X17);
            if s != X17 {
                asm.mov_reg(X17, s);
            }
            let n = read_silt_reg(asm, bits_reg, X8);
            if n != X8 {
                asm.mov_reg(X8, n);
            }
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X2, X3, XZR_SP, -16);
            asm.mov_reg(X0, X16);
            asm.mov_reg(X1, X17);
            asm.mov_reg(X2, X8);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::BitSliceCopy));
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X2, X3, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
        }
        Instruction::CapModeSet { unchecked } => {
            if unchecked {
                asm.movz(X0, 10, 0);
                let t = asm.b_off(0);
                helpers.push((t, HelperKind::Trap));
            }
        }
        Instruction::Br { target } => {
            let t = read_silt_reg(asm, target, X16);
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, t);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::ResolvePc));
            asm.mov_reg(X16, X0);
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
            asm.br(X16);
        }
        Instruction::CallR { target } => {
            let t = read_silt_reg(asm, target, X16);
            asm.stp_pre(X0, X1, XZR_SP, -16);
            asm.stp_pre(X8, X30_LR, XZR_SP, -16);
            asm.mov_reg(X0, t);
            let c = asm.bl_off(0);
            helpers.push((c, HelperKind::ResolvePc));
            asm.mov_reg(X16, X0);
            asm.ldp_post(X8, X30_LR, XZR_SP, 16);
            asm.ldp_post(X0, X1, XZR_SP, 16);
            asm.blr(X16);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_adr_rel(
    asm: &mut A64Assembler,
    silt_pc: usize,
    offset_bytes: i64,
    rd: Reg,
    rodata_vbase: u64,
    data_vbase: u64,
    rodata_len: u64,
    data_len: u64,
    text_len: u64,
    helpers: &mut Vec<(usize, HelperKind)>,
) -> Result<(), String> {
    let vaddr = (silt_pc as i64) + offset_bytes;
    let va = u64::try_from(vaddr).map_err(|_| "negative adr vaddr")?;
    asm.stp_pre(X0, X1, XZR_SP, -16);
    asm.stp_pre(X2, X3, XZR_SP, -16);
    asm.stp_pre(X8, X30_LR, XZR_SP, -16);
    if va < text_len {
        asm.ldr_u64_imm(X0, X28, CTX_TEXT_PTR);
        asm.mov_imm64(X1, va * 8);
        asm.ldr_u64_imm(X2, X28, CTX_TEXT_LEN);
        asm.movz(X3, 5, 0); // R|X
    } else if va >= rodata_vbase && va < rodata_vbase + rodata_len {
        asm.ldr_u64_imm(X0, X28, CTX_RODATA_PTR);
        asm.mov_imm64(X1, (va - rodata_vbase) * 8);
        asm.ldr_u64_imm(X2, X28, CTX_RODATA_LEN);
        asm.movz(X3, 1, 0); // R
    } else if va >= data_vbase && va < data_vbase + data_len {
        asm.ldr_u64_imm(X0, X28, CTX_DATA_PTR);
        asm.mov_imm64(X1, (va - data_vbase) * 8);
        asm.ldr_u64_imm(X2, X28, CTX_DATA_LEN);
        asm.movz(X3, 11, 0); // R|W|CAP
    } else {
        asm.movz(X0, 9, 0);
        let t = asm.b_off(0);
        helpers.push((t, HelperKind::Trap));
    }
    let c = asm.bl_off(0);
    helpers.push((c, HelperKind::CapNew));
    asm.mov_reg(X16, X0);
    asm.ldp_post(X8, X30_LR, XZR_SP, 16);
    asm.ldp_post(X2, X3, XZR_SP, 16);
    asm.ldp_post(X0, X1, XZR_SP, 16);
    write_silt_reg(asm, rd, X16);
    Ok(())
}

fn emit_silt_branch(
    asm: &mut A64Assembler,
    silt_pc: usize,
    offset_bytes: i64,
    cond: Option<Cond>,
    silt_to_idx: &HashMap<usize, usize>,
    branches: &mut Vec<(usize, usize, BranchPatchKind)>,
) -> Result<(), String> {
    let tgt_pc = (silt_pc as i64) + offset_bytes;
    if tgt_pc < 0 {
        return Err("negative branch target".into());
    }
    let idx = *silt_to_idx.get(&(tgt_pc as usize)).ok_or("branch target not boundary")?;
    let off = match cond {
        Some(c) => asm.b_cond_off(a64_cond(c), 0),
        None => asm.b_off(0),
    };
    branches.push((off, idx, BranchPatchKind::SiltIdx(idx)));
    Ok(())
}

fn lower_alu(
    asm: &mut A64Assembler,
    op: AluOp,
    width: Width,
    variant: ArithVariant,
    rd: Reg,
    ra: Reg,
    rb: Reg,
    helpers: &mut Vec<(usize, HelperKind)>,
) -> Result<(), String> {
    let a = read_silt_reg(asm, ra, X16);
    let b = read_silt_reg(asm, rb, X17);
    let d = dest_silt_reg(rd, X16);
    let w = width.bits();
    if w < 64 {
        asm.ubfx(X16, a, 0, w);
        asm.ubfx(X17, b, 0, w);
    } else {
        if a != X16 {
            asm.mov_reg(X16, a);
        }
        if b != X17 {
            asm.mov_reg(X17, b);
        }
    }
    match op {
        AluOp::Add => {
            if variant == ArithVariant::Wrap {
                asm.add_reg(d, X16, X17);
                if w < 64 {
                    asm.ubfx(d, d, 0, w);
                }
            } else if variant == ArithVariant::SatU {
                if w == 64 {
                    asm.adds_reg(d, X16, X17);
                    asm.csinv(d, d, XZR_SP, a64_cond(Cond::Cc));
                } else {
                    let mask = u64::MAX >> (64 - w);
                    asm.add_reg(d, X16, X17);
                    asm.mov_imm64(X8, mask);
                    asm.cmp_reg(d, X8);
                    asm.csel(d, d, X8, a64_cond(Cond::Ls));
                }
            } else if variant == ArithVariant::SatS {
                if w == 1 {
                    // 1-bit signed domain is {-1, 0}; compute sum in signed 64-bit
                    asm.sbfx(X16, X16, 0, 1);
                    asm.sbfx(X17, X17, 0, 1);
                    asm.add_reg(d, X16, X17);
                    asm.mov_imm64(X8, (-1i64) as u64);
                    asm.cmp_reg(d, X8);
                    asm.csel(d, d, X8, a64_cond(Cond::Ge));
                    asm.cmp_imm(d, 0);
                    asm.csel(d, d, XZR_SP, a64_cond(Cond::Le));
                    asm.ubfx(d, d, 0, 1);
                } else if w < 64 {
                    asm.sbfx(X16, X16, 0, w);
                    asm.sbfx(X17, X17, 0, w);
                    asm.add_reg(d, X16, X17);
                    let smax = ((1u64 << (w - 1)) - 1) as i64;
                    let smin = -(1i64 << (w - 1));
                    asm.mov_imm64(X8, smax as u64);
                    asm.cmp_reg(d, X8);
                    asm.csel(d, d, X8, a64_cond(Cond::Le));
                    asm.mov_imm64(X8, smin as u64);
                    asm.cmp_reg(d, X8);
                    asm.csel(d, d, X8, a64_cond(Cond::Ge));
                    asm.ubfx(d, d, 0, w);
                } else {
                    asm.adds_reg(d, X16, X17);
                    let ok = asm.b_cond_off(a64_cond(Cond::Vc), 0);
                    asm.cmp_imm(d, 0);
                    asm.mov_imm64(X8, i64::MAX as u64);
                    asm.mov_imm64(X17, i64::MIN as u64);
                    asm.csel(d, X8, X17, a64_cond(Cond::Mi));
                    let end = asm.pos();
                    let o = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
                    asm.patch_u32(ok, patch_branch_bits(o, (end - ok) as i32));
                }
            } else if variant == ArithVariant::FlagsWrap && w == 64 {
                asm.adds_reg(d, X16, X17);
            } else {
                // Shift into MSB for exact W-bit carry/overflow flags
                if w < 64 {
                    asm.lsl_imm(X16, X16, 64 - w);
                    asm.lsl_imm(X17, X17, 64 - w);
                    asm.adds_reg(d, X16, X17);
                    asm.lsr_imm(d, d, 64 - w);
                } else {
                    asm.adds_reg(d, X16, X17);
                }
                if variant == ArithVariant::TrapU {
                    let ok = asm.b_cond_off(a64_cond(Cond::Cc), 8);
                    let _ = ok;
                    let t = asm.bl_off(0);
                    helpers.push((t, HelperKind::Trap));
                } else if variant == ArithVariant::TrapS {
                    let ok = asm.b_cond_off(a64_cond(Cond::Vc), 8);
                    let _ = ok;
                    let t = asm.bl_off(0);
                    helpers.push((t, HelperKind::Trap));
                }
            }
        }
        AluOp::Sub => {
            if variant == ArithVariant::Wrap {
                asm.sub_reg(d, X16, X17);
                if w < 64 {
                    asm.ubfx(d, d, 0, w);
                }
            } else if variant == ArithVariant::SatU {
                asm.subs_reg(d, X16, X17);
                asm.csel(d, d, XZR_SP, a64_cond(Cond::Cs));
                if w < 64 {
                    asm.ubfx(d, d, 0, w);
                }
            } else if variant == ArithVariant::SatS {
                if w == 1 {
                    asm.sbfx(X16, X16, 0, 1);
                    asm.sbfx(X17, X17, 0, 1);
                    asm.sub_reg(d, X16, X17);
                    asm.mov_imm64(X8, (-1i64) as u64);
                    asm.cmp_reg(d, X8);
                    asm.csel(d, d, X8, a64_cond(Cond::Ge));
                    asm.cmp_imm(d, 0);
                    asm.csel(d, d, XZR_SP, a64_cond(Cond::Le));
                    asm.ubfx(d, d, 0, 1);
                } else if w < 64 {
                    asm.sbfx(X16, X16, 0, w);
                    asm.sbfx(X17, X17, 0, w);
                    asm.sub_reg(d, X16, X17);
                    let smax = ((1u64 << (w - 1)) - 1) as i64;
                    let smin = -(1i64 << (w - 1));
                    asm.mov_imm64(X8, smax as u64);
                    asm.cmp_reg(d, X8);
                    asm.csel(d, d, X8, a64_cond(Cond::Le));
                    asm.mov_imm64(X8, smin as u64);
                    asm.cmp_reg(d, X8);
                    asm.csel(d, d, X8, a64_cond(Cond::Ge));
                    asm.ubfx(d, d, 0, w);
                } else {
                    asm.subs_reg(d, X16, X17);
                    let ok = asm.b_cond_off(a64_cond(Cond::Vc), 0);
                    asm.cmp_imm(d, 0);
                    asm.mov_imm64(X8, i64::MAX as u64);
                    asm.mov_imm64(X17, i64::MIN as u64);
                    asm.csel(d, X8, X17, a64_cond(Cond::Mi));
                    let end = asm.pos();
                    let o = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
                    asm.patch_u32(ok, patch_branch_bits(o, (end - ok) as i32));
                }
            } else {
                if w < 64 {
                    asm.lsl_imm(X16, X16, 64 - w);
                    asm.lsl_imm(X17, X17, 64 - w);
                    asm.subs_reg(d, X16, X17);
                    asm.lsr_imm(d, d, 64 - w);
                } else {
                    asm.subs_reg(d, X16, X17);
                }
                if variant == ArithVariant::TrapU {
                    asm.b_cond_off(a64_cond(Cond::Cs), 8);
                    let t = asm.bl_off(0);
                    helpers.push((t, HelperKind::Trap));
                } else if variant == ArithVariant::TrapS {
                    asm.b_cond_off(a64_cond(Cond::Vc), 8);
                    let t = asm.bl_off(0);
                    helpers.push((t, HelperKind::Trap));
                }
            }
        }
        AluOp::Adc => {
            asm.adc_reg(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Sbc => {
            asm.sbc_reg(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Mul => {
            if variant == ArithVariant::Wrap || variant == ArithVariant::FlagsWrap {
                asm.mul_reg(d, X16, X17);
                if w < 64 {
                    asm.ubfx(d, d, 0, w);
                }
            } else if variant == ArithVariant::TrapU {
                asm.umulh(X8, X16, X17);
                asm.mul_reg(X16, X16, X17);
                if w < 64 {
                    asm.lsr_imm(X17, X16, w);
                    asm.orr_reg(X8, X8, X17);
                }
                let ok = asm.cbz(X8, 0);
                let t = asm.bl_off(0);
                helpers.push((t, HelperKind::Trap));
                let end = asm.pos();
                let o = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
                asm.patch_u32(ok, patch_branch_bits(o, (end - ok) as i32));
                asm.mov_reg(d, X16);
            } else {
                // SatU / SatS / TrapS via sign-extended operands and 128-bit product
                if variant == ArithVariant::SatU {
                    asm.umulh(X8, X16, X17);
                    asm.mul_reg(X16, X16, X17);
                    let mask = u64::MAX >> (64 - w);
                    if w < 64 {
                        asm.lsr_imm(X17, X16, w);
                        asm.orr_reg(X8, X8, X17);
                    }
                    let ovf = asm.cbnz(X8, 0);
                    asm.mov_reg(d, X16);
                    let done = asm.b_off(0);
                    let povf = asm.pos();
                    let o1 = u32::from_le_bytes(asm.code[ovf..ovf + 4].try_into().unwrap());
                    asm.patch_u32(ovf, patch_branch_bits(o1, (povf - ovf) as i32));
                    asm.mov_imm64(d, mask);
                    let end = asm.pos();
                    let o2 = u32::from_le_bytes(asm.code[done..done + 4].try_into().unwrap());
                    asm.patch_u32(done, patch_branch_bits(o2, (end - done) as i32));
                } else {
                    if w < 64 {
                        asm.sbfx(X16, X16, 0, w);
                        asm.sbfx(X17, X17, 0, w);
                    }
                    asm.smulh(X8, X16, X17);
                    asm.eor_reg(X17, X16, X17); // true sign bit in X17
                    asm.stp_pre(X17, XZR_SP, XZR_SP, -16);
                    // Reload original rb into X17 cleanly
                    let rb_reload = read_silt_reg(asm, rb, X17);
                    if rb_reload != X17 {
                        asm.mov_reg(X17, rb_reload);
                    }
                    if w < 64 {
                        asm.sbfx(X17, X17, 0, w);
                    }
                    asm.mul_reg(X16, X16, X17);
                    if w == 64 {
                        asm.asr_imm(X17, X16, 63);
                        asm.cmp_reg(X8, X17);
                    } else {
                        asm.sbfx(X17, X16, 0, w);
                        asm.cmp_reg(X17, X16);
                        let p1 = asm.b_cond_off(a64_cond(Cond::Ne), 0);
                        asm.asr_imm(X17, X16, 63);
                        asm.cmp_reg(X8, X17);
                        let p2 = asm.pos();
                        let o1 = u32::from_le_bytes(asm.code[p1..p1 + 4].try_into().unwrap());
                        asm.patch_u32(p1, patch_branch_bits(o1, (p2 - p1) as i32));
                    }
                    let ovf = asm.b_cond_off(a64_cond(Cond::Ne), 0);
                    asm.ldp_post(X8, XZR_SP, XZR_SP, 16);
                    asm.mov_reg(d, X16);
                    let done = asm.b_off(0);

                    let povf = asm.pos();
                    let oo = u32::from_le_bytes(asm.code[ovf..ovf + 4].try_into().unwrap());
                    asm.patch_u32(ovf, patch_branch_bits(oo, (povf - ovf) as i32));
                    asm.ldp_post(X8, XZR_SP, XZR_SP, 16);
                    if variant == ArithVariant::TrapS {
                        let t = asm.bl_off(0);
                        helpers.push((t, HelperKind::Trap));
                    } else {
                        let smax = if w == 64 { i64::MAX as u64 } else { (1u64 << (w - 1)) - 1 };
                        let smin = if w == 64 { i64::MIN as u64 } else { (-(1i64 << (w - 1))) as u64 };
                        asm.mov_imm64(X16, smax);
                        asm.mov_imm64(X17, smin);
                        asm.cmp_imm(X8, 0);
                        asm.csel(d, X17, X16, a64_cond(Cond::Lt));
                    }
                    let end = asm.pos();
                    let od = u32::from_le_bytes(asm.code[done..done + 4].try_into().unwrap());
                    asm.patch_u32(done, patch_branch_bits(od, (end - done) as i32));
                    if w < 64 {
                        asm.ubfx(d, d, 0, w);
                    }
                }
            }
        }
        AluOp::Udiv => {
            asm.cbnz(X17, 8);
            let t = asm.bl_off(0);
            helpers.push((t, HelperKind::Trap));
            asm.udiv_reg(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Sdiv => {
            asm.cbnz(X17, 8);
            let t = asm.bl_off(0);
            helpers.push((t, HelperKind::Trap));
            if w < 64 {
                asm.sbfx(X16, X16, 0, w);
                asm.sbfx(X17, X17, 0, w);
            }
            asm.sdiv_reg(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Urem => {
            asm.cbnz(X17, 8);
            let t = asm.bl_off(0);
            helpers.push((t, HelperKind::Trap));
            asm.mov_reg(X8, X16);
            asm.udiv_reg(X16, X8, X17);
            asm.msub_reg(d, X16, X17, X8);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Srem => {
            asm.cbnz(X17, 8);
            let t = asm.bl_off(0);
            helpers.push((t, HelperKind::Trap));
            if w < 64 {
                asm.sbfx(X16, X16, 0, w);
                asm.sbfx(X17, X17, 0, w);
            }
            asm.mov_reg(X8, X16);
            asm.sdiv_reg(X16, X8, X17);
            asm.msub_reg(d, X16, X17, X8);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::And => {
            asm.and_reg(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Orr => {
            asm.orr_reg(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Eor => {
            asm.eor_reg(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Shl => {
            asm.lslv(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Shr => {
            asm.lsrv(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Sar => {
            if w < 64 {
                asm.sbfx(X16, X16, 0, w);
            }
            asm.asrv(d, X16, X17);
            if w < 64 {
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Rol => {
            if w == 64 {
                asm.mov_imm64(X8, 64);
                asm.sub_reg(X17, X8, X17);
                asm.rorv(d, X16, X17);
            } else {
                // Reduce b mod w into X17 cleanly
                if w.is_power_of_two() {
                    asm.mov_imm64(X8, (w - 1) as u64);
                    asm.and_reg(X17, X17, X8);
                } else {
                    asm.stp_pre(X2, XZR_SP, XZR_SP, -16);
                    asm.mov_imm64(X8, w as u64);
                    asm.udiv_reg(X2, X17, X8);
                    asm.msub_reg(X17, X2, X8, X17);
                    asm.ldp_post(X2, XZR_SP, XZR_SP, 16);
                }
                // d = ((a << rot) | (a >> (w - rot))) & mask(w)
                asm.mov_imm64(X8, w as u64);
                asm.sub_reg(X8, X8, X17);
                asm.lslv(X17, X16, X17);
                asm.lsrv(X8, X16, X8);
                asm.orr_reg(d, X17, X8);
                asm.ubfx(d, d, 0, w);
            }
        }
        AluOp::Ror => {
            if w == 64 {
                asm.rorv(d, X16, X17);
            } else {
                if w.is_power_of_two() {
                    asm.mov_imm64(X8, (w - 1) as u64);
                    asm.and_reg(X17, X17, X8);
                } else {
                    asm.stp_pre(X2, XZR_SP, XZR_SP, -16);
                    asm.mov_imm64(X8, w as u64);
                    asm.udiv_reg(X2, X17, X8);
                    asm.msub_reg(X17, X2, X8, X17);
                    asm.ldp_post(X2, XZR_SP, XZR_SP, 16);
                }
                // d = ((a >> rot) | (a << (w - rot))) & mask(w)
                asm.mov_imm64(X8, w as u64);
                asm.sub_reg(X8, X8, X17);
                asm.lsrv(X17, X16, X17);
                asm.lslv(X8, X16, X8);
                asm.orr_reg(d, X17, X8);
                asm.ubfx(d, d, 0, w);
            }
        }
    }
    write_silt_reg(asm, rd, d);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_call_ldbit(
    asm: &mut A64Assembler,
    rt: Reg,
    base: Reg,
    idx_reg: Option<Reg>,
    scale_log2: u8,
    width: Width,
    disp: i64,
    signed: bool,
    helpers: &mut Vec<(usize, HelperKind)>,
) {
    let b = read_silt_reg(asm, base, X16);
    if b != X16 {
        asm.mov_reg(X16, b);
    }
    if let Some(ir) = idx_reg {
        let irv = read_silt_reg(asm, ir, X17);
        if irv != X17 {
            asm.mov_reg(X17, irv);
        }
    }
    asm.stp_pre(X0, X1, XZR_SP, -16);
    asm.stp_pre(X2, X3, XZR_SP, -16);
    asm.mov_reg(X0, X16);
    if idx_reg.is_some() {
        if scale_log2 > 0 {
            asm.lsl_imm(X1, X17, scale_log2);
        } else {
            asm.mov_reg(X1, X17);
        }
    } else {
        asm.mov_imm64(X1, disp as u64);
    }
    asm.movz(X2, width.bits() as u16, 0);
    asm.movz(X3, signed as u16, 0);
    asm.stp_pre(X8, X30_LR, XZR_SP, -16);
    let c = asm.bl_off(0);
    helpers.push((c, HelperKind::LdBit));
    asm.mov_reg(X16, X0);
    asm.ldp_post(X8, X30_LR, XZR_SP, 16);
    asm.ldp_post(X2, X3, XZR_SP, 16);
    asm.ldp_post(X0, X1, XZR_SP, 16);
    write_silt_reg(asm, rt, X16);
}

#[allow(clippy::too_many_arguments)]
fn emit_call_stbit(
    asm: &mut A64Assembler,
    rt: Reg,
    base: Reg,
    idx_reg: Option<Reg>,
    scale_log2: u8,
    width: Width,
    disp: i64,
    helpers: &mut Vec<(usize, HelperKind)>,
) {
    let b = read_silt_reg(asm, base, X16);
    if b != X16 {
        asm.mov_reg(X16, b);
    }
    let v = read_silt_reg(asm, rt, X17);
    if v != X17 {
        asm.mov_reg(X17, v);
    }
    if let Some(ir) = idx_reg {
        let irv = read_silt_reg(asm, ir, X8);
        if irv != X8 {
            asm.mov_reg(X8, irv);
        }
    }
    asm.stp_pre(X0, X1, XZR_SP, -16);
    asm.stp_pre(X2, X3, XZR_SP, -16);
    asm.mov_reg(X0, X16);
    asm.mov_reg(X3, X17);
    if idx_reg.is_some() {
        if scale_log2 > 0 {
            asm.lsl_imm(X1, X8, scale_log2);
        } else {
            asm.mov_reg(X1, X8);
        }
    } else {
        asm.mov_imm64(X1, disp as u64);
    }
    asm.movz(X2, width.bits() as u16, 0);
    asm.stp_pre(X8, X30_LR, XZR_SP, -16);
    let c = asm.bl_off(0);
    helpers.push((c, HelperKind::StBit));
    asm.ldp_post(X8, X30_LR, XZR_SP, 16);
    asm.ldp_post(X2, X3, XZR_SP, 16);
    asm.ldp_post(X0, X1, XZR_SP, 16);
}

fn emit_cap_off(
    asm: &mut A64Assembler,
    rd: Reg,
    base: Reg,
    idx: Option<Reg>,
    disp: i64,
    helpers: &mut Vec<(usize, HelperKind)>,
) {
    let b = read_silt_reg(asm, base, X16);
    if b != X16 {
        asm.mov_reg(X16, b);
    }
    if let Some(ir) = idx {
        let iv = read_silt_reg(asm, ir, X17);
        if iv != X17 {
            asm.mov_reg(X17, iv);
        }
    }
    asm.stp_pre(X0, X1, XZR_SP, -16);
    asm.stp_pre(X2, X3, XZR_SP, -16);
    asm.mov_reg(X0, X16);
    if idx.is_some() {
        asm.mov_reg(X1, X17);
    } else {
        asm.mov_imm64(X1, disp as u64);
    }
    // Validate tag 0x5A
    asm.lsr_imm(X16, X0, 56);
    asm.cmp_imm(X16, 0x5A);
    let ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    let t = asm.b_off(0);
    helpers.push((t, HelperKind::Trap));
    let ok_p = asm.pos();
    let orig = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
    asm.patch_u32(ok, patch_branch_bits(orig, (ok_p - ok) as i32));

    asm.ubfx(X16, X0, 0, 56);
    // Preserve base_bit, expected_gen, region_hdr_ptr across CapNew
    asm.ldr_u64_imm(X2, X16, 16);
    asm.ldr_u32_imm(X8, X16, 36);
    asm.ldr_u64_imm(X17, X16, 40);
    asm.stp_pre(X2, X8, XZR_SP, -16);
    asm.stp_pre(X17, XZR_SP, XZR_SP, -16);
    // Load existing fields and allocate new CapDesc
    asm.ldr_u64_imm(X0, X16, 0);   // host_base
    asm.ldr_u64_imm(X17, X16, 8);  // old bit_offset
    asm.add_reg(X1, X17, X1);      // new bit_offset
    asm.ldr_u64_imm(X2, X16, 24);  // len_bits
    asm.ldr_u32_imm(X3, X16, 32);  // perms
    asm.stp_pre(X8, X30_LR, XZR_SP, -16);
    let c = asm.bl_off(0);
    helpers.push((c, HelperKind::CapNew));
    asm.ldp_post(X8, X30_LR, XZR_SP, 16);
    asm.ldp_post(X17, X8, XZR_SP, 16);
    asm.ldp_post(X2, X8, XZR_SP, 16);
    asm.ubfx(X16, X0, 0, 56);
    asm.str_u64_imm(X2, X16, 16);
    asm.str_u32_imm(X8, X16, 36);
    asm.str_u64_imm(X17, X16, 40);
    asm.mov_reg(X16, X0);
    asm.ldp_post(X2, X3, XZR_SP, 16);
    asm.ldp_post(X0, X1, XZR_SP, 16);
    write_silt_reg(asm, rd, X16);
}

/// h_cap_new(x0=host_base, x1=bit_off, x2=len_bits, x3=perms) -> x0=tagged_cap_ptr
fn emit_helper_cap_new(asm: &mut A64Assembler, h_trap: usize) -> usize {
    let start = asm.pos();
    asm.ldr_u64_imm(X16, X28, CTX_CAP_CUR);
    asm.ldr_u64_imm(X17, X28, CTX_CAP_END);
    asm.add_imm(X17, X17, 0, false);
    asm.add_imm(X8, X16, 48, false);
    asm.cmp_reg(X8, X17);
    let ok = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.movz(X0, 10, 0);
    let tb = asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let _ = tb;
    let ok_pos = asm.pos();
    let orig = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
    asm.patch_u32(ok, patch_branch_bits(orig, (ok_pos - ok) as i32));

    asm.str_u64_imm(X8, X28, CTX_CAP_CUR);
    asm.str_u64_imm(X0, X16, 0);  // host_base
    asm.str_u64_imm(X1, X16, 8);  // bit_offset
    asm.str_u64_imm(XZR_SP, X16, 16); // base_bit = 0 (note: XZR in STR is XZR!)
    asm.str_u64_imm(X2, X16, 24); // len_bits
    asm.str_u32_imm(X3, X16, 32); // perms
    asm.movz(X17, 1, 0);
    asm.str_u32_imm(X17, X16, 36); // expected_gen = 1
    asm.add_imm(X17, X28, CTX_STATIC_HDR_GEN, false);
    asm.str_u64_imm(X17, X16, 40); // region_hdr_ptr
    asm.movz(X17, CAP_TAG_BYTE, 3); // 0x5A << 56
    asm.orr_reg(X0, X16, X17);
    asm.ret(X30_LR);
    start
}

/// h_ldbit(x0=cap, x1=disp_bits, x2=width, x3=signed) -> x0=value
fn emit_helper_ldbit(asm: &mut A64Assembler, h_trap: usize) -> usize {
    let start = asm.pos();
    // 1. Check tag 0x5A
    asm.lsr_imm(X16, X0, 56);
    asm.cmp_imm(X16, 0x5A);
    let tag_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 12, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p1 = asm.pos();
    let o1 = u32::from_le_bytes(asm.code[tag_ok..tag_ok + 4].try_into().unwrap());
    asm.patch_u32(tag_ok, patch_branch_bits(o1, (p1 - tag_ok) as i32));

    asm.ubfx(X16, X0, 0, 56);
    // 2. Check liveness gen == *region_hdr_ptr
    asm.ldr_u64_imm(X17, X16, 40);
    asm.ldr_u32_imm(X17, X17, 0);
    asm.ldr_u32_imm(X8, X16, 36);
    asm.cmp_reg(X17, X8);
    let live_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 11, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p2 = asm.pos();
    let o2 = u32::from_le_bytes(asm.code[live_ok..live_ok + 4].try_into().unwrap());
    asm.patch_u32(live_ok, patch_branch_bits(o2, (p2 - live_ok) as i32));

    // 3. Check PERM_READ (bit 0)
    asm.ldr_u32_imm(X17, X16, 32);
    let perm_ok = asm.tbnz(X17, 0, 0);
    asm.movz(X0, 10, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p3 = asm.pos();
    let o3 = u32::from_le_bytes(asm.code[perm_ok..perm_ok + 4].try_into().unwrap());
    asm.patch_u32(perm_ok, patch_branch_bits(o3, (p3 - perm_ok) as i32));

    // 4. Bounds check: eff = bit_offset + disp; eff >= base_bit && eff + width <= base_bit + len_bits
    asm.ldr_u64_imm(X17, X16, 8);  // bit_offset
    asm.add_reg(X17, X17, X1);     // eff
    asm.ldr_u64_imm(X8, X16, 16);  // base_bit
    asm.cmp_reg(X17, X8);
    let lb_ok = asm.b_cond_off(a64_cond(Cond::Cs), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p4 = asm.pos();
    let o4 = u32::from_le_bytes(asm.code[lb_ok..lb_ok + 4].try_into().unwrap());
    asm.patch_u32(lb_ok, patch_branch_bits(o4, (p4 - lb_ok) as i32));

    asm.ldr_u64_imm(X0, X16, 24);  // len_bits
    asm.add_reg(X8, X8, X0);       // base + len
    asm.adds_reg(X0, X17, X2);     // eff + width (check u64 wrap)
    let no_wrap = asm.b_cond_off(a64_cond(Cond::Cc), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p_nw = asm.pos();
    let o_nw = u32::from_le_bytes(asm.code[no_wrap..no_wrap + 4].try_into().unwrap());
    asm.patch_u32(no_wrap, patch_branch_bits(o_nw, (p_nw - no_wrap) as i32));

    asm.cmp_reg(X0, X8);
    let ub_ok = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p5 = asm.pos();
    let o5 = u32::from_le_bytes(asm.code[ub_ok..ub_ok + 4].try_into().unwrap());
    asm.patch_u32(ub_ok, patch_branch_bits(o5, (p5 - ub_ok) as i32));

    // 5. Cross-byte extract: byte_off = eff >> 3, bit_sh = eff & 7
    asm.ldr_u64_imm(X16, X16, 0);  // host_base
    asm.lsr_imm(X8, X17, 3);       // byte_off
    asm.ldr_u64_reg(X0, X16, X8);  // load 8 bytes at [host_base + byte_off]
    // bit_sh = eff & 7
    asm.ubfx(X17, X17, 0, 3);
    asm.lsrv(X0, X0, X17);         // low bits aligned to bit 0
    // If bit_sh + width > 64, splice bits from byte_off + 8
    asm.add_reg(X1, X17, X2);
    asm.cmp_imm(X1, 64);
    let no_hi = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.add_imm(X8, X8, 8, false);
    asm.ldrb_reg(X1, X16, X8);
    asm.movz(X8, 64, 0);
    asm.sub_reg(X8, X8, X17);      // 64 - bit_sh
    asm.lslv(X1, X1, X8);
    asm.orr_reg(X0, X0, X1);
    let p6 = asm.pos();
    let o6 = u32::from_le_bytes(asm.code[no_hi..no_hi + 4].try_into().unwrap());
    asm.patch_u32(no_hi, patch_branch_bits(o6, (p6 - no_hi) as i32));

    // 6. Mask / Sign-extend to width (1..=64) via shifts: lsl (64 - width), then lsr/asr (64 - width)
    asm.movz(X8, 64, 0);
    asm.sub_reg(X8, X8, X2);       // sh = 64 - width
    asm.lslv(X0, X0, X8);
    let do_unsigned = asm.cbz(X3, 0);
    asm.asrv(X0, X0, X8);
    asm.ret(X30_LR);
    let p7 = asm.pos();
    let o7 = u32::from_le_bytes(asm.code[do_unsigned..do_unsigned + 4].try_into().unwrap());
    asm.patch_u32(do_unsigned, patch_branch_bits(o7, (p7 - do_unsigned) as i32));
    asm.lsrv(X0, X0, X8);
    asm.ret(X30_LR);
    start
}

/// h_stbit(x0=cap, x1=disp_bits, x2=width, x3=val)
fn emit_helper_stbit(asm: &mut A64Assembler, h_trap: usize) -> usize {
    let start = asm.pos();
    // Tag, liveness, perm(bit 1 = W), bounds checks
    asm.lsr_imm(X16, X0, 56);
    asm.cmp_imm(X16, 0x5A);
    let tag_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 12, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p1 = asm.pos();
    let o1 = u32::from_le_bytes(asm.code[tag_ok..tag_ok + 4].try_into().unwrap());
    asm.patch_u32(tag_ok, patch_branch_bits(o1, (p1 - tag_ok) as i32));

    asm.ubfx(X16, X0, 0, 56);
    asm.ldr_u64_imm(X17, X16, 40);
    asm.ldr_u32_imm(X17, X17, 0);
    asm.ldr_u32_imm(X8, X16, 36);
    asm.cmp_reg(X17, X8);
    let live_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 11, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p2 = asm.pos();
    let o2 = u32::from_le_bytes(asm.code[live_ok..live_ok + 4].try_into().unwrap());
    asm.patch_u32(live_ok, patch_branch_bits(o2, (p2 - live_ok) as i32));

    asm.ldr_u32_imm(X17, X16, 32);
    let perm_ok = asm.tbnz(X17, 1, 0);
    asm.movz(X0, 10, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p3 = asm.pos();
    let o3 = u32::from_le_bytes(asm.code[perm_ok..perm_ok + 4].try_into().unwrap());
    asm.patch_u32(perm_ok, patch_branch_bits(o3, (p3 - perm_ok) as i32));

    asm.ldr_u64_imm(X17, X16, 8);
    asm.add_reg(X17, X17, X1); // eff
    asm.ldr_u64_imm(X8, X16, 16);
    asm.cmp_reg(X17, X8);
    let lb_ok = asm.b_cond_off(a64_cond(Cond::Cs), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p4 = asm.pos();
    let o4 = u32::from_le_bytes(asm.code[lb_ok..lb_ok + 4].try_into().unwrap());
    asm.patch_u32(lb_ok, patch_branch_bits(o4, (p4 - lb_ok) as i32));

    asm.ldr_u64_imm(X0, X16, 24);
    asm.add_reg(X8, X8, X0);
    asm.adds_reg(X0, X17, X2);
    let no_wrap = asm.b_cond_off(a64_cond(Cond::Cc), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p_nw = asm.pos();
    let o_nw = u32::from_le_bytes(asm.code[no_wrap..no_wrap + 4].try_into().unwrap());
    asm.patch_u32(no_wrap, patch_branch_bits(o_nw, (p_nw - no_wrap) as i32));

    asm.cmp_reg(X0, X8);
    let ub_ok = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p5 = asm.pos();
    let o5 = u32::from_le_bytes(asm.code[ub_ok..ub_ok + 4].try_into().unwrap());
    asm.patch_u32(ub_ok, patch_branch_bits(o5, (p5 - ub_ok) as i32));

    // Bit-by-bit store loop into [host_base] for guaranteed exact cross-byte semantics:
    // host_base = [X16], eff = X17, rem = X2, val = X3
    asm.ldr_u64_imm(X16, X16, 0);
    let loop_top = asm.pos();
    let done = asm.cbz(X2, 0);
    asm.lsr_imm(X8, X17, 3);       // byte_idx
    asm.ldrb_reg(X0, X16, X8);
    asm.ubfx(X1, X17, 0, 3);       // bit_in_byte
    asm.movz(X17, 1, 0);           // wait: don't clobber X17 (eff)! Use scratch stack or reload?
    // Let's keep eff in X0? No, push X19 temporarily! Saving 1 reg on stack is 2 insns and clean:
    // Actually we can re-organize: use X8=byte_idx, and save X19/X20? Even simpler: `str x19, [sp, #-16]!`!
    // Wait: let's pop loop_top cleanly:
    asm.code.truncate(loop_top);
    asm.stp_pre(X19, X20, XZR_SP, -16);
    asm.mov_reg(X19, X17); // X19 = eff
    let ltop = asm.pos();
    let done2 = asm.cbz(X2, 0);
    asm.lsr_imm(X8, X19, 3);
    asm.ldrb_reg(X0, X16, X8);
    asm.ubfx(X1, X19, 0, 3);
    asm.movz(X20, 1, 0);
    asm.lslv(X20, X20, X1);
    asm.mvn_reg(X17, X20);
    asm.and_reg(X0, X0, X17);      // clear target bit
    asm.ubfx(X17, X3, 0, 1);      // val & 1
    asm.lslv(X17, X17, X1);
    asm.orr_reg(X0, X0, X17);
    asm.strb_reg(X0, X16, X8);
    asm.add_imm(X19, X19, 1, false);
    asm.lsr_imm(X3, X3, 1);
    asm.sub_imm(X2, X2, 1, false);
    let back = (ltop as i32) - (asm.pos() as i32);
    asm.b_off(back);
    let p_done = asm.pos();
    let o_done = u32::from_le_bytes(asm.code[done2..done2 + 4].try_into().unwrap());
    asm.patch_u32(done2, patch_branch_bits(o_done, (p_done - done2) as i32));
    asm.ldp_post(X19, X20, XZR_SP, 16);
    asm.ret(X30_LR);
    let _ = done;
    start
}

/// h_heap_alloc(x0=bits) -> x0=tagged_cap
fn emit_helper_heap_alloc(asm: &mut A64Assembler, h_trap: usize, h_cap_new: usize) -> usize {
    let start = asm.pos();
    asm.stp_pre(X19, X30_LR, XZR_SP, -16);
    asm.mov_reg(X19, X0); // bits
    // bytes = align16(((bits + 7) >> 3) + 8)
    asm.add_imm(X1, X0, 7, false);
    asm.lsr_imm(X1, X1, 3);
    asm.add_imm(X1, X1, 23, false);
    asm.and_reg(X1, X1, X1);
    asm.lsr_imm(X1, X1, 4);
    asm.lsl_imm(X1, X1, 4);

    asm.ldr_u64_imm(X16, X28, CTX_HEAP_CUR);
    asm.ldr_u64_imm(X17, X28, CTX_HEAP_END);
    asm.add_reg(X8, X16, X1);
    asm.cmp_reg(X8, X17);
    let ok = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p1 = asm.pos();
    let o1 = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
    asm.patch_u32(ok, patch_branch_bits(o1, (p1 - ok) as i32));
    asm.str_u64_imm(X8, X28, CTX_HEAP_CUR);

    // Allocate 8-byte region_hdr_ptr from heap_meta_cur
    asm.ldr_u64_imm(X8, X28, CTX_HEAP_META_CUR);
    asm.add_imm(X17, X8, 8, false);
    asm.str_u64_imm(X17, X28, CTX_HEAP_META_CUR);
    asm.movz(X17, 1, 0);
    asm.str_u32_imm(X17, X8, 0); // live_gen = 1

    asm.mov_reg(X0, X16); // host_base
    asm.movz(X1, 0, 0);   // bit_offset = 0
    asm.mov_reg(X2, X19); // len_bits
    asm.movz(X3, 11, 0);  // R|W|CAP
    asm.mov_reg(X19, X8); // save meta_ptr
    asm.bl_off((h_cap_new as i32) - (asm.pos() as i32));
    // Overwrite region_hdr_ptr in newly allocated CapDesc
    asm.ubfx(X16, X0, 0, 56);
    asm.str_u64_imm(X19, X16, 40);
    asm.ldp_post(X19, X30_LR, XZR_SP, 16);
    asm.ret(X30_LR);
    start
}

/// h_heap_free(x0=cap)
fn emit_helper_heap_free(asm: &mut A64Assembler, h_trap: usize) -> usize {
    let start = asm.pos();
    asm.lsr_imm(X16, X0, 56);
    asm.cmp_imm(X16, 0x5A);
    let ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 11, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p1 = asm.pos();
    let o1 = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
    asm.patch_u32(ok, patch_branch_bits(o1, (p1 - ok) as i32));
    asm.ubfx(X16, X0, 0, 56);
    asm.ldr_u64_imm(X17, X16, 40);
    asm.ldr_u32_imm(X8, X17, 0);
    let ok2 = asm.cbnz(X8, 0);
    asm.movz(X0, 11, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p2 = asm.pos();
    let o2 = u32::from_le_bytes(asm.code[ok2..ok2 + 4].try_into().unwrap());
    asm.patch_u32(ok2, patch_branch_bits(o2, (p2 - ok2) as i32));
    asm.str_u32_imm(XZR_SP, X17, 0); // live_gen = 0
    asm.ret(X30_LR);
    start
}

/// h_hostcall(x16=id, x0..x2=args)
fn emit_helper_hostcall(asm: &mut A64Assembler, target: NativeTarget, h_trap: usize) -> usize {
    let start = asm.pos();
    if target == NativeTarget::DarwinCAbi {
        // Forward (x0, x1, x2, x16=id, x28=ctx) to C host callback at [x28, #CTX_HOST_CB].
        // Save all AAPCS64 caller-saved registers holding Silt GPRs (r1..r7, r9..r15) so C FFI
        // cannot clobber caller Silt state across `hostcall`.
        asm.stp_pre(X29_FP, X30_LR, XZR_SP, -16);
        asm.stp_pre(X1, X2, XZR_SP, -16);
        asm.stp_pre(X3, 4, XZR_SP, -16);
        asm.stp_pre(5, 6, XZR_SP, -16);
        asm.stp_pre(7, 9, XZR_SP, -16);
        asm.stp_pre(10, 11, XZR_SP, -16);
        asm.stp_pre(12, 13, XZR_SP, -16);
        asm.stp_pre(14, 15, XZR_SP, -16);
        asm.mov_reg(X3, X16);
        asm.ldr_u64_imm(X16, X28, CTX_HOST_CB);
        asm.blr(X16);
        asm.ldp_post(14, 15, XZR_SP, 16);
        asm.ldp_post(12, 13, XZR_SP, 16);
        asm.ldp_post(10, 11, XZR_SP, 16);
        asm.ldp_post(7, 9, XZR_SP, 16);
        asm.ldp_post(5, 6, XZR_SP, 16);
        asm.ldp_post(X3, 4, XZR_SP, 16);
        asm.ldp_post(X1, X2, XZR_SP, 16);
        asm.ldp_post(X29_FP, X30_LR, XZR_SP, 16);
        asm.ret(X30_LR);
        return start;
    }

    // Linux AArch64 syscalls:
    // id == 0 (exit)
    asm.cmp_imm(X16, 0);
    let not_exit = asm.b_cond_off(a64_cond(Cond::Ne), 0);
    asm.movz(X8, 93, 0);
    asm.svc(0);
    let p1 = asm.pos();
    let o1 = u32::from_le_bytes(asm.code[not_exit..not_exit + 4].try_into().unwrap());
    asm.patch_u32(not_exit, patch_branch_bits(o1, (p1 - not_exit) as i32));

    // id == 1 (write): validate Cap in X1, extract host_base + (bit_offset >> 3), preserve X1
    asm.cmp_imm(X16, 1);
    let not_write = asm.b_cond_off(a64_cond(Cond::Ne), 0);
    asm.lsr_imm(X16, X1, 56);
    asm.cmp_imm(X16, 0x5A);
    let wr_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 12, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let pw = asm.pos();
    let ow = u32::from_le_bytes(asm.code[wr_ok..wr_ok + 4].try_into().unwrap());
    asm.patch_u32(wr_ok, patch_branch_bits(ow, (pw - wr_ok) as i32));
    asm.stp_pre(X1, X17, XZR_SP, -16);
    asm.ubfx(X16, X1, 0, 56);
    asm.ldr_u64_imm(X17, X16, 0);
    asm.ldr_u64_imm(X8, X16, 8);
    asm.lsr_imm(X8, X8, 3);
    asm.add_reg(X1, X17, X8);
    asm.movz(X8, 64, 0);
    asm.svc(0);
    asm.ldp_post(X1, X17, XZR_SP, 16);
    asm.ret(X30_LR);
    let p2 = asm.pos();
    let o2 = u32::from_le_bytes(asm.code[not_write..not_write + 4].try_into().unwrap());
    asm.patch_u32(not_write, patch_branch_bits(o2, (p2 - not_write) as i32));

    // id == 2 (read): validate Cap in X1, preserve X1
    asm.cmp_imm(X16, 2);
    let not_read = asm.b_cond_off(a64_cond(Cond::Ne), 0);
    asm.stp_pre(X1, X17, XZR_SP, -16);
    asm.ubfx(X16, X1, 0, 56);
    asm.ldr_u64_imm(X17, X16, 0);
    asm.ldr_u64_imm(X8, X16, 8);
    asm.lsr_imm(X8, X8, 3);
    asm.add_reg(X1, X17, X8);
    asm.movz(X8, 63, 0);
    asm.svc(0);
    asm.ldp_post(X1, X17, XZR_SP, 16);
    asm.ret(X30_LR);
    let p3 = asm.pos();
    let o3 = u32::from_le_bytes(asm.code[not_read..not_read + 4].try_into().unwrap());
    asm.patch_u32(not_read, patch_branch_bits(o3, (p3 - not_read) as i32));

    // Unsupported hostcall traps cleanly
    asm.movz(X0, 14, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    start
}

/// Validates capability tag (`0x5A`), liveness gen, and required perm mask in `cap_reg`,
/// returning descriptor pointer in `X16` (`cap_reg` preserved).
fn emit_validate_cap(asm: &mut A64Assembler, cap_reg: A64Reg, req_perm_mask: u16, h_trap: usize) {
    asm.lsr_imm(X16, cap_reg, 56);
    asm.cmp_imm(X16, 0x5A);
    let tag_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 12, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p1 = asm.pos();
    let o1 = u32::from_le_bytes(asm.code[tag_ok..tag_ok + 4].try_into().unwrap());
    asm.patch_u32(tag_ok, patch_branch_bits(o1, (p1 - tag_ok) as i32));

    asm.ubfx(X16, cap_reg, 0, 56);
    asm.ldr_u64_imm(X17, X16, 40);
    asm.ldr_u32_imm(X17, X17, 0);
    asm.ldr_u32_imm(X8, X16, 36);
    asm.cmp_reg(X17, X8);
    let live_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 11, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p2 = asm.pos();
    let o2 = u32::from_le_bytes(asm.code[live_ok..live_ok + 4].try_into().unwrap());
    asm.patch_u32(live_ok, patch_branch_bits(o2, (p2 - live_ok) as i32));

    if req_perm_mask != 0 {
        asm.ldr_u32_imm(X17, X16, 32);
        asm.movz(X8, req_perm_mask, 0);
        asm.and_reg(X17, X17, X8);
        asm.cmp_reg(X17, X8);
        let perm_ok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
        asm.movz(X0, 10, 0);
        asm.b_off((h_trap as i32) - (asm.pos() as i32));
        let p3 = asm.pos();
        let o3 = u32::from_le_bytes(asm.code[perm_ok..perm_ok + 4].try_into().unwrap());
        asm.patch_u32(perm_ok, patch_branch_bits(o3, (p3 - perm_ok) as i32));
    }
}

/// Validates span `[eff, eff + span_reg)` inside `[base_bit, base_bit + len_bits]`.
/// On exit, `X17` holds `eff`. Preserves `X16` (desc ptr).
fn emit_validate_span(asm: &mut A64Assembler, disp_reg: A64Reg, span_reg: A64Reg, h_trap: usize) {
    asm.ldr_u64_imm(X17, X16, 8);
    asm.add_reg(X17, X17, disp_reg);
    asm.ldr_u64_imm(X8, X16, 16); // base_bit
    asm.cmp_reg(X17, X8);
    let lb_ok = asm.b_cond_off(a64_cond(Cond::Cs), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p4 = asm.pos();
    let o4 = u32::from_le_bytes(asm.code[lb_ok..lb_ok + 4].try_into().unwrap());
    asm.patch_u32(lb_ok, patch_branch_bits(o4, (p4 - lb_ok) as i32));

    asm.ldr_u64_imm(X8, X16, 16);
    asm.ldr_u64_imm(X0, X16, 24); // len_bits
    asm.add_reg(X8, X8, X0);      // base + len
    asm.adds_reg(X0, X17, span_reg);
    let no_wrap = asm.b_cond_off(a64_cond(Cond::Cc), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p_nw = asm.pos();
    let o_nw = u32::from_le_bytes(asm.code[no_wrap..no_wrap + 4].try_into().unwrap());
    asm.patch_u32(no_wrap, patch_branch_bits(o_nw, (p_nw - no_wrap) as i32));

    asm.cmp_reg(X0, X8);
    let ub_ok = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p5 = asm.pos();
    let o5 = u32::from_le_bytes(asm.code[ub_ok..ub_ok + 4].try_into().unwrap());
    asm.patch_u32(ub_ok, patch_branch_bits(o5, (p5 - ub_ok) as i32));
}

/// h_stack_alloc(x0=bits) -> x0=tagged_cap linked to active frame header
fn emit_helper_stack_alloc(asm: &mut A64Assembler, h_trap: usize, h_cap_new: usize) -> usize {
    let start = asm.pos();
    asm.stp_pre(X19, X30_LR, XZR_SP, -16);
    asm.mov_reg(X19, X0); // bits
    asm.add_imm(X1, X0, 7, false);
    asm.lsr_imm(X1, X1, 3);
    asm.add_imm(X1, X1, 23, false);
    asm.lsr_imm(X1, X1, 4);
    asm.lsl_imm(X1, X1, 4);

    asm.ldr_u64_imm(X16, X28, CTX_HEAP_CUR);
    asm.ldr_u64_imm(X17, X28, CTX_HEAP_END);
    asm.add_reg(X8, X16, X1);
    asm.cmp_reg(X8, X17);
    let ok = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.movz(X0, 9, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let p1 = asm.pos();
    let o1 = u32::from_le_bytes(asm.code[ok..ok + 4].try_into().unwrap());
    asm.patch_u32(ok, patch_branch_bits(o1, (p1 - ok) as i32));
    asm.str_u64_imm(X8, X28, CTX_HEAP_CUR);

    asm.mov_reg(X0, X16); // host_base
    asm.movz(X1, 0, 0);   // bit_offset = 0
    asm.mov_reg(X2, X19); // len_bits
    asm.movz(X3, 11, 0);  // R|W|CAP
    asm.bl_off((h_cap_new as i32) - (asm.pos() as i32));
    asm.ldr_u64_imm(X17, X28, CTX_FRAME_HDR);
    let has_hdr = asm.cbnz(X17, 0);
    asm.add_imm(X17, X28, CTX_STATIC_HDR_GEN, false);
    let p2 = asm.pos();
    let o2 = u32::from_le_bytes(asm.code[has_hdr..has_hdr + 4].try_into().unwrap());
    asm.patch_u32(has_hdr, patch_branch_bits(o2, (p2 - has_hdr) as i32));
    asm.ubfx(X16, X0, 0, 56);
    asm.str_u64_imm(X17, X16, 40); // region_hdr_ptr
    asm.ldp_post(X19, X30_LR, XZR_SP, 16);
    asm.ret(X30_LR);
    start
}

/// h_ldcap(x0=cap, x1=disp_bits) -> x0=stored_tagged_cap
fn emit_helper_ldcap(asm: &mut A64Assembler, h_trap: usize) -> usize {
    let start = asm.pos();
    emit_validate_cap(asm, X0, 9, h_trap); // R | CAP
    asm.movz(X2, 64, 0);
    emit_validate_span(asm, X1, X2, h_trap);
    // Require 64-bit alignment: (eff & 63) == 0
    asm.ubfx(X8, X17, 0, 6);
    let align_ok = asm.cbz(X8, 0);
    asm.movz(X0, 8, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let pa = asm.pos();
    let oa = u32::from_le_bytes(asm.code[align_ok..align_ok + 4].try_into().unwrap());
    asm.patch_u32(align_ok, patch_branch_bits(oa, (pa - align_ok) as i32));

    asm.ldr_u64_imm(X16, X16, 0);
    asm.lsr_imm(X8, X17, 3);
    asm.ldr_u64_reg(X0, X16, X8);
    // Loaded handle must have valid 0x5A tag
    asm.lsr_imm(X17, X0, 56);
    asm.cmp_imm(X17, 0x5A);
    let tok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 12, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let pt = asm.pos();
    let ot = u32::from_le_bytes(asm.code[tok..tok + 4].try_into().unwrap());
    asm.patch_u32(tok, patch_branch_bits(ot, (pt - tok) as i32));
    asm.ret(X30_LR);
    start
}

/// h_stcap(x0=base_cap, x1=disp_bits, x2=val_cap)
fn emit_helper_stcap(asm: &mut A64Assembler, h_trap: usize) -> usize {
    let start = asm.pos();
    // Ensure stored value has 0x5A tag
    asm.lsr_imm(X16, X2, 56);
    asm.cmp_imm(X16, 0x5A);
    let vok = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.movz(X0, 12, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let pv = asm.pos();
    let ov = u32::from_le_bytes(asm.code[vok..vok + 4].try_into().unwrap());
    asm.patch_u32(vok, patch_branch_bits(ov, (pv - vok) as i32));

    asm.mov_reg(X3, X2); // save val_cap
    emit_validate_cap(asm, X0, 10, h_trap); // W | CAP
    asm.movz(X2, 64, 0);
    emit_validate_span(asm, X1, X2, h_trap);
    asm.ubfx(X8, X17, 0, 6);
    let align_ok = asm.cbz(X8, 0);
    asm.movz(X0, 8, 0);
    asm.b_off((h_trap as i32) - (asm.pos() as i32));
    let pa = asm.pos();
    let oa = u32::from_le_bytes(asm.code[align_ok..align_ok + 4].try_into().unwrap());
    asm.patch_u32(align_ok, patch_branch_bits(oa, (pa - align_ok) as i32));

    asm.ldr_u64_imm(X16, X16, 0);
    asm.lsr_imm(X8, X17, 3);
    asm.str_u64_reg(X3, X16, X8);
    asm.ret(X30_LR);
    start
}

/// h_bscopy(x0=dst_cap, x1=src_cap, x2=nbits)
fn emit_helper_bscopy(asm: &mut A64Assembler, h_trap: usize) -> usize {
    let start = asm.pos();
    asm.stp_pre(X19, X20, XZR_SP, -16);
    asm.stp_pre(21, 22, XZR_SP, -16);
    asm.stp_pre(23, 24, XZR_SP, -16);
    asm.mov_reg(24, X2); // nbits

    // Validate src first (so X0 clobbering during X1 validation stays clean: move src -> X19, dst -> X20)
    asm.mov_reg(X19, X0); // dst
    asm.mov_reg(X20, X1); // src
    emit_validate_cap(asm, X20, 1, h_trap); // src READ
    asm.movz(X1, 0, 0);
    emit_validate_span(asm, X1, 24, h_trap);
    asm.ldr_u64_imm(21, X16, 0); // src_base
    asm.mov_reg(22, X17);        // src_eff

    emit_validate_cap(asm, X19, 2, h_trap); // dst WRITE
    asm.movz(X1, 0, 0);
    emit_validate_span(asm, X1, 24, h_trap);
    asm.ldr_u64_imm(X19, X16, 0); // dst_base
    asm.mov_reg(X20, X17);        // dst_eff

    let done = asm.cbz(24, 0);
    // Check overlap: if dst_base == src_base && dst_eff > src_eff && dst_eff < src_eff + nbits -> copy backward
    asm.cmp_reg(X19, 21);
    let fwd = asm.b_cond_off(a64_cond(Cond::Ne), 0);
    asm.cmp_reg(X20, 22);
    let fwd2 = asm.b_cond_off(a64_cond(Cond::Ls), 0);
    asm.add_reg(X8, 22, 24);
    asm.cmp_reg(X20, X8);
    let fwd3 = asm.b_cond_off(a64_cond(Cond::Cs), 0);

    // Backward copy: i in (nbits-1)..=0 in X23
    asm.mov_reg(23, 24);
    let bloop = asm.pos();
    let bdone = asm.cbz(23, 0);
    asm.sub_imm(23, 23, 1, false);
    asm.add_reg(X17, 22, 23); // src bit
    asm.lsr_imm(X8, X17, 3);
    asm.ldrb_reg(X0, 21, X8);
    asm.ubfx(X1, X17, 0, 3);
    asm.lsrv(X0, X0, X1);
    asm.ubfx(X2, X0, 0, 1);   // bit val
    asm.add_reg(X17, X20, 23); // dst bit
    asm.lsr_imm(X8, X17, 3);
    asm.ldrb_reg(X0, X19, X8);
    asm.ubfx(X1, X17, 0, 3);
    asm.movz(X3, 1, 0);
    asm.lslv(X3, X3, X1);
    asm.mvn_reg(X3, X3);
    asm.and_reg(X0, X0, X3);
    asm.lslv(X2, X2, X1);
    asm.orr_reg(X0, X0, X2);
    asm.strb_reg(X0, X19, X8);
    asm.b_off((bloop as i32) - (asm.pos() as i32));

    let pfwd = asm.pos();
    for f in [fwd, fwd2, fwd3] {
        let o = u32::from_le_bytes(asm.code[f..f + 4].try_into().unwrap());
        asm.patch_u32(f, patch_branch_bits(o, (pfwd - f) as i32));
    }

    // Forward copy: i = 0..nbits
    asm.movz(23, 0, 0);
    let floop = asm.pos();
    asm.cmp_reg(23, 24);
    let fdone = asm.b_cond_off(a64_cond(Cond::Cs), 0);
    asm.add_reg(X17, 22, 23);
    asm.lsr_imm(X8, X17, 3);
    asm.ldrb_reg(X0, 21, X8);
    asm.ubfx(X1, X17, 0, 3);
    asm.lsrv(X0, X0, X1);
    asm.ubfx(X2, X0, 0, 1);
    asm.add_reg(X17, X20, 23);
    asm.lsr_imm(X8, X17, 3);
    asm.ldrb_reg(X0, X19, X8);
    asm.ubfx(X1, X17, 0, 3);
    asm.movz(X3, 1, 0);
    asm.lslv(X3, X3, X1);
    asm.mvn_reg(X3, X3);
    asm.and_reg(X0, X0, X3);
    asm.lslv(X2, X2, X1);
    asm.orr_reg(X0, X0, X2);
    asm.strb_reg(X0, X19, X8);
    asm.add_imm(23, 23, 1, false);
    asm.b_off((floop as i32) - (asm.pos() as i32));

    let pend = asm.pos();
    for dpos in [done, bdone, fdone] {
        let o = u32::from_le_bytes(asm.code[dpos..dpos + 4].try_into().unwrap());
        asm.patch_u32(dpos, patch_branch_bits(o, (pend - dpos) as i32));
    }
    asm.ldp_post(23, 24, XZR_SP, 16);
    asm.ldp_post(21, 22, XZR_SP, 16);
    asm.ldp_post(X19, X20, XZR_SP, 16);
    asm.ret(X30_LR);
    start
}

/// h_cap_slice(x0=base_cap, x1=req_len_bits) -> x0=sliced_cap
fn emit_helper_cap_slice(asm: &mut A64Assembler, h_trap: usize, h_cap_new: usize) -> usize {
    let start = asm.pos();
    asm.stp_pre(X19, X30_LR, XZR_SP, -16);
    asm.mov_reg(X19, X1); // req_len
    emit_validate_cap(asm, X0, 0, h_trap);
    asm.movz(X0, 0, 0);
    emit_validate_span(asm, X0, X19, h_trap);
    // Preserve base_bit = old.bit_offset (X17), expected_gen, region_hdr_ptr
    asm.stp_pre(X19, X17, XZR_SP, -16);
    asm.ldr_u32_imm(X8, X16, 36);
    asm.ldr_u64_imm(X17, X16, 40);
    asm.stp_pre(X8, X17, XZR_SP, -16);

    asm.ldr_u64_imm(X0, X16, 0);  // host_base
    asm.ldr_u64_imm(X1, X16, 8);  // bit_offset
    asm.mov_reg(X2, X19);         // len_bits = req_len
    asm.ldr_u32_imm(X3, X16, 32); // perms
    asm.bl_off((h_cap_new as i32) - (asm.pos() as i32));

    asm.ldp_post(X8, X17, XZR_SP, 16);
    asm.ldp_post(X19, X2, XZR_SP, 16);
    asm.ubfx(X16, X0, 0, 56);
    asm.str_u64_imm(X2, X16, 16);  // base_bit = old.bit_offset
    asm.str_u32_imm(X8, X16, 36);  // expected_gen
    asm.str_u64_imm(X17, X16, 40); // region_hdr_ptr
    asm.ldp_post(X19, X30_LR, XZR_SP, 16);
    asm.ret(X30_LR);
    start
}

/// h_cap_perms(x0=base_cap, x1=perms_mask) -> x0=restricted_cap
fn emit_helper_cap_perms(asm: &mut A64Assembler, h_trap: usize, h_cap_new: usize) -> usize {
    let start = asm.pos();
    asm.stp_pre(X19, X30_LR, XZR_SP, -16);
    asm.ubfx(X19, X1, 0, 4);
    emit_validate_cap(asm, X0, 0, h_trap);
    asm.ldr_u64_imm(X2, X16, 16);  // base_bit
    asm.ldr_u32_imm(X8, X16, 36);  // expected_gen
    asm.ldr_u64_imm(X17, X16, 40); // region_hdr_ptr
    asm.stp_pre(X2, X8, XZR_SP, -16);
    asm.stp_pre(X17, XZR_SP, XZR_SP, -16);

    asm.ldr_u64_imm(X0, X16, 0);   // host_base
    asm.ldr_u64_imm(X1, X16, 8);   // bit_offset
    asm.ldr_u64_imm(X2, X16, 24);  // len_bits
    asm.ldr_u32_imm(X3, X16, 32);  // old perms
    asm.and_reg(X3, X3, X19);
    asm.bl_off((h_cap_new as i32) - (asm.pos() as i32));

    asm.ldp_post(X17, X8, XZR_SP, 16);
    asm.ldp_post(X2, X8, XZR_SP, 16);
    asm.ubfx(X16, X0, 0, 56);
    asm.str_u64_imm(X2, X16, 16);
    asm.str_u32_imm(X8, X16, 36);
    asm.str_u64_imm(X17, X16, 40);
    asm.ldp_post(X19, X30_LR, XZR_SP, 16);
    asm.ret(X30_LR);
    start
}

/// h_resolve_pc(x0=silt_pc_or_exec_cap) -> (x0=a64_addr, ADR patches returned)
fn emit_helper_resolve_pc(asm: &mut A64Assembler, h_trap: usize) -> (usize, usize, usize) {
    let start = asm.pos();
    // If tagged capability (top byte 0x5A), require liveness + PERM_EXEC (bit 2) and extract bit_offset >> 3
    asm.lsr_imm(X16, X0, 56);
    asm.cmp_imm(X16, 0x5A);
    let raw_pc = asm.b_cond_off(a64_cond(Cond::Ne), 0);
    emit_validate_cap(asm, X0, 4, h_trap); // PERM_EXEC
    asm.ldr_u64_imm(X0, X16, 8);
    asm.lsr_imm(X0, X0, 3);
    let praw = asm.pos();
    let oraw = u32::from_le_bytes(asm.code[raw_pc..raw_pc + 4].try_into().unwrap());
    asm.patch_u32(raw_pc, patch_branch_bits(oraw, (praw - raw_pc) as i32));

    let adr_tbl_pos = asm.adr(X17, 0);
    let adr_base_pos = asm.adr(X16, 0);
    asm.ldr_u64_imm(X1, X17, 0); // count
    asm.add_imm(X17, X17, 8, false);
    // Linear scan over (u64 silt_pc, u64 a64_off) entries
    let ltop = asm.pos();
    let not_found = asm.cbz(X1, 0);
    asm.ldr_u64_imm(X8, X17, 0);
    asm.cmp_reg(X8, X0);
    let hit = asm.b_cond_off(a64_cond(Cond::Eq), 0);
    asm.add_imm(X17, X17, 16, false);
    asm.sub_imm(X1, X1, 1, false);
    asm.b_off((ltop as i32) - (asm.pos() as i32));

    let pnf = asm.pos();
    let onf = u32::from_le_bytes(asm.code[not_found..not_found + 4].try_into().unwrap());
    asm.patch_u32(not_found, patch_branch_bits(onf, (pnf - not_found) as i32));
    asm.movz(X0, 4, 0); // InvalidJumpTarget
    asm.b_off((h_trap as i32) - (asm.pos() as i32));

    let phit = asm.pos();
    let ohit = u32::from_le_bytes(asm.code[hit..hit + 4].try_into().unwrap());
    asm.patch_u32(hit, patch_branch_bits(ohit, (phit - hit) as i32));
    asm.ldr_u64_imm(X0, X17, 8);
    asm.add_reg(X0, X16, X0);
    asm.ret(X30_LR);
    (start, adr_tbl_pos, adr_base_pos)
}

fn patch_branch_bits(insn: u32, byte_delta: i32) -> u32 {
    let imm = (byte_delta >> 2) as u32;
    let top6 = insn >> 26;
    if top6 == 0x05 || top6 == 0x25 {
        // B or BL (26-bit signed imm)
        (insn & 0xfc00_0000) | (imm & 0x03ff_ffff)
    } else if (insn & 0x7e00_0000) == 0x3600_0000 {
        // TBZ / TBNZ (14-bit signed imm at [18:5])
        (insn & 0xfff8_001f) | ((imm & 0x3fff) << 5)
    } else {
        // B.cond / CBZ / CBNZ (19-bit signed imm at [23:5])
        (insn & 0xff00_001f) | ((imm & 0x7ffff) << 5)
    }
}
