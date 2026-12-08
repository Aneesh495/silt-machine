//! Transparent small-step reference VM decoding every instruction from memory per step.

use crate::hostcall::{HostPolicy, HostState};
use crate::memory::{BitCap, BitMemory, RegValue, PERM_EXEC, REGION_TEXT};
use silt_isa::arith::{AluOp, BitFieldOp};
use silt_isa::instr::{AluImmOp, Instruction, ShiftImmKind};
use silt_isa::{
    decode, eval_alu, eval_bitfield, eval_cmp, eval_cond, eval_unary, scan_boundaries,
    ArithVariant, CapQueryKind, Flags, Reg, TrapReason, Width, REG_FP, REG_LR, REG_SP, REG_ZR,
};
use silt_obj::SiltExecutable;
use std::collections::HashSet;

pub const DEFAULT_FUEL: u64 = 10_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    Halted(i64),
    Trap(TrapReason),
    Breakpoint(u64),
    Watchpoint { region: u32, bit_offset: u64 },
    StepPaused,
}

#[derive(Debug, Clone)]
pub struct TraceEntry {
    pub step: u64,
    pub pc: u64,
    pub instr: String,
    pub flags: Flags,
    pub regs_low: [u64; 8],
}

#[derive(Debug, Clone)]
pub struct VmOutcome {
    pub stop: StopReason,
    pub steps: u64,
    pub final_pc: u64,
    pub flags: Flags,
    pub regs: [RegValue; 32],
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub debug_events: Vec<u64>,
    pub trace: Vec<TraceEntry>,
}

pub struct ReferenceVm {
    pub pc: u64,
    pub regs: [RegValue; 32],
    pub flags: Flags,
    pub mem: BitMemory,
    pub host: HostState,
    pub fuel: u64,
    pub steps: u64,
    pub code_boundaries: HashSet<usize>,
    pub record_trace: bool,
    pub max_trace_entries: usize,
    pub trace: Vec<TraceEntry>,
    pub call_stack: Vec<u64>,
}

impl ReferenceVm {
    pub fn from_executable(
        exe: &SiltExecutable,
        policy: HostPolicy,
        args: Vec<String>,
        stdin: Vec<u8>,
        fuel: u64,
    ) -> Result<Self, TrapReason> {
        // .bss is allocated eagerly; refuse sizes beyond the format limit
        // rather than aborting on allocation.
        if exe.bss_bytes > silt_obj::MAX_BSS_BYTES {
            return Err(TrapReason::OutOfBounds);
        }
        let boundaries = scan_boundaries(&exe.text).map_err(|_| TrapReason::ReservedOpcode)?;
        let code_boundaries: HashSet<usize> = boundaries.into_iter().collect();
        let allow_unchecked = (exe.features & silt_obj::FEATURE_ALLOW_UNCHECKED) != 0;
        let mem = BitMemory::new(
            exe.text.clone(),
            exe.rodata.clone(),
            exe.data.clone(),
            exe.bss_bytes,
            allow_unchecked,
        );
        let mut regs = [RegValue::Bits(0); 32];
        let sp_cap = mem.initial_stack_cap();
        regs[REG_SP as usize] = RegValue::Cap(sp_cap);
        regs[REG_FP as usize] = RegValue::Cap(sp_cap);
        regs[REG_LR as usize] = RegValue::Bits(u64::MAX);

        Ok(Self {
            pc: exe.entry_offset,
            regs,
            flags: Flags::default(),
            mem,
            host: HostState::new(policy, args, stdin),
            fuel,
            steps: 0,
            code_boundaries,
            record_trace: false,
            max_trace_entries: 100_000,
            trace: Vec::new(),
            call_stack: vec![exe.entry_offset],
        })
    }

    #[inline]
    fn get_reg(&self, r: Reg) -> RegValue {
        if r.0 == REG_ZR {
            RegValue::Bits(0)
        } else {
            self.regs[r.0 as usize]
        }
    }

    #[inline]
    fn set_reg(&mut self, r: Reg, val: RegValue) {
        if r.0 != REG_ZR {
            self.regs[r.0 as usize] = val;
        }
    }

    pub fn run(&mut self) -> VmOutcome {
        let stop = loop {
            match self.step_one() {
                Ok(None) => continue,
                Ok(Some(reason)) => break reason,
                Err(trap) => break StopReason::Trap(trap),
            }
        };
        VmOutcome {
            stop,
            steps: self.steps,
            final_pc: self.pc,
            flags: self.flags,
            regs: self.regs,
            stdout: self.host.stdout.clone(),
            stderr: self.host.stderr.clone(),
            debug_events: self.host.debug_events.clone(),
            trace: self.trace.clone(),
        }
    }

    pub fn step_one(&mut self) -> Result<Option<StopReason>, TrapReason> {
        if self.fuel == 0 {
            return Err(TrapReason::FuelExhausted);
        }
        let pc_usize = usize::try_from(self.pc).map_err(|_| TrapReason::InvalidInstructionPointer)?;
        let (instr, ilen) = {
            let code = &self.mem.regions[REGION_TEXT as usize].bytes;
            if pc_usize >= code.len() {
                return Err(TrapReason::InvalidInstructionPointer);
            }
            if !self.code_boundaries.contains(&pc_usize) {
                return Err(TrapReason::InvalidJumpTarget);
            }
            decode(&code[pc_usize..]).map_err(|_| TrapReason::ReservedOpcode)?
        };

        self.fuel -= 1;
        self.steps += 1;

        if self.record_trace && self.trace.len() < self.max_trace_entries {
            let mut regs_low = [0u64; 8];
            for (idx, slot) in regs_low.iter_mut().enumerate() {
                *slot = self.regs[idx].as_bits();
            }
            self.trace.push(TraceEntry {
                step: self.steps,
                pc: self.pc,
                instr: instr.to_string(),
                flags: self.flags,
                regs_low,
            });
        }

        let next_pc = self.pc + (ilen as u64);
        self.mem.last_write = None;

        match instr {
            Instruction::Nop => self.pc = next_pc,
            Instruction::Halt => return Ok(Some(StopReason::Halted(self.get_reg(Reg(0)).as_bits() as i64))),
            Instruction::TrapS { code } | Instruction::Trap { code } => {
                return Err(TrapReason::ExplicitTrap(code));
            }
            Instruction::Ret => {
                let target = self.get_reg(Reg::LR);
                if matches!(target, RegValue::Bits(u64::MAX)) {
                    return Ok(Some(StopReason::Halted(self.get_reg(Reg(0)).as_bits() as i64)));
                }
                let tgt = self.validate_code_target(target)?;
                if self.call_stack.len() > 1 {
                    self.call_stack.pop();
                }
                self.pc = tgt;
            }
            Instruction::MovS { rd, rs } => {
                let v = self.get_reg(rs);
                self.set_reg(rd, v);
                self.pc = next_pc;
            }
            Instruction::LdiS { rd, imm } => {
                self.set_reg(rd, RegValue::Bits(imm as i64 as u64));
                self.pc = next_pc;
            }
            Instruction::AddS { rd, rs } => {
                let res = self.get_reg(rd).as_bits().wrapping_add(self.get_reg(rs).as_bits());
                self.set_reg(rd, RegValue::Bits(res));
                self.pc = next_pc;
            }
            Instruction::SubS { rd, rs } => {
                let res = self.get_reg(rd).as_bits().wrapping_sub(self.get_reg(rs).as_bits());
                self.set_reg(rd, RegValue::Bits(res));
                self.pc = next_pc;
            }
            Instruction::AddiS { rd, imm } => {
                let res = self.get_reg(rd).as_bits().wrapping_add(imm as i64 as u64);
                self.set_reg(rd, RegValue::Bits(res));
                self.pc = next_pc;
            }
            Instruction::CmpS { ra, rb } => {
                let a = self.get_reg(ra).as_bits();
                let b = self.get_reg(rb).as_bits();
                self.flags = eval_cmp(silt_isa::CmpOp::Cmp, Width::W64, a, b);
                self.pc = next_pc;
            }
            Instruction::AndS { rd, rs } => {
                let res = self.get_reg(rd).as_bits() & self.get_reg(rs).as_bits();
                self.set_reg(rd, RegValue::Bits(res));
                self.pc = next_pc;
            }
            Instruction::OrrS { rd, rs } => {
                let res = self.get_reg(rd).as_bits() | self.get_reg(rs).as_bits();
                self.set_reg(rd, RegValue::Bits(res));
                self.pc = next_pc;
            }
            Instruction::EorS { rd, rs } => {
                let res = self.get_reg(rd).as_bits() ^ self.get_reg(rs).as_bits();
                self.set_reg(rd, RegValue::Bits(res));
                self.pc = next_pc;
            }
            Instruction::PushS { rs } => {
                let sp = self.get_reg(Reg::SP).as_cap()?;
                let new_off = sp.bit_offset.checked_sub(64).ok_or(TrapReason::OutOfBounds)?;
                let mut new_sp = sp;
                new_sp.bit_offset = new_off;
                let val = self.get_reg(rs);
                self.mem.write_reg_slot(new_sp, 0, val)?;
                self.set_reg(Reg::SP, RegValue::Cap(new_sp));
                self.pc = next_pc;
            }
            Instruction::PopS { rd } => {
                let sp = self.get_reg(Reg::SP).as_cap()?;
                let val = self.mem.read_reg_slot(sp, 0)?;
                let mut new_sp = sp;
                new_sp.bit_offset = sp.bit_offset.checked_add(64).ok_or(TrapReason::OutOfBounds)?;
                self.set_reg(Reg::SP, RegValue::Cap(new_sp));
                self.set_reg(rd, val);
                self.pc = next_pc;
            }
            Instruction::BranchS { offset_bytes } => {
                self.pc = self.branch_rel(offset_bytes as i64)?;
            }
            Instruction::BranchM { offset_bytes } | Instruction::BranchL { offset_bytes } => {
                self.pc = self.branch_rel(offset_bytes as i64)?;
            }
            Instruction::BranchCondS { cond, offset_bytes } => {
                if eval_cond(cond, self.flags) {
                    self.pc = self.branch_rel(offset_bytes as i64)?;
                } else {
                    self.pc = next_pc;
                }
            }
            Instruction::BranchCondM { cond, offset_bytes }
            | Instruction::BranchCondL { cond, offset_bytes } => {
                if eval_cond(cond, self.flags) {
                    self.pc = self.branch_rel(offset_bytes as i64)?;
                } else {
                    self.pc = next_pc;
                }
            }
            Instruction::CallM { offset_bytes } | Instruction::CallL { offset_bytes } => {
                let tgt = self.branch_rel(offset_bytes as i64)?;
                self.set_reg(Reg::LR, RegValue::Bits(next_pc));
                self.call_stack.push(tgt);
                self.pc = tgt;
            }
            Instruction::TailM { offset_bytes } | Instruction::TailL { offset_bytes } => {
                let tgt = self.branch_rel(offset_bytes as i64)?;
                if let Some(top) = self.call_stack.last_mut() {
                    *top = tgt;
                }
                self.pc = tgt;
            }
            Instruction::CallR { target } => {
                let tgt = self.validate_code_target(self.get_reg(target))?;
                self.set_reg(Reg::LR, RegValue::Bits(next_pc));
                self.call_stack.push(tgt);
                self.pc = tgt;
            }
            Instruction::Br { target } => {
                let tgt = self.validate_code_target(self.get_reg(target))?;
                self.pc = tgt;
            }
            Instruction::Cbz { rt, offset_bytes } => {
                if self.get_reg(rt).is_zero() {
                    self.pc = self.branch_rel(offset_bytes as i64)?;
                } else {
                    self.pc = next_pc;
                }
            }
            Instruction::Cbnz { rt, offset_bytes } => {
                if !self.get_reg(rt).is_zero() {
                    self.pc = self.branch_rel(offset_bytes as i64)?;
                } else {
                    self.pc = next_pc;
                }
            }
            Instruction::AdrM { rd, offset_bytes } | Instruction::AdrL { rd, offset_bytes } => {
                let vaddr = (self.pc as i64) + (offset_bytes as i64);
                let cap = self.mem.cap_from_vaddr(vaddr)?;
                self.set_reg(rd, RegValue::Cap(cap));
                self.pc = next_pc;
            }
            Instruction::AdrpX { rd, offset_bytes } => {
                let vaddr = (self.pc as i64).saturating_add(offset_bytes);
                let cap = self.mem.cap_from_vaddr(vaddr)?;
                self.set_reg(rd, RegValue::Cap(cap));
                self.pc = next_pc;
            }
            Instruction::Alu { op, width, variant, rd, ra, rb } => {
                let a = self.get_reg(ra).as_bits();
                let b = self.get_reg(rb).as_bits();
                let res = eval_alu(op, width, variant, a, b, self.flags)?;
                self.set_reg(rd, RegValue::Bits(res.value));
                if let Some(f) = res.flags {
                    self.flags = f;
                }
                self.pc = next_pc;
            }
            Instruction::AluImm { op, width, rd, ra, imm } => {
                let a = self.get_reg(ra).as_bits();
                let b = imm as i64 as u64;
                match op {
                    AluImmOp::Addi => {
                        let res = eval_alu(AluOp::Add, width, ArithVariant::Wrap, a, b, self.flags)?;
                        self.set_reg(rd, RegValue::Bits(res.value));
                    }
                    AluImmOp::Subi => {
                        let res = eval_alu(AluOp::Sub, width, ArithVariant::Wrap, a, b, self.flags)?;
                        self.set_reg(rd, RegValue::Bits(res.value));
                    }
                    AluImmOp::Andi => {
                        let res = eval_alu(AluOp::And, width, ArithVariant::Wrap, a, b, self.flags)?;
                        self.set_reg(rd, RegValue::Bits(res.value));
                    }
                    AluImmOp::Orri => {
                        let res = eval_alu(AluOp::Orr, width, ArithVariant::Wrap, a, b, self.flags)?;
                        self.set_reg(rd, RegValue::Bits(res.value));
                    }
                    AluImmOp::Eori => {
                        let res = eval_alu(AluOp::Eor, width, ArithVariant::Wrap, a, b, self.flags)?;
                        self.set_reg(rd, RegValue::Bits(res.value));
                    }
                    AluImmOp::Cmpi => {
                        self.flags = eval_cmp(silt_isa::CmpOp::Cmp, width, a, b);
                    }
                }
                self.pc = next_pc;
            }
            Instruction::ShiftImm { kind, width, rd, ra, shift } => {
                let op = match kind {
                    ShiftImmKind::Shl => AluOp::Shl,
                    ShiftImmKind::Shr => AluOp::Shr,
                    ShiftImmKind::Sar => AluOp::Sar,
                };
                let a = self.get_reg(ra).as_bits();
                let res = eval_alu(op, width, ArithVariant::Wrap, a, shift as u64, self.flags)?;
                self.set_reg(rd, RegValue::Bits(res.value));
                self.pc = next_pc;
            }
            Instruction::BitOp { op, width, rd, ra } => {
                let a = self.get_reg(ra).as_bits();
                let val = eval_unary(op, width, a)?;
                self.set_reg(rd, RegValue::Bits(val));
                self.pc = next_pc;
            }
            Instruction::Cmp { op, width, ra, rb } => {
                let a = self.get_reg(ra).as_bits();
                let b = self.get_reg(rb).as_bits();
                self.flags = eval_cmp(op, width, a, b);
                self.pc = next_pc;
            }
            Instruction::Csel { cond, rd, ra, rb } => {
                let v = if eval_cond(cond, self.flags) {
                    self.get_reg(ra)
                } else {
                    self.get_reg(rb)
                };
                self.set_reg(rd, v);
                self.pc = next_pc;
            }
            Instruction::Movi16 { rd, hw, keep, imm16 } => {
                let shift = (hw as u32) * 16;
                let base = if keep { self.get_reg(rd).as_bits() } else { 0 };
                let clear = !(0xFFFFu64 << shift);
                let val = (base & clear) | ((imm16 as u64) << shift);
                self.set_reg(rd, RegValue::Bits(val));
                self.pc = next_pc;
            }
            Instruction::Movi32 { rd, sext, imm32 } => {
                let val = if sext { imm32 as i32 as i64 as u64 } else { imm32 as u64 };
                self.set_reg(rd, RegValue::Bits(val));
                self.pc = next_pc;
            }
            Instruction::Movi48 { rd, sext, imm48 } => {
                let val = if sext {
                    silt_isa::sign_extend(imm48, 48).unwrap() as u64
                } else {
                    imm48
                };
                self.set_reg(rd, RegValue::Bits(val));
                self.pc = next_pc;
            }
            Instruction::BextU { rd, ra, lsb, width } => {
                let v = eval_bitfield(BitFieldOp::ExtractU, 0, self.get_reg(ra).as_bits(), lsb, width);
                self.set_reg(rd, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::BextS { rd, ra, lsb, width } => {
                let v = eval_bitfield(BitFieldOp::ExtractS, 0, self.get_reg(ra).as_bits(), lsb, width);
                self.set_reg(rd, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::Bins { rd, ra, lsb, width } => {
                let v = eval_bitfield(
                    BitFieldOp::Insert,
                    self.get_reg(rd).as_bits(),
                    self.get_reg(ra).as_bits(),
                    lsb,
                    width,
                );
                self.set_reg(rd, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::RdFlags { rd } => {
                self.set_reg(rd, RegValue::Bits(self.flags.pack()));
                self.pc = next_pc;
            }
            Instruction::WrFlags { ra } => {
                self.flags = Flags::unpack(self.get_reg(ra).as_bits());
                self.pc = next_pc;
            }
            Instruction::SetCc { rd, cond } => {
                self.set_reg(rd, RegValue::Bits(eval_cond(cond, self.flags) as u64));
                self.pc = next_pc;
            }
            Instruction::LdBitU { rt, base, width, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let v = self.mem.read_bits(cap, bit_off as i64, width, false)?;
                self.set_reg(rt, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::LdBitS { rt, base, width, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let v = self.mem.read_bits(cap, bit_off as i64, width, true)?;
                self.set_reg(rt, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::StBit { rt, base, width, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let val = self.get_reg(rt).as_bits();
                self.mem.write_bits(cap, bit_off as i64, width, val)?;
                self.pc = next_pc;
            }
            Instruction::LdBitUX { rt, base, idx, width, scale_log2 } => {
                let cap = self.get_reg(base).as_cap()?;
                let disp = (self.get_reg(idx).as_bits() as i64).wrapping_shl(scale_log2 as u32);
                let v = self.mem.read_bits(cap, disp, width, false)?;
                self.set_reg(rt, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::LdBitSX { rt, base, idx, width, scale_log2 } => {
                let cap = self.get_reg(base).as_cap()?;
                let disp = (self.get_reg(idx).as_bits() as i64).wrapping_shl(scale_log2 as u32);
                let v = self.mem.read_bits(cap, disp, width, true)?;
                self.set_reg(rt, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::StBitX { rt, base, idx, width, scale_log2 } => {
                let cap = self.get_reg(base).as_cap()?;
                let disp = (self.get_reg(idx).as_bits() as i64).wrapping_shl(scale_log2 as u32);
                let val = self.get_reg(rt).as_bits();
                self.mem.write_bits(cap, disp, width, val)?;
                self.pc = next_pc;
            }
            Instruction::LdBitL { rt, base, width, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let v = self.mem.read_bits(cap, bit_off as i64, width, false)?;
                self.set_reg(rt, RegValue::Bits(v));
                self.pc = next_pc;
            }
            Instruction::StBitL { rt, base, width, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let val = self.get_reg(rt).as_bits();
                self.mem.write_bits(cap, bit_off as i64, width, val)?;
                self.pc = next_pc;
            }
            Instruction::LdCap { rt, base, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let loaded = self.mem.read_cap(cap, bit_off as i64)?;
                self.set_reg(rt, RegValue::Cap(loaded));
                self.pc = next_pc;
            }
            Instruction::StCap { rt, base, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let stored = self.get_reg(rt).as_cap()?;
                self.mem.write_cap(cap, bit_off as i64, stored)?;
                self.pc = next_pc;
            }
            Instruction::CapOff { rd, base, idx } => {
                let cap = self.get_reg(base).as_cap()?;
                let delta = self.get_reg(idx).as_bits() as i64 as i128;
                let next_off = (cap.bit_offset as i128) + delta;
                if next_off < 0 || next_off > (u64::MAX as i128) {
                    return Err(TrapReason::OutOfBounds);
                }
                let mut updated = cap;
                updated.bit_offset = next_off as u64;
                self.set_reg(rd, RegValue::Cap(updated));
                self.pc = next_pc;
            }
            Instruction::CapOffI { rd, base, bit_off } => {
                let cap = self.get_reg(base).as_cap()?;
                let next_off = (cap.bit_offset as i128) + (bit_off as i128);
                if next_off < 0 || next_off > (u64::MAX as i128) {
                    return Err(TrapReason::OutOfBounds);
                }
                let mut updated = cap;
                updated.bit_offset = next_off as u64;
                self.set_reg(rd, RegValue::Cap(updated));
                self.pc = next_pc;
            }
            Instruction::CapSlice { rd, base, len_bits } => {
                let cap = self.get_reg(base).as_cap()?;
                let req_len = self.get_reg(len_bits).as_bits();
                let end = cap.bit_offset.checked_add(req_len).ok_or(TrapReason::OutOfBounds)?;
                let cap_end = cap.base_bit.checked_add(cap.len_bits).ok_or(TrapReason::OutOfBounds)?;
                if cap.bit_offset < cap.base_bit || end > cap_end {
                    return Err(TrapReason::OutOfBounds);
                }
                let narrowed = BitCap {
                    region: cap.region,
                    bit_offset: cap.bit_offset,
                    base_bit: cap.bit_offset,
                    len_bits: req_len,
                    perms: cap.perms,
                    gen: cap.gen,
                };
                self.set_reg(rd, RegValue::Cap(narrowed));
                self.pc = next_pc;
            }
            Instruction::CapPerms { rd, base, perms_reg } => {
                let cap = self.get_reg(base).as_cap()?;
                let mask = (self.get_reg(perms_reg).as_bits() as u8) & 0x0F;
                let mut attenuated = cap;
                attenuated.perms &= mask;
                self.set_reg(rd, RegValue::Cap(attenuated));
                self.pc = next_pc;
            }
            Instruction::CapQuery { kind, rd, base } => {
                let val = match self.get_reg(base) {
                    RegValue::Bits(_) => match kind {
                        CapQueryKind::IsValid => 0,
                        _ => return Err(TrapReason::CapabilityForgery),
                    },
                    RegValue::Cap(c) => match kind {
                        CapQueryKind::Offset => c.bit_offset.saturating_sub(c.base_bit),
                        CapQueryKind::Base => c.base_bit,
                        CapQueryKind::Len => c.len_bits,
                        CapQueryKind::Perms => c.perms as u64,
                        CapQueryKind::Region => c.region as u64,
                        CapQueryKind::IsValid => {
                            self.mem.validate_cap(c, 0).is_ok() as u64
                        }
                    },
                };
                self.set_reg(rd, RegValue::Bits(val));
                self.pc = next_pc;
            }
            Instruction::StackAlloc { rd, bits_reg } => {
                let bits = self.get_reg(bits_reg).as_bits();
                let cap = self.mem.alloc_stack_bits(bits)?;
                self.set_reg(rd, RegValue::Cap(cap));
                self.pc = next_pc;
            }
            Instruction::HeapAlloc { rd, bits_reg } => {
                let bits = self.get_reg(bits_reg).as_bits();
                let cap = self.mem.alloc_heap_bits(bits)?;
                self.set_reg(rd, RegValue::Cap(cap));
                self.pc = next_pc;
            }
            Instruction::HeapFree { cap } => {
                let c = self.get_reg(cap).as_cap()?;
                self.mem.free_heap_cap(c)?;
                self.pc = next_pc;
            }
            Instruction::BitSliceCopy { dst_cap, src_cap, bits_reg } => {
                let dst = self.get_reg(dst_cap).as_cap()?;
                let src = self.get_reg(src_cap).as_cap()?;
                let nbits = self.get_reg(bits_reg).as_bits();
                self.mem.copy_bits(dst, src, nbits)?;
                self.pc = next_pc;
            }
            Instruction::CapModeSet { unchecked } => {
                if unchecked && !self.mem.allow_unchecked {
                    return Err(TrapReason::PermissionDenied);
                }
                self.mem.unchecked_mode = unchecked;
                self.pc = next_pc;
            }
            Instruction::Enter { frame_bytes, saved_regs } => {
                let mut sp = self.get_reg(Reg::SP).as_cap()?;
                let push_slots = 2 + (saved_regs as u64);
                let total_bits = push_slots * 64 + (frame_bytes as u64) * 8;
                let needed_low = sp.bit_offset.checked_sub(total_bits).ok_or(TrapReason::OutOfBounds)?;
                if needed_low < sp.base_bit {
                    return Err(TrapReason::OutOfBounds);
                }
                // Push FP, LR, r16..r16+saved_regs
                sp.bit_offset -= 64;
                self.mem.write_reg_slot(sp, 0, self.get_reg(Reg::FP))?;
                sp.bit_offset -= 64;
                self.mem.write_reg_slot(sp, 0, self.get_reg(Reg::LR))?;
                for k in 0..saved_regs {
                    sp.bit_offset -= 64;
                    self.mem.write_reg_slot(sp, 0, self.get_reg(Reg(16 + k)))?;
                }
                self.set_reg(Reg::FP, RegValue::Cap(sp));
                sp.bit_offset -= (frame_bytes as u64) * 8;
                self.set_reg(Reg::SP, RegValue::Cap(sp));
                self.mem.push_frame();
                self.pc = next_pc;
            }
            Instruction::Leave { saved_regs, .. } => {
                self.mem.pop_frame();
                let mut sp = self.get_reg(Reg::FP).as_cap()?;
                for k in (0..saved_regs).rev() {
                    let v = self.mem.read_reg_slot(sp, 0)?;
                    self.set_reg(Reg(16 + k), v);
                    sp.bit_offset += 64;
                }
                let lr_val = self.mem.read_reg_slot(sp, 0)?;
                self.set_reg(Reg::LR, lr_val);
                sp.bit_offset += 64;
                let fp_val = self.mem.read_reg_slot(sp, 0)?;
                self.set_reg(Reg::FP, fp_val);
                sp.bit_offset += 64;
                self.set_reg(Reg::SP, RegValue::Cap(sp));
                self.pc = next_pc;
            }
            Instruction::HostCall { id, flags } => {
                if let Some(exit_code) = self.host.invoke(id, flags, &mut self.regs, &mut self.mem)? {
                    return Ok(Some(StopReason::Halted(exit_code)));
                }
                self.pc = next_pc;
            }
        }
        Ok(None)
    }

    fn branch_rel(&self, delta: i64) -> Result<u64, TrapReason> {
        let tgt = (self.pc as i64) + delta;
        if tgt < 0 {
            return Err(TrapReason::InvalidJumpTarget);
        }
        let tu = tgt as usize;
        if !self.code_boundaries.contains(&tu) {
            return Err(TrapReason::InvalidJumpTarget);
        }
        Ok(tgt as u64)
    }

    fn validate_code_target(&self, val: RegValue) -> Result<u64, TrapReason> {
        let off = match val {
            RegValue::Bits(addr) => addr,
            RegValue::Cap(c) => {
                if c.region != REGION_TEXT || (c.perms & PERM_EXEC) == 0 || (c.bit_offset & 7) != 0 {
                    return Err(TrapReason::InvalidJumpTarget);
                }
                let _ = self.mem.validate_cap(c, PERM_EXEC)?;
                c.bit_offset >> 3
            }
        };
        let off_usize = usize::try_from(off).map_err(|_| TrapReason::InvalidJumpTarget)?;
        if !self.code_boundaries.contains(&off_usize) {
            return Err(TrapReason::InvalidJumpTarget);
        }
        Ok(off)
    }
}
