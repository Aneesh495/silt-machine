//! Pre-decoded optimized VM preserving exact Silt-1 semantics, fuel, and capability traps.

use crate::hostcall::{HostPolicy, HostState};
use crate::memory::{BitCap, BitMemory, RegValue, PERM_EXEC, REGION_TEXT};
use crate::ref_vm::{StopReason, VmOutcome, DEFAULT_FUEL};
use silt_isa::arith::{AluOp, BitFieldOp};
use silt_isa::instr::{AluImmOp, Instruction, ShiftImmKind};
use silt_isa::{
    decode, eval_alu, eval_bitfield, eval_cmp, eval_cond, eval_unary, ArithVariant, CapQueryKind,
    Flags, Reg, TrapReason, Width, REG_FP, REG_LR, REG_SP, REG_ZR,
};
use silt_obj::SiltExecutable;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy)]
enum FastOp {
    Exec {
        pc: u64,
        next_pc: u64,
        instr: Instruction,
        resolved_target_slot: Option<usize>,
    },
}

pub struct OptimizedVm {
    slots: Vec<FastOp>,
    pc_to_slot: Vec<u32>,
    ip: usize,
    pub regs: [RegValue; 32],
    pub flags: Flags,
    pub mem: BitMemory,
    pub host: HostState,
    pub fuel: u64,
    pub steps: u64,
}

impl OptimizedVm {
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
        let mut pc_to_slot = vec![u32::MAX; exe.text.len()];
        let mut raw_decoded = Vec::new();
        let mut pc = 0usize;
        let mut offset_map = HashMap::new();

        while pc < exe.text.len() {
            let (instr, len) = decode(&exe.text[pc..]).map_err(|_| TrapReason::ReservedOpcode)?;
            let slot_idx = raw_decoded.len();
            pc_to_slot[pc] = slot_idx as u32;
            offset_map.insert(pc, slot_idx);
            raw_decoded.push((pc as u64, (pc + len) as u64, instr));
            pc += len;
        }

        let mut slots = Vec::with_capacity(raw_decoded.len());
        for (cur_pc, next_pc, instr) in raw_decoded {
            let delta_opt = match &instr {
                Instruction::BranchS { offset_bytes } => Some(*offset_bytes as i64),
                Instruction::BranchCondS { offset_bytes, .. } => Some(*offset_bytes as i64),
                Instruction::BranchM { offset_bytes }
                | Instruction::BranchL { offset_bytes }
                | Instruction::BranchCondM { offset_bytes, .. }
                | Instruction::BranchCondL { offset_bytes, .. }
                | Instruction::CallM { offset_bytes }
                | Instruction::CallL { offset_bytes }
                | Instruction::TailM { offset_bytes }
                | Instruction::TailL { offset_bytes }
                | Instruction::Cbz { offset_bytes, .. }
                | Instruction::Cbnz { offset_bytes, .. } => Some(*offset_bytes as i64),
                _ => None,
            };
            let resolved_target_slot = delta_opt.and_then(|d| {
                let tgt = (cur_pc as i64) + d;
                if tgt >= 0 {
                    offset_map.get(&(tgt as usize)).copied()
                } else {
                    None
                }
            });
            slots.push(FastOp::Exec { pc: cur_pc, next_pc, instr, resolved_target_slot });
        }

        let entry_slot = *offset_map
            .get(&(exe.entry_offset as usize))
            .ok_or(TrapReason::InvalidJumpTarget)?;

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
            slots,
            pc_to_slot,
            ip: entry_slot,
            regs,
            flags: Flags::default(),
            mem,
            host: HostState::new(policy, args, stdin),
            fuel,
            steps: 0,
        })
    }

    pub fn new_default(exe: &SiltExecutable) -> Result<Self, TrapReason> {
        Self::from_executable(exe, HostPolicy::default(), Vec::new(), Vec::new(), DEFAULT_FUEL)
    }

    #[inline(always)]
    fn get_reg(&self, r: Reg) -> RegValue {
        if r.0 == REG_ZR {
            RegValue::Bits(0)
        } else {
            self.regs[r.0 as usize]
        }
    }

    #[inline(always)]
    fn set_reg(&mut self, r: Reg, val: RegValue) {
        if r.0 != REG_ZR {
            self.regs[r.0 as usize] = val;
        }
    }

    #[inline]
    fn slot_for_vaddr(&self, val: RegValue) -> Result<usize, TrapReason> {
        let off = match val {
            RegValue::Bits(a) => a,
            RegValue::Cap(c) => {
                if c.region != REGION_TEXT || (c.perms & PERM_EXEC) == 0 || (c.bit_offset & 7) != 0 {
                    return Err(TrapReason::InvalidJumpTarget);
                }
                let _ = self.mem.validate_cap(c, PERM_EXEC)?;
                c.bit_offset >> 3
            }
        };
        let u = usize::try_from(off).map_err(|_| TrapReason::InvalidJumpTarget)?;
        let slot = *self.pc_to_slot.get(u).ok_or(TrapReason::InvalidJumpTarget)?;
        if slot == u32::MAX {
            Err(TrapReason::InvalidJumpTarget)
        } else {
            Ok(slot as usize)
        }
    }

    pub fn run(&mut self) -> VmOutcome {
        let stop = match self.exec_loop() {
            Ok(reason) => reason,
            Err(trap) => StopReason::Trap(trap),
        };
        let final_pc = self
            .slots
            .get(self.ip)
            .map(|FastOp::Exec { pc, .. }| *pc)
            .unwrap_or(self.pc_to_slot.len() as u64);
        VmOutcome {
            stop,
            steps: self.steps,
            final_pc,
            flags: self.flags,
            regs: self.regs,
            stdout: self.host.stdout.clone(),
            stderr: self.host.stderr.clone(),
            debug_events: self.host.debug_events.clone(),
            trace: Vec::new(),
        }
    }

    fn exec_loop(&mut self) -> Result<StopReason, TrapReason> {
        loop {
            if self.fuel == 0 {
                return Err(TrapReason::FuelExhausted);
            }
            let FastOp::Exec { pc, next_pc, instr, resolved_target_slot } =
                *self.slots.get(self.ip).ok_or(TrapReason::InvalidInstructionPointer)?;
            self.fuel -= 1;
            self.steps += 1;

            match instr {
                Instruction::Nop => self.ip += 1,
                Instruction::Halt => {
                    return Ok(StopReason::Halted(self.get_reg(Reg(0)).as_bits() as i64));
                }
                Instruction::TrapS { code } | Instruction::Trap { code } => {
                    return Err(TrapReason::ExplicitTrap(code));
                }
                Instruction::Ret => {
                    let target = self.get_reg(Reg::LR);
                    if matches!(target, RegValue::Bits(u64::MAX)) {
                        return Ok(StopReason::Halted(self.get_reg(Reg(0)).as_bits() as i64));
                    }
                    self.ip = self.slot_for_vaddr(target)?;
                }
                Instruction::MovS { rd, rs } => {
                    let v = self.get_reg(rs);
                    self.set_reg(rd, v);
                    self.ip += 1;
                }
                Instruction::LdiS { rd, imm } => {
                    self.set_reg(rd, RegValue::Bits(imm as i64 as u64));
                    self.ip += 1;
                }
                Instruction::AddS { rd, rs } => {
                    let r = self.get_reg(rd).as_bits().wrapping_add(self.get_reg(rs).as_bits());
                    self.set_reg(rd, RegValue::Bits(r));
                    self.ip += 1;
                }
                Instruction::SubS { rd, rs } => {
                    let r = self.get_reg(rd).as_bits().wrapping_sub(self.get_reg(rs).as_bits());
                    self.set_reg(rd, RegValue::Bits(r));
                    self.ip += 1;
                }
                Instruction::AddiS { rd, imm } => {
                    let r = self.get_reg(rd).as_bits().wrapping_add(imm as i64 as u64);
                    self.set_reg(rd, RegValue::Bits(r));
                    self.ip += 1;
                }
                Instruction::CmpS { ra, rb } => {
                    self.flags = eval_cmp(
                        silt_isa::CmpOp::Cmp,
                        Width::W64,
                        self.get_reg(ra).as_bits(),
                        self.get_reg(rb).as_bits(),
                    );
                    self.ip += 1;
                }
                Instruction::AndS { rd, rs } => {
                    let r = self.get_reg(rd).as_bits() & self.get_reg(rs).as_bits();
                    self.set_reg(rd, RegValue::Bits(r));
                    self.ip += 1;
                }
                Instruction::OrrS { rd, rs } => {
                    let r = self.get_reg(rd).as_bits() | self.get_reg(rs).as_bits();
                    self.set_reg(rd, RegValue::Bits(r));
                    self.ip += 1;
                }
                Instruction::EorS { rd, rs } => {
                    let r = self.get_reg(rd).as_bits() ^ self.get_reg(rs).as_bits();
                    self.set_reg(rd, RegValue::Bits(r));
                    self.ip += 1;
                }
                Instruction::PushS { rs } => {
                    let mut sp = self.get_reg(Reg::SP).as_cap()?;
                    sp.bit_offset = sp.bit_offset.checked_sub(64).ok_or(TrapReason::OutOfBounds)?;
                    let val = self.get_reg(rs);
                    self.mem.write_reg_slot(sp, 0, val)?;
                    self.set_reg(Reg::SP, RegValue::Cap(sp));
                    self.ip += 1;
                }
                Instruction::PopS { rd } => {
                    let mut sp = self.get_reg(Reg::SP).as_cap()?;
                    let val = self.mem.read_reg_slot(sp, 0)?;
                    sp.bit_offset = sp.bit_offset.checked_add(64).ok_or(TrapReason::OutOfBounds)?;
                    self.set_reg(Reg::SP, RegValue::Cap(sp));
                    self.set_reg(rd, val);
                    self.ip += 1;
                }
                Instruction::BranchS { .. }
                | Instruction::BranchM { .. }
                | Instruction::BranchL { .. }
                | Instruction::TailM { .. }
                | Instruction::TailL { .. } => {
                    self.ip = resolved_target_slot.ok_or(TrapReason::InvalidJumpTarget)?;
                }
                Instruction::BranchCondS { cond, .. }
                | Instruction::BranchCondM { cond, .. }
                | Instruction::BranchCondL { cond, .. } => {
                    if eval_cond(cond, self.flags) {
                        self.ip = resolved_target_slot.ok_or(TrapReason::InvalidJumpTarget)?;
                    } else {
                        self.ip += 1;
                    }
                }
                Instruction::CallM { .. } | Instruction::CallL { .. } => {
                    let tgt = resolved_target_slot.ok_or(TrapReason::InvalidJumpTarget)?;
                    self.set_reg(Reg::LR, RegValue::Bits(next_pc));
                    self.ip = tgt;
                }
                Instruction::CallR { target } => {
                    let tgt = self.slot_for_vaddr(self.get_reg(target))?;
                    self.set_reg(Reg::LR, RegValue::Bits(next_pc));
                    self.ip = tgt;
                }
                Instruction::Br { target } => {
                    self.ip = self.slot_for_vaddr(self.get_reg(target))?;
                }
                Instruction::Cbz { rt, .. } => {
                    if self.get_reg(rt).is_zero() {
                        self.ip = resolved_target_slot.ok_or(TrapReason::InvalidJumpTarget)?;
                    } else {
                        self.ip += 1;
                    }
                }
                Instruction::Cbnz { rt, .. } => {
                    if !self.get_reg(rt).is_zero() {
                        self.ip = resolved_target_slot.ok_or(TrapReason::InvalidJumpTarget)?;
                    } else {
                        self.ip += 1;
                    }
                }
                Instruction::AdrM { rd, offset_bytes } | Instruction::AdrL { rd, offset_bytes } => {
                    let cap = self.mem.cap_from_vaddr((pc as i64) + (offset_bytes as i64))?;
                    self.set_reg(rd, RegValue::Cap(cap));
                    self.ip += 1;
                }
                Instruction::AdrpX { rd, offset_bytes } => {
                    let cap = self.mem.cap_from_vaddr((pc as i64).saturating_add(offset_bytes))?;
                    self.set_reg(rd, RegValue::Cap(cap));
                    self.ip += 1;
                }
                Instruction::Alu { op, width, variant, rd, ra, rb } => {
                    let res = eval_alu(
                        op,
                        width,
                        variant,
                        self.get_reg(ra).as_bits(),
                        self.get_reg(rb).as_bits(),
                        self.flags,
                    )?;
                    self.set_reg(rd, RegValue::Bits(res.value));
                    if let Some(f) = res.flags {
                        self.flags = f;
                    }
                    self.ip += 1;
                }
                Instruction::AluImm { op, width, rd, ra, imm } => {
                    let a = self.get_reg(ra).as_bits();
                    let b = imm as i64 as u64;
                    match op {
                        AluImmOp::Addi => {
                            let r = eval_alu(AluOp::Add, width, ArithVariant::Wrap, a, b, self.flags)?;
                            self.set_reg(rd, RegValue::Bits(r.value));
                        }
                        AluImmOp::Subi => {
                            let r = eval_alu(AluOp::Sub, width, ArithVariant::Wrap, a, b, self.flags)?;
                            self.set_reg(rd, RegValue::Bits(r.value));
                        }
                        AluImmOp::Andi => {
                            let r = eval_alu(AluOp::And, width, ArithVariant::Wrap, a, b, self.flags)?;
                            self.set_reg(rd, RegValue::Bits(r.value));
                        }
                        AluImmOp::Orri => {
                            let r = eval_alu(AluOp::Orr, width, ArithVariant::Wrap, a, b, self.flags)?;
                            self.set_reg(rd, RegValue::Bits(r.value));
                        }
                        AluImmOp::Eori => {
                            let r = eval_alu(AluOp::Eor, width, ArithVariant::Wrap, a, b, self.flags)?;
                            self.set_reg(rd, RegValue::Bits(r.value));
                        }
                        AluImmOp::Cmpi => {
                            self.flags = eval_cmp(silt_isa::CmpOp::Cmp, width, a, b);
                        }
                    }
                    self.ip += 1;
                }
                Instruction::ShiftImm { kind, width, rd, ra, shift } => {
                    let op = match kind {
                        ShiftImmKind::Shl => AluOp::Shl,
                        ShiftImmKind::Shr => AluOp::Shr,
                        ShiftImmKind::Sar => AluOp::Sar,
                    };
                    let r = eval_alu(
                        op,
                        width,
                        ArithVariant::Wrap,
                        self.get_reg(ra).as_bits(),
                        shift as u64,
                        self.flags,
                    )?;
                    self.set_reg(rd, RegValue::Bits(r.value));
                    self.ip += 1;
                }
                Instruction::BitOp { op, width, rd, ra } => {
                    let v = eval_unary(op, width, self.get_reg(ra).as_bits())?;
                    self.set_reg(rd, RegValue::Bits(v));
                    self.ip += 1;
                }
                Instruction::Cmp { op, width, ra, rb } => {
                    self.flags = eval_cmp(op, width, self.get_reg(ra).as_bits(), self.get_reg(rb).as_bits());
                    self.ip += 1;
                }
                Instruction::Csel { cond, rd, ra, rb } => {
                    let v = if eval_cond(cond, self.flags) {
                        self.get_reg(ra)
                    } else {
                        self.get_reg(rb)
                    };
                    self.set_reg(rd, v);
                    self.ip += 1;
                }
                Instruction::Movi16 { rd, hw, keep, imm16 } => {
                    let shift = (hw as u32) * 16;
                    let base = if keep { self.get_reg(rd).as_bits() } else { 0 };
                    let val = (base & !(0xFFFFu64 << shift)) | ((imm16 as u64) << shift);
                    self.set_reg(rd, RegValue::Bits(val));
                    self.ip += 1;
                }
                Instruction::Movi32 { rd, sext, imm32 } => {
                    let val = if sext { imm32 as i32 as i64 as u64 } else { imm32 as u64 };
                    self.set_reg(rd, RegValue::Bits(val));
                    self.ip += 1;
                }
                Instruction::Movi48 { rd, sext, imm48 } => {
                    let val = if sext {
                        silt_isa::sign_extend(imm48, 48).unwrap() as u64
                    } else {
                        imm48
                    };
                    self.set_reg(rd, RegValue::Bits(val));
                    self.ip += 1;
                }
                Instruction::BextU { rd, ra, lsb, width } => {
                    let v = eval_bitfield(BitFieldOp::ExtractU, 0, self.get_reg(ra).as_bits(), lsb, width);
                    self.set_reg(rd, RegValue::Bits(v));
                    self.ip += 1;
                }
                Instruction::BextS { rd, ra, lsb, width } => {
                    let v = eval_bitfield(BitFieldOp::ExtractS, 0, self.get_reg(ra).as_bits(), lsb, width);
                    self.set_reg(rd, RegValue::Bits(v));
                    self.ip += 1;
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
                    self.ip += 1;
                }
                Instruction::RdFlags { rd } => {
                    self.set_reg(rd, RegValue::Bits(self.flags.pack()));
                    self.ip += 1;
                }
                Instruction::WrFlags { ra } => {
                    self.flags = Flags::unpack(self.get_reg(ra).as_bits());
                    self.ip += 1;
                }
                Instruction::SetCc { rd, cond } => {
                    self.set_reg(rd, RegValue::Bits(eval_cond(cond, self.flags) as u64));
                    self.ip += 1;
                }
                Instruction::LdBitU { rt, base, width, bit_off } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let v = self.mem.read_bits(cap, bit_off as i64, width, false)?;
                    self.set_reg(rt, RegValue::Bits(v));
                    self.ip += 1;
                }
                Instruction::LdBitS { rt, base, width, bit_off } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let v = self.mem.read_bits(cap, bit_off as i64, width, true)?;
                    self.set_reg(rt, RegValue::Bits(v));
                    self.ip += 1;
                }
                Instruction::StBit { rt, base, width, bit_off } => {
                    let cap = self.get_reg(base).as_cap()?;
                    self.mem.write_bits(cap, bit_off as i64, width, self.get_reg(rt).as_bits())?;
                    self.ip += 1;
                }
                Instruction::LdBitUX { rt, base, idx, width, scale_log2 } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let disp = (self.get_reg(idx).as_bits() as i64).wrapping_shl(scale_log2 as u32);
                    let v = self.mem.read_bits(cap, disp, width, false)?;
                    self.set_reg(rt, RegValue::Bits(v));
                    self.ip += 1;
                }
                Instruction::LdBitSX { rt, base, idx, width, scale_log2 } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let disp = (self.get_reg(idx).as_bits() as i64).wrapping_shl(scale_log2 as u32);
                    let v = self.mem.read_bits(cap, disp, width, true)?;
                    self.set_reg(rt, RegValue::Bits(v));
                    self.ip += 1;
                }
                Instruction::StBitX { rt, base, idx, width, scale_log2 } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let disp = (self.get_reg(idx).as_bits() as i64).wrapping_shl(scale_log2 as u32);
                    self.mem.write_bits(cap, disp, width, self.get_reg(rt).as_bits())?;
                    self.ip += 1;
                }
                Instruction::LdBitL { rt, base, width, bit_off } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let v = self.mem.read_bits(cap, bit_off as i64, width, false)?;
                    self.set_reg(rt, RegValue::Bits(v));
                    self.ip += 1;
                }
                Instruction::StBitL { rt, base, width, bit_off } => {
                    let cap = self.get_reg(base).as_cap()?;
                    self.mem.write_bits(cap, bit_off as i64, width, self.get_reg(rt).as_bits())?;
                    self.ip += 1;
                }
                Instruction::LdCap { rt, base, bit_off } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let c = self.mem.read_cap(cap, bit_off as i64)?;
                    self.set_reg(rt, RegValue::Cap(c));
                    self.ip += 1;
                }
                Instruction::StCap { rt, base, bit_off } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let s = self.get_reg(rt).as_cap()?;
                    self.mem.write_cap(cap, bit_off as i64, s)?;
                    self.ip += 1;
                }
                Instruction::CapOff { rd, base, idx } => {
                    let mut cap = self.get_reg(base).as_cap()?;
                    let next = (cap.bit_offset as i128) + (self.get_reg(idx).as_bits() as i64 as i128);
                    if next < 0 || next > (u64::MAX as i128) {
                        return Err(TrapReason::OutOfBounds);
                    }
                    cap.bit_offset = next as u64;
                    self.set_reg(rd, RegValue::Cap(cap));
                    self.ip += 1;
                }
                Instruction::CapOffI { rd, base, bit_off } => {
                    let mut cap = self.get_reg(base).as_cap()?;
                    let next = (cap.bit_offset as i128) + (bit_off as i128);
                    if next < 0 || next > (u64::MAX as i128) {
                        return Err(TrapReason::OutOfBounds);
                    }
                    cap.bit_offset = next as u64;
                    self.set_reg(rd, RegValue::Cap(cap));
                    self.ip += 1;
                }
                Instruction::CapSlice { rd, base, len_bits } => {
                    let cap = self.get_reg(base).as_cap()?;
                    let req_len = self.get_reg(len_bits).as_bits();
                    let end = cap.bit_offset.checked_add(req_len).ok_or(TrapReason::OutOfBounds)?;
                    let cap_end = cap.base_bit.checked_add(cap.len_bits).ok_or(TrapReason::OutOfBounds)?;
                    if cap.bit_offset < cap.base_bit || end > cap_end {
                        return Err(TrapReason::OutOfBounds);
                    }
                    self.set_reg(
                        rd,
                        RegValue::Cap(BitCap {
                            region: cap.region,
                            bit_offset: cap.bit_offset,
                            base_bit: cap.bit_offset,
                            len_bits: req_len,
                            perms: cap.perms,
                            gen: cap.gen,
                        }),
                    );
                    self.ip += 1;
                }
                Instruction::CapPerms { rd, base, perms_reg } => {
                    let mut cap = self.get_reg(base).as_cap()?;
                    cap.perms &= (self.get_reg(perms_reg).as_bits() as u8) & 0x0F;
                    self.set_reg(rd, RegValue::Cap(cap));
                    self.ip += 1;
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
                            CapQueryKind::IsValid => self.mem.validate_cap(c, 0).is_ok() as u64,
                        },
                    };
                    self.set_reg(rd, RegValue::Bits(val));
                    self.ip += 1;
                }
                Instruction::StackAlloc { rd, bits_reg } => {
                    let cap = self.mem.alloc_stack_bits(self.get_reg(bits_reg).as_bits())?;
                    self.set_reg(rd, RegValue::Cap(cap));
                    self.ip += 1;
                }
                Instruction::HeapAlloc { rd, bits_reg } => {
                    let cap = self.mem.alloc_heap_bits(self.get_reg(bits_reg).as_bits())?;
                    self.set_reg(rd, RegValue::Cap(cap));
                    self.ip += 1;
                }
                Instruction::HeapFree { cap } => {
                    self.mem.free_heap_cap(self.get_reg(cap).as_cap()?)?;
                    self.ip += 1;
                }
                Instruction::BitSliceCopy { dst_cap, src_cap, bits_reg } => {
                    let dst = self.get_reg(dst_cap).as_cap()?;
                    let src = self.get_reg(src_cap).as_cap()?;
                    self.mem.copy_bits(dst, src, self.get_reg(bits_reg).as_bits())?;
                    self.ip += 1;
                }
                Instruction::CapModeSet { unchecked } => {
                    if unchecked && !self.mem.allow_unchecked {
                        return Err(TrapReason::PermissionDenied);
                    }
                    self.mem.unchecked_mode = unchecked;
                    self.ip += 1;
                }
                Instruction::Enter { frame_bytes, saved_regs } => {
                    let mut sp = self.get_reg(Reg::SP).as_cap()?;
                    let push_slots = 2 + (saved_regs as u64);
                    let total_bits = push_slots * 64 + (frame_bytes as u64) * 8;
                    let low = sp.bit_offset.checked_sub(total_bits).ok_or(TrapReason::OutOfBounds)?;
                    if low < sp.base_bit {
                        return Err(TrapReason::OutOfBounds);
                    }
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
                    self.ip += 1;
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
                    self.ip += 1;
                }
                Instruction::HostCall { id, flags } => {
                    if let Some(code) = self.host.invoke(id, flags, &mut self.regs, &mut self.mem)? {
                        return Ok(StopReason::Halted(code));
                    }
                    self.ip += 1;
                }
            }
        }
    }
}
