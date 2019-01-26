//! Interactive and scriptable bit-level Silt debugger with trace export and deterministic replay.

use silt_isa::{decode, dump_annotated, sign_extend, Width};
use silt_obj::{SectionKind, SiltExecutable, SourceMapEntry};
use silt_vm::memory::read_bits_le;
use silt_vm::{HostPolicy, ReferenceVm, RegValue, StopReason, TraceEntry};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watchpoint {
    pub id: usize,
    pub region: u32,
    pub start_bit: u64,
    pub len_bits: u64,
}

impl Watchpoint {
    pub fn overlaps(&self, region: u32, bit_off: u64, width_bits: u8) -> bool {
        if self.region != region {
            return false;
        }
        let w_end = bit_off.saturating_add(width_bits as u64);
        let self_end = self.start_bit.saturating_add(self.len_bits);
        bit_off < self_end && self.start_bit < w_end
    }
}

pub struct Debugger {
    pub exe: SiltExecutable,
    pub vm: ReferenceVm,
    pub breakpoints: BTreeSet<u64>,
    pub watchpoints: Vec<Watchpoint>,
    next_wp_id: usize,
    pub sym_by_name: BTreeMap<String, u64>,
    pub sym_by_pc: BTreeMap<u64, String>,
    pub srcmap_by_pc: BTreeMap<u32, SourceMapEntry>,
}

impl Debugger {
    pub fn new(
        exe: SiltExecutable,
        policy: HostPolicy,
        args: Vec<String>,
        stdin: Vec<u8>,
        fuel: u64,
    ) -> Result<Self, String> {
        let mut vm = ReferenceVm::from_executable(&exe, policy, args, stdin, fuel)
            .map_err(|e| e.to_string())?;
        vm.record_trace = true;
        let mut sym_by_name = BTreeMap::new();
        let mut sym_by_pc = BTreeMap::new();
        for s in &exe.symbols {
            if s.section == SectionKind::Text {
                sym_by_name.insert(s.name.clone(), s.offset);
                sym_by_pc.entry(s.offset).or_insert_with(|| s.name.clone());
            }
        }
        let mut srcmap_by_pc = BTreeMap::new();
        for sm in &exe.srcmap {
            srcmap_by_pc.insert(sm.code_offset, sm.clone());
        }
        Ok(Self {
            exe,
            vm,
            breakpoints: BTreeSet::new(),
            watchpoints: Vec::new(),
            next_wp_id: 1,
            sym_by_name,
            sym_by_pc,
            srcmap_by_pc,
        })
    }

    pub fn add_breakpoint_pc(&mut self, pc: u64) -> Result<(), String> {
        if !self.vm.code_boundaries.contains(&(pc as usize)) {
            return Err(format!("address 0x{pc:x} is not a valid instruction boundary"));
        }
        self.breakpoints.insert(pc);
        Ok(())
    }

    pub fn add_breakpoint_sym(&mut self, name: &str) -> Result<u64, String> {
        let &pc = self
            .sym_by_name
            .get(name)
            .ok_or_else(|| format!("unknown text symbol `{name}`"))?;
        self.add_breakpoint_pc(pc)?;
        Ok(pc)
    }

    pub fn add_watchpoint(&mut self, region: u32, start_bit: u64, len_bits: u64) -> usize {
        let id = self.next_wp_id;
        self.next_wp_id += 1;
        self.watchpoints.push(Watchpoint { id, region, start_bit, len_bits });
        id
    }

    pub fn step(&mut self) -> StopReason {
        match self.vm.step_one() {
            Ok(Some(stop)) => stop,
            Ok(None) => {
                if let Some(ev) = &self.vm.mem.last_write {
                    for wp in &self.watchpoints {
                        if wp.overlaps(ev.region, ev.bit_offset, ev.width_bits) {
                            return StopReason::Watchpoint {
                                region: ev.region,
                                bit_offset: ev.bit_offset,
                            };
                        }
                    }
                }
                StopReason::StepPaused
            }
            Err(trap) => StopReason::Trap(trap),
        }
    }

    pub fn continue_exec(&mut self) -> StopReason {
        let mut first = true;
        loop {
            if !first && self.breakpoints.contains(&self.vm.pc) {
                return StopReason::Breakpoint(self.vm.pc);
            }
            first = false;
            match self.step() {
                StopReason::StepPaused => continue,
                other => return other,
            }
        }
    }

    pub fn format_registers(&self) -> String {
        let mut out = format!(
            "PC=0x{:08x}  STEPS={}  FUEL={}  FLAGS=[N={} Z={} C={} V={}]\n",
            self.vm.pc,
            self.vm.steps,
            self.vm.fuel,
            self.vm.flags.n as u8,
            self.vm.flags.z as u8,
            self.vm.flags.c as u8,
            self.vm.flags.v as u8
        );
        for row in 0..8 {
            for col in 0..4 {
                let idx = row * 4 + col;
                let name = match idx {
                    28 => "fp".to_string(),
                    29 => "lr".to_string(),
                    30 => "sp".to_string(),
                    31 => "zr".to_string(),
                    n => format!("r{n}"),
                };
                let vstr = match self.vm.regs[idx] {
                    RegValue::Bits(v) => format!("0x{v:016x}"),
                    RegValue::Cap(c) => {
                        format!("cap(R{}:+{}[{}..+{}])", c.region, c.bit_offset, c.base_bit, c.len_bits)
                    }
                };
                out.push_str(&format!("{name:>3}={vstr:<26} "));
            }
            out.push('\n');
        }
        out
    }

    pub fn format_bit_slice(&self, region_id: u32, start_bit: u64, len_bits: u64) -> Result<String, String> {
        let reg = self
            .vm
            .mem
            .regions
            .get(region_id as usize)
            .ok_or_else(|| format!("unknown region {region_id}"))?;
        if !reg.alive {
            return Err(format!("region {region_id} is freed/dead (gen={})", reg.gen));
        }
        if start_bit + len_bits > reg.bit_len {
            return Err(format!(
                "bit range [{start_bit}..{}) exceeds region bit length {}",
                start_bit + len_bits,
                reg.bit_len
            ));
        }
        let mut out = format!(
            "Region {} ({:?}, gen={}, perms=0x{:x}, bit_len={}) [{start_bit}..{}]:\n",
            region_id,
            reg.kind,
            reg.gen,
            reg.perms,
            reg.bit_len,
            start_bit + len_bits
        );
        let mut bit_str = String::new();
        for b in (0..len_bits).rev() {
            let bit_idx = (start_bit + b) as usize;
            let bit_val = (reg.bytes[bit_idx >> 3] >> (bit_idx & 7)) & 1;
            bit_str.push(if bit_val != 0 { '1' } else { '0' });
            if b > 0 && b % 8 == 0 {
                bit_str.push('_');
            }
        }
        out.push_str(&format!("  bits (MSB..LSB): 0b{bit_str}\n"));
        if len_bits >= 1 && len_bits <= 64 {
            let w = Width::new(len_bits as u8).unwrap();
            let uval = read_bits_le(&reg.bytes, start_bit as usize, w.bits());
            let sval = sign_extend(uval, w.bits()).unwrap();
            out.push_str(&format!("  u{len_bits} = {uval} (0x{uval:x}), s{len_bits} = {sval}\n"));
        }
        Ok(out)
    }

    pub fn format_backtrace(&self) -> String {
        let mut out = String::new();
        for (depth, &pc) in self.vm.call_stack.iter().rev().enumerate() {
            let sym = self.sym_by_pc.get(&pc).map(|s| s.as_str()).unwrap_or("<anon>");
            let loc = self
                .srcmap_by_pc
                .get(&(pc as u32))
                .map(|sm| format!("{}:{}:{}", sm.file, sm.line, sm.col))
                .unwrap_or_else(|| "?".into());
            out.push_str(&format!("  #{depth} 0x{pc:08x} in {sym} ({loc})\n"));
        }
        out
    }

    pub fn format_current_context(&self, window: usize) -> String {
        let mut out = String::new();
        let cur = self.vm.pc as usize;
        if let Some(sm) = self.srcmap_by_pc.get(&(cur as u32)) {
            out.push_str(&format!("Source: {}:{}:{}\n", sm.file, sm.line, sm.col));
        }
        let code = &self.vm.mem.regions[0].bytes;
        let mut pc = 0usize;
        let mut items = Vec::new();
        while pc < code.len() {
            if let Ok((instr, len)) = decode(&code[pc..]) {
                items.push((pc, len, instr.to_string()));
                pc += len;
            } else {
                break;
            }
        }
        let cur_idx = items.iter().position(|(p, _, _)| *p == cur).unwrap_or(0);
        let lo = cur_idx.saturating_sub(window);
        let hi = (cur_idx + window + 1).min(items.len());
        for &(p, _, ref text) in &items[lo..hi] {
            let marker = if p == cur { "=>" } else if self.breakpoints.contains(&(p as u64)) { "* " } else { "  " };
            let lbl = self.sym_by_pc.get(&(p as u64)).map(|s| format!("{s}: ")).unwrap_or_default();
            out.push_str(&format!("{marker} 0x{p:06x}: {lbl}{text}\n"));
        }
        out
    }

    pub fn export_trace_jsonl(&self) -> String {
        let mut out = String::new();
        for t in &self.vm.trace {
            let regs_str = t
                .regs_low
                .iter()
                .map(|v| format!("{v}"))
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!(
                "{{\"step\":{},\"pc\":{},\"instr\":{:?},\"flags\":{},\"r0_7\":[{}]}}\n",
                t.step,
                t.pc,
                t.instr,
                t.flags.pack(),
                regs_str
            ));
        }
        out
    }

    pub fn replay_from_start(&self, target_step: u64) -> Result<TraceEntry, String> {
        let mut replay_vm = ReferenceVm::from_executable(
            &self.exe,
            self.vm.host.policy.clone(),
            self.vm.host.args.clone(),
            self.vm.host.stdin_data.clone(),
            self.vm.fuel + self.vm.steps,
        )
        .map_err(|e| e.to_string())?;
        replay_vm.record_trace = true;
        for _ in 0..target_step {
            match replay_vm.step_one() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(e) => return Err(format!("replay hit trap at step {}: {e}", replay_vm.steps)),
            }
        }
        replay_vm
            .trace
            .last()
            .cloned()
            .ok_or_else(|| "no steps executed in replay".into())
    }

    /// Runs a batch of debugger commands (`break sym`, `watch r off len`, `c`, `s`, `regs`, `bits ...`, `bt`, `dis`, `trace`, `replay N`, `q`).
    pub fn run_script(&mut self, commands: &[&str]) -> String {
        let mut transcript = String::new();
        for &raw in commands {
            let cmd = raw.trim();
            if cmd.is_empty() || cmd.starts_with('#') {
                continue;
            }
            transcript.push_str(&format!("(silt-dbg) {cmd}\n"));
            let (out, quit) = self.exec_command(cmd);
            transcript.push_str(&out);
            if quit {
                break;
            }
        }
        transcript
    }

    pub fn run_repl<R: BufRead, W: Write>(&mut self, reader: &mut R, writer: &mut W) {
        let mut line = String::new();
        loop {
            let _ = write!(writer, "(silt-dbg) ");
            let _ = writer.flush();
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let cmd = line.trim();
                    if cmd.is_empty() {
                        continue;
                    }
                    let (out, quit) = self.exec_command(cmd);
                    let _ = write!(writer, "{out}");
                    if quit {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    pub fn exec_command(&mut self, cmd: &str) -> (String, bool) {
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        if parts.is_empty() {
            return (String::new(), false);
        }
        match parts[0] {
            "q" | "quit" | "exit" => ("Debugger exited.\n".into(), true),
            "h" | "help" => (
                "Commands: s(tep), c(ontinue), b <sym|0xpc>, w <reg_id> <start_bit> <len_bits>, regs, bits <reg_id> <start_bit> <len>, bt, dis, bitdump, src, trace, replay <step>, q\n".into(),
                false,
            ),
            "s" | "step" => {
                let stop = self.step();
                (format!("Stop: {stop:?}\n{}", self.format_current_context(2)), false)
            }
            "c" | "continue" => {
                let stop = self.continue_exec();
                (format!("Stop: {stop:?}\n{}", self.format_current_context(2)), false)
            }
            "b" | "break" => {
                let Some(arg) = parts.get(1) else {
                    return ("usage: break <symbol|0xpc>\n".into(), false);
                };
                let res = if let Some(hex) = arg.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16)
                        .map_err(|_| "invalid hex address".into())
                        .and_then(|pc| self.add_breakpoint_pc(pc).map(|_| pc))
                } else if let Ok(dec) = arg.parse::<u64>() {
                    self.add_breakpoint_pc(dec).map(|_| dec)
                } else {
                    self.add_breakpoint_sym(arg)
                };
                match res {
                    Ok(pc) => (format!("Breakpoint set at 0x{pc:08x}\n"), false),
                    Err(e) => (format!("Error: {e}\n"), false),
                }
            }
            "w" | "watch" => {
                if parts.len() != 4 {
                    return ("usage: watch <region_id> <start_bit> <len_bits>\n".into(), false);
                }
                let Ok(reg) = parts[1].parse::<u32>() else {
                    return ("invalid region_id\n".into(), false);
                };
                let Ok(sb) = parts[2].parse::<u64>() else {
                    return ("invalid start_bit\n".into(), false);
                };
                let Ok(lb) = parts[3].parse::<u64>() else {
                    return ("invalid len_bits\n".into(), false);
                };
                let id = self.add_watchpoint(reg, sb, lb);
                (format!("Watchpoint #{id} set on region {reg} bits [{sb}..{})\n", sb + lb), false)
            }
            "regs" => (self.format_registers(), false),
            "bits" => {
                if parts.len() != 4 {
                    return ("usage: bits <region_id> <start_bit> <len_bits>\n".into(), false);
                }
                let (Ok(reg), Ok(sb), Ok(lb)) = (
                    parts[1].parse::<u32>(),
                    parts[2].parse::<u64>(),
                    parts[3].parse::<u64>(),
                ) else {
                    return ("invalid integer argument\n".into(), false);
                };
                match self.format_bit_slice(reg, sb, lb) {
                    Ok(s) => (s, false),
                    Err(e) => (format!("Error: {e}\n"), false),
                }
            }
            "bt" => (self.format_backtrace(), false),
            "dis" | "src" => (self.format_current_context(5), false),
            "bitdump" => match dump_annotated(&self.exe.text, 0) {
                Ok(s) => (s, false),
                Err(e) => (format!("Error: {e}\n"), false),
            },
            "trace" => (self.export_trace_jsonl(), false),
            "replay" => {
                let step = parts.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(1);
                match self.replay_from_start(step) {
                    Ok(tr) => (
                        format!(
                            "Replayed to step {}: pc=0x{:08x} `{}` r0=0x{:x} flags={}\n",
                            tr.step,
                            tr.pc,
                            tr.instr,
                            tr.regs_low[0],
                            tr.flags.pack()
                        ),
                        false,
                    ),
                    Err(e) => (format!("Replay error: {e}\n"), false),
                }
            }
            other => (format!("Unknown command `{other}` (type `help`)\n"), false),
        }
    }
}
