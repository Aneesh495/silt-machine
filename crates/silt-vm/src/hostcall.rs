//! Capability-checked hostcall (syscall) interface for Silt VMs.

use crate::memory::{BitMemory, RegValue, PERM_READ, PERM_WRITE};
use silt_isa::{HostCallId, TrapReason, Width};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;

pub const MAX_IO_CHUNK: usize = 65_536;

#[derive(Debug, Clone)]
pub struct HostPolicy {
    pub allow_fs: bool,
    pub allowed_dir: Option<PathBuf>,
    pub deterministic_clock: bool,
    pub max_output_bytes: usize,
}

impl Default for HostPolicy {
    fn default() -> Self {
        Self {
            allow_fs: false,
            allowed_dir: None,
            deterministic_clock: true,
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

pub struct HostState {
    pub policy: HostPolicy,
    pub args: Vec<String>,
    pub stdin_data: Vec<u8>,
    pub stdin_pos: usize,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub debug_events: Vec<u64>,
    pub open_files: BTreeMap<i64, File>,
    pub next_fd: i64,
    pub sim_clock_ns: u64,
}

impl HostState {
    pub fn new(policy: HostPolicy, args: Vec<String>, stdin_data: Vec<u8>) -> Self {
        Self {
            policy,
            args,
            stdin_data,
            stdin_pos: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            debug_events: Vec::new(),
            open_files: BTreeMap::new(),
            next_fd: 3,
            sim_clock_ns: 1_000_000_000,
        }
    }

    pub fn invoke(
        &mut self,
        id: u16,
        _flags: u8,
        regs: &mut [RegValue; 32],
        mem: &mut BitMemory,
    ) -> Result<Option<i64>, TrapReason> {
        let Some(hc) = HostCallId::from_u16(id) else {
            return Err(TrapReason::HostCallDenied(id));
        };
        match hc {
            HostCallId::Exit => {
                let code = regs[0].as_bits() as i64;
                Ok(Some(code))
            }
            HostCallId::Write => {
                let fd = regs[0].as_bits() as i64;
                let cap = regs[1].as_cap()?;
                let len = (regs[2].as_bits() as usize).min(MAX_IO_CHUNK);
                let mut bytes = Vec::with_capacity(len);
                mem.validate_cap(cap, PERM_READ)?;
                for i in 0..len {
                    let b = mem.read_bits(cap, (i as i64) * 8, Width::W8, false)? as u8;
                    bytes.push(b);
                }
                let written = match fd {
                    1 => {
                        if self.stdout.len() + bytes.len() > self.policy.max_output_bytes {
                            return Err(TrapReason::HostCallFailed(28));
                        }
                        self.stdout.extend_from_slice(&bytes);
                        bytes.len()
                    }
                    2 => {
                        if self.stderr.len() + bytes.len() > self.policy.max_output_bytes {
                            return Err(TrapReason::HostCallFailed(28));
                        }
                        self.stderr.extend_from_slice(&bytes);
                        bytes.len()
                    }
                    other => {
                        let f = self
                            .open_files
                            .get_mut(&other)
                            .ok_or(TrapReason::HostCallFailed(9))?;
                        f.write_all(&bytes).map_err(|_| TrapReason::HostCallFailed(5))?;
                        bytes.len()
                    }
                };
                regs[0] = RegValue::Bits(written as u64);
                Ok(None)
            }
            HostCallId::Read => {
                let fd = regs[0].as_bits() as i64;
                let cap = regs[1].as_cap()?;
                let max_len = (regs[2].as_bits() as usize).min(MAX_IO_CHUNK);
                mem.validate_cap(cap, PERM_WRITE)?;

                let mut tmp = vec![0u8; max_len];
                let n = match fd {
                    0 => {
                        let avail = self.stdin_data.len().saturating_sub(self.stdin_pos);
                        let take = avail.min(max_len);
                        tmp[..take].copy_from_slice(&self.stdin_data[self.stdin_pos..self.stdin_pos + take]);
                        self.stdin_pos += take;
                        take
                    }
                    other => {
                        let f = self
                            .open_files
                            .get_mut(&other)
                            .ok_or(TrapReason::HostCallFailed(9))?;
                        f.read(&mut tmp).map_err(|_| TrapReason::HostCallFailed(5))?
                    }
                };
                for (i, &b) in tmp[..n].iter().enumerate() {
                    mem.write_bits(cap, (i as i64) * 8, Width::W8, b as u64)?;
                }
                regs[0] = RegValue::Bits(n as u64);
                Ok(None)
            }
            HostCallId::Open => {
                if !self.policy.allow_fs {
                    return Err(TrapReason::HostCallDenied(id));
                }
                let path_cap = regs[0].as_cap()?;
                let path_len = (regs[1].as_bits() as usize).min(4096);
                let flags = regs[2].as_bits();
                let mut pbytes = Vec::with_capacity(path_len);
                for i in 0..path_len {
                    pbytes.push(mem.read_bits(path_cap, (i as i64) * 8, Width::W8, false)? as u8);
                }
                let rel = String::from_utf8(pbytes).map_err(|_| TrapReason::HostCallFailed(22))?;
                let resolved = self.resolve_sandbox_path(&rel)?;
                let write = (flags & 1) != 0;
                let create = (flags & 2) != 0;
                let trunc = (flags & 4) != 0;
                let file = OpenOptions::new()
                    .read(!write || (flags & 8) != 0)
                    .write(write)
                    .create(create)
                    .truncate(trunc)
                    .open(resolved)
                    .map_err(|_| TrapReason::HostCallFailed(2))?;
                let fd = self.next_fd;
                self.next_fd += 1;
                self.open_files.insert(fd, file);
                regs[0] = RegValue::Bits(fd as u64);
                Ok(None)
            }
            HostCallId::Close => {
                let fd = regs[0].as_bits() as i64;
                if self.open_files.remove(&fd).is_some() {
                    regs[0] = RegValue::Bits(0);
                    Ok(None)
                } else {
                    Err(TrapReason::HostCallFailed(9))
                }
            }
            HostCallId::ClockNs => {
                if self.policy.deterministic_clock {
                    self.sim_clock_ns += 100;
                    regs[0] = RegValue::Bits(self.sim_clock_ns);
                } else {
                    let ns = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    regs[0] = RegValue::Bits(ns);
                }
                Ok(None)
            }
            HostCallId::ArgCount => {
                regs[0] = RegValue::Bits(self.args.len() as u64);
                Ok(None)
            }
            HostCallId::ArgRead => {
                let idx = regs[0].as_bits() as usize;
                let cap = regs[1].as_cap()?;
                let max_len = regs[2].as_bits() as usize;
                let Some(arg) = self.args.get(idx) else {
                    regs[0] = RegValue::Bits(u64::MAX);
                    return Ok(None);
                };
                let b = arg.as_bytes();
                let copy_len = b.len().min(max_len);
                for (i, &byte) in b[..copy_len].iter().enumerate() {
                    mem.write_bits(cap, (i as i64) * 8, Width::W8, byte as u64)?;
                }
                regs[0] = RegValue::Bits(b.len() as u64);
                Ok(None)
            }
            HostCallId::DebugEmit => {
                self.debug_events.push(regs[0].as_bits());
                Ok(None)
            }
        }
    }

    fn resolve_sandbox_path(&self, raw: &str) -> Result<PathBuf, TrapReason> {
        let p = PathBuf::from(raw);
        if let Some(root) = &self.policy.allowed_dir {
            if p.is_absolute() || raw.contains("..") {
                return Err(TrapReason::HostCallDenied(3));
            }
            Ok(root.join(p))
        } else {
            Ok(p)
        }
    }
}
