//! Silt dual virtual machine crate: reference small-step interpreter + optimized VM.

pub mod fast_vm;
pub mod hostcall;
pub mod memory;
pub mod ref_vm;

pub use fast_vm::OptimizedVm;
pub use hostcall::{HostPolicy, HostState};
pub use memory::{BitCap, BitMemory, BitWriteEvent, RegValue, Region, RegionKind};
pub use ref_vm::{ReferenceVm, StopReason, TraceEntry, VmOutcome, DEFAULT_FUEL};
