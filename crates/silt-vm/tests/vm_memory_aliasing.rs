//! Bit-addressable memory aliasing, cross-byte width writes, overlap-safe bitslice copy,
//! and ReferenceVm vs OptimizedVm parity tests.

use silt_asm::assemble_and_link_single;
use silt_isa::TrapReason;
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason, DEFAULT_FUEL};

fn run_both_parity(src: &str, name: &str) -> (i64, i64) {
    let exe = assemble_and_link_single(name, &format!("{name}.silt"), src, "_start")
        .unwrap_or_else(|e| panic!("assemble {name}: {e}"));
    let mut ref_vm = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL)
        .expect("ref init");
    let mut opt_vm = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL)
        .expect("opt init");
    let r_out = ref_vm.run();
    let o_out = opt_vm.run();

    assert_eq!(r_out.stop, o_out.stop, "stop mismatch on {name}");
    assert_eq!(r_out.steps, o_out.steps, "step mismatch on {name}");
    assert_eq!(r_out.final_pc, o_out.final_pc, "final_pc mismatch on {name}");
    assert_eq!(r_out.flags, o_out.flags, "flags mismatch on {name}");
    assert_eq!(r_out.stdout, o_out.stdout, "stdout mismatch on {name}");
    for i in 0..32 {
        assert_eq!(r_out.regs[i].as_bits(), o_out.regs[i].as_bits(), "reg r{i} mismatch on {name}");
    }
    match r_out.stop {
        StopReason::Halted(code) => (code, o_out.regs[1].as_bits() as i64),
        other => panic!("{name}: unexpected stop {other:?}"),
    }
}

#[test]
fn unaligned_bit_stores_preserve_adjacent_guard_bits_across_widths() {
    // Allocate a 16-byte heap buffer, seed every byte with sentinel pattern 0xA5,
    // write a width-W pattern at odd bit offset, verify extracted field AND that
    // adjacent bits before and after the slice remain undisturbed.
    for width in [1u8, 3, 5, 7, 8, 11, 13, 17, 24, 31, 33, 48, 63] {
        for bit_off in [0usize, 1, 3, 5, 7, 9, 13] {
            let mask: u64 = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
            let pat: u64 = 0x5555_AAAA_F0F0_1234u64 & mask;
            let guard_bits_left = bit_off;
            let after_off = bit_off + (width as usize);

            let src = format!(
                ".global _start
.text
_start:
  movi r10, #128
  heap.alloc r11, r10
  movi r1, #0xA5A5
  movk r1, #0xA5A5, lsl #16
  movk r1, #0xA5A5, lsl #32
  movk r1, #0xA5A5, lsl #48
  stbit.w64 r1, [r11, #0]
  stbit.w64 r1, [r11, #64]
  movi r2, #{p0}
  movk r2, #{p1}, lsl #16
  movk r2, #{p2}, lsl #32
  movk r2, #{p3}, lsl #48
  stbit.w{width} r2, [r11, #{bit_off}]
  ldbit.u.w{width} r0, [r11, #{bit_off}]
  ldbit.u.w16 r3, [r11, #{after_off}]
  {pre_check}
  heap.free r11
  movi r1, #0
  eor.w64.wrap r1, r3, zr
  halt
",
                p0 = pat & 0xFFFF,
                p1 = (pat >> 16) & 0xFFFF,
                p2 = (pat >> 32) & 0xFFFF,
                p3 = (pat >> 48) & 0xFFFF,
                pre_check = if guard_bits_left > 0 {
                    format!(
                        "ldbit.u.w{guard_bits_left} r4, [r11, #0]\n  movi r5, #{gmask}\n  eor.w64.wrap r4, r4, r5\n  cbnz r4, fail_guard\n  b.m ok_guard\nfail_guard:\n  trap #99\nok_guard:",
                        gmask = ((0xA5A5u64) & ((1u64 << guard_bits_left) - 1))
                    )
                } else {
                    String::new()
                }
            );
            let (got_val, got_after) = run_both_parity(&src, &format!("unaligned_w{width}_off{bit_off}"));
            assert_eq!(got_val as u64, pat, "w={width} off={bit_off} readback mismatch");

            // Compute expected 16 sentinel bits immediately after the written slice in 0xA5... stream
            let mut expect_after = 0u64;
            for i in 0..16usize {
                let bpos = after_off + i;
                let byte_bit = (0xA5u8 >> (bpos % 8)) & 1;
                expect_after |= (byte_bit as u64) << i;
            }
            assert_eq!(got_after as u64, expect_after, "w={width} off={bit_off} trailing guard bits corrupted");
        }
    }
}

#[test]
fn signed_vs_unsigned_cross_byte_loads_and_overlap_safe_bitslice_copy() {
    let src = ".global _start
.text
_start:
  movi r10, #256
  heap.alloc r11, r10
  ; Store 0b11101 (29 unsigned, -3 in 5-bit signed) at bit offset 6 (crosses byte 0->1!)
  movi r1, #29
  stbit.w5 r1, [r11, #6]
  ldbit.u.w5 r2, [r11, #6]
  ldbit.s.w5 r3, [r11, #6]

  ; Initialize source bit range [0..24) with 0xABCDEF
  movi r4, #0xCDEF
  movk r4, #0x00AB, lsl #16
  stbit.w24 r4, [r11, #0]

  ; Copy overlapping ascending: dst = cap+5, src = cap+0, len = 24 bits
  cap.offi r12, r11, #5
  movi r5, #24
  bitslice.copy r12, r11, r5
  ldbit.u.w24 r6, [r11, #5]
  eor.w64.wrap r6, r6, r4
  cbnz r6, fail

  ; Zero-length copy preserves target and never traps
  bitslice.copy r12, r11, zr

  ; Negative cap.off returns cursor cleanly before accessing in bounds
  cap.offi r13, r11, #32
  ldi.s r7, #-12
  cap.off r13, r13, r7
  cap.offset r8, r13
  cmpi.w64 r8, #20
  b.ne.m fail

  ; Return r3 (signed -3) as exit code and pack unsigned 29 in r1
  mov.s r0, r3
  mov.s r1, r2
  heap.free r11
  halt
fail:
  movi r0, #1
  halt
";
    let (signed_val, unsigned_val) = run_both_parity(src, "signed_and_overlap_copy");
    assert_eq!(signed_val, -3);
    assert_eq!(unsigned_val, 29);
}

#[test]
fn capability_bounds_and_permission_traps_match_between_ref_and_opt() {
    // 1. Out-of-bounds read after narrowing slice
    let oob_src = ".global _start
.text
_start:
  movi r10, #16
  heap.alloc r11, r10
  movi r1, #8
  cap.slice r12, r11, r1
  ldbit.u.w9 r0, [r12, #0]
  halt
";
    // 2. Write after stripping PERM_WRITE (leave only PERM_READ = 1)
    let ro_src = ".global _start
.text
_start:
  movi r10, #32
  heap.alloc r11, r10
  movi r1, #1
  cap.perms r12, r11, r1
  movi r2, #7
  stbit.w8 r2, [r12, #0]
  halt
";
    // 3. Use-after-free returns DanglingCapability
    let uaf_src = ".global _start
.text
_start:
  movi r10, #32
  heap.alloc r11, r10
  heap.free r11
  ldbit.u.w8 r0, [r11, #0]
  halt
";

    for (src, expected_trap, name) in [
        (oob_src, TrapReason::OutOfBounds, "oob"),
        (ro_src, TrapReason::PermissionDenied, "perm_ro"),
        (uaf_src, TrapReason::DanglingCapability, "uaf"),
    ] {
        let exe = assemble_and_link_single(name, &format!("{name}.silt"), src, "_start").unwrap();
        let r_out = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL)
            .unwrap()
            .run();
        let o_out = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], DEFAULT_FUEL)
            .unwrap()
            .run();
        assert_eq!(r_out.stop, StopReason::Trap(expected_trap), "{name} ref trap");
        assert_eq!(r_out.stop, o_out.stop, "{name} ref vs opt stop");
        assert_eq!(r_out.steps, o_out.steps, "{name} ref vs opt steps");
    }
}
