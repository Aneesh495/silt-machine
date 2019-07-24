//! Macro hygiene, bounded recursion rejection, multi-stage relaxation stress, and @bits parity tests.

use silt_asm::{assemble_and_link_single, disassemble_bits};
use silt_isa::decode;

#[test]
fn deep_branch_relaxation_converges_without_skip_or_misalign() {
    // Emit a chain of branches jumping forward and backward over a large NOP island (> 600 bytes)
    let mut src = String::from(".global _start\n.text\n_start:\n  movi r0, #0\n  b .far_fwd\n");
    src.push_str(".far_back:\n  addi.w64 r0, r0, #19\n  b .done\n");
    for _ in 0..700 {
        src.push_str("  nop\n");
    }
    src.push_str(".far_fwd:\n  addi.w64 r0, r0, #23\n  b .far_back\n.done:\n  halt\n");

    let exe = assemble_and_link_single("relax_stress", "rs.silt", &src, "_start").unwrap();
    // Ensure every instruction in the stream decodes cleanly on canonical boundaries
    let mut pc = 0usize;
    let mut insns = Vec::new();
    while pc < exe.text.len() {
        let (ins, len) = decode(&exe.text[pc..]).unwrap();
        insns.push((pc, len, ins));
        pc += len;
    }
    assert!(insns.len() >= 305);
    let dis = disassemble_bits(&exe.text, 0).unwrap();
    assert!(dis.contains("halt"));
    // The initial `b .far_fwd` had to widen past 16-bit BranchS range (> +/- 510 bytes)
    assert!(insns[1].1 >= 4, "expected relaxed wider branch encoding, got {} bytes", insns[1].1);
}

#[test]
fn macro_recursion_limit_and_at_bits_literal_parity() {
    // Self-recursive macro must fail cleanly instead of infinite hang/OOM
    let rec = ".macro inf_m\n  inf_m\n.endm\n.global _start\n.text\n_start:\n  inf_m\n  halt\n";
    let err = assemble_and_link_single("rec", "rec.silt", rec, "_start").unwrap_err();
    assert!(err.contains("recursion") || err.contains("depth"), "got: {err}");

    // @bits(16, ...) vs mnemonic exact byte identity: `halt` is wtag=0, op4=2 -> 0x0008 LE = [0x08, 0x00]
    let lit = ".global _start\n.text\n_start:\n  @bits(16, [1:0]=0, [5:2]=2)\n";
    let mnem = ".global _start\n.text\n_start:\n  halt\n";
    let exe_lit = assemble_and_link_single("lit", "l.silt", lit, "_start").unwrap();
    let exe_mnem = assemble_and_link_single("mn", "m.silt", mnem, "_start").unwrap();
    assert_eq!(exe_lit.text, exe_mnem.text);
}
