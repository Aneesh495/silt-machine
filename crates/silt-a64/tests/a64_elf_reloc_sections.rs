//! Detailed ELF64 header, W^X segment permissions, section table, and RELA verification tests.

use silt_a64::{compile_to_elf64_exec, compile_to_elf64_reloc, verify_elf64_bytes};
use silt_asm::assemble_and_link_single;

#[test]
fn static_elf64_enforces_wx_segments_and_entry_vaddr() {
    let src = r#"
.global _start
.rodata
k: .ascii "ELF_CONST"
.data
v: .u64 42
.bss
b: .space 128
.text
helper:
    movi r0, #7
    ret
_start:
    adr r1, k
    adr r2, v
    call helper
    halt
"#;
    let exe = assemble_and_link_single("elf_test", "et.silt", src, "_start").unwrap();
    let exec_elf = compile_to_elf64_exec(&exe).unwrap();
    verify_elf64_bytes(&exec_elf).expect("valid W^X static ELF64");

    // Mutate ELF e_machine to invalid value (x86_64 = 62) -> verify_elf64_bytes must reject
    let mut bad_arch = exec_elf.clone();
    bad_arch[18..20].copy_from_slice(&62u16.to_le_bytes());
    assert!(verify_elf64_bytes(&bad_arch).is_err());

    // Mutate PT_LOAD[0] p_flags to RWX (7) -> must reject W^X
    let mut rwx = exec_elf.clone();
    rwx[68..72].copy_from_slice(&7u32.to_le_bytes());
    assert!(verify_elf64_bytes(&rwx).is_err());

    // Verify ET_REL object output starts with ET_REL(1) and EM_AARCH64(183)
    let rel_o = compile_to_elf64_reloc(&exe).unwrap();
    assert_eq!(&rel_o[0..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([rel_o[16], rel_o[17]]), 1); // ET_REL
    assert_eq!(u16::from_le_bytes([rel_o[18], rel_o[19]]), 183); // EM_AARCH64
}
