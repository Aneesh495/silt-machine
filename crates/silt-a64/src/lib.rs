//! AArch64 (A64) native instruction encoder, ELF64 writer/verifier, and direct Silt lowering.

pub mod a64_enc;
pub mod elf64;
pub mod lower;

pub use a64_enc::{a64_cond, A64Assembler, A64Reg};
pub use elf64::{
    build_relocatable_elf64, build_static_elf64, verify_elf64_bytes, ElfRela, ElfSymbol,
    ELF_BASE_VADDR,
};
pub use lower::{
    compile_to_elf64_exec, compile_to_elf64_reloc, lower_executable, LoweredProgram, NativeTarget,
    NATIVE_CTX_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use silt_asm::assemble_and_link_single;

    #[test]
    fn elf64_static_and_reloc_generation_and_verification() {
        let src = r#"
.global _start
.text
_start:
    adr r1, bits_data
    ldbit.u.w13 r2, [r1, #5]
    movi r0, #10
    add.w32.wrap r0, r0, r2
    halt
.rodata
bits_data:
    .bits 5, 11
    .bits 13, 32
    .alignbits 8
"#;
        let exe = assemble_and_link_single("nat", "nat.silt", src, "_start").unwrap();
        let elf_exec = compile_to_elf64_exec(&exe).unwrap();
        verify_elf64_bytes(&elf_exec).unwrap();

        let elf_rel = compile_to_elf64_reloc(&exe).unwrap();
        verify_elf64_bytes(&elf_rel).unwrap();

        // Forged ELF negative checks: bad magic, W^X violation, entry outside RX
        let mut bad_magic = elf_exec.clone();
        bad_magic[0] = 0x00;
        assert!(verify_elf64_bytes(&bad_magic).is_err());

        let mut wx_forged = elf_exec.clone();
        // ph0 p_flags at offset 64 + 4: set PF_R | PF_W | PF_X = 7
        wx_forged[68] = 7;
        assert!(verify_elf64_bytes(&wx_forged).is_err());

        let mut bad_entry = elf_exec.clone();
        // Set e_entry at offset 24..32 to 0xdeadbeef
        bad_entry[24..32].copy_from_slice(&0xdead_beefu64.to_le_bytes());
        assert!(verify_elf64_bytes(&bad_entry).is_err());
    }
}
