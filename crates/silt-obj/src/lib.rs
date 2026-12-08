//! Silt binary object (.slto), executable (.sltx), linker, relocator, and verifier.

pub mod format;
pub mod hash;
pub mod linker;
pub mod verifier;

pub use format::{
    ObjError, RelocKind, Relocation, SectionKind, SiltExecutable, SiltObject, SourceMapEntry,
    SymBinding, Symbol, FEATURE_ALLOW_UNCHECKED, FEATURE_SAFE_CAP, MAX_BSS_BYTES,
};
pub use hash::{crc32, sha256, sha256_hex};
pub use linker::{link_objects, RODATA_STRIDE_ALIGN};
pub use verifier::{verify_executable, verify_executable_bytes, verify_object, VerificationReport};

#[cfg(test)]
mod tests {
    use super::*;
    use silt_isa::{encode, Instruction, Reg};

    fn make_simple_obj(name: &str) -> SiltObject {
        let mut text = Vec::new();
        text.extend_from_slice(encode(&Instruction::LdiS { rd: Reg(0), imm: 7 }).unwrap().as_slice());
        text.extend_from_slice(encode(&Instruction::Halt).unwrap().as_slice());
        SiltObject {
            module_name: name.into(),
            features: FEATURE_SAFE_CAP,
            text,
            rodata: vec![1, 2, 3, 4],
            data: vec![],
            bss_bytes: 0,
            symbols: vec![Symbol {
                name: "_start".into(),
                section: SectionKind::Text,
                offset: 0,
                binding: SymBinding::Global,
                size: 4,
            }],
            relocs: vec![],
            srcmap: vec![],
        }
    }

    #[test]
    fn roundtrip_and_link_and_reject_forgeries() {
        let obj = make_simple_obj("m0");
        let obj_bytes = obj.to_bytes();
        let parsed_obj = SiltObject::from_bytes(&obj_bytes).unwrap();
        assert_eq!(obj, parsed_obj);

        let exe = link_objects(&[parsed_obj], "_start").unwrap();
        let exe_bytes = exe.to_bytes();
        let (_, rep) = verify_executable_bytes(&exe_bytes).unwrap();
        assert_eq!(rep.instruction_count, 2);

        // Corrupt a single payload byte -> CRC mismatch
        let mut forged = exe_bytes.clone();
        let last = forged.len() - 40;
        forged[last] ^= 0x01;
        assert!(matches!(verify_executable_bytes(&forged), Err(ObjError::ChecksumMismatch { .. })));

        // Unsupported feature flag
        let mut bad_feat = exe.clone();
        bad_feat.features |= 0x8000_0000;
        let bad_bytes = bad_feat.to_bytes();
        assert!(matches!(
            verify_executable_bytes(&bad_bytes),
            Err(ObjError::UnsupportedFeatures(_))
        ));

        // Branch into instruction interior
        let mut interior_exe = exe.clone();
        let mut bad_text = Vec::new();
        // 4-byte instruction followed by b.s +2 (which lands at byte 4) vs b.s +2 from 0 landing at byte 2 (interior of 4-byte insn!)
        bad_text.extend_from_slice(encode(&Instruction::BranchS { offset_bytes: 2 }).unwrap().as_slice());
        bad_text.extend_from_slice(encode(&Instruction::Movi16 { rd: Reg(0), hw: 0, keep: false, imm16: 1 }).unwrap().as_slice());
        bad_text.extend_from_slice(encode(&Instruction::Halt).unwrap().as_slice());
        // Wait: 2-byte BranchS at 0 + 2 = 2 (which IS the Movi16 start). Let's jump +4 (landing at byte 4, inside Movi16 [2..6])!
        bad_text.clear();
        bad_text.extend_from_slice(encode(&Instruction::BranchS { offset_bytes: 4 }).unwrap().as_slice());
        bad_text.extend_from_slice(encode(&Instruction::Movi16 { rd: Reg(0), hw: 0, keep: false, imm16: 1 }).unwrap().as_slice());
        bad_text.extend_from_slice(encode(&Instruction::Halt).unwrap().as_slice());
        interior_exe.text = bad_text;
        interior_exe.payload_sha256 = SiltExecutable::compute_digest(
            &interior_exe.text,
            &interior_exe.rodata,
            &interior_exe.data,
            interior_exe.bss_bytes,
            interior_exe.entry_offset,
            interior_exe.features,
        );
        assert!(matches!(verify_executable(&interior_exe), Err(ObjError::InteriorTarget { .. })));
    }
}
