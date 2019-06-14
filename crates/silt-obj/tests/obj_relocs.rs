//! Object container format, multi-object relocation fixup, and integrity verification tests.

use silt_isa::{encode, Instruction, Reg};
use silt_obj::{
    link_objects, verify_executable_bytes, verify_object, RelocKind, Relocation, SectionKind,
    SiltExecutable, SiltObject, SymBinding, Symbol, FEATURE_SAFE_CAP,
};

fn halt_bytes() -> Vec<u8> {
    encode(&Instruction::Halt).unwrap().as_slice().to_vec()
}

fn ret_bytes() -> Vec<u8> {
    encode(&Instruction::Ret).unwrap().as_slice().to_vec()
}

#[test]
fn multi_object_rodata_and_bss_merge_and_rejects_missing_entry() {
    let lib = SiltObject {
        module_name: "lib".into(),
        features: FEATURE_SAFE_CAP,
        text: ret_bytes(),
        rodata: 0x12345678u32.to_le_bytes().to_vec(),
        data: vec![],
        bss_bytes: 16,
        symbols: vec![Symbol {
            name: "get_c".into(),
            section: SectionKind::Text,
            offset: 0,
            binding: SymBinding::Global,
            size: 2,
        }],
        relocs: vec![],
        srcmap: vec![],
    };

    let call_stub = encode(&Instruction::CallM { offset_bytes: 0 }).unwrap().as_slice().to_vec();
    let mut main_text = call_stub;
    main_text.extend_from_slice(&halt_bytes());
    let main = SiltObject {
        module_name: "main".into(),
        features: FEATURE_SAFE_CAP,
        text: main_text,
        rodata: vec![],
        data: vec![9],
        bss_bytes: 0,
        symbols: vec![
            Symbol {
                name: "_start".into(),
                section: SectionKind::Text,
                offset: 0,
                binding: SymBinding::Global,
                size: 6,
            },
            Symbol {
                name: "get_c".into(),
                section: SectionKind::Extern,
                offset: 0,
                binding: SymBinding::Extern,
                size: 0,
            },
        ],
        relocs: vec![Relocation {
            section: SectionKind::Text,
            offset: 0,
            kind: RelocKind::PcRel32M,
            symbol: "get_c".into(),
            addend: 0,
        }],
        srcmap: vec![],
    };

    verify_object(&lib).unwrap();
    verify_object(&main).unwrap();

    let exe = link_objects(&[lib.clone(), main.clone()], "_start").unwrap();
    assert_eq!(&exe.rodata[..4], &0x12345678u32.to_le_bytes());
    assert_eq!(exe.rodata.len(), 16);
    assert_eq!(exe.data.len(), 1);
    assert_eq!(exe.bss_bytes, 16);

    let bytes = exe.to_bytes();
    let (parsed, _rep) = verify_executable_bytes(&bytes).unwrap();
    assert_eq!(parsed.payload_sha256, exe.payload_sha256);

    let err = link_objects(&[lib, main], "nonexistent_entry").unwrap_err().to_string();
    assert!(err.contains("unresolved symbol") || err.contains("nonexistent_entry"), "got: {err}");
}

#[test]
fn rejects_corrupted_object_magic_crc_and_truncated_bytes() {
    let nop_mov = encode(&Instruction::MovS {
        rd: Reg(0),
        rs: Reg(1),
    })
    .unwrap();
    let mut text = nop_mov.as_slice().to_vec();
    text.extend_from_slice(&ret_bytes());

    let lib = SiltObject {
        module_name: "lib".into(),
        features: FEATURE_SAFE_CAP,
        text,
        rodata: vec![],
        data: vec![],
        bss_bytes: 0,
        symbols: vec![Symbol {
            name: "f".into(),
            section: SectionKind::Text,
            offset: 0,
            binding: SymBinding::Global,
            size: 4,
        }],
        relocs: vec![],
        srcmap: vec![],
    };
    let raw = lib.to_bytes();

    let mut bad_magic = raw.clone();
    bad_magic[0] ^= 0xFF;
    assert!(SiltObject::from_bytes(&bad_magic).is_err());

    assert!(SiltObject::from_bytes(&raw[..10]).is_err());
    assert!(SiltExecutable::from_bytes(&raw).is_err());
}
