//! Exhaustive container framing, checksum/digest, linking, and static verifier contract tests.

use silt_isa::{encode, Instruction, Reg};
use silt_obj::{
    link_objects, verify_executable, ObjError, RelocKind, Relocation, SectionKind, SiltExecutable,
    SiltObject, SymBinding, Symbol, FEATURE_ALLOW_UNCHECKED, FEATURE_SAFE_CAP,
};

fn encode_stream(instrs: &[Instruction]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in instrs {
        out.extend_from_slice(encode(i).unwrap().as_slice());
    }
    out
}

fn simple_obj(name: &str, text: Vec<u8>, symbols: Vec<Symbol>, relocs: Vec<Relocation>) -> SiltObject {
    SiltObject {
        module_name: name.into(),
        features: FEATURE_SAFE_CAP,
        text,
        rodata: Vec::new(),
        data: Vec::new(),
        bss_bytes: 0,
        symbols,
        relocs,
        srcmap: Vec::new(),
    }
}

#[test]
fn slto_and_sltx_reject_corrupted_headers_magic_versions_features_and_lengths() {
    let text = encode_stream(&[Instruction::LdiS { rd: Reg(0), imm: 1 }, Instruction::Halt]);
    let sz = text.len() as u64;
    let obj = simple_obj(
        "m_hdr",
        text,
        vec![Symbol {
            name: "_start".into(),
            section: SectionKind::Text,
            offset: 0,
            binding: SymBinding::Global,
            size: sz,
        }],
        Vec::new(),
    );
    let raw_slto = obj.to_bytes();
    assert_eq!(SiltObject::from_bytes(&raw_slto).unwrap(), obj);

    // Magic corruption
    let mut bad_magic = raw_slto.clone();
    bad_magic[0] = b'X';
    assert!(matches!(SiltObject::from_bytes(&bad_magic), Err(ObjError::BadMagic(_))));

    // Format version mismatch (bytes 4..6)
    let mut bad_fmt = raw_slto.clone();
    bad_fmt[4] = 99;
    assert!(matches!(SiltObject::from_bytes(&bad_fmt), Err(ObjError::VersionMismatch { .. })));

    // ISA version mismatch (bytes 8..10)
    let mut bad_isa = raw_slto.clone();
    bad_isa[8] = 7;
    assert!(matches!(SiltObject::from_bytes(&bad_isa), Err(ObjError::VersionMismatch { .. })));

    // Trailing byte after declared payload_len
    let mut trailing = raw_slto.clone();
    trailing.push(0x00);
    assert!(matches!(SiltObject::from_bytes(&trailing), Err(ObjError::Malformed(_))));

    // Every single-byte truncation fails cleanly with Truncated
    for len in 0..raw_slto.len() {
        let res = SiltObject::from_bytes(&raw_slto[..len]);
        assert!(matches!(res, Err(ObjError::Truncated)), "len={len} got {res:?}");
    }

    // Unsupported unknown feature bits rejected in both .slto and .sltx
    let mut feat_obj = obj.clone();
    feat_obj.features = FEATURE_SAFE_CAP | (1 << 17);
    let feat_bytes = feat_obj.to_bytes();
    assert!(matches!(SiltObject::from_bytes(&feat_bytes), Err(ObjError::UnsupportedFeatures(_))));

    let exe = link_objects(&[obj], "_start").expect("link");
    let raw_sltx = exe.to_bytes();
    assert_eq!(SiltExecutable::from_bytes(&raw_sltx).unwrap(), exe);
    for len in 0..raw_sltx.len() {
        let res = SiltExecutable::from_bytes(&raw_sltx[..len]);
        assert!(matches!(res, Err(ObjError::Truncated)), "sltx len={len} got {res:?}");
    }
}

#[test]
fn sltx_detects_single_bit_crc_and_sha256_digest_tampering() {
    let text = encode_stream(&[Instruction::LdiS { rd: Reg(0), imm: 15 }, Instruction::Halt]);
    let mut obj = simple_obj(
        "crc_sha",
        text.clone(),
        vec![Symbol {
            name: "_start".into(),
            section: SectionKind::Text,
            offset: 0,
            binding: SymBinding::Global,
            size: text.len() as u64,
        }],
        Vec::new(),
    );
    obj.rodata = b"ok\0".to_vec();
    let exe = link_objects(&[obj], "_start").expect("link");
    let raw = exe.to_bytes();

    // Flipping any byte past the 20-byte header triggers CRC32 mismatch before digest check
    for pos in 20..raw.len() {
        let mut flipped = raw.clone();
        flipped[pos] ^= 0x01;
        assert!(
            matches!(SiltExecutable::from_bytes(&flipped), Err(ObjError::ChecksumMismatch { .. })),
            "flip at byte {pos} should trigger CRC32 mismatch"
        );
    }

    // Even if someone re-wraps a modified executable with a fresh valid CRC32 but stale SHA-256,
    // `from_bytes` rejects it via `DigestMismatch`.
    let mut forged = exe.clone();
    forged.bss_bytes += 64;
    let forged_bytes = forged.to_bytes();
    assert!(matches!(SiltExecutable::from_bytes(&forged_bytes), Err(ObjError::DigestMismatch)));
}

#[test]
fn multi_module_linker_isolates_local_symbols_and_rejects_hazards() {
    // Reject empty object list
    assert!(matches!(link_objects(&[], "_start"), Err(ObjError::Malformed(_))));

    // mod_a: `_start` calls local `helper_impl` and global `mod_b_entry`; exports `add_from_a`
    let call_ph = Instruction::CallM { offset_bytes: 0 };
    let text_a = encode_stream(&[
        call_ph,                             // +0..4: call helper_impl
        call_ph,                             // +4..8: call mod_b_entry
        Instruction::Halt,                   // +8..10: halt
        Instruction::LdiS { rd: Reg(1), imm: 10 }, // +10..12: helper_impl
        Instruction::Ret,                    // +12..14
        Instruction::AddiS { rd: Reg(0), imm: 7 }, // +14..16: add_from_a
        Instruction::Ret,                    // +16..18
    ]);
    let mod_a = simple_obj(
        "mod_a",
        text_a,
        vec![
            Symbol { name: "_start".into(), section: SectionKind::Text, offset: 0, binding: SymBinding::Global, size: 10 },
            Symbol { name: "helper_impl".into(), section: SectionKind::Text, offset: 10, binding: SymBinding::Local, size: 4 },
            Symbol { name: "add_from_a".into(), section: SectionKind::Text, offset: 14, binding: SymBinding::Global, size: 4 },
            Symbol { name: "mod_b_entry".into(), section: SectionKind::Extern, offset: 0, binding: SymBinding::Extern, size: 0 },
        ],
        vec![
            Relocation { section: SectionKind::Text, offset: 0, kind: RelocKind::PcRel32M, symbol: "helper_impl".into(), addend: 0 },
            Relocation { section: SectionKind::Text, offset: 4, kind: RelocKind::PcRel32M, symbol: "mod_b_entry".into(), addend: 0 },
        ],
    );

    // mod_b: `mod_b_entry` also has a distinct local `helper_impl` and calls `add_from_a`
    let text_b = encode_stream(&[
        call_ph,                             // +0..4: call helper_impl (local!)
        call_ph,                             // +4..8: call add_from_a
        Instruction::Ret,                    // +8..10
        Instruction::AddiS { rd: Reg(2), imm: 3 }, // +10..12: helper_impl
        Instruction::Ret,                    // +12..14
    ]);
    let mod_b = simple_obj(
        "mod_b",
        text_b,
        vec![
            Symbol { name: "mod_b_entry".into(), section: SectionKind::Text, offset: 0, binding: SymBinding::Global, size: 10 },
            Symbol { name: "helper_impl".into(), section: SectionKind::Text, offset: 10, binding: SymBinding::Local, size: 4 },
            Symbol { name: "add_from_a".into(), section: SectionKind::Extern, offset: 0, binding: SymBinding::Extern, size: 0 },
        ],
        vec![
            Relocation { section: SectionKind::Text, offset: 0, kind: RelocKind::PcRel32M, symbol: "helper_impl".into(), addend: 0 },
            Relocation { section: SectionKind::Text, offset: 4, kind: RelocKind::PcRel32M, symbol: "add_from_a".into(), addend: 0 },
        ],
    );

    let exe = link_objects(&[mod_a.clone(), mod_b], "_start").expect("multi-module link");
    let report = verify_executable(&exe).expect("verify multi-module");
    assert_eq!(report.instruction_count, 12);
    assert!(!report.allows_unchecked);

    // Duplicate global symbol fails deterministically
    let dup = simple_obj(
        "dup",
        encode_stream(&[Instruction::Ret]),
        vec![Symbol { name: "add_from_a".into(), section: SectionKind::Text, offset: 0, binding: SymBinding::Global, size: 2 }],
        Vec::new(),
    );
    assert!(matches!(
        link_objects(&[mod_a.clone(), dup], "_start"),
        Err(ObjError::DuplicateSymbol(name)) if name == "add_from_a"
    ));

    // Unresolved extern fails deterministically
    let missing_ref = simple_obj(
        "missing",
        encode_stream(&[call_ph, Instruction::Halt]),
        vec![Symbol { name: "_start".into(), section: SectionKind::Text, offset: 0, binding: SymBinding::Global, size: 6 }],
        vec![Relocation { section: SectionKind::Text, offset: 0, kind: RelocKind::PcRel32M, symbol: "missing_fn".into(), addend: 0 }],
    );
    assert!(matches!(
        link_objects(&[missing_ref], "_start"),
        Err(ObjError::UnresolvedSymbol(name)) if name == "missing_fn"
    ));

    // Overlapping relocation ranges rejected deterministically
    let mut overlap_obj = mod_a;
    overlap_obj.relocs[1].symbol = "_start".into();
    overlap_obj.relocs.push(Relocation {
        section: SectionKind::Text,
        offset: 2,
        kind: RelocKind::PcRel32M,
        symbol: "_start".into(),
        addend: 0,
    });
    assert!(matches!(
        link_objects(&[overlap_obj], "_start"),
        Err(ObjError::RelocOverlapping { .. })
    ));
}

#[test]
fn static_verifier_enforces_capmode_gates_and_symbol_bounds() {
    let text = encode_stream(&[
        Instruction::CapModeSet { unchecked: true },
        Instruction::CapModeSet { unchecked: false },
        Instruction::Halt,
    ]);
    let mut unchecked_obj = simple_obj(
        "capmode_prog",
        text.clone(),
        vec![Symbol {
            name: "_start".into(),
            section: SectionKind::Text,
            offset: 0,
            binding: SymBinding::Global,
            size: text.len() as u64,
        }],
        Vec::new(),
    );
    unchecked_obj.features = FEATURE_SAFE_CAP | FEATURE_ALLOW_UNCHECKED;
    let unchecked_exe = link_objects(&[unchecked_obj], "_start").expect("link capmode");
    assert_ne!(unchecked_exe.features & FEATURE_ALLOW_UNCHECKED, 0);
    assert!(verify_executable(&unchecked_exe).is_ok());

    // Strip FEATURE_ALLOW_UNCHECKED and confirm verifier blocks `capmode unchecked`
    let mut stripped = unchecked_exe;
    stripped.features = FEATURE_SAFE_CAP;
    stripped.payload_sha256 = SiltExecutable::compute_digest(
        &stripped.text,
        &stripped.rodata,
        &stripped.data,
        stripped.bss_bytes,
        stripped.entry_offset,
        stripped.features,
    );
    assert!(matches!(verify_executable(&stripped), Err(ObjError::Malformed(_))));

    // Symbol whose offset exceeds its section size fails verification
    let mut bad_sym = stripped;
    bad_sym.features = FEATURE_ALLOW_UNCHECKED | FEATURE_SAFE_CAP;
    bad_sym.symbols.push(Symbol {
        name: "oob_sym".into(),
        section: SectionKind::Rodata,
        offset: 128,
        binding: SymBinding::Global,
        size: 4,
    });
    bad_sym.payload_sha256 = SiltExecutable::compute_digest(
        &bad_sym.text,
        &bad_sym.rodata,
        &bad_sym.data,
        bad_sym.bss_bytes,
        bad_sym.entry_offset,
        bad_sym.features,
    );
    assert!(matches!(verify_executable(&bad_sym), Err(ObjError::Malformed(_))));
}

#[test]
fn verifier_and_linker_reject_bss_beyond_limit() {
    use silt_obj::{verify_executable_bytes, MAX_BSS_BYTES};
    let text = encode_stream(&[Instruction::Halt]);
    let start = Symbol {
        name: "_start".into(),
        section: SectionKind::Text,
        offset: 0,
        binding: SymBinding::Global,
        size: 0,
    };
    let mut obj = simple_obj("bss", text, vec![start], Vec::new());

    // At the limit: links and verifies.
    obj.bss_bytes = MAX_BSS_BYTES;
    let exe = link_objects(&[obj.clone()], "_start").expect("link at limit");
    assert_eq!(verify_executable(&exe).expect("verify at limit").bss_bytes, MAX_BSS_BYTES);

    // One module over the limit, or two modules that add up past it, fail to link.
    obj.bss_bytes = MAX_BSS_BYTES + 1;
    let err = link_objects(&[obj.clone()], "_start").unwrap_err().to_string();
    assert!(err.contains("exceeds"), "got {err}");
    let mut half = obj.clone();
    half.bss_bytes = MAX_BSS_BYTES / 2 + 16;
    let mut other = half.clone();
    other.module_name = "bss2".into();
    other.symbols.clear();
    assert!(link_objects(&[half, other], "_start").is_err());

    // A well-formed container (valid CRC and digest) that declares a huge
    // .bss is rejected by the verifier instead of being handed to a VM.
    for bss in [MAX_BSS_BYTES + 1, u64::MAX] {
        let mut big = exe.clone();
        big.bss_bytes = bss;
        big.payload_sha256 = SiltExecutable::compute_digest(
            &big.text, &big.rodata, &big.data, big.bss_bytes, big.entry_offset, big.features,
        );
        let raw = big.to_bytes();
        assert_eq!(SiltExecutable::from_bytes(&raw).expect("container parses").bss_bytes, bss);
        let err = verify_executable_bytes(&raw).unwrap_err().to_string();
        assert!(err.contains(".bss size") && err.contains("exceeds"), "bss={bss}: got {err}");
    }
}
