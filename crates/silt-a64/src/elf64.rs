//! Direct AArch64 ELF64 static executable (ET_EXEC) and relocatable object (ET_REL) writer and validator.

pub const ELFMAG: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u8 = 1;
pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;
pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_NOBITS: u32 = 8;

pub const SHF_WRITE: u64 = 1;
pub const SHF_ALLOC: u64 = 2;
pub const SHF_EXECINSTR: u64 = 4;
pub const SHF_INFO_LINK: u64 = 0x40;

pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STT_NOTYPE: u8 = 0;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;

// AAELF64 relocation codes
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_CALL26: u32 = 283;

pub const ELF_BASE_VADDR: u64 = 0x0040_0000;
pub const ELF_PAGE_ALIGN: u64 = 0x1_0000; // 64 KiB safe alignment across 4K/16K/64K kernels

#[derive(Debug, Clone)]
pub struct ElfSymbol {
    pub name: String,
    pub section_index: u16, // 0=SHN_UNDEF, 1=.text, 2=.rodata, 3=.data, 4=.bss
    pub value: u64,
    pub size: u64,
    pub is_global: bool,
    pub is_func: bool,
}

#[derive(Debug, Clone)]
pub struct ElfRela {
    pub offset: u64,
    pub sym_name: String,
    pub r_type: u32,
    pub addend: i64,
}

#[derive(Debug, Clone)]
pub struct ElfStaticLayout {
    pub text_vaddr: u64,
    pub rodata_vaddr: u64,
    pub data_vaddr: u64,
    pub bss_vaddr: u64,
    pub entry_vaddr: u64,
}

fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        v
    } else {
        (v + align - 1) & !(align - 1)
    }
}

/// Computes deterministic virtual addresses for an ELF64 static executable before emitting bytes.
pub fn compute_static_layout(
    text_len: usize,
    rodata_len: usize,
    entry_offset_in_text: u64,
) -> ElfStaticLayout {
    let hdr_and_phdrs = 64u64 + 2 * 56u64; // 176 bytes
    let text_off = align_up(hdr_and_phdrs, 16);
    let text_vaddr = ELF_BASE_VADDR + text_off;

    let rodata_off = align_up(text_off + (text_len as u64), 16);
    let rodata_vaddr = ELF_BASE_VADDR + rodata_off;

    let rx_end_off = rodata_off + (rodata_len as u64);
    let data_off = align_up(rx_end_off, ELF_PAGE_ALIGN);
    let data_vaddr = ELF_BASE_VADDR + data_off;
    // Note: caller supplies data_len when computing bss_vaddr; placeholder 0 here
    ElfStaticLayout {
        text_vaddr,
        rodata_vaddr,
        data_vaddr,
        bss_vaddr: data_vaddr,
        entry_vaddr: text_vaddr + entry_offset_in_text,
    }
}

/// Emits a complete, valid static AArch64 Linux ELF64 executable (`ET_EXEC`).
pub fn build_static_elf64(
    text: &[u8],
    rodata: &[u8],
    data: &[u8],
    bss_bytes: u64,
    entry_offset_in_text: u64,
    symbols: &[ElfSymbol],
) -> Vec<u8> {
    let layout = compute_static_layout(text.len(), rodata.len(), entry_offset_in_text);
    let text_off = (layout.text_vaddr - ELF_BASE_VADDR) as usize;
    let rodata_off = (layout.rodata_vaddr - ELF_BASE_VADDR) as usize;
    let data_off = (layout.data_vaddr - ELF_BASE_VADDR) as usize;
    let rx_filesz = (rodata_off + rodata.len()) as u64;
    let bss_off = align_up((data_off + data.len()) as u64, 16);
    let bss_pad = (bss_off as usize) - (data_off + data.len());
    let rw_filesz = (data.len() + bss_pad) as u64;
    let rw_memsz = rw_filesz + bss_bytes;

    // Build .strtab, .symtab, .shstrtab
    let mut strtab = vec![0u8];
    let mut ordered_syms = Vec::new();
    // Symbol 0: NULL
    ordered_syms.push((0u32, 0u8, 0u16, 0u64, 0u64));
    // Local symbols first (ELF requirement: sh_info = first global index)
    let mut locals = Vec::new();
    let mut globals = Vec::new();
    for s in symbols {
        if s.is_global {
            globals.push(s);
        } else {
            locals.push(s);
        }
    }
    for s in locals.iter().chain(globals.iter()) {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(s.name.as_bytes());
        strtab.push(0);
        let bind = if s.is_global { STB_GLOBAL } else { STB_LOCAL };
        let stype = if s.is_func { STT_FUNC } else { STT_NOTYPE };
        let info = (bind << 4) | (stype & 0xF);
        ordered_syms.push((name_off, info, s.section_index, s.value, s.size));
    }
    let first_global_idx = (1 + locals.len()) as u32;

    let mut symtab = Vec::with_capacity(ordered_syms.len() * 24);
    for (name_off, info, shndx, val, size) in ordered_syms {
        symtab.extend_from_slice(&name_off.to_le_bytes());
        symtab.push(info);
        symtab.push(0);
        symtab.extend_from_slice(&shndx.to_le_bytes());
        symtab.extend_from_slice(&val.to_le_bytes());
        symtab.extend_from_slice(&size.to_le_bytes());
    }

    let shstrtab_names = ["", ".text", ".rodata", ".data", ".bss", ".symtab", ".strtab", ".shstrtab"];
    let mut shstrtab = Vec::new();
    let mut sh_name_offs = [0u32; 8];
    for (i, n) in shstrtab_names.iter().enumerate() {
        sh_name_offs[i] = shstrtab.len() as u32;
        shstrtab.extend_from_slice(n.as_bytes());
        shstrtab.push(0);
    }

    let mut buf = vec![0u8; data_off + data.len()];
    buf[text_off..text_off + text.len()].copy_from_slice(text);
    buf[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    buf[data_off..data_off + data.len()].copy_from_slice(data);

    let symtab_off = align_up(buf.len() as u64, 8) as usize;
    buf.resize(symtab_off, 0);
    buf.extend_from_slice(&symtab);

    let strtab_off = buf.len();
    buf.extend_from_slice(&strtab);

    let shstrtab_off = buf.len();
    buf.extend_from_slice(&shstrtab);

    let shoff = align_up(buf.len() as u64, 8);
    buf.resize(shoff as usize, 0);

    // Write ELF64 Header (offset 0..64)
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&ELFMAG);
    ehdr.push(ELFCLASS64);
    ehdr.push(ELFDATA2LSB);
    ehdr.push(EV_CURRENT);
    ehdr.extend_from_slice(&[0u8; 9]); // OSABI + pad
    ehdr.extend_from_slice(&ET_EXEC.to_le_bytes());
    ehdr.extend_from_slice(&EM_AARCH64.to_le_bytes());
    ehdr.extend_from_slice(&1u32.to_le_bytes()); // e_version
    ehdr.extend_from_slice(&layout.entry_vaddr.to_le_bytes());
    ehdr.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    ehdr.extend_from_slice(&shoff.to_le_bytes()); // e_shoff
    ehdr.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    ehdr.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    ehdr.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    ehdr.extend_from_slice(&2u16.to_le_bytes()); // e_phnum
    ehdr.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    ehdr.extend_from_slice(&8u16.to_le_bytes()); // e_shnum
    ehdr.extend_from_slice(&7u16.to_le_bytes()); // e_shstrndx
    buf[0..64].copy_from_slice(&ehdr);

    // Program Headers at offset 64..176
    let ph0 = encode_phdr(
        PT_LOAD,
        PF_R | PF_X,
        0,
        ELF_BASE_VADDR,
        ELF_BASE_VADDR,
        rx_filesz,
        rx_filesz,
        ELF_PAGE_ALIGN,
    );
    let ph1 = encode_phdr(
        PT_LOAD,
        PF_R | PF_W,
        data_off as u64,
        layout.data_vaddr,
        layout.data_vaddr,
        rw_filesz,
        rw_memsz.max(16),
        ELF_PAGE_ALIGN,
    );
    buf[64..120].copy_from_slice(&ph0);
    buf[120..176].copy_from_slice(&ph1);

    // Section Headers at shoff
    let shdrs = [
        encode_shdr(sh_name_offs[0], SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        encode_shdr(sh_name_offs[1], SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, layout.text_vaddr, text_off as u64, text.len() as u64, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[2], SHT_PROGBITS, SHF_ALLOC, layout.rodata_vaddr, rodata_off as u64, rodata.len() as u64, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[3], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, layout.data_vaddr, data_off as u64, data.len() as u64, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[4], SHT_NOBITS, SHF_ALLOC | SHF_WRITE, layout.data_vaddr + rw_filesz, bss_off, bss_bytes, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[5], SHT_SYMTAB, 0, 0, symtab_off as u64, symtab.len() as u64, 6, first_global_idx, 8, 24),
        encode_shdr(sh_name_offs[6], SHT_STRTAB, 0, 0, strtab_off as u64, strtab.len() as u64, 0, 0, 1, 0),
        encode_shdr(sh_name_offs[7], SHT_STRTAB, 0, 0, shstrtab_off as u64, shstrtab.len() as u64, 0, 0, 1, 0),
    ];
    for sh in &shdrs {
        buf.extend_from_slice(sh);
    }
    buf
}

/// Emits a relocatable AArch64 ELF64 object (`.o`, `ET_REL`) with `.rela.text`.
pub fn build_relocatable_elf64(
    text: &[u8],
    rodata: &[u8],
    data: &[u8],
    bss_bytes: u64,
    symbols: &[ElfSymbol],
    relocs: &[ElfRela],
) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut sym_name_to_idx = std::collections::HashMap::new();
    let mut ordered = Vec::new();
    // 0: NULL
    ordered.push((0u32, 0u8, 0u16, 0u64, 0u64));
    // 1..=3: section symbols for .text, .rodata, .data
    ordered.push((0, (STB_LOCAL << 4) | STT_SECTION, 1, 0, 0));
    ordered.push((0, (STB_LOCAL << 4) | STT_SECTION, 2, 0, 0));
    ordered.push((0, (STB_LOCAL << 4) | STT_SECTION, 3, 0, 0));

    let mut locals = Vec::new();
    let mut globals = Vec::new();
    for s in symbols {
        if s.is_global || s.section_index == 0 {
            globals.push(s);
        } else {
            locals.push(s);
        }
    }
    for s in locals.iter().chain(globals.iter()) {
        let idx = ordered.len() as u32;
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s.name.as_bytes());
        strtab.push(0);
        sym_name_to_idx.insert(s.name.clone(), idx);
        let bind = if s.is_global || s.section_index == 0 { STB_GLOBAL } else { STB_LOCAL };
        let stype = if s.is_func { STT_FUNC } else { STT_NOTYPE };
        ordered.push((off, (bind << 4) | stype, s.section_index, s.value, s.size));
    }
    let first_global = (4 + locals.len()) as u32;

    let mut symtab = Vec::with_capacity(ordered.len() * 24);
    for (name_off, info, shndx, val, size) in ordered {
        symtab.extend_from_slice(&name_off.to_le_bytes());
        symtab.push(info);
        symtab.push(0);
        symtab.extend_from_slice(&shndx.to_le_bytes());
        symtab.extend_from_slice(&val.to_le_bytes());
        symtab.extend_from_slice(&size.to_le_bytes());
    }

    let mut rela_bytes = Vec::with_capacity(relocs.len() * 24);
    for r in relocs {
        let sym_idx = sym_name_to_idx.get(&r.sym_name).copied().unwrap_or(0) as u64;
        let r_info = (sym_idx << 32) | (r.r_type as u64);
        rela_bytes.extend_from_slice(&r.offset.to_le_bytes());
        rela_bytes.extend_from_slice(&r_info.to_le_bytes());
        rela_bytes.extend_from_slice(&r.addend.to_le_bytes());
    }

    let sh_names = ["", ".text", ".rodata", ".data", ".bss", ".symtab", ".strtab", ".shstrtab", ".rela.text"];
    let mut shstrtab = Vec::new();
    let mut sh_name_offs = [0u32; 9];
    for (i, n) in sh_names.iter().enumerate() {
        sh_name_offs[i] = shstrtab.len() as u32;
        shstrtab.extend_from_slice(n.as_bytes());
        shstrtab.push(0);
    }

    let mut buf = vec![0u8; 64];
    let text_off = align_up(buf.len() as u64, 16) as usize;
    buf.resize(text_off, 0);
    buf.extend_from_slice(text);

    let rodata_off = align_up(buf.len() as u64, 16) as usize;
    buf.resize(rodata_off, 0);
    buf.extend_from_slice(rodata);

    let data_off = align_up(buf.len() as u64, 16) as usize;
    buf.resize(data_off, 0);
    buf.extend_from_slice(data);

    let symtab_off = align_up(buf.len() as u64, 8) as usize;
    buf.resize(symtab_off, 0);
    buf.extend_from_slice(&symtab);

    let strtab_off = buf.len();
    buf.extend_from_slice(&strtab);

    let rela_off = align_up(buf.len() as u64, 8) as usize;
    buf.resize(rela_off, 0);
    buf.extend_from_slice(&rela_bytes);

    let shstrtab_off = buf.len();
    buf.extend_from_slice(&shstrtab);

    let shoff = align_up(buf.len() as u64, 8);
    buf.resize(shoff as usize, 0);

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&ELFMAG);
    ehdr.push(ELFCLASS64);
    ehdr.push(ELFDATA2LSB);
    ehdr.push(EV_CURRENT);
    ehdr.extend_from_slice(&[0u8; 9]);
    ehdr.extend_from_slice(&ET_REL.to_le_bytes());
    ehdr.extend_from_slice(&EM_AARCH64.to_le_bytes());
    ehdr.extend_from_slice(&1u32.to_le_bytes());
    ehdr.extend_from_slice(&0u64.to_le_bytes()); // e_entry = 0 for ET_REL
    ehdr.extend_from_slice(&0u64.to_le_bytes()); // e_phoff = 0
    ehdr.extend_from_slice(&shoff.to_le_bytes());
    ehdr.extend_from_slice(&0u32.to_le_bytes());
    ehdr.extend_from_slice(&64u16.to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
    ehdr.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
    ehdr.extend_from_slice(&64u16.to_le_bytes());
    ehdr.extend_from_slice(&9u16.to_le_bytes());
    ehdr.extend_from_slice(&7u16.to_le_bytes());
    buf[0..64].copy_from_slice(&ehdr);

    let shdrs = [
        encode_shdr(sh_name_offs[0], SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        encode_shdr(sh_name_offs[1], SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, text_off as u64, text.len() as u64, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[2], SHT_PROGBITS, SHF_ALLOC, 0, rodata_off as u64, rodata.len() as u64, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[3], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 0, data_off as u64, data.len() as u64, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[4], SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 0, data_off as u64 + data.len() as u64, bss_bytes, 0, 0, 16, 0),
        encode_shdr(sh_name_offs[5], SHT_SYMTAB, 0, 0, symtab_off as u64, symtab.len() as u64, 6, first_global, 8, 24),
        encode_shdr(sh_name_offs[6], SHT_STRTAB, 0, 0, strtab_off as u64, strtab.len() as u64, 0, 0, 1, 0),
        encode_shdr(sh_name_offs[7], SHT_STRTAB, 0, 0, shstrtab_off as u64, shstrtab.len() as u64, 0, 0, 1, 0),
        encode_shdr(sh_name_offs[8], SHT_RELA, SHF_INFO_LINK, 0, rela_off as u64, rela_bytes.len() as u64, 5, 1, 8, 24),
    ];
    for sh in &shdrs {
        buf.extend_from_slice(sh);
    }
    buf
}

#[allow(clippy::too_many_arguments)]
fn encode_phdr(
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) -> [u8; 56] {
    let mut b = [0u8; 56];
    b[0..4].copy_from_slice(&p_type.to_le_bytes());
    b[4..8].copy_from_slice(&p_flags.to_le_bytes());
    b[8..16].copy_from_slice(&p_offset.to_le_bytes());
    b[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
    b[24..32].copy_from_slice(&p_paddr.to_le_bytes());
    b[32..40].copy_from_slice(&p_filesz.to_le_bytes());
    b[40..48].copy_from_slice(&p_memsz.to_le_bytes());
    b[48..56].copy_from_slice(&p_align.to_le_bytes());
    b
}

#[allow(clippy::too_many_arguments)]
fn encode_shdr(
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[0..4].copy_from_slice(&sh_name.to_le_bytes());
    b[4..8].copy_from_slice(&sh_type.to_le_bytes());
    b[8..16].copy_from_slice(&sh_flags.to_le_bytes());
    b[16..24].copy_from_slice(&sh_addr.to_le_bytes());
    b[24..32].copy_from_slice(&sh_offset.to_le_bytes());
    b[32..40].copy_from_slice(&sh_size.to_le_bytes());
    b[40..44].copy_from_slice(&sh_link.to_le_bytes());
    b[44..48].copy_from_slice(&sh_info.to_le_bytes());
    b[48..56].copy_from_slice(&sh_addralign.to_le_bytes());
    b[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
    b
}

/// Independent ELF64 structural verifier rejecting forged headers, W^X violations, and invalid offsets.
pub fn verify_elf64_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 64 {
        return Err("ELF truncated (<64 bytes)".into());
    }
    if bytes[0..4] != ELFMAG {
        return Err("invalid ELF magic".into());
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB || bytes[6] != EV_CURRENT {
        return Err("invalid ELF class/endian/version".into());
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != EM_AARCH64 {
        return Err(format!("expected EM_AARCH64 (183), got {e_machine}"));
    }
    if e_type != ET_EXEC && e_type != ET_REL {
        return Err(format!("unsupported ELF e_type {e_type}"));
    }
    let e_entry = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    let e_shentsize = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
    let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;

    let mut entry_covered = e_type == ET_REL;
    let mut load_ranges: Vec<(u64, u64)> = Vec::new();

    if e_phnum > 0 {
        if e_phentsize != 56 {
            return Err("invalid e_phentsize".into());
        }
        let ph_end = (e_phoff as usize).saturating_add(e_phnum * 56);
        if ph_end > bytes.len() {
            return Err("program headers extend past EOF".into());
        }
        for i in 0..e_phnum {
            let off = (e_phoff as usize) + i * 56;
            let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
            let p_flags = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
            let p_offset = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap());
            let p_vaddr = u64::from_le_bytes(bytes[off + 16..off + 24].try_into().unwrap());
            let p_filesz = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap());
            let p_memsz = u64::from_le_bytes(bytes[off + 40..off + 48].try_into().unwrap());
            let p_align = u64::from_le_bytes(bytes[off + 48..off + 56].try_into().unwrap());
            if p_type == PT_LOAD {
                if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
                    return Err("W^X violation: PT_LOAD is both writable and executable".into());
                }
                if p_filesz > p_memsz {
                    return Err("PT_LOAD p_filesz > p_memsz".into());
                }
                if p_offset.saturating_add(p_filesz) > bytes.len() as u64 {
                    return Err("PT_LOAD file range exceeds EOF".into());
                }
                if p_align > 1 && (p_offset % p_align) != (p_vaddr % p_align) {
                    return Err("PT_LOAD p_offset % p_align != p_vaddr % p_align".into());
                }
                let vend = p_vaddr.saturating_add(p_memsz);
                for &(a, b) in &load_ranges {
                    if p_vaddr < b && a < vend {
                        return Err("overlapping PT_LOAD virtual ranges".into());
                    }
                }
                load_ranges.push((p_vaddr, vend));
                if (p_flags & PF_X) != 0 && e_entry >= p_vaddr && e_entry < vend {
                    entry_covered = true;
                }
            }
        }
    }
    if !entry_covered {
        return Err("e_entry does not fall inside an executable PT_LOAD segment".into());
    }

    if e_shnum > 0 {
        if e_shentsize != 64 {
            return Err("invalid e_shentsize".into());
        }
        let sh_end = (e_shoff as usize).saturating_add(e_shnum * 64);
        if sh_end > bytes.len() {
            return Err("section headers extend past EOF".into());
        }
        for i in 0..e_shnum {
            let off = (e_shoff as usize) + i * 64;
            let sh_type = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
            let sh_offset = u64::from_le_bytes(bytes[off + 24..off + 32].try_into().unwrap());
            let sh_size = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap());
            if sh_type != SHT_NOBITS && sh_type != SHT_NULL {
                if sh_offset.saturating_add(sh_size) > bytes.len() as u64 {
                    return Err(format!("section #{i} extends past EOF"));
                }
            }
        }
    }

    Ok(())
}
