//! Parser from macro-expanded Silt assembly lines into section-tagged relaxable IR.

use crate::lexer::{lex, AsmError, SourceSpan, Token, TokenKind};
use crate::macro_exp::expand_macros;
use silt_isa::arith::AluOp;
use silt_isa::encode::{encode_raw_fields, RawFieldPatch};
use silt_isa::instr::{AluImmOp, BranchForm, Instruction, ShiftImmKind};
use silt_isa::{ArithVariant, BitOpKind, CapQueryKind, CmpOp, Cond, ParcelWidth, Reg, Width};
use silt_obj::{SectionKind, SymBinding};

/// Largest single `.zero`/`.space` reservation (1 GiB). Negative or larger
/// sizes are rejected instead of wrapping around.
const MAX_SPACE_BYTES: u64 = 1 << 30;

/// Largest `.align`: the linker places each section on a 4096-byte page, so a
/// stricter alignment could not be honoured.
const MAX_ALIGN_BYTES: u64 = 4096;
/// Largest bit alignment accepted by `.alignbits` (the byte alignment limit, in bits).
const MAX_ALIGN_BITS: i128 = (MAX_ALIGN_BYTES as i128) * 8;

/// True when `v` is representable in `width` bits as either a signed or an unsigned value,
/// i.e. `-(2^(width-1)) <= v <= 2^width - 1`.
fn imm_fits_width(v: i128, width: u32) -> bool {
    let max = (1i128 << width) - 1;
    let min = -(1i128 << (width - 1));
    (min..=max).contains(&v)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelaxKind {
    Branch,
    BranchCond(Cond),
    Call,
    Tail,
    Adr(Reg),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextItem {
    Label(String),
    FixedInstr {
        instr: Instruction,
        span: SourceSpan,
    },
    RawBytes {
        bytes: Vec<u8>,
        span: SourceSpan,
    },
    RelaxableSym {
        kind: RelaxKind,
        form: BranchForm,
        forced_form: bool,
        target: String,
        addend: i64,
        span: SourceSpan,
    },
    FixedBranchSym {
        instr_template: FixedBranchOp,
        target: String,
        addend: i64,
        span: SourceSpan,
    },
    Movi32Sym {
        rd: Reg,
        target: String,
        span: SourceSpan,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedBranchOp {
    Cbz(Reg),
    Cbnz(Reg),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataItem {
    Label(String),
    Bytes(Vec<u8>),
    SymAbs64 { symbol: String, addend: i64 },
    SymAbs32 { symbol: String, addend: i64 },
    ZeroBytes(usize),
    AlignBytes(usize),
}

#[derive(Debug, Clone)]
pub struct ParsedModule {
    pub module_name: String,
    pub allow_unchecked: bool,
    pub text: Vec<TextItem>,
    pub rodata: Vec<DataItem>,
    pub data: Vec<DataItem>,
    pub bss_labels: Vec<(String, u64)>,
    pub bss_bytes: u64,
    pub globals: Vec<String>,
    pub externs: Vec<String>,
}

/// Bit-accumulator for `.bits w, val` directives inside `.rodata`/`.data`.
#[derive(Default)]
struct BitPacker {
    buf: Vec<u8>,
    bit_pos: usize,
}

impl BitPacker {
    fn push_bits(&mut self, width: u8, val: u64) {
        for b in 0..(width as usize) {
            let byte_idx = self.bit_pos / 8;
            let bit_idx = self.bit_pos % 8;
            if byte_idx >= self.buf.len() {
                self.buf.resize(byte_idx + 1, 0);
            }
            if ((val >> b) & 1) != 0 {
                self.buf[byte_idx] |= 1u8 << bit_idx;
            }
            self.bit_pos += 1;
        }
    }

    fn align_bits(&mut self, align: usize) {
        if align > 1 {
            let rem = self.bit_pos % align;
            if rem != 0 {
                self.bit_pos += align - rem;
                let byte_len = (self.bit_pos + 7) / 8;
                if byte_len > self.buf.len() {
                    self.buf.resize(byte_len, 0);
                }
            }
        }
    }

    fn flush(&mut self) -> Vec<u8> {
        let out = std::mem::take(&mut self.buf);
        self.bit_pos = 0;
        out
    }
}

pub fn parse_source(module_name: &str, file: &str, src: &str) -> Result<ParsedModule, AsmError> {
    let expanded = expand_macros(file, src)?;
    let mut cur_sec = SectionKind::Text;
    let mut allow_unchecked = false;
    let mut text = Vec::new();
    let mut rodata = Vec::new();
    let mut data = Vec::new();
    let mut bss_labels = Vec::new();
    let mut bss_bytes = 0u64;
    let mut globals = Vec::new();
    let mut externs = Vec::new();
    let mut ro_bits = BitPacker::default();
    let mut rw_bits = BitPacker::default();

    let flush_sec_bits = |sec: SectionKind,
                          ro_bits: &mut BitPacker,
                          rw_bits: &mut BitPacker,
                          rodata: &mut Vec<DataItem>,
                          data: &mut Vec<DataItem>| {
        match sec {
            SectionKind::Rodata => {
                let b = ro_bits.flush();
                if !b.is_empty() {
                    rodata.push(DataItem::Bytes(b));
                }
            }
            SectionKind::Data => {
                let b = rw_bits.flush();
                if !b.is_empty() {
                    data.push(DataItem::Bytes(b));
                }
            }
            _ => {}
        }
    };

    for el in expanded {
        // Each expanded line is lexed on its own, so the lexer numbers it line 1;
        // report lexer errors at the line's real position, as parser errors are.
        let mut toks = lex(&el.file, &el.text).map_err(|mut e| {
            e.span.line = el.line;
            e
        })?;
        for t in &mut toks {
            t.span.line = el.line;
        }
        let mut p = LineParser::new(&toks, el.line, &el.file);
        p.parse_line(
            &mut cur_sec,
            &mut allow_unchecked,
            &mut text,
            &mut rodata,
            &mut data,
            &mut bss_labels,
            &mut bss_bytes,
            &mut globals,
            &mut externs,
            &mut ro_bits,
            &mut rw_bits,
            &flush_sec_bits,
        )?;
    }

    flush_sec_bits(SectionKind::Rodata, &mut ro_bits, &mut rw_bits, &mut rodata, &mut data);
    flush_sec_bits(SectionKind::Data, &mut ro_bits, &mut rw_bits, &mut rodata, &mut data);

    Ok(ParsedModule {
        module_name: module_name.to_string(),
        allow_unchecked,
        text,
        rodata,
        data,
        bss_labels,
        bss_bytes,
        globals,
        externs,
    })
}

struct LineParser<'a> {
    toks: &'a [Token],
    pos: usize,
    default_span: SourceSpan,
}

impl<'a> LineParser<'a> {
    fn new(toks: &'a [Token], line: u32, file: &str) -> Self {
        Self {
            toks,
            pos: 0,
            default_span: SourceSpan { file: file.into(), line, col: 1 },
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.toks.get(self.pos)
    }

    fn span(&self) -> SourceSpan {
        self.peek().map(|t| t.span.clone()).unwrap_or_else(|| self.default_span.clone())
    }

    fn err(&self, msg: impl Into<String>) -> AsmError {
        AsmError { span: self.span(), message: msg.into() }
    }

    fn at_eol(&self) -> bool {
        matches!(self.peek(), None | Some(Token { kind: TokenKind::Newline, .. }))
    }

    fn next(&mut self) -> Option<&Token> {
        let t = self.toks.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn expect_comma(&mut self) -> Result<(), AsmError> {
        match self.peek().map(|t| &t.kind) {
            Some(TokenKind::Comma) => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(self.err("expected `,`")),
        }
    }

    fn expect_ident(&mut self) -> Result<String, AsmError> {
        match self.next() {
            Some(Token { kind: TokenKind::Ident(s), .. }) => Ok(s.clone()),
            _ => Err(self.err("expected identifier")),
        }
    }

    fn expect_reg(&mut self) -> Result<Reg, AsmError> {
        let sp = self.span();
        let name = self.expect_ident()?;
        Reg::parse_name(&name).ok_or_else(|| AsmError {
            span: sp,
            message: format!("expected register name (r0..r31, fp, lr, sp, zr), got `{name}`"),
        })
    }

    fn expect_imm(&mut self) -> Result<i128, AsmError> {
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Hash)) {
            self.pos += 1;
        }
        match self.next() {
            Some(Token { kind: TokenKind::Number(n), .. }) => Ok(*n),
            Some(Token { kind: TokenKind::Minus, .. }) => {
                if let Some(Token { kind: TokenKind::Number(n), .. }) = self.next() {
                    Ok(-(*n))
                } else {
                    Err(self.err("expected number after `-`"))
                }
            }
            _ => Err(self.err("expected integer immediate")),
        }
    }

    /// Parses an immediate and converts it to `T` without truncation.
    fn expect_imm_as<T: TryFrom<i128>>(&mut self, what: &str) -> Result<T, AsmError> {
        let v = self.expect_imm()?;
        T::try_from(v).map_err(|_| self.err(format!("{what} {v} is out of range")))
    }

    /// Parses an immediate that must fit in `width` bits (signed or unsigned spelling).
    fn expect_imm_fits(&mut self, width: u32, what: &str) -> Result<i128, AsmError> {
        let v = self.expect_imm()?;
        if !imm_fits_width(v, width) {
            return Err(self.err(format!("{what} immediate {v} does not fit in {width} bits")));
        }
        Ok(v)
    }

    fn expect_sym_or_imm_target(&mut self) -> Result<(Option<String>, i64), AsmError> {
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Ident(_))) {
            let sym = self.expect_ident()?;
            let addend = if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Plus)) {
                self.pos += 1;
                self.expect_imm_as::<i64>("symbol addend")?
            } else if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Minus)) {
                self.pos += 1;
                -(self.expect_imm_as::<i64>("symbol addend")?)
            } else {
                0
            };
            Ok((Some(sym), addend))
        } else {
            let imm = self.expect_imm()?;
            Ok((None, imm as i64))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_line<F>(
        &mut self,
        cur_sec: &mut SectionKind,
        allow_unchecked: &mut bool,
        text: &mut Vec<TextItem>,
        rodata: &mut Vec<DataItem>,
        data: &mut Vec<DataItem>,
        bss_labels: &mut Vec<(String, u64)>,
        bss_bytes: &mut u64,
        globals: &mut Vec<String>,
        externs: &mut Vec<String>,
        ro_bits: &mut BitPacker,
        rw_bits: &mut BitPacker,
        flush_sec_bits: &F,
    ) -> Result<(), AsmError>
    where
        F: Fn(SectionKind, &mut BitPacker, &mut BitPacker, &mut Vec<DataItem>, &mut Vec<DataItem>),
    {
        loop {
            if self.at_eol() {
                return Ok(());
            }
            // Label check: Ident followed by Colon
            if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Ident(_)))
                && matches!(self.toks.get(self.pos + 1).map(|t| &t.kind), Some(TokenKind::Colon))
            {
                let lbl = self.expect_ident()?;
                self.pos += 1; // consume ':'
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                match *cur_sec {
                    SectionKind::Text => text.push(TextItem::Label(lbl)),
                    SectionKind::Rodata => rodata.push(DataItem::Label(lbl)),
                    SectionKind::Data => data.push(DataItem::Label(lbl)),
                    SectionKind::Bss => bss_labels.push((lbl, *bss_bytes)),
                    SectionKind::Extern => return Err(self.err("cannot define label in extern")),
                }
                continue;
            }
            break;
        }

        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::AtBits)) {
            let sp = self.span();
            let raw = self.parse_at_bits()?;
            if *cur_sec != SectionKind::Text {
                return Err(AsmError { span: sp, message: "@bits allowed only in .text".into() });
            }
            text.push(TextItem::RawBytes { bytes: raw, span: sp });
            return self.expect_eol();
        }

        let sp = self.span();
        let head = self.expect_ident()?;
        let lower = head.to_ascii_lowercase();

        // Directives
        if lower.starts_with('.') {
            return self.parse_directive(
                &lower,
                &sp,
                cur_sec,
                allow_unchecked,
                rodata,
                data,
                bss_bytes,
                globals,
                externs,
                ro_bits,
                rw_bits,
                flush_sec_bits,
            );
        }

        if *cur_sec != SectionKind::Text {
            return Err(AsmError {
                span: sp,
                message: format!("instruction `{head}` must be inside .text section"),
            });
        }

        let items = self.parse_instruction(&lower, &sp)?;
        text.extend(items);
        self.expect_eol()
    }

    fn expect_eol(&self) -> Result<(), AsmError> {
        if self.at_eol() {
            Ok(())
        } else {
            Err(self.err(format!(
                "unexpected trailing token `{}`",
                self.peek().map(|t| t.raw.as_str()).unwrap_or("")
            )))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_directive<F>(
        &mut self,
        dir: &str,
        sp: &SourceSpan,
        cur_sec: &mut SectionKind,
        allow_unchecked: &mut bool,
        rodata: &mut Vec<DataItem>,
        data: &mut Vec<DataItem>,
        bss_bytes: &mut u64,
        globals: &mut Vec<String>,
        externs: &mut Vec<String>,
        ro_bits: &mut BitPacker,
        rw_bits: &mut BitPacker,
        flush_sec_bits: &F,
    ) -> Result<(), AsmError>
    where
        F: Fn(SectionKind, &mut BitPacker, &mut BitPacker, &mut Vec<DataItem>, &mut Vec<DataItem>),
    {
        match dir {
            ".text" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                *cur_sec = SectionKind::Text;
            }
            ".rodata" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                *cur_sec = SectionKind::Rodata;
            }
            ".data" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                *cur_sec = SectionKind::Data;
            }
            ".bss" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                *cur_sec = SectionKind::Bss;
            }
            ".section" => {
                let name = self.expect_ident()?;
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                *cur_sec = match name.as_str() {
                    ".text" | "text" => SectionKind::Text,
                    ".rodata" | "rodata" => SectionKind::Rodata,
                    ".data" | "data" => SectionKind::Data,
                    ".bss" | "bss" => SectionKind::Bss,
                    _ => return Err(self.err(format!("unknown section `{name}`"))),
                };
            }
            ".global" | ".globl" => {
                loop {
                    globals.push(self.expect_ident()?);
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
            }
            ".extern" => {
                loop {
                    externs.push(self.expect_ident()?);
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
            }
            ".local" => {
                let _ = self.expect_ident()?;
            }
            ".capmode" => {
                let m = self.expect_ident()?;
                match m.to_ascii_lowercase().as_str() {
                    "safe" => {}
                    "unchecked" => *allow_unchecked = true,
                    _ => return Err(self.err("expected `safe` or `unchecked` after .capmode")),
                }
            }
            ".bits" => {
                let w = self.expect_imm()?;
                if !(1..=64).contains(&w) {
                    return Err(self.err(".bits width must be 1..=64"));
                }
                self.expect_comma()?;
                let val = self.expect_imm()?;
                if !imm_fits_width(val, w as u32) {
                    return Err(self.err(format!(".bits value {val} does not fit in {w} bits")));
                }
                let val = val as u64;
                match *cur_sec {
                    SectionKind::Rodata => ro_bits.push_bits(w as u8, val),
                    SectionKind::Data => rw_bits.push_bits(w as u8, val),
                    _ => return Err(AsmError { span: sp.clone(), message: ".bits only valid in .rodata/.data".into() }),
                }
            }
            ".alignbits" => {
                let a = self.expect_imm()?;
                if !(0..=MAX_ALIGN_BITS).contains(&a) {
                    return Err(self.err(format!(".alignbits must be between 0 and {MAX_ALIGN_BITS} bits, got {a}")));
                }
                let a = a as usize;
                match *cur_sec {
                    SectionKind::Rodata => ro_bits.align_bits(a),
                    SectionKind::Data => rw_bits.align_bits(a),
                    _ => return Err(AsmError { span: sp.clone(), message: ".alignbits only valid in .rodata/.data".into() }),
                }
            }
            ".u8" | ".bytes" | ".u16" | ".u32" | ".u64" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                let target_vec = match *cur_sec {
                    SectionKind::Rodata => rodata,
                    SectionKind::Data => data,
                    _ => return Err(AsmError { span: sp.clone(), message: format!("{dir} only valid in .rodata/.data") }),
                };
                loop {
                    if dir == ".u64" && matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Ident(_))) {
                        let sym = self.expect_ident()?;
                        target_vec.push(DataItem::SymAbs64 { symbol: sym, addend: 0 });
                    } else if dir == ".u32" && matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Ident(_))) {
                        let sym = self.expect_ident()?;
                        target_vec.push(DataItem::SymAbs32 { symbol: sym, addend: 0 });
                    } else {
                        let v = self.expect_imm()?;
                        let width = match dir {
                            ".u8" | ".bytes" => 8,
                            ".u16" => 16,
                            ".u32" => 32,
                            _ => 64,
                        };
                        if !imm_fits_width(v, width) {
                            return Err(self.err(format!("{dir} value {v} does not fit in {width} bits")));
                        }
                        let bytes = match dir {
                            ".u8" | ".bytes" => vec![v as u8],
                            ".u16" => (v as u16).to_le_bytes().to_vec(),
                            ".u32" => (v as u32).to_le_bytes().to_vec(),
                            ".u64" => (v as u64).to_le_bytes().to_vec(),
                            _ => unreachable!(),
                        };
                        target_vec.push(DataItem::Bytes(bytes));
                    }
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
            }
            ".ascii" | ".asciz" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                let mut raw = match self.next() {
                    Some(Token { kind: TokenKind::Str(b), .. }) => b.clone(),
                    _ => return Err(self.err("expected string literal")),
                };
                if dir == ".asciz" {
                    raw.push(0);
                }
                match *cur_sec {
                    SectionKind::Rodata => rodata.push(DataItem::Bytes(raw)),
                    SectionKind::Data => data.push(DataItem::Bytes(raw)),
                    _ => return Err(AsmError { span: sp.clone(), message: format!("{dir} only valid in .rodata/.data") }),
                }
            }
            ".zero" | ".space" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                let v = self.expect_imm()?;
                if !(0..=MAX_SPACE_BYTES as i128).contains(&v) {
                    return Err(AsmError {
                        span: sp.clone(),
                        message: format!("{dir} size must be between 0 and {MAX_SPACE_BYTES} bytes, got {v}"),
                    });
                }
                let n = v as u64;
                match *cur_sec {
                    SectionKind::Rodata => rodata.push(DataItem::ZeroBytes(n as usize)),
                    SectionKind::Data => data.push(DataItem::ZeroBytes(n as usize)),
                    SectionKind::Bss => {
                        *bss_bytes = bss_bytes.checked_add(n).ok_or_else(|| AsmError {
                            span: sp.clone(),
                            message: ".bss size overflows 64 bits".into(),
                        })?;
                    }
                    _ => return Err(AsmError { span: sp.clone(), message: ".zero not valid in .text".into() }),
                }
            }
            ".align" => {
                flush_sec_bits(*cur_sec, ro_bits, rw_bits, rodata, data);
                let v = self.expect_imm()?;
                // 0 and 1 both mean "no alignment". Anything else must be a
                // power of two: the .bss path rounds with a bit mask, and the
                // linker only places sections on 4096-byte boundaries.
                if !(0..=MAX_ALIGN_BYTES as i128).contains(&v) || (v > 1 && v & (v - 1) != 0) {
                    return Err(AsmError {
                        span: sp.clone(),
                        message: format!(".align must be a power of two no larger than {MAX_ALIGN_BYTES}, got {v}"),
                    });
                }
                let a = v as usize;
                match *cur_sec {
                    SectionKind::Rodata => rodata.push(DataItem::AlignBytes(a)),
                    SectionKind::Data => data.push(DataItem::AlignBytes(a)),
                    SectionKind::Bss => {
                        let a64 = a.max(1) as u64;
                        *bss_bytes = bss_bytes.checked_add(a64 - 1).ok_or_else(|| AsmError {
                            span: sp.clone(),
                            message: ".bss size overflows 64 bits".into(),
                        })? & !(a64 - 1);
                    }
                    SectionKind::Text | SectionKind::Extern => {}
                }
            }
            other => return Err(AsmError { span: sp.clone(), message: format!("unknown directive `{other}`") }),
        }
        self.expect_eol()
    }

    fn parse_at_bits(&mut self) -> Result<Vec<u8>, AsmError> {
        let sp = self.span();
        self.pos += 1; // @bits
        if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::LParen)) {
            return Err(self.err("expected `(` after @bits"));
        }
        let bit_width = self.expect_imm()?;
        let pw = match bit_width {
            16 => ParcelWidth::W16,
            32 => ParcelWidth::W32,
            48 => ParcelWidth::W48,
            64 => ParcelWidth::W64,
            _ => return Err(AsmError { span: sp, message: "@bits width must be 16, 32, 48, or 64".into() }),
        };
        let mut patches = Vec::new();
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
            self.pos += 1;
            if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::LBracket)) {
                return Err(self.err("expected `[hi:lo]=val` in @bits"));
            }
            let hi = self.expect_imm_as::<u8>("@bits field hi bit")?;
            let lo = if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Colon)) {
                self.pos += 1;
                self.expect_imm_as::<u8>("@bits field lo bit")?
            } else {
                hi
            };
            if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::RBracket)) {
                return Err(self.err("expected `]` in @bits field"));
            }
            if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::Equals)) {
                return Err(self.err("expected `=` in @bits field"));
            }
            let value = self.expect_imm_fits(64, "@bits field value")? as u64;
            patches.push(RawFieldPatch { name: "bitfield", hi, lo, value });
        }
        if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::RParen)) {
            return Err(self.err("expected `)` closing @bits"));
        }
        let enc = encode_raw_fields(pw, &patches)
            .map_err(|e| AsmError { span: sp, message: e.to_string() })?;
        Ok(enc.bytes)
    }

    fn parse_instruction(&mut self, mnem: &str, sp: &SourceSpan) -> Result<Vec<TextItem>, AsmError> {
        let fixed = |instr: Instruction| Ok(vec![TextItem::FixedInstr { instr, span: sp.clone() }]);

        // Compact 16-bit & zero-operand ops
        match mnem {
            "nop" => return fixed(Instruction::Nop),
            "ret" => return fixed(Instruction::Ret),
            "halt" => return fixed(Instruction::Halt),
            "trap.s" => {
                let code = self.expect_imm_as::<u16>("trap code")?;
                return fixed(Instruction::TrapS { code });
            }
            "trap" => {
                let code = self.expect_imm_as::<u16>("trap code")?;
                return fixed(Instruction::Trap { code });
            }
            "mov" | "mov.s" => {
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let rs = self.expect_reg()?;
                return fixed(Instruction::MovS { rd, rs });
            }
            "ldi.s" => {
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let raw = self.expect_imm()?;
                let imm = i8::try_from(raw).map_err(|_| self.err("ldi.s imm out of range"))?;
                return fixed(Instruction::LdiS { rd, imm });
            }
            "add.s" => return self.parse_r2_compact(|rd, rs| Instruction::AddS { rd, rs }, sp),
            "sub.s" => return self.parse_r2_compact(|rd, rs| Instruction::SubS { rd, rs }, sp),
            "cmp.s" => return self.parse_r2_compact(|ra, rb| Instruction::CmpS { ra, rb }, sp),
            "and.s" => return self.parse_r2_compact(|rd, rs| Instruction::AndS { rd, rs }, sp),
            "orr.s" => return self.parse_r2_compact(|rd, rs| Instruction::OrrS { rd, rs }, sp),
            "eor.s" => return self.parse_r2_compact(|rd, rs| Instruction::EorS { rd, rs }, sp),
            "addi.s" => {
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let raw = self.expect_imm()?;
                let imm = i8::try_from(raw).map_err(|_| self.err("addi.s imm out of range"))?;
                return fixed(Instruction::AddiS { rd, imm });
            }
            "push.s" => {
                let rs = self.expect_reg()?;
                return fixed(Instruction::PushS { rs });
            }
            "pop.s" => {
                let rd = self.expect_reg()?;
                return fixed(Instruction::PopS { rd });
            }
            "movi" => return self.parse_movi_pseudo(sp),
            "movz" | "movk" => {
                let keep = mnem == "movk";
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let imm16 = self.expect_imm_as::<u16>("movz/movk imm16")?;
                let mut hw = 0u8;
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.pos += 1;
                    let lsl = self.expect_ident()?;
                    if lsl.to_ascii_lowercase() != "lsl" {
                        return Err(self.err("expected `lsl #0|16|32|48`"));
                    }
                    let sh = self.expect_imm()?;
                    hw = match sh {
                        0 => 0,
                        16 => 1,
                        32 => 2,
                        48 => 3,
                        _ => return Err(self.err("lsl shift must be 0, 16, 32, or 48")),
                    };
                }
                return fixed(Instruction::Movi16 { rd, hw, keep, imm16 });
            }
            "movi32" | "movi32.s" => {
                let sext = mnem == "movi32.s";
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let (sym_opt, val) = self.expect_sym_or_imm_target()?;
                if let Some(target) = sym_opt {
                    return Ok(vec![TextItem::Movi32Sym { rd, target, span: sp.clone() }]);
                }
                if !imm_fits_width(val as i128, 32) {
                    return Err(self.err(format!("{mnem} immediate {val} does not fit in 32 bits")));
                }
                return fixed(Instruction::Movi32 { rd, sext, imm32: val as u32 });
            }
            "movi48" | "movi48.s" => {
                let sext = mnem == "movi48.s";
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let imm48 = (self.expect_imm_fits(48, mnem)? as u64) & ((1u64 << 48) - 1);
                return fixed(Instruction::Movi48 { rd, sext, imm48 });
            }
            "rdflags" => {
                let rd = self.expect_reg()?;
                return fixed(Instruction::RdFlags { rd });
            }
            "wrflags" => {
                let ra = self.expect_reg()?;
                return fixed(Instruction::WrFlags { ra });
            }
            "callr" => {
                let target = self.expect_reg()?;
                return fixed(Instruction::CallR { target });
            }
            "br" => {
                let target = self.expect_reg()?;
                return fixed(Instruction::Br { target });
            }
            "enter" => {
                let frame_bytes = self.expect_imm_as::<u16>("frame size")?;
                self.expect_comma()?;
                let saved_regs = self.expect_imm_as::<u8>("saved register count")?;
                return fixed(Instruction::Enter { frame_bytes, saved_regs });
            }
            "leave" => {
                let frame_bytes = self.expect_imm_as::<u16>("frame size")?;
                self.expect_comma()?;
                let saved_regs = self.expect_imm_as::<u8>("saved register count")?;
                return fixed(Instruction::Leave { frame_bytes, saved_regs });
            }
            "hostcall" => {
                let id = self.expect_imm_as::<u16>("hostcall id")?;
                let flags = if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.pos += 1;
                    self.expect_imm_as::<u8>("hostcall flags")?
                } else {
                    0
                };
                return fixed(Instruction::HostCall { id, flags });
            }
            "cbz" | "cbnz" => {
                let rt = self.expect_reg()?;
                self.expect_comma()?;
                let (sym_opt, off) = self.expect_sym_or_imm_target()?;
                if let Some(target) = sym_opt {
                    let op = if mnem == "cbz" { FixedBranchOp::Cbz(rt) } else { FixedBranchOp::Cbnz(rt) };
                    return Ok(vec![TextItem::FixedBranchSym {
                        instr_template: op,
                        target,
                        addend: off,
                        span: sp.clone(),
                    }]);
                }
                let instr = if mnem == "cbz" {
                    Instruction::Cbz { rt, offset_bytes: off as i32 }
                } else {
                    Instruction::Cbnz { rt, offset_bytes: off as i32 }
                };
                return fixed(instr);
            }
            "cap.off" => return self.parse_r3_fixed(|rd, base, idx| Instruction::CapOff { rd, base, idx }, sp),
            "cap.offi" => {
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let base = self.expect_reg()?;
                self.expect_comma()?;
                let raw = self.expect_imm()?;
                let bit_off = i8::try_from(raw).map_err(|_| self.err("cap.offi offset out of [-128, 127]"))?;
                return fixed(Instruction::CapOffI { rd, base, bit_off });
            }
            "cap.slice" => return self.parse_r3_fixed(|rd, base, len_bits| Instruction::CapSlice { rd, base, len_bits }, sp),
            "cap.perms" => {
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let base = self.expect_reg()?;
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.pos += 1;
                    let perms_reg = self.expect_reg()?;
                    return fixed(Instruction::CapPerms { rd, base, perms_reg });
                }
                return fixed(Instruction::CapQuery {
                    kind: CapQueryKind::Perms,
                    rd,
                    base,
                });
            }
            "stack.alloc" => return self.parse_r2_compact(|rd, bits_reg| Instruction::StackAlloc { rd, bits_reg }, sp),
            "heap.alloc" => return self.parse_r2_compact(|rd, bits_reg| Instruction::HeapAlloc { rd, bits_reg }, sp),
            "heap.free" => {
                let cap = self.expect_reg()?;
                return fixed(Instruction::HeapFree { cap });
            }
            "ldcap" | "stcap" => {
                let rt = self.expect_reg()?;
                self.expect_comma()?;
                let (base, raw_off) = self.parse_mem_bracket_imm()?;
                let bit_off = i8::try_from(raw_off).map_err(|_| self.err("ldcap/stcap bit offset out of [-128, 127]"))?;
                return fixed(if mnem == "ldcap" {
                    Instruction::LdCap { rt, base, bit_off }
                } else {
                    Instruction::StCap { rt, base, bit_off }
                });
            }
            "bitslice.copy" => {
                return self.parse_r3_fixed(
                    |dst_cap, src_cap, bits_reg| Instruction::BitSliceCopy { dst_cap, src_cap, bits_reg },
                    sp,
                )
            }
            "capmode" => {
                let m = self.expect_ident()?;
                return fixed(Instruction::CapModeSet {
                    unchecked: m.eq_ignore_ascii_case("unchecked"),
                });
            }
            _ => {}
        }

        // Dotted mnemonics: branches, csel, setcc, cap.query, width-typed ALU, bitfields, bitmem
        let parts: Vec<&str> = mnem.split('.').collect();
        match parts.as_slice() {
            ["b"] => return self.parse_relax_branch(RelaxKind::Branch, BranchForm::Short, false, sp),
            ["b", "s"] => return self.parse_relax_branch(RelaxKind::Branch, BranchForm::Short, true, sp),
            ["b", "m"] => return self.parse_relax_branch(RelaxKind::Branch, BranchForm::Medium, true, sp),
            ["b", "l"] => return self.parse_relax_branch(RelaxKind::Branch, BranchForm::Long, true, sp),
            ["call"] => return self.parse_relax_branch(RelaxKind::Call, BranchForm::Medium, false, sp),
            ["call", "m"] => return self.parse_relax_branch(RelaxKind::Call, BranchForm::Medium, true, sp),
            ["call", "l"] => return self.parse_relax_branch(RelaxKind::Call, BranchForm::Long, true, sp),
            ["tail"] => return self.parse_relax_branch(RelaxKind::Tail, BranchForm::Medium, false, sp),
            ["tail", "m"] => return self.parse_relax_branch(RelaxKind::Tail, BranchForm::Medium, true, sp),
            ["tail", "l"] => return self.parse_relax_branch(RelaxKind::Tail, BranchForm::Long, true, sp),
            ["adr"] | ["adr", "m"] | ["adr", "l"] => {
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let (form, forced) = match parts.get(1).copied() {
                    Some("m") => (BranchForm::Medium, true),
                    Some("l") => (BranchForm::Long, true),
                    _ => (BranchForm::Medium, false),
                };
                return self.parse_relax_branch(RelaxKind::Adr(rd), form, forced, sp);
            }
            ["adrp", "x"] => {
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let (_, off) = self.expect_sym_or_imm_target()?;
                return fixed(Instruction::AdrpX { rd, offset_bytes: off });
            }
            ["b", cond_s] => {
                let cond = Cond::parse(cond_s)
                    .ok_or_else(|| self.err(format!("unknown branch condition `{cond_s}`")))?;
                return self.parse_relax_branch(RelaxKind::BranchCond(cond), BranchForm::Short, false, sp);
            }
            ["b", cond_s, sz] => {
                let cond = Cond::parse(cond_s)
                    .ok_or_else(|| self.err(format!("unknown branch condition `{cond_s}`")))?;
                let form = match *sz {
                    "s" => BranchForm::Short,
                    "m" => BranchForm::Medium,
                    "l" => BranchForm::Long,
                    _ => return Err(self.err(format!("unknown branch size `{sz}`"))),
                };
                return self.parse_relax_branch(RelaxKind::BranchCond(cond), form, true, sp);
            }
            ["csel", cond_s] => {
                let cond = Cond::parse(cond_s)
                    .ok_or_else(|| self.err(format!("unknown csel condition `{cond_s}`")))?;
                return self.parse_r3_fixed(|rd, ra, rb| Instruction::Csel { cond, rd, ra, rb }, sp);
            }
            ["setcc", cond_s] => {
                let cond = Cond::parse(cond_s)
                    .ok_or_else(|| self.err(format!("unknown setcc condition `{cond_s}`")))?;
                let rd = self.expect_reg()?;
                return fixed(Instruction::SetCc { rd, cond });
            }
            ["cap", q] => {
                let kind = match *q {
                    "offset" => CapQueryKind::Offset,
                    "base" => CapQueryKind::Base,
                    "len" => CapQueryKind::Len,
                    "perms" => CapQueryKind::Perms,
                    "region" => CapQueryKind::Region,
                    "valid" => CapQueryKind::IsValid,
                    _ => return Err(self.err(format!("unknown cap query `{q}`"))),
                };
                return self.parse_r2_compact(|rd, base| Instruction::CapQuery { kind, rd, base }, sp);
            }
            _ => {}
        }

        // Bit memory: ldbit.{u,s,ux,sx,l}.wN or stbit.{x,l}.wN
        if parts[0] == "ldbit" || parts[0] == "stbit" {
            return self.parse_bitmem(&parts, sp);
        }

        // Width-typed ALU / unary / bitfield / cmp / shifts
        self.parse_width_typed(&parts, mnem, sp)
    }

    fn parse_movi_pseudo(&mut self, sp: &SourceSpan) -> Result<Vec<TextItem>, AsmError> {
        let rd = self.expect_reg()?;
        self.expect_comma()?;
        let val = self.expect_imm()?;
        if (-16..=15).contains(&val) {
            return Ok(vec![TextItem::FixedInstr {
                instr: Instruction::LdiS { rd, imm: val as i8 },
                span: sp.clone(),
            }]);
        }
        let u = val as u64;
        if u <= 0xFFFF {
            return Ok(vec![TextItem::FixedInstr {
                instr: Instruction::Movi16 { rd, hw: 0, keep: false, imm16: u as u16 },
                span: sp.clone(),
            }]);
        }
        if val >= i32::MIN as i128 && val <= u32::MAX as i128 {
            let sext = val < 0;
            return Ok(vec![TextItem::FixedInstr {
                instr: Instruction::Movi32 { rd, sext, imm32: u as u32 },
                span: sp.clone(),
            }]);
        }
        let lo48 = u & ((1u64 << 48) - 1);
        let hi16 = (u >> 48) as u16;
        let mut out = vec![TextItem::FixedInstr {
            instr: Instruction::Movi48 { rd, sext: false, imm48: lo48 },
            span: sp.clone(),
        }];
        if hi16 != 0 {
            out.push(TextItem::FixedInstr {
                instr: Instruction::Movi16 { rd, hw: 3, keep: true, imm16: hi16 },
                span: sp.clone(),
            });
        }
        Ok(out)
    }

    fn parse_r2_compact<F>(&mut self, f: F, sp: &SourceSpan) -> Result<Vec<TextItem>, AsmError>
    where
        F: FnOnce(Reg, Reg) -> Instruction,
    {
        let a = self.expect_reg()?;
        self.expect_comma()?;
        let b = self.expect_reg()?;
        Ok(vec![TextItem::FixedInstr { instr: f(a, b), span: sp.clone() }])
    }

    fn parse_r3_fixed<F>(&mut self, f: F, sp: &SourceSpan) -> Result<Vec<TextItem>, AsmError>
    where
        F: FnOnce(Reg, Reg, Reg) -> Instruction,
    {
        let a = self.expect_reg()?;
        self.expect_comma()?;
        let b = self.expect_reg()?;
        self.expect_comma()?;
        let c = self.expect_reg()?;
        Ok(vec![TextItem::FixedInstr { instr: f(a, b, c), span: sp.clone() }])
    }

    fn parse_relax_branch(
        &mut self,
        kind: RelaxKind,
        form: BranchForm,
        forced_form: bool,
        sp: &SourceSpan,
    ) -> Result<Vec<TextItem>, AsmError> {
        let (sym_opt, off) = self.expect_sym_or_imm_target()?;
        if let Some(target) = sym_opt {
            return Ok(vec![TextItem::RelaxableSym {
                kind,
                form,
                forced_form,
                target,
                addend: off,
                span: sp.clone(),
            }]);
        }
        let instr = match (kind, form) {
            (RelaxKind::Branch, BranchForm::Short) => Instruction::BranchS { offset_bytes: off as i16 },
            (RelaxKind::Branch, BranchForm::Medium) => Instruction::BranchM { offset_bytes: off as i32 },
            (RelaxKind::Branch, BranchForm::Long) => Instruction::BranchL { offset_bytes: off as i32 },
            (RelaxKind::BranchCond(cond), BranchForm::Short) => {
                Instruction::BranchCondS { cond, offset_bytes: off as i16 }
            }
            (RelaxKind::BranchCond(cond), BranchForm::Medium) => {
                Instruction::BranchCondM { cond, offset_bytes: off as i32 }
            }
            (RelaxKind::BranchCond(cond), BranchForm::Long) => {
                Instruction::BranchCondL { cond, offset_bytes: off as i32 }
            }
            (RelaxKind::Call, BranchForm::Long) => Instruction::CallL { offset_bytes: off as i32 },
            (RelaxKind::Call, _) => Instruction::CallM { offset_bytes: off as i32 },
            (RelaxKind::Tail, BranchForm::Long) => Instruction::TailL { offset_bytes: off as i32 },
            (RelaxKind::Tail, _) => Instruction::TailM { offset_bytes: off as i32 },
            (RelaxKind::Adr(rd), BranchForm::Long) => Instruction::AdrL { rd, offset_bytes: off as i32 },
            (RelaxKind::Adr(rd), _) => Instruction::AdrM { rd, offset_bytes: off as i32 },
        };
        Ok(vec![TextItem::FixedInstr { instr, span: sp.clone() }])
    }

    fn parse_mem_bracket_imm(&mut self) -> Result<(Reg, i32), AsmError> {
        if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::LBracket)) {
            return Err(self.err("expected `[base, #offset]`"));
        }
        let base = self.expect_reg()?;
        let off = if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
            self.pos += 1;
            self.expect_imm_as::<i32>("memory offset")?
        } else {
            0
        };
        if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::RBracket)) {
            return Err(self.err("expected `]` closing memory operand"));
        }
        Ok((base, off))
    }

    fn parse_bitmem(&mut self, parts: &[&str], sp: &SourceSpan) -> Result<Vec<TextItem>, AsmError> {
        let rt = self.expect_reg()?;
        self.expect_comma()?;
        let (mode, w_str) = match parts {
            ["ldbit", m, w] => (*m, *w),
            ["stbit", w] => ("imm", *w),
            ["stbit", m, w] => (*m, *w),
            _ => return Err(self.err("invalid ldbit/stbit mnemonic form")),
        };
        let width = parse_width_tok(w_str, sp)?;
        let is_store = parts[0] == "stbit";

        if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::LBracket)) {
            return Err(self.err("expected `[` in memory operand"));
        }
        let base = self.expect_reg()?;

        let instr = match mode {
            "u" | "s" | "imm" | "l" => {
                let off = if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.pos += 1;
                    self.expect_imm_as::<i32>("memory offset")?
                } else {
                    0
                };
                if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::RBracket)) {
                    return Err(self.err("expected `]`"));
                }
                if mode == "l" {
                    if is_store {
                        Instruction::StBitL { rt, base, width, bit_off: off }
                    } else {
                        Instruction::LdBitL { rt, base, width, bit_off: off }
                    }
                } else {
                    let off8 = i8::try_from(off).map_err(|_| {
                        self.err(format!("bit offset {off} out of [-128, 127]; use .l form"))
                    })?;
                    match (is_store, mode) {
                        (true, _) => Instruction::StBit { rt, base, width, bit_off: off8 },
                        (false, "u") => Instruction::LdBitU { rt, base, width, bit_off: off8 },
                        (false, "s") => Instruction::LdBitS { rt, base, width, bit_off: off8 },
                        _ => unreachable!(),
                    }
                }
            }
            "ux" | "sx" | "x" => {
                self.expect_comma()?;
                let idx = self.expect_reg()?;
                let mut scale = 0u8;
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.pos += 1;
                    if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::ShiftLeft)) {
                        return Err(self.err("expected `<<#scale`"));
                    }
                    let sc = self.expect_imm()?;
                    if !(0..=6).contains(&sc) {
                        return Err(self.err("scale_log2 must be 0..=6"));
                    }
                    scale = sc as u8;
                }
                if !matches!(self.next().map(|t| &t.kind), Some(TokenKind::RBracket)) {
                    return Err(self.err("expected `]`"));
                }
                match (is_store, mode) {
                    (true, "x") => Instruction::StBitX { rt, base, idx, width, scale_log2: scale },
                    (false, "ux") => Instruction::LdBitUX { rt, base, idx, width, scale_log2: scale },
                    (false, "sx") => Instruction::LdBitSX { rt, base, idx, width, scale_log2: scale },
                    _ => return Err(self.err("invalid indexed bit-memory suffix")),
                }
            }
            other => return Err(self.err(format!("unknown bit-memory mode `{other}`"))),
        };
        Ok(vec![TextItem::FixedInstr { instr, span: sp.clone() }])
    }

    fn parse_width_typed(
        &mut self,
        parts: &[&str],
        full_mnem: &str,
        sp: &SourceSpan,
    ) -> Result<Vec<TextItem>, AsmError> {
        let fixed = |instr: Instruction| Ok(vec![TextItem::FixedInstr { instr, span: sp.clone() }]);

        // 3-part ALU: op.wN.variant
        let base_op = parts[0];
        if let Some(alu_op) = parse_alu_op(base_op) {
            if parts.len() < 2 || parts.len() > 3 {
                return Err(self.err(format!("expected `{base_op}.wN[.variant]`")));
            }
            let width = parse_width_tok(parts[1], sp)?;
            let variant = if parts.len() == 3 {
                ArithVariant::parse_suffix(parts[2])
                    .ok_or_else(|| self.err(format!("unknown variant `{}`", parts[2])))?
            } else {
                ArithVariant::Wrap
            };
            let rd = self.expect_reg()?;
            self.expect_comma()?;
            let ra = self.expect_reg()?;
            self.expect_comma()?;
            let rb = self.expect_reg()?;
            return fixed(Instruction::Alu { op: alu_op, width, variant, rd, ra, rb });
        }

        // Immediate ALU: addi.wN, subi.wN, andi.wN, orri.wN, eori.wN, cmpi.wN
        if let Some(imm_op) = match base_op {
            "addi" => Some(AluImmOp::Addi),
            "subi" => Some(AluImmOp::Subi),
            "andi" => Some(AluImmOp::Andi),
            "orri" => Some(AluImmOp::Orri),
            "eori" => Some(AluImmOp::Eori),
            "cmpi" => Some(AluImmOp::Cmpi),
            _ => None,
        } {
            if parts.len() != 2 {
                return Err(self.err(format!("expected `{base_op}.wN`")));
            }
            let width = parse_width_tok(parts[1], sp)?;
            if imm_op == AluImmOp::Cmpi {
                let ra = self.expect_reg()?;
                self.expect_comma()?;
                let imm = self.expect_imm_as::<i16>("ALU immediate")?;
                return fixed(Instruction::AluImm { op: imm_op, width, rd: Reg::ZR, ra, imm });
            }
            let rd = self.expect_reg()?;
            self.expect_comma()?;
            let ra = self.expect_reg()?;
            self.expect_comma()?;
            let imm = self.expect_imm_as::<i16>("ALU immediate")?;
            return fixed(Instruction::AluImm { op: imm_op, width, rd, ra, imm });
        }

        // Immediate shifts: shli.wN, shri.wN, sari.wN
        if let Some(sh_kind) = match base_op {
            "shli" => Some(ShiftImmKind::Shl),
            "shri" => Some(ShiftImmKind::Shr),
            "sari" => Some(ShiftImmKind::Sar),
            _ => None,
        } {
            if parts.len() != 2 {
                return Err(self.err(format!("expected `{base_op}.wN`")));
            }
            let width = parse_width_tok(parts[1], sp)?;
            let rd = self.expect_reg()?;
            self.expect_comma()?;
            let ra = self.expect_reg()?;
            self.expect_comma()?;
            let shift = self.expect_imm_as::<u8>("shift amount")?;
            return fixed(Instruction::ShiftImm { kind: sh_kind, width, rd, ra, shift });
        }

        // Bitfields: bextu.wN, bexts.wN, bins.wN
        if matches!(base_op, "bextu" | "bexts" | "bins") {
            if parts.len() != 2 {
                return Err(self.err(format!("expected `{base_op}.wN`")));
            }
            let width = parse_width_tok(parts[1], sp)?;
            let rd = self.expect_reg()?;
            self.expect_comma()?;
            let ra = self.expect_reg()?;
            self.expect_comma()?;
            let lsb = self.expect_imm_as::<u8>("bitfield lsb")?;
            return fixed(match base_op {
                "bextu" => Instruction::BextU { rd, ra, lsb, width },
                "bexts" => Instruction::BextS { rd, ra, lsb, width },
                "bins" => Instruction::Bins { rd, ra, lsb, width },
                _ => unreachable!(),
            });
        }

        // Compare: cmp.wN, tst.wN, cmn.wN
        if let Some(cmp_op) = match base_op {
            "cmp" => Some(CmpOp::Cmp),
            "tst" => Some(CmpOp::Tst),
            "cmn" => Some(CmpOp::Cmn),
            _ => None,
        } {
            if parts.len() != 2 {
                return Err(self.err(format!("expected `{base_op}.wN`")));
            }
            let width = parse_width_tok(parts[1], sp)?;
            let ra = self.expect_reg()?;
            self.expect_comma()?;
            let rb = self.expect_reg()?;
            return fixed(Instruction::Cmp { op: cmp_op, width, ra, rb });
        }

        // Unary bitop: not.wN, neg.wrap.wN, neg.sats.wN, neg.traps.wN, clz.wN, ctz.wN, popcnt.wN, bitrev.wN, bswap.wN, zext.wN, sext.wN
        if parts.len() >= 2 {
            let w_tok = *parts.last().unwrap();
            let op_prefix = parts[..parts.len() - 1].join(".");
            if let Some(bop) = match op_prefix.as_str() {
                "not" => Some(BitOpKind::Not),
                "neg.wrap" | "neg" => Some(BitOpKind::NegWrap),
                "neg.sats" => Some(BitOpKind::NegSatS),
                "neg.traps" => Some(BitOpKind::NegTrapS),
                "clz" => Some(BitOpKind::Clz),
                "ctz" => Some(BitOpKind::Ctz),
                "popcnt" => Some(BitOpKind::Popcnt),
                "bitrev" => Some(BitOpKind::Bitrev),
                "bswap" => Some(BitOpKind::Bswap),
                "zext" => Some(BitOpKind::Zext),
                "sext" => Some(BitOpKind::Sext),
                _ => None,
            } {
                let width = parse_width_tok(w_tok, sp)?;
                let rd = self.expect_reg()?;
                self.expect_comma()?;
                let ra = self.expect_reg()?;
                return fixed(Instruction::BitOp { op: bop, width, rd, ra });
            }
        }

        Err(AsmError { span: sp.clone(), message: format!("unknown instruction `{full_mnem}`") })
    }
}

fn parse_width_tok(s: &str, sp: &SourceSpan) -> Result<Width, AsmError> {
    let rest = s
        .strip_prefix('w')
        .or_else(|| s.strip_prefix('W'))
        .ok_or_else(|| AsmError {
            span: sp.clone(),
            message: format!("expected width suffix `w1..w64`, got `{s}`"),
        })?;
    let n: u8 = rest.parse().map_err(|_| AsmError {
        span: sp.clone(),
        message: format!("invalid width `{s}`"),
    })?;
    Width::new(n).map_err(|e| AsmError { span: sp.clone(), message: e.to_string() })
}

fn parse_alu_op(s: &str) -> Option<AluOp> {
    match s {
        "add" => Some(AluOp::Add),
        "sub" => Some(AluOp::Sub),
        "adc" => Some(AluOp::Adc),
        "sbc" => Some(AluOp::Sbc),
        "mul" => Some(AluOp::Mul),
        "udiv" => Some(AluOp::Udiv),
        "sdiv" => Some(AluOp::Sdiv),
        "urem" => Some(AluOp::Urem),
        "srem" => Some(AluOp::Srem),
        "and" => Some(AluOp::And),
        "orr" => Some(AluOp::Orr),
        "eor" => Some(AluOp::Eor),
        "shl" => Some(AluOp::Shl),
        "shr" => Some(AluOp::Shr),
        "sar" => Some(AluOp::Sar),
        "rol" => Some(AluOp::Rol),
        "ror" => Some(AluOp::Ror),
        _ => None,
    }
}

pub fn sym_binding_for(name: &str, globals: &[String]) -> SymBinding {
    if globals.iter().any(|g| g == name) {
        SymBinding::Global
    } else {
        SymBinding::Local
    }
}
