//! Source-spanned lexer for Silt assembly source files.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpan {
    pub file: String,
    pub line: u32,
    pub col: u32,
}

impl std::fmt::Display for SourceSpan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.col)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Number(i128),
    Str(Vec<u8>),
    Comma,
    Colon,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Hash,
    Equals,
    Plus,
    Minus,
    ShiftLeft,
    AtBits,
    Newline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub raw: String,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsmError {
    pub span: SourceSpan,
    pub message: String,
}

impl std::fmt::Display for AsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.span, self.message)
    }
}

impl std::error::Error for AsmError {}

pub fn lex(file: &str, src: &str) -> Result<Vec<Token>, AsmError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut col = 1u32;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        // Whitespace (excluding newline)
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            col += 1;
            continue;
        }
        // Newline
        if b == b'\n' {
            tokens.push(Token {
                kind: TokenKind::Newline,
                raw: "\n".into(),
                span: SourceSpan { file: file.into(), line, col },
            });
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        // Comments: ';' or '//'
        if b == b';' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        let span = SourceSpan { file: file.into(), line, col };

        // Two-char operator `<<`
        if b == b'<' && i + 1 < bytes.len() && bytes[i + 1] == b'<' {
            tokens.push(Token { kind: TokenKind::ShiftLeft, raw: "<<".into(), span });
            i += 2;
            col += 2;
            continue;
        }

        // Single-char punctuation
        let single = match b {
            b',' => Some((TokenKind::Comma, ",")),
            b':' => Some((TokenKind::Colon, ":")),
            b'[' => Some((TokenKind::LBracket, "[")),
            b']' => Some((TokenKind::RBracket, "]")),
            b'(' => Some((TokenKind::LParen, "(")),
            b')' => Some((TokenKind::RParen, ")")),
            b'#' => Some((TokenKind::Hash, "#")),
            b'=' => Some((TokenKind::Equals, "=")),
            b'+' => Some((TokenKind::Plus, "+")),
            b'-' => {
                // Check if negative number literal immediately follows
                if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                    None
                } else {
                    Some((TokenKind::Minus, "-"))
                }
            }
            _ => None,
        };
        if let Some((kind, raw)) = single {
            tokens.push(Token { kind, raw: raw.into(), span });
            i += 1;
            col += 1;
            continue;
        }

        // `@bits` literal keyword
        if b == b'@' {
            let start = i;
            i += 1;
            col += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let word = &src[start..i];
            if word == "@bits" {
                tokens.push(Token { kind: TokenKind::AtBits, raw: word.into(), span });
                continue;
            }
            return Err(AsmError { span, message: format!("unknown `@` form `{word}`") });
        }

        // String literal
        if b == b'"' {
            i += 1;
            col += 1;
            let mut out = Vec::new();
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == b'\n' {
                    return Err(AsmError { span, message: "unterminated string literal".into() });
                }
                if c == b'\\' {
                    i += 1;
                    col += 1;
                    if i >= bytes.len() {
                        return Err(AsmError { span, message: "unterminated escape in string".into() });
                    }
                    let esc = bytes[i];
                    i += 1;
                    col += 1;
                    match esc {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'0' => out.push(0),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b'x' => {
                            if i + 2 > bytes.len() {
                                return Err(AsmError { span, message: "incomplete \\xHH escape".into() });
                            }
                            let hex = &src[i..i + 2];
                            let v = u8::from_str_radix(hex, 16)
                                .map_err(|_| AsmError { span: span.clone(), message: "invalid \\xHH escape".into() })?;
                            out.push(v);
                            i += 2;
                            col += 2;
                        }
                        other => {
                            return Err(AsmError {
                                span,
                                message: format!("unknown escape sequence \\{}", other as char),
                            });
                        }
                    }
                } else {
                    out.push(c);
                    i += 1;
                    col += 1;
                }
            }
            if !closed {
                return Err(AsmError { span, message: "unterminated string literal".into() });
            }
            tokens.push(Token {
                kind: TokenKind::Str(out.clone()),
                raw: String::from_utf8_lossy(&out).into_owned(),
                span,
            });
            continue;
        }

        // Character literal `'a'`
        if b == b'\'' {
            i += 1;
            col += 1;
            if i >= bytes.len() {
                return Err(AsmError { span, message: "unterminated char literal".into() });
            }
            let val = if bytes[i] == b'\\' {
                i += 1;
                col += 1;
                if i >= bytes.len() {
                    return Err(AsmError { span, message: "unterminated char escape".into() });
                }
                let ch = match bytes[i] {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'0' => 0,
                    b'\\' => b'\\',
                    b'\'' => b'\'',
                    other => {
                        return Err(AsmError {
                            span,
                            message: format!("unknown char escape \\{}", other as char),
                        });
                    }
                };
                i += 1;
                col += 1;
                ch
            } else {
                let ch = bytes[i];
                i += 1;
                col += 1;
                ch
            };
            if i >= bytes.len() || bytes[i] != b'\'' {
                return Err(AsmError { span, message: "expected closing `'` in char literal".into() });
            }
            i += 1;
            col += 1;
            tokens.push(Token {
                kind: TokenKind::Number(val as i128),
                raw: format!("'{}'", val as char),
                span,
            });
            continue;
        }

        // Number literal (optional leading `-`)
        if b.is_ascii_digit() || (b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            if b == b'-' {
                i += 1;
                col += 1;
            }
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let raw = &src[start..i];
            let val = parse_int_literal(raw, &span)?;
            tokens.push(Token { kind: TokenKind::Number(val), raw: raw.into(), span });
            continue;
        }

        // Identifier / mnemonic / directive / label name
        if b.is_ascii_alphabetic() || b == b'_' || b == b'.' || b == b'$' {
            let start = i;
            i += 1;
            col += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'.'
                    || bytes[i] == b'$')
            {
                i += 1;
                col += 1;
            }
            let raw = &src[start..i];
            tokens.push(Token { kind: TokenKind::Ident(raw.into()), raw: raw.into(), span });
            continue;
        }

        return Err(AsmError {
            span,
            message: format!("unexpected character `{}` (0x{:02x})", b as char, b),
        });
    }

    tokens.push(Token {
        kind: TokenKind::Newline,
        raw: "\n".into(),
        span: SourceSpan { file: file.into(), line, col },
    });
    Ok(tokens)
}

pub fn parse_int_literal(raw: &str, span: &SourceSpan) -> Result<i128, AsmError> {
    let cleaned = raw.replace('_', "");
    let (neg, body) = if let Some(rest) = cleaned.strip_prefix('-') {
        (true, rest)
    } else {
        (false, cleaned.as_str())
    };
    let abs: u128 = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        u128::from_str_radix(h, 16)
    } else if let Some(b) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        u128::from_str_radix(b, 2)
    } else if let Some(o) = body.strip_prefix("0o").or_else(|| body.strip_prefix("0O")) {
        u128::from_str_radix(o, 8)
    } else {
        body.parse::<u128>()
    }
    .map_err(|_| AsmError { span: span.clone(), message: format!("invalid integer literal `{raw}`") })?;

    if neg {
        let v = abs as i128;
        Ok(-v)
    } else {
        Ok(abs as i128)
    }
}
