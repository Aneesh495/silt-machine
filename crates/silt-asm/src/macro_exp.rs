//! Bounded line-oriented macro and repetition expander with parameter hygiene.

use crate::lexer::{AsmError, SourceSpan};
use std::collections::HashMap;

pub const MAX_MACRO_DEPTH: usize = 32;
pub const MAX_EXPANDED_LINES: usize = 200_000;

#[derive(Debug, Clone)]
struct MacroDef {
    params: Vec<String>,
    body: Vec<(u32, String)>,
}

#[derive(Debug, Clone)]
pub struct ExpandedLine {
    pub file: String,
    pub line: u32,
    pub text: String,
}

fn strip_directive<'a>(line: &'a str, kw: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(kw)?;
    if rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        Some(rest)
    } else {
        None
    }
}

/// Expands `.macro ... .endm` and `.rept N ... .endr` blocks with strict depth and size bounds.
pub fn expand_macros(file: &str, src: &str) -> Result<Vec<ExpandedLine>, AsmError> {
    let mut macros: HashMap<String, MacroDef> = HashMap::new();
    let mut raw_lines: Vec<(u32, String)> = Vec::new();
    let mut equs: HashMap<String, String> = HashMap::new();

    let lines: Vec<&str> = src.lines().collect();
    let mut idx = 0usize;

    // Pass 1: collect `.macro` definitions and `.equ`/`.const` text substitutions
    while idx < lines.len() {
        let line_no = (idx + 1) as u32;
        let trimmed = strip_comment(lines[idx]).trim();
        if let Some(rest) = strip_directive(trimmed, ".macro") {
            let hdr = rest.trim();
            let (name, params) = parse_macro_header(hdr, file, line_no)?;
            idx += 1;
            let mut body = Vec::new();
            let mut closed = false;
            while idx < lines.len() {
                let b_no = (idx + 1) as u32;
                let b_trim = strip_comment(lines[idx]).trim();
                if b_trim == ".endm" {
                    closed = true;
                    idx += 1;
                    break;
                }
                body.push((b_no, lines[idx].to_string()));
                idx += 1;
            }
            if !closed {
                return Err(AsmError {
                    span: SourceSpan { file: file.into(), line: line_no, col: 1 },
                    message: format!("unterminated `.macro {name}`"),
                });
            }
            macros.insert(name, MacroDef { params, body });
            continue;
        }
        if let Some(rest) = strip_directive(trimmed, ".equ").or_else(|| strip_directive(trimmed, ".const")) {
            let parts: Vec<&str> = rest.splitn(2, ',').collect();
            if parts.len() == 2 {
                equs.insert(parts[0].trim().to_string(), parts[1].trim().to_string());
                idx += 1;
                continue;
            }
        }
        raw_lines.push((line_no, lines[idx].to_string()));
        idx += 1;
    }

    let mut out = Vec::new();
    let mut uid_counter = 0u64;
    expand_block(file, &raw_lines, &macros, &equs, 0, &mut uid_counter, &mut out)?;
    Ok(out)
}

fn expand_block(
    file: &str,
    lines: &[(u32, String)],
    macros: &HashMap<String, MacroDef>,
    equs: &HashMap<String, String>,
    depth: usize,
    uid_counter: &mut u64,
    out: &mut Vec<ExpandedLine>,
) -> Result<(), AsmError> {
    if depth > MAX_MACRO_DEPTH {
        let ln = lines.first().map(|x| x.0).unwrap_or(1);
        return Err(AsmError {
            span: SourceSpan { file: file.into(), line: ln, col: 1 },
            message: format!("macro expansion depth exceeded limit {MAX_MACRO_DEPTH}"),
        });
    }

    let mut i = 0usize;
    while i < lines.len() {
        if out.len() >= MAX_EXPANDED_LINES {
            return Err(AsmError {
                span: SourceSpan { file: file.into(), line: lines[i].0, col: 1 },
                message: format!("macro expansion exceeded {MAX_EXPANDED_LINES} lines"),
            });
        }
        let (ln, ref raw) = lines[i];
        let trimmed = strip_comment(raw).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // `.rept N` ... `.endr`
        if let Some(rest) = strip_directive(trimmed, ".rept") {
            let count: usize = rest.trim().parse().map_err(|_| AsmError {
                span: SourceSpan { file: file.into(), line: ln, col: 1 },
                message: format!("invalid `.rept` count `{}`", rest.trim()),
            })?;
            if count > 4096 {
                return Err(AsmError {
                    span: SourceSpan { file: file.into(), line: ln, col: 1 },
                    message: format!("`.rept` count {count} exceeds bound 4096"),
                });
            }
            i += 1;
            let mut body = Vec::new();
            let mut nest = 1usize;
            while i < lines.len() {
                let b_trim = strip_comment(&lines[i].1).trim();
                if strip_directive(b_trim, ".rept").is_some() {
                    nest += 1;
                } else if b_trim == ".endr" {
                    nest -= 1;
                    if nest == 0 {
                        i += 1;
                        break;
                    }
                }
                body.push(lines[i].clone());
                i += 1;
            }
            if nest != 0 {
                return Err(AsmError {
                    span: SourceSpan { file: file.into(), line: ln, col: 1 },
                    message: "unterminated `.rept` block".into(),
                });
            }
            for _ in 0..count {
                expand_block(file, &body, macros, equs, depth + 1, uid_counter, out)?;
            }
            continue;
        }

        // Check macro invocation: first whitespace/comma-separated word matches a macro name
        let (head, arg_str) = split_head_args(trimmed);
        if let Some(mdef) = macros.get(head) {
            let args: Vec<String> = if arg_str.is_empty() {
                Vec::new()
            } else {
                split_args_respecting_quotes(arg_str)
            };
            if args.len() != mdef.params.len() {
                return Err(AsmError {
                    span: SourceSpan { file: file.into(), line: ln, col: 1 },
                    message: format!(
                        "macro `{head}` expected {} args, got {}",
                        mdef.params.len(),
                        args.len()
                    ),
                });
            }
            *uid_counter += 1;
            let uid = *uid_counter;
            let mut instantiated = Vec::with_capacity(mdef.body.len());
            for &(b_ln, ref b_text) in &mdef.body {
                let mut line_sub = b_text.replace("\\@", &format!("_m{uid}"));
                for (p, val) in mdef.params.iter().zip(args.iter()) {
                    line_sub = line_sub.replace(&format!("\\{p}"), val);
                }
                instantiated.push((b_ln, line_sub));
            }
            expand_block(file, &instantiated, macros, equs, depth + 1, uid_counter, out)?;
            i += 1;
            continue;
        }

        let final_line = substitute_equs(raw, equs);
        out.push(ExpandedLine { file: file.into(), line: ln, text: final_line });
        i += 1;
    }
    Ok(())
}

fn parse_macro_header(hdr: &str, file: &str, line: u32) -> Result<(String, Vec<String>), AsmError> {
    let (name, rest) = split_head_args(hdr);
    if name.is_empty() {
        return Err(AsmError {
            span: SourceSpan { file: file.into(), line, col: 1 },
            message: "missing macro name after `.macro`".into(),
        });
    }
    let params = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    };
    Ok((name.to_string(), params))
}

fn split_head_args(s: &str) -> (&str, &str) {
    let s = s.trim();
    if let Some(pos) = s.find(|c: char| c.is_ascii_whitespace()) {
        (&s[..pos], s[pos..].trim())
    } else {
        (s, "")
    }
}

fn split_args_respecting_quotes(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut prev_bs = false;
    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if prev_bs {
                prev_bs = false;
            } else if ch == '\\' {
                prev_bs = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
            cur.push(ch);
        } else if ch == ',' {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

pub fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            if b == b'"' {
                in_str = true;
            } else if b == b';' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
                return &line[..i];
            }
        }
        i += 1;
    }
    line
}

fn substitute_equs(line: &str, equs: &HashMap<String, String>) -> String {
    if equs.is_empty() {
        return line.to_string();
    }
    let code = strip_comment(line);
    let mut out = String::with_capacity(code.len());
    let mut chars = code.char_indices().peekable();
    let mut in_str = false;
    let mut esc = false;
    while let Some((idx, ch)) = chars.next() {
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = idx;
            let mut end = idx + ch.len_utf8();
            while let Some(&(nidx, nch)) = chars.peek() {
                if nch.is_ascii_alphanumeric() || nch == '_' {
                    end = nidx + nch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            let ident = &code[start..end];
            if let Some(val) = equs.get(ident) {
                out.push_str(val);
            } else {
                out.push_str(ident);
            }
        } else {
            out.push(ch);
        }
    }
    out
}
