//! Silt assembler, bounded macro expander, branch relaxer, listing generator, and disassembler.

pub mod disasm;
pub mod lexer;
pub mod macro_exp;
pub mod parser;
pub mod relax;

pub use disasm::{disassemble_bits, disassemble_executable};
pub use lexer::{AsmError, SourceSpan};
pub use parser::parse_source;
pub use relax::{assemble_parsed, AssembledModule, ListingLine};

use silt_obj::{link_objects, ObjError, SiltExecutable};

/// Assembles a single Silt source string into an object module + listing.
pub fn assemble_source(module_name: &str, file: &str, src: &str) -> Result<AssembledModule, AsmError> {
    let parsed = parse_source(module_name, file, src)?;
    assemble_parsed(parsed)
}

/// Assembles and links a single Silt source string directly into a `SiltExecutable`.
pub fn assemble_and_link_single(
    module_name: &str,
    file: &str,
    src: &str,
    entry: &str,
) -> Result<SiltExecutable, String> {
    let assembled = assemble_source(module_name, file, src).map_err(|e| e.to_string())?;
    link_objects(&[assembled.object], entry).map_err(|e: ObjError| e.to_string())
}

/// Formats an assembler listing with offset, hex bytes, source span, and mnemonic.
pub fn format_listing(lines: &[ListingLine]) -> String {
    let mut out = String::new();
    for l in lines {
        let hex = l.bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
        out.push_str(&format!(
            "0x{:06x}  {:<23}  {:<32}  ; {}\n",
            l.offset, hex, l.text, l.span
        ));
    }
    out
}
