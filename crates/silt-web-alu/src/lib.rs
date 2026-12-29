//! Educational, pure, bounded browser adapter for actual Silt ALU and encoding.
//! No guest program, memory access, hostcall, system API, or native execution.
use silt_isa::{
    arith::AluOp, decode, decode::extract_fields, encode, eval_alu, ArithVariant, Flags,
    Instruction, Reg, Width,
};
use std::sync::Mutex;

static OUTPUT: Mutex<String> = Mutex::new(String::new());

pub fn compute(op: u32, width: u32, variant: u32, a: u64, b: u64) -> Result<String, &'static str> {
    let op = match op {
        0 => AluOp::Add,
        1 => AluOp::Sub,
        2 => AluOp::Mul,
        _ => return Err("invalid operation"),
    };
    let width = Width::new(u8::try_from(width).map_err(|_| "invalid width")?)
        .map_err(|_| "invalid width")?;
    let variant = ArithVariant::from_u8(u8::try_from(variant).map_err(|_| "invalid variant")?)
        .map_err(|_| "invalid variant")?;
    if a > width.mask() || b > width.mask() {
        return Err("operand exceeds selected width");
    }
    let instruction = Instruction::Alu {
        op,
        width,
        variant,
        rd: Reg(0),
        ra: Reg(1),
        rb: Reg(2),
    };
    let encoded = encode(&instruction).map_err(|_| "encoding rejected")?;
    let (decoded, length) = decode(&encoded.bytes).map_err(|_| "decoding rejected")?;
    if decoded != instruction || length != encoded.bytes.len() {
        return Err("encoding round trip disagreed");
    }
    let fields = extract_fields(&encoded.bytes).map_err(|_| "field extraction rejected")?;
    let mut output = format!(
        "{{\"instruction\":\"{}\",\"bytes\":\"{}\",\"word\":{},\"width\":{},\"fields\":[",
        decoded,
        encoded.to_hex(),
        u32::from_le_bytes(encoded.bytes.as_slice().try_into().map_err(|_| "bad length")?),
        width.bits()
    );
    for (i, f) in fields.iter().enumerate() {
        if i != 0 {
            output.push(',');
        }
        output.push_str(&format!(
            "{{\"name\":\"{}\",\"hi\":{},\"lo\":{},\"raw\":{}}}",
            f.name, f.hi, f.lo, f.raw_value
        ));
    }
    output.push_str("],");
    match eval_alu(op, width, variant, a, b, Flags::default()) {
        Ok(result) => {
            let flags = result.flags.map_or("null".to_string(), |f| f.pack().to_string());
            output.push_str(&format!(
                "\"value\":\"{}\",\"flags\":{},\"trap\":null}}",
                result.value, flags
            ));
        }
        Err(reason) => {
            output.push_str(&format!(
                "\"value\":null,\"flags\":null,\"trap\":\"{}\"}}",
                reason
            ));
        }
    }
    Ok(output)
}

#[no_mangle]
pub extern "C" fn calculate(op: u32, width: u32, variant: u32, a: u64, b: u64) {
    let result = compute(op, width, variant, a, b)
        .unwrap_or_else(|message| format!("{{\"error\":\"{}\"}}", message));
    *OUTPUT.lock().expect("single synchronous browser calculation") = result;
}

#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    OUTPUT.lock().expect("output available").as_ptr()
}

#[no_mangle]
pub extern "C" fn output_len() -> usize {
    OUTPUT.lock().expect("output available").len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_width_and_signed_unsigned_boundaries() {
        assert!(compute(0, 8, 0, 255, 1).unwrap().contains("\"value\":\"0\""));
        assert!(compute(0, 8, 5, 127, 1).unwrap().contains("\"flags\":9"));
        assert!(compute(0, 8, 1, 255, 1).unwrap().contains("\"value\":\"255\""));
        assert!(compute(0, 8, 2, 127, 1).unwrap().contains("\"value\":\"127\""));
        assert!(compute(0, 8, 3, 255, 1).unwrap().contains("unsigned overflow trap"));
        assert!(compute(0, 8, 4, 127, 1).unwrap().contains("signed overflow trap"));
        assert!(compute(0, 64, 0, u64::MAX, 1).unwrap().contains("\"value\":\"0\""));
        assert!(compute(0, 7, 0, 128, 0).is_err());
        assert!(compute(9, 8, 0, 1, 1).is_err());
        assert!(compute(0, 256, 0, 1, 1).is_err());
    }

    #[test]
    fn every_width_encode_decode_native_matches_literal_wrap() {
        for width in 1..=64 {
            let mask = Width::new(width as u8).unwrap().mask();
            for op in 0..3 {
                for (a, b) in [(0, 0), (mask, 1), (mask, mask), (mask / 2, mask / 2)] {
                    let literal = match op {
                        0 => a.wrapping_add(b),
                        1 => a.wrapping_sub(b),
                        _ => a.wrapping_mul(b),
                    } & mask;
                    let result = compute(op, width, 0, a, b).unwrap();
                    assert!(result.contains(&format!("\"value\":\"{}\"", literal)));
                    assert!(result.contains("\"fields\":["));
                }
            }
        }
    }
}
