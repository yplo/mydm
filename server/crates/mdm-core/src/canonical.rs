// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! RFC 8785 JSON Canonicalization Scheme (docs/contracts/v1.md §2).
//!
//! Signers serialise every payload with [`to_canonical`], so a document has
//! one byte form and one hash on every platform. Verifiers never need this:
//! they check the exact bytes they received.

use serde::Serialize;
use serde_json::Value;
use std::fmt::Write;

#[derive(Debug, thiserror::Error)]
pub enum CanonicalError {
    #[error("value is not representable as JSON: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("number is not finite")]
    NonFinite,
}

/// Canonical bytes of any serialisable value.
pub fn to_canonical<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    let v = serde_json::to_value(value)?;
    let mut out = String::new();
    write_value(&v, &mut out)?;
    Ok(out.into_bytes())
}

/// Canonical form of a JSON value.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out.into_bytes())
}

fn write_value(v: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                write_f64_or_int(out, i as f64, Some(i.to_string()))?
            } else if let Some(u) = n.as_u64() {
                write_f64_or_int(out, u as f64, Some(u.to_string()))?
            } else {
                write_f64_or_int(out, n.as_f64().ok_or(CanonicalError::NonFinite)?, None)?
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            // Sort by UTF-16 code units, as RFC 8785 §3.2.3 requires.
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(&m[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Integers within ±2^53 print exactly; anything else goes through the
/// ECMAScript double formatting (JCS treats every number as an IEEE double).
fn write_f64_or_int(out: &mut String, f: f64, exact: Option<String>) -> Result<(), CanonicalError> {
    if let Some(s) = exact {
        if f.abs() <= 9_007_199_254_740_992.0 {
            out.push_str(&s);
            return Ok(());
        }
    }
    write_es_number(out, f)
}

/// ECMA-262 Number::toString(10) for a finite double.
fn write_es_number(out: &mut String, f: f64) -> Result<(), CanonicalError> {
    if !f.is_finite() {
        return Err(CanonicalError::NonFinite);
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    if f < 0.0 {
        out.push('-');
    }
    // Rust's `{:e}` gives the shortest round-trip digits: "d.ddddde<exp>".
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').expect("exponent form");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().expect("integer exponent") + 1; // value = 0.digits × 10^n
    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let e = n - 1;
        let _ = write!(out, "{}{}", if e < 0 { '-' } else { '+' }, e.abs());
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn c(v: Value) -> String {
        String::from_utf8(canonicalize(&v).unwrap()).unwrap()
    }

    #[test]
    fn sorts_and_compacts() {
        assert_eq!(
            c(json!({"b": 1, "a": [true, null, "x"]})),
            r#"{"a":[true,null,"x"],"b":1}"#
        );
    }

    #[test]
    fn utf16_key_order() {
        // U+E000 sorts before U+1F600 in UTF-8 byte order, but after it in UTF-16 (surrogates are 0xD8xx).
        assert_eq!(
            c(json!({"\u{E000}": 2, "\u{1F600}": 1})),
            "{\"\u{1F600}\":1,\"\u{E000}\":2}"
        );
    }

    #[test]
    fn string_escapes() {
        assert_eq!(c(json!("a\"\\\n\u{1}/é")), "\"a\\\"\\\\\\n\\u0001/é\"");
    }

    #[test]
    fn numbers_follow_ecmascript() {
        // Examples from RFC 8785 appendix B.
        assert_eq!(c(json!(1e30)), "1e+30");
        assert_eq!(c(json!(4.5)), "4.5");
        assert_eq!(c(json!(0.002)), "0.002");
        assert_eq!(c(json!(1e-7)), "1e-7");
        assert_eq!(c(json!(333333333.3333333)), "333333333.3333333");
        assert_eq!(c(json!(1e21)), "1e+21");
        assert_eq!(c(json!(1e20)), "100000000000000000000");
        assert_eq!(c(json!(-0.0)), "0");
        assert_eq!(c(json!(-5)), "-5");
        assert_eq!(c(json!(9007199254740992u64)), "9007199254740992");
        assert_eq!(c(json!(1.5e-6)), "0.0000015");
    }
}
