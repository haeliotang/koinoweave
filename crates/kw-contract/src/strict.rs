// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Strict JSON over the raw received bytes (`canonical-encoding-0.2.md` section 1).
//!
//! A general JSON library silently keeps the last of two duplicate members and turns `1.0` or
//! 2^64 into a float. Two implementations could then sign or judge different content for the
//! same bytes. This parser refuses all of that; every violation is `KW-1001`.

use crate::error::ContractError;
use serde_json::{Map, Number, Value};

/// Greatest container depth; the top-level value has depth 1.
pub const MAX_DEPTH: usize = 32;

/// Parse one value of any type.
pub fn parse_value(bytes: &[u8]) -> Result<Value, ContractError> {
    let text = std::str::from_utf8(bytes).map_err(|_| error("invalid UTF-8", 0))?;
    let mut parser = Parser { text, at: 0 };
    let value = parser.value(1)?;
    parser.whitespace();
    if parser.at != text.len() {
        return Err(error("data after the JSON value", parser.at));
    }
    Ok(value)
}

/// Pipeline step P1: size limit, strict JSON, top-level object.
pub fn parse_object(bytes: &[u8], limit: usize) -> Result<Value, ContractError> {
    let value = parse_limited(bytes, limit)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(ContractError::schema("top-level value is not an object"))
    }
}

/// Like [`parse_object`] for the one format whose top level is an array, the binding sidecar.
pub fn parse_array(bytes: &[u8], limit: usize) -> Result<Vec<Value>, ContractError> {
    match parse_limited(bytes, limit)? {
        Value::Array(items) => Ok(items),
        _ => Err(ContractError::schema("top-level value is not an array")),
    }
}

fn parse_limited(bytes: &[u8], limit: usize) -> Result<Value, ContractError> {
    if bytes.len() > limit {
        return Err(ContractError::schema(format!(
            "document of {} bytes exceeds the limit of {limit}",
            bytes.len()
        )));
    }
    parse_value(bytes)
}

fn error(reason: &str, at: usize) -> ContractError {
    ContractError::schema(format!("strict JSON: {reason} at byte {at}"))
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn fail<T>(&self, reason: &str) -> Result<T, ContractError> {
        Err(error(reason, self.at))
    }

    fn expect(&mut self, byte: u8) -> Result<(), ContractError> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            self.fail("unexpected character or end of input")
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ContractError> {
        self.whitespace();
        match self.peek() {
            Some(b'{' | b'[') if depth > MAX_DEPTH => self.fail("nesting too deep"),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => {
                for (word, value) in [
                    ("null", Value::Null),
                    ("true", Value::Bool(true)),
                    ("false", Value::Bool(false)),
                ] {
                    if self.text.as_bytes()[self.at..].starts_with(word.as_bytes()) {
                        self.at += word.len();
                        return Ok(value);
                    }
                }
                self.fail("unexpected character or end of input")
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ContractError> {
        self.expect(b'{')?;
        let mut members = Map::new();
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.whitespace();
            let name = self.string()?;
            self.whitespace();
            self.expect(b':')?;
            let value = self.value(depth + 1)?;
            if members.insert(name, value).is_some() {
                return self.fail("duplicate member name");
            }
            self.whitespace();
            if self.peek() == Some(b',') {
                self.at += 1;
            } else {
                self.expect(b'}')?;
                return Ok(Value::Object(members));
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, ContractError> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.whitespace();
            if self.peek() == Some(b',') {
                self.at += 1;
            } else {
                self.expect(b']')?;
                return Ok(Value::Array(items));
            }
        }
    }

    fn string(&mut self) -> Result<String, ContractError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.at;
            while matches!(self.peek(), Some(b) if b != b'"' && b != b'\\' && b >= 0x20) {
                self.at += 1;
            }
            // Both ends are next to ASCII bytes or the ends of the text: character boundaries.
            out.push_str(&self.text[start..self.at]);
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.at += 1;
                    out.push(self.escape()?);
                }
                _ => return self.fail("control character in a string or unterminated string"),
            }
        }
    }

    fn escape(&mut self) -> Result<char, ContractError> {
        let Some(byte) = self.peek() else {
            return self.fail("unterminated escape");
        };
        self.at += 1;
        Ok(match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                let code = if (0xD800..0xDC00).contains(&first) {
                    self.expect(b'\\')?;
                    self.expect(b'u')?;
                    let second = self.hex4()?;
                    if !(0xDC00..0xE000).contains(&second) {
                        return self.fail("unpaired surrogate");
                    }
                    0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                } else {
                    first
                };
                match char::from_u32(code) {
                    Some(c) => c,
                    None => return self.fail("unpaired surrogate"),
                }
            }
            _ => return self.fail("unknown escape"),
        })
    }

    fn hex4(&mut self) -> Result<u32, ContractError> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = self.peek().and_then(|b| char::from(b).to_digit(16));
            let Some(digit) = digit else {
                return self.fail("bad \\u escape");
            };
            code = code * 16 + digit;
            self.at += 1;
        }
        Ok(code)
    }

    fn number(&mut self) -> Result<Value, ContractError> {
        let start = self.at;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.at += 1;
        }
        let digits = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        let token = &self.text[start..self.at];
        let leading_zero = self.text.as_bytes().get(digits) == Some(&b'0');
        if self.at == digits
            || (leading_zero && (negative || self.at - digits > 1))
            || matches!(self.peek(), Some(b'.' | b'e' | b'E'))
        {
            return self.fail("number is not a plain integer");
        }
        let number = if negative {
            token.parse::<i64>().ok().map(Number::from)
        } else {
            token.parse::<u64>().ok().map(Number::from)
        };
        match number {
            Some(number) => Ok(Value::Number(number)),
            None => self.fail("integer out of range"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use serde_json::json;

    fn refused(bytes: &[u8]) {
        let result = parse_object(bytes, 1 << 20);
        let shown = String::from_utf8_lossy(bytes);
        assert_eq!(
            result.expect_err(&shown).code(),
            ErrorCode::SchemaInvalid,
            "{shown}"
        );
    }

    #[test]
    fn grammar_violations_are_kw1001() {
        for text in [
            "",
            " ",
            "{",
            "}",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1,}",
            "{,}",
            "{\"a\":[1,]}",
            "{\"a\":[1 2]}",
            "{'a':1}",
            "{a:1}",
            "{\"a\":tru}",
            "{\"a\":True}",
            "{\"a\":nul",
            "{} {}",
            "{}x",
            "{}\0",
            "{}\u{a0}",
            "/**/{}",
            "\u{feff}{}",
            "[]",
            "\"x\"",
            "1",
            "true",
            "null",
        ] {
            refused(text.as_bytes());
        }
    }

    #[test]
    fn encoding_violations_are_kw1001() {
        refused(b"\xef\xbb\xbf{}"); // byte-order mark
        refused(b"\xff\xfe{\0}\0"); // UTF-16
        refused(b"{\"a\":\"\xc0\xaf\"}"); // overlong
        refused(b"{\"a\":\"\xed\xa0\x80\"}"); // encoded surrogate
        refused(b"{\"a\":\"\xff\"}");
    }

    #[test]
    fn duplicate_names_are_compared_after_unescaping() {
        for text in [
            r#"{"a":1,"a":1}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"x":[{"b":{"\/":1,"/":2}}]}"#,
            r#"{"😀":1,"\ud83d\uDE00":2}"#,
        ] {
            refused(text.as_bytes());
        }
        assert!(parse_value(br#"{"a":{"a":1},"A":2}"#).is_ok());
    }

    #[test]
    fn strings_and_escapes() {
        for text in [
            r#"{"a":"\ud800"}"#,
            r#"{"a":"\udc00"}"#,
            r#"{"a":"\ud800x"}"#,
            r#"{"a":"\ud800\n"}"#,
            r#"{"a":"\ud800\ud800"}"#,
            r#"{"\ud800":1}"#,
            r#"{"a":"\x"}"#,
            r#"{"a":"\u12"}"#,
            r#"{"a":"\u+123"}"#,
            r#"{"a":"\"#,
            r#"{"a":"b"#,
            "{\"a\":\"\n\"}",
            "{\"a\":\"\t\"}",
            "{\"a\":\"\0\"}",
        ] {
            refused(text.as_bytes());
        }
        assert_eq!(
            parse_value(br#" "\ud83d\ude00\"\\\/\b\f\n\r\t\u00e9\u0000" "#).unwrap(),
            json!("😀\"\\/\u{8}\u{c}\n\r\té\0")
        );
    }

    #[test]
    fn only_plain_integers_in_range() {
        for number in [
            "-0",
            "1.0",
            "1e2",
            "1E2",
            "0.0",
            "01",
            "-01",
            "00",
            "+1",
            "-",
            ".5",
            "NaN",
            "Infinity",
            "-Infinity",
            "0x10",
            "18446744073709551616",
            "-9223372036854775809",
            "99999999999999999999999999999999999999999999",
        ] {
            refused(format!("{{\"a\":{number}}}").as_bytes());
        }
        assert_eq!(
            parse_value(b"[0,-1,18446744073709551615,-9223372036854775808]").unwrap(),
            json!([0, -1, u64::MAX, i64::MIN])
        );
    }

    #[test]
    fn depth_32_passes_and_33_fails() {
        let nested = |depth: usize| {
            format!(
                "{{\"a\":{}{}}}",
                "[".repeat(depth - 1),
                "]".repeat(depth - 1)
            )
        };
        assert!(parse_object(nested(32).as_bytes(), 1000).is_ok());
        refused(nested(33).as_bytes());
        refused("[".repeat(100_000).as_bytes());
    }

    #[test]
    fn size_limit_is_inclusive() {
        assert!(parse_object(b"{}  ", 4).is_ok());
        assert!(parse_object(b"{}   ", 4).is_err());
        assert!(parse_array(b"[1]", 3).is_ok());
        assert!(parse_array(b"{}", 3).is_err());
    }

    /// Whatever this parser accepts, serde_json reads as the same value.
    #[test]
    fn agrees_with_serde_json_and_never_panics() {
        let seed = br#"{"a":[1,-2,{"b":"\u00e9\ud83d\ude00x"}],"c":null,"d":true,"e":"q\n"}"#;
        let mut state = 7u32;
        let mut next = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 8) as usize
        };
        let mut accepted = 0;
        for _ in 0..20_000 {
            let mut bytes = seed.to_vec();
            for _ in 0..1 + next() % 2 {
                let at = next() % bytes.len();
                bytes[at] = br#"{}[]",:\u019-e ab"#[next() % 17];
            }
            if let Ok(value) = parse_value(&bytes) {
                accepted += 1;
                assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), value);
            }
        }
        assert!(accepted > 100);
    }
}
